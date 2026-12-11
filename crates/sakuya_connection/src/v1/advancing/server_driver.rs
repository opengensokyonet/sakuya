//! The connection driver's server handshake transport.

use core::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use futures_util::future::{AbortRegistration, Abortable};
use kasen_handshake::{
    extension::alpn::ProtocolName,
    message::MessageLimits,
    schedule::Exporter,
    server::{
        engine::{
            FirstClientHello, Negotiated, ReadFirstClientHelloError, ServerHandshakeSteps,
            ServerHelloWriteOutcome, ServerTransport, TicketWriteOutcome, read_first_client_hello,
        },
        targets::SelectedTarget,
        ticket::TicketState,
    },
};
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, Composition, LoanHost, LoanNeeds},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::{Alternative, Lookup};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    parameters::ParametersOf,
    role::Role,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace,
        connection_id::InitialSourceConnectionId,
        integer::{MaxAckDelay, MaxUdpPayloadSize},
    },
};

use crate::{
    clock::InstantOf,
    error::{ConnectionErrorOf, ConnectionErrorsOf, TransportParameterValueErrorsOf},
    kind,
    part::PartPosition,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, FindPartStart, part_start},
    v1::{
        Choices, EventsOf, Part, Side,
        address_token::ConnectionNewTokenIssuer,
        application_handles::connection::ServerHandshakeFacts,
        close::LocalCloseCause,
        common_choices::{CommonSide, V1Choices},
        connection_ids::PeerOf,
        error::{ConnectionError, V1ConnectionErrorOf},
        events::{ConnectionEvents, EventInitiator, PacketEvents},
        handshake_done::HandshakeDoneSource,
        keys::ZeroRttReceiving,
        new_token::NewTokenSource,
        parameters::{ResumingParameters, check_initial_source},
        receive::v1_error,
        state_choices::StateSide,
    },
};

use super::crypto_driver::{HandshakeCallView, HandshakeCrypto};
use super::keys_driver::{install_handshake, install_zero_rtt_receive};
use super::one_rtt_driver::install_one_rtt_send;
use super::parameters::{InitialSourceConnectionIdIndex, MaxAckDelayIndex, MaxUdpPayloadSizeIndex};
use super::phases::{HandshakeInputs, ParameterInputs, ResumptionInputs};
use super::server_finish_driver::complete_server;
use super::{
    accept_peer_parameters, encode_transport_parameters, read_peer_transport_parameters,
    send_local_parameters, server_parameters,
};

/// Check that the client's `initial_source_connection_id` in `slots` matches
/// `chosen`, mapping any mismatch to `P`'s connection error.
///
/// # Errors
///
/// Returns `P`'s `PeerTransportParameters` error if `initial_source_connection_id`
/// is missing or does not match `chosen`.
pub fn check_client_initial_source<P, Ja, Ie>(
    slots: &TransportParameterSlots<P>,
    chosen: Option<ConnectionId>,
) -> Result<(), ConnectionErrorOf<P>>
where
    P: ConnectionErrorsOf + ParametersOf<TransportParameterSpace>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
    TransportParameterSlots<P>: Lookup<Option<InitialSourceConnectionId>, Ja>,
{
    check_initial_source::<_, Ja>(slots, chosen)
        .map_err(|source| v1_error::<P, Ie>(ConnectionError::PeerTransportParameters { source }))
}

/// Settle resumed transport parameters for a server session ticket and return
/// whether every part kept its 0-RTT invariants.
pub fn check_resumed_early_data(
    resumer: &mut impl ResumptionInputs,
    ticket_parameters: &Bytes,
    application_protocol: Option<&ProtocolName<Bytes>>,
) -> bool {
    let mut resuming = ResumingParameters::new(ticket_parameters, application_protocol);
    resumer.resume_parameters(&mut resuming);
    resuming.accepted()
}

type Tls<T> = <<T as V1Choices>::Side as Side>::Tls;
impl<W, T, P, I, Ja, Iu, Ia, Target> ServerTransport<Target>
    for HandshakeCrypto<W, T, P, I, (Ja, Iu, Ia)>
where
    W: CallFamily<K = kind::Connection<T, P>>,
    for<'a> HandshakeCallView<'a, W>: HandshakeInputs<T, P> + ParameterInputs<P> + ResumptionInputs,
    T: Choices,
    Iu: 'static,
    Ia: 'static,
    P: LogicalPathKeys + ConnectionErrorsOf,
    P: FindPartStart<Part, T, P> + TransportParameterValueErrorsOf + 'static,
    ConnectionErrorOf<P>: 'static,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, I>,
    TransportParameterSlots<P>: Lookup<Option<InitialSourceConnectionId>, Ja>
        + Lookup<Option<MaxUdpPayloadSize>, Iu>
        + Lookup<Option<MaxAckDelay>, Ia>
        + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    type Error = ConnectionErrorOf<P>;

    fn negotiate<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        peer: &[u8],
        selected: &SelectedTarget<Target>,
        resumed: Option<&TicketState<Target>>,
    ) -> Result<Negotiated, Self::Error>
    where
        Self: 'v,
    {
        let slots = read_peer_transport_parameters::<P, I>(peer, Role::Client)?;
        view.get_mut().with(|mut driver| {
            let phases = driver.needs();
            phases.with_peer_ids(|fields| {
                check_client_initial_source::<P, Ja, I>(&slots, fields.chosen.get())
            })?;
            accept_peer_parameters::<T, P, Iu, Ia>(phases, slots);
            let early_data = resumed.is_some_and(|resumed| {
                check_resumed_early_data(
                    phases,
                    &resumed.resumable.transport_parameters,
                    selected.application_protocol.as_ref(),
                )
            });
            let sent_v1 = phases.with_local_parameters(|fields| {
                send_local_parameters(fields.parameters, |settled| {
                    server_parameters(settled, *fields.first, *fields.destination)
                })
                .is_some()
            });
            let written = phases.write_parameters();
            if sent_v1 || written.published {
                phases.notify_local_parameters();
            }
            phases.with_events(|fields| {
                if let Some(events) = fields.events.active() {
                    events.parameters_set(
                        fields.clock.now(),
                        EventInitiator::Local,
                        &written.slots,
                    );
                }
            });
            Ok(Negotiated {
                local: encode_transport_parameters::<P>(written.slots, Role::Server),
                early_data,
            })
        })
    }
}

/// Advance the server's handshake through the connection driver.
#[call]
#[allow(clippy::type_complexity)]
pub async fn run_server_handshake<W, T, P, I, Ja, Ti, Iu, Ia>(
    host: &mut impl LentAccess<Family = W>,
    tls: Tls<T>,
    first: Option<FirstClientHello>,
    limits: MessageLimits,
    cancellation: AbortRegistration,
) where
    W: CallFamily<K = kind::Connection<T, P>, Q: Composition<Priority = kind::ConnectionPriority>>,
    for<'a> HandshakeCallView<'a, W>: HandshakeInputs<T, P> + ParameterInputs<P> + ResumptionInputs,
    T: Choices,
    Tls<T>: ServerHandshakeSteps<
            AlertError = <T::Side as CommonSide>::AlertError,
            TicketIssueError: core::error::Error + 'static,
            Crypto: 'static,
            Target: 'static,
        > + 'static,
    T::Side: CommonSide<
            LayerSelection = SelectedTarget<<Tls<T> as ServerHandshakeSteps>::Target>,
            HandshakeFacts = ServerHandshakeFacts<<Tls<T> as ServerHandshakeSteps>::Target>,
            Exporter = Exporter<<Tls<T> as ServerHandshakeSteps>::Crypto>,
        > + Side<Own = HandshakeDoneSource>
        + StateSide<
            NewTokens = NewTokenSource<Ti>,
            OwnZeroRttKeys<T::Crypto, InstantOf<T>> = ZeroRttReceiving<T::Crypto, InstantOf<T>>,
        >,
    <T::Side as CommonSide>::AlertError: From<ReadFirstClientHelloError>,
    P: LogicalPathKeys + ConnectionErrorsOf,
    P: FindPartStart<Part, T, P> + TransportParameterValueErrorsOf + 'static,
    I: 'static,
    Ja: 'static,
    Iu: 'static,
    Ia: 'static,
    Ti: ConnectionNewTokenIssuer<PeerOf<T>> + 'static,
    ConnectionErrorOf<P>: 'static,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, I>,
    TransportParameterSlots<P>: Lookup<Option<InitialSourceConnectionId>, Ja>
        + Lookup<Option<MaxUdpPayloadSize>, Iu>
        + Lookup<Option<MaxAckDelay>, Ia>
        + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    type Engine<W, T, P, I, Ja, Iu, Ia> = HandshakeCrypto<W, T, P, I, (Ja, Iu, Ia)>;
    let advancing = async {
        let outcome = {
            let mut engine = Engine::<W, T, P, I, Ja, Iu, Ia>::access(host);
            let first = match first {
                Some(first) => first,
                None => read_first_client_hello(&mut engine, limits)
                    .await
                    .map_err(|error| error.map(Into::into, core::convert::identity))?,
            };
            tls.write_server_hello(first, &mut engine).await?
        };
        let (written, state) = match outcome {
            ServerHelloWriteOutcome::ServerHello(written, state) => (written, state),
            ServerHelloWriteOutcome::HelloRetryRequest(_, state) => {
                let state = Tls::<T>::read_retried_client_hello(
                    state,
                    &mut Engine::<W, T, P, I, Ja, Iu, Ia>::access(host),
                )
                .await?;
                Tls::<T>::write_retried_server_hello(
                    state,
                    &mut Engine::<W, T, P, I, Ja, Iu, Ia>::access(host),
                )
                .await?
            }
        };
        let aead = written.aead;
        let established = host.with(|mut driver| {
            let phases = driver.needs();
            phases.with_handle(|handle| handle.keep_selection(written.selected));
            install_handshake::<T, P>(phases, aead, &written.secrets);
            install_zero_rtt_receive::<T, P>(phases, aead, written.zero_rtt);
            phases.with_requests(|requests| {
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    kind::ConnectionRequest::AddEstablished,
                ));
            });
            driver.settle(kind::ConnectionPriority::Normal)
        });
        established.await;

        let (send, state) = Tls::<T>::write_server_finished(
            state,
            &mut Engine::<W, T, P, I, Ja, Iu, Ia>::access(host),
        )
        .await?;
        host.with(|mut driver| {
            install_one_rtt_send::<T, P>(driver.needs(), aead, send);
        });
        let (completed, state) = Tls::<T>::read_client_finished(
            state,
            &mut Engine::<W, T, P, I, Ja, Iu, Ia>::access(host),
        )
        .await?;
        host.with(|mut driver| {
            complete_server::<T, P, Ti, Tls<T>>(driver.needs(), completed);
        });
        let mut state = state;
        loop {
            let next_ticket = Tls::<T>::write_next_ticket(
                state,
                &mut Engine::<W, T, P, I, Ja, Iu, Ia>::access(host),
            )
            .await?;
            let Some((outcome, next)) = next_ticket else {
                break;
            };
            if let TicketWriteOutcome::Failed(error) = outcome
                && <EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED
            {
                host.with(|mut driver| {
                    let phases = driver.needs();
                    phases.with_events(|fields| {
                        if let Some(events) = fields.events.active() {
                            events.session_ticket_issue_failed(fields.clock.now(), &error);
                        }
                    });
                });
            }
            state = next;
        }
        Ok(())
    };

    let Ok(result) = Abortable::new(advancing, cancellation).await else {
        return;
    };
    if let Err(error) = result {
        host.with(|mut driver| {
            let phases = driver.needs();
            let reason = CloseReason::Local(Arc::new(LocalCloseCause::Handshake(error)));
            phases.close(reason);
        });
    }
}

impl<T, P, I, Ja, Ti, Iu, Ia> RunServerHandshake<T, P, I, Ja, Ti, Iu, Ia>
where
    T: Choices,
    Tls<T>: ServerHandshakeSteps<
            AlertError = <T::Side as CommonSide>::AlertError,
            TicketIssueError: core::error::Error + 'static,
            Crypto: 'static,
            Target: 'static,
        > + 'static,
    T::Side: CommonSide<
            LayerSelection = SelectedTarget<<Tls<T> as ServerHandshakeSteps>::Target>,
            HandshakeFacts = ServerHandshakeFacts<<Tls<T> as ServerHandshakeSteps>::Target>,
            Exporter = Exporter<<Tls<T> as ServerHandshakeSteps>::Crypto>,
        > + Side<Own = HandshakeDoneSource>
        + StateSide<
            NewTokens = NewTokenSource<Ti>,
            OwnZeroRttKeys<T::Crypto, InstantOf<T>> = ZeroRttReceiving<T::Crypto, InstantOf<T>>,
        >,
    <T::Side as CommonSide>::AlertError: From<ReadFirstClientHelloError>,
    P: LogicalPathKeys + ConnectionErrorsOf,
    P: FindPartStart<Part, T, P> + TransportParameterValueErrorsOf + 'static,
    I: 'static,
    Ja: 'static,
    Iu: 'static,
    Ia: 'static,
    Ti: ConnectionNewTokenIssuer<PeerOf<T>> + 'static,
    ConnectionErrorOf<P>: 'static,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, I>,
    TransportParameterSlots<P>: Lookup<Option<InitialSourceConnectionId>, Ja>
        + Lookup<Option<MaxUdpPayloadSize>, Iu>
        + Lookup<Option<MaxAckDelay>, Ia>
        + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    /// Take the handshake engine and its cancellation registration from the start.
    #[doc(hidden)]
    pub fn from_start(start: &mut ConnectionStartOf<T, P>) -> Self {
        let start = part_start::<Part, T, P>(start);
        let (tls, limits) = start.handshake.take().expect("the call starts once");
        Self::new(
            tls,
            start.first_client_hello.take(),
            limits,
            start.handshake_cancellation.take_registration(),
        )
    }
}

/// Run a server handshake with indices derived from its protocol part order.
#[doc(hidden)]
pub type RunServerHandshakeIn<T, P, Ti> = RunServerHandshake<
    T,
    P,
    <P as PartPosition<Part>>::Index,
    InitialSourceConnectionIdIndex<P>,
    Ti,
    MaxUdpPayloadSizeIndex<P>,
    MaxAckDelayIndex<P>,
>;

/// Bind the server handshake to a named call in a declared composition.
/// Also declares `DeclaredHandshakeBatch` for borrowing that call's batch.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_server_handshake {
    ($name:ident; for [$q:ty, $choices:ident, $parts:ident];
        issuer [$($issuer:tt)+]; writers [$writers:ty]; resumers [$resumers:ty];
        $(op [$op:ty];)?
    ) => {
        $crate::__v1_server_handshake! {
            @gen [[] [] [] []];
            $name; for [$q, $choices, $parts];
            issuer [$($issuer)+]; writers [$writers]; resumers [$resumers];
            $(op [$op];)?
        }
    };
    (
        @gen [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]];
        $name:ident; for [$q:ty, $choices:ident, $parts:ident];
        issuer [$($issuer:tt)+]; writers [$writers:ty]; resumers [$resumers:ty];
        $(op [$op:ty];)?
    ) => {
        $crate::__v1_server_handshake! { @batch_marker [[$($g_decl_trail)*]] [$q] }

        #[$crate::composition::__private::nitori_driver::export_needs]
        impl<$($g_decl_trail)*> $crate::composition::__private::nitori_driver::capability::Capability for DeclaredHandshakeBatch $($g_args)* {
            type Needs = Cap<HandshakeBatch<
                $choices,
                $parts,
                $q,
                HandshakeDoneSource,
                ZeroRttReceiving<<$choices as StateMakerChoices>::Crypto, InstantOf<$choices>>,
                NewTokenSource<$($issuer)+>,
                $writers,
                $resumers,
            >>;
            type Object<'a, I: $crate::composition::__private::nitori_driver::need::Pos> =
                $crate::composition::__private::nitori_driver::need::View<'a, Self::Needs, I>;

            fn assemble<'a, I: $crate::composition::__private::nitori_driver::need::Pos>(
                view: $crate::composition::__private::nitori_driver::need::View<'a, Self::Needs, I>,
            ) -> Self::Object<'a, I> {
                view
            }
        }

        $crate::__v1_server_handshake! { @marker [[$($g_decl_trail)*]] $name }

        #[$crate::composition::__private::nitori_driver::export_needs]
        impl<$($g_decl_trail)*> $crate::composition::__private::nitori_driver::call::CallKind<$q, kind::Connection<$choices, $parts>> for $name $($g_args)* {
            type Needs = Cap<DeclaredHandshakeBatch $($g_args)*>;
            type Plan = $crate::composition::__private::nitori_driver::call::Declared<Self>;
            type Op = $crate::__v1_server_handshake!(
                @operation [$choices, $parts, $($issuer)+] $([$op])?
            );

            fn start(start: &mut $crate::start::ConnectionStartOf<$choices, $parts>) -> Self::Op {
                Self::Op::from_start(start)
            }
        }
    };
    (@batch_marker [[]] [$q:ty]) => {
        #[doc(hidden)]
        pub struct DeclaredHandshakeBatch<Scope = $q>(::core::marker::PhantomData<fn() -> Scope>);
    };
    (@batch_marker [[$($g_decl_trail:tt)+]] [$q:ty]) => {
        #[doc(hidden)]
        pub struct DeclaredHandshakeBatch<$($g_decl_trail)+>(::core::marker::PhantomData<fn() -> Choices>);
    };
    (@marker [[]] $name:ident) => {
        #[doc(hidden)]
        pub struct $name;
    };
    (@marker [[$($g_decl_trail:tt)+]] $name:ident) => {
        #[doc(hidden)]
        pub struct $name<$($g_decl_trail)+>(::core::marker::PhantomData<fn() -> Choices>);
    };
    (@operation [$choices:ident, $parts:ident, $($issuer:tt)+] [$op:ty]) => { $op };
    (@operation [$choices:ident, $parts:ident, $($issuer:tt)+]) => {
        $crate::v1::advancing::server_driver::RunServerHandshakeIn<$choices, $parts, $($issuer)+>
    };
}
