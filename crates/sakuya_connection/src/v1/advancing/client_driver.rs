//! The connection driver's client handshake transport.

use core::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use futures_util::future::{AbortRegistration, Abortable};
use kasen_handshake::{
    client::engine::{
        ClientHandshakeSteps, ClientTransport, EarlyDataOutcome, ServerHelloReadOutcome,
    },
    engine::HandshakeError,
    extension::{OpaqueData, alpn::ProtocolName},
    schedule::Exporter,
};
use nitori_call::{LentAccess, call};
use nitori_driver::call::{CallFamily, Composition, LoanHost, LoanNeeds};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::{Alternative, Lookup};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    encryption_level::EncryptionLevel,
    parameters::ParametersOf,
    role::Role,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace,
        connection_id::{
            InitialSourceConnectionId, OriginalDestinationConnectionId, RetrySourceConnectionId,
        },
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamDataUni, InitialMaxStreamsBidi,
            InitialMaxStreamsUni, MaxAckDelay, MaxUdpPayloadSize,
        },
    },
};

use crate::{
    clock::InstantOf,
    error::{ConnectionErrorOf, ConnectionErrorsOf, TransportParameterValueErrorsOf},
    kind,
    part::{PartPosition, TransportParameterPosition},
    share::LogicalPathKeys,
    start::{ConnectionStartOf, FindPartStart, PartStarts, part_start},
    v1::{
        Choices, EventsOf, Part, Side,
        application_handles::connection::ClientHandshakeFacts,
        close::LocalCloseCause,
        common_choices::{CommonSide, V1Choices},
        error::{ConnectionError, V1ConnectionErrorOf},
        events::{ConnectionEvents, EventInitiator, KeyChange, PacketEvents},
        keys::ZeroRttSending,
        parameters::{AcceptedZeroRttParameters, check_initial_source, check_server_destination},
        receive::v1_error,
        state_choices::StateSide,
    },
};

use super::client_early_driver::start_client_early;
use super::client_finish_driver::complete_client;
use super::crypto_driver::{HandshakeCallView, HandshakeCrypto};
use super::keys_driver::install_handshake;
use super::parameters::{
    InitialSourceConnectionIdIndex, MaxAckDelayIndex, MaxUdpPayloadSizeIndex,
    OriginalDestinationConnectionIdIndex, RetrySourceConnectionIdIndex,
};
use super::phases::{HandshakeInputs, ParameterInputs};
use super::{
    accept_peer_parameters, client_parameters, encode_transport_parameters,
    read_peer_transport_parameters, send_local_parameters,
};

/// Check, as a client, the server's connection ID transport parameters in
/// `slots` against `original`, `retry_source`, and `chosen`.
///
/// # Errors
///
/// Returns `P`'s `PeerTransportParameters` error if any required connection ID
/// parameter is missing or mismatched.
pub fn check_server_connection_ids<P, Ja, Jo, Jr, Ie>(
    slots: &TransportParameterSlots<P>,
    original: ConnectionId,
    retry_source: Option<ConnectionId>,
    chosen: Option<ConnectionId>,
) -> Result<(), ConnectionErrorOf<P>>
where
    P: ConnectionErrorsOf + ParametersOf<TransportParameterSpace>,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, Ie>,
    TransportParameterSlots<P>: Lookup<Option<InitialSourceConnectionId>, Ja>
        + Lookup<Option<OriginalDestinationConnectionId>, Jo>
        + Lookup<Option<RetrySourceConnectionId>, Jr>,
{
    check_server_destination::<_, Jo, Jr>(slots, original, retry_source)
        .and_then(|()| check_initial_source::<_, Ja>(slots, chosen))
        .map_err(|source| v1_error::<P, Ie>(ConnectionError::PeerTransportParameters { source }))
}

type Tls<T> = <<T as V1Choices>::Side as Side>::Tls;
impl<W, T, P, I, Ja, Jo, Jr, Iu, Ia> ClientTransport
    for HandshakeCrypto<W, T, P, I, (Ja, Jo, Jr, Iu, Ia)>
where
    W: CallFamily<K = kind::Connection<T, P>>,
    for<'a> HandshakeCallView<'a, W>: HandshakeInputs<T, P> + ParameterInputs<P>,
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf,
    P: FindPartStart<Part, T, P> + TransportParameterValueErrorsOf + 'static,
    ConnectionErrorOf<P>: 'static,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, I>,
    TransportParameterSlots<P>: Lookup<Option<InitialSourceConnectionId>, Ja>
        + Lookup<Option<OriginalDestinationConnectionId>, Jo>
        + Lookup<Option<RetrySourceConnectionId>, Jr>
        + Lookup<Option<MaxUdpPayloadSize>, Iu>
        + Lookup<Option<MaxAckDelay>, Ia>
        + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    type Error = ConnectionErrorOf<P>;

    fn local<'v>(view: Pin<&mut Self::ReceiverView<'v>>) -> OpaqueData<Bytes>
    where
        Self: 'v,
    {
        view.get_mut().with(|mut driver| {
            let phases = driver.needs();
            let sent_v1 = phases.with_local_parameters(|fields| {
                send_local_parameters(fields.parameters, |configured| {
                    client_parameters(configured, *fields.first)
                })
                .is_some()
            });
            let written = phases.write_parameters();
            if sent_v1 || written.published {
                phases.notify_local_parameters();
            }
            if sent_v1 {
                phases.with_events(|fields| {
                    if let Some(events) = fields.events.active() {
                        events.parameters_set(
                            fields.clock.now(),
                            EventInitiator::Local,
                            &written.slots,
                        );
                    }
                });
            }
            encode_transport_parameters::<P>(written.slots, Role::Client)
        })
    }

    fn peer<'v>(view: Pin<&mut Self::ReceiverView<'v>>, peer: &[u8]) -> Result<(), Self::Error>
    where
        Self: 'v,
    {
        let slots = read_peer_transport_parameters::<P, I>(peer, Role::Server)?;
        view.get_mut().with(|mut driver| {
            let phases = driver.needs();
            phases.with_peer_ids(|fields| {
                check_server_connection_ids::<P, Ja, Jo, Jr, I>(
                    &slots,
                    fields.initial.original(),
                    fields.initial.retry_source(),
                    fields.chosen.get(),
                )
            })?;
            accept_peer_parameters::<T, P, Iu, Ia>(phases, slots);
            Ok(())
        })
    }
}

/// Discard the client's 0-RTT sending keys and notify subscribers when they
/// were open.
pub(crate) fn discard_zero_rtt_send_keys<T, P>(phases: &mut impl HandshakeInputs<T, P>)
where
    T: Choices,
    T::Side: StateSide<OwnZeroRttKeys<T::Crypto, InstantOf<T>> = ZeroRttSending<T::Crypto>>,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    EventsOf<T, P>: 'static,
{
    let closed = phases.with_early_keys(|fields| {
        let closed = fields.keys.close().is_some();
        if closed && let Some(events) = fields.events.active() {
            events.key_discarded(
                fields.clock.now(),
                KeyChange::new(EncryptionLevel::ZeroRtt, Role::Client),
            );
        }
        closed
    });
    if closed {
        phases.notify_early_keys_discarded();
        phases.notify_send_keys();
    }
}

/// Advance the client's handshake through the connection driver.
#[call]
#[allow(clippy::type_complexity)]
pub async fn run_client_handshake<W, T, P, I, Ja, Jo, Jr, Iu, Ia, Check>(
    host: &mut impl LentAccess<Family = W>,
    tls: Tls<T>,
    cancellation: AbortRegistration,
) where
    W: CallFamily<K = kind::Connection<T, P>, Q: Composition<Priority = kind::ConnectionPriority>>,
    for<'a> HandshakeCallView<'a, W>: HandshakeInputs<T, P> + ParameterInputs<P>,
    T: Choices,
    Tls<T>: ClientHandshakeSteps<AlertError = <T::Side as CommonSide>::AlertError, Crypto: 'static>
        + 'static,
    T::Side: CommonSide<
            LayerSelection = Option<ProtocolName<Bytes>>,
            HandshakeFacts = ClientHandshakeFacts,
            Exporter = Exporter<<Tls<T> as ClientHandshakeSteps>::Crypto>,
        > + StateSide<OwnZeroRttKeys<T::Crypto, InstantOf<T>> = ZeroRttSending<T::Crypto>>,
    P: LogicalPathKeys + ConnectionErrorsOf,
    P: FindPartStart<Part, T, P> + TransportParameterValueErrorsOf + 'static,
    P: AcceptedZeroRttParameters<Check>,
    I: 'static,
    Ja: 'static,
    Jo: 'static,
    Jr: 'static,
    Iu: 'static,
    Ia: 'static,
    Check: 'static,
    ConnectionErrorOf<P>: 'static,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, I>,
    TransportParameterSlots<P>: Lookup<Option<InitialSourceConnectionId>, Ja>
        + Lookup<Option<OriginalDestinationConnectionId>, Jo>
        + Lookup<Option<RetrySourceConnectionId>, Jr>
        + Lookup<Option<MaxUdpPayloadSize>, Iu>
        + Lookup<Option<MaxAckDelay>, Ia>
        + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    type Engine<W, T, P, I, Ja, Jo, Jr, Iu, Ia> = HandshakeCrypto<W, T, P, I, (Ja, Jo, Jr, Iu, Ia)>;

    let advancing = async {
        let (offered, state) =
            Box::pin(
                tls.write_client_hello(&mut Engine::<W, T, P, I, Ja, Jo, Jr, Iu, Ia>::access(host)),
            )
            .await?;
        let established = host.with(|mut driver| {
            start_client_early::<T, P>(driver.needs(), offered)
                .then(|| driver.settle(kind::ConnectionPriority::Normal))
        });
        if let Some(established) = established {
            established.await;
        }

        let outcome = Box::pin(Tls::<T>::read_server_hello(
            state,
            &mut Engine::<W, T, P, I, Ja, Jo, Jr, Iu, Ia>::access(host),
        ))
        .await?;
        let (read, state) = match outcome {
            ServerHelloReadOutcome::ServerHello(read, state) => (read, state),
            ServerHelloReadOutcome::HelloRetryRequest(_, state) => {
                // RFC 9001 §5.6: receiving HelloRetryRequest ends any 0-RTT transmission.
                host.with(|mut driver| discard_zero_rtt_send_keys::<T, P>(driver.needs()));
                let state = Box::pin(Tls::<T>::write_retry_client_hello(
                    state,
                    &mut Engine::<W, T, P, I, Ja, Jo, Jr, Iu, Ia>::access(host),
                ))
                .await?;
                Box::pin(Tls::<T>::read_retried_server_hello(
                    state,
                    &mut Engine::<W, T, P, I, Ja, Jo, Jr, Iu, Ia>::access(host),
                ))
                .await?
            }
        };
        let aead = read.aead;
        host.with(|mut driver| {
            install_handshake::<T, P>(driver.needs(), aead, &read.secrets);
        });

        let (ee, state) = Box::pin(Tls::<T>::read_encrypted_extensions(
            state,
            &mut Engine::<W, T, P, I, Ja, Jo, Jr, Iu, Ia>::access(host),
        ))
        .await?;
        if ee.early_data == EarlyDataOutcome::Rejected {
            host.with(|mut driver| discard_zero_rtt_send_keys::<T, P>(driver.needs()));
        }

        let (finished, state) = Box::pin(Tls::<T>::read_server_finished(
            state,
            &mut Engine::<W, T, P, I, Ja, Jo, Jr, Iu, Ia>::access(host),
        ))
        .await?;
        let state = Box::pin(Tls::<T>::write_client_finished(
            state,
            &mut Engine::<W, T, P, I, Ja, Jo, Jr, Iu, Ia>::access(host),
        ))
        .await?;
        let established = host
            .with(|mut driver| {
                complete_client::<T, P, Tls<T>, Check, Iu, Ia>(driver.needs(), aead, ee, finished)
                    .map(|changed| changed.then(|| driver.settle(kind::ConnectionPriority::Normal)))
            })
            .map_err(|source| HandshakeError::Transport { source })?;
        if let Some(established) = established {
            established.await;
        }
        Tls::<T>::read_tickets(
            state,
            &mut Engine::<W, T, P, I, Ja, Jo, Jr, Iu, Ia>::access(host),
        )
        .await
    };

    let Ok(result) = Abortable::new(advancing, cancellation).await else {
        return;
    };
    let error = match result {
        Result::Err(error) => error,
        Result::Ok(never) => match never {},
    };
    host.with(|mut driver| {
        let phases = driver.needs();
        let reason = CloseReason::Local(Arc::new(LocalCloseCause::Handshake(error)));
        phases.close(reason);
    });
}

impl<T, P, I, Ja, Jo, Jr, Iu, Ia, Check> RunClientHandshake<T, P, I, Ja, Jo, Jr, Iu, Ia, Check>
where
    T: Choices,
    Tls<T>: ClientHandshakeSteps<AlertError = <T::Side as CommonSide>::AlertError, Crypto: 'static>
        + 'static,
    T::Side: CommonSide<
            LayerSelection = Option<ProtocolName<Bytes>>,
            HandshakeFacts = ClientHandshakeFacts,
            Exporter = Exporter<<Tls<T> as ClientHandshakeSteps>::Crypto>,
        > + StateSide<OwnZeroRttKeys<T::Crypto, InstantOf<T>> = ZeroRttSending<T::Crypto>>,
    P: LogicalPathKeys + ConnectionErrorsOf,
    P: FindPartStart<Part, T, P> + TransportParameterValueErrorsOf + 'static,
    P: AcceptedZeroRttParameters<Check>,
    I: 'static,
    Ja: 'static,
    Jo: 'static,
    Jr: 'static,
    Iu: 'static,
    Ia: 'static,
    Check: 'static,
    ConnectionErrorOf<P>: 'static,
    <P as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<P>, I>,
    TransportParameterSlots<P>: Lookup<Option<InitialSourceConnectionId>, Ja>
        + Lookup<Option<OriginalDestinationConnectionId>, Jo>
        + Lookup<Option<RetrySourceConnectionId>, Jr>
        + Lookup<Option<MaxUdpPayloadSize>, Iu>
        + Lookup<Option<MaxAckDelay>, Ia>
        + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    /// Take the handshake engine and its cancellation registration from the start.
    #[doc(hidden)]
    pub fn from_start(start: &mut ConnectionStartOf<T, P>) -> Self {
        let start = part_start::<Part, T, P>(start);
        let (tls, _) = start.handshake.take().expect("the call starts once");
        Self::new(tls, start.handshake_cancellation.take_registration())
    }
}

/// Run a client handshake with indices derived from its protocol part order.
/// `Check` contains the 0-RTT parameter witnesses in that same order.
#[doc(hidden)]
pub type RunClientHandshakeIn<T, P, Check> = RunClientHandshake<
    T,
    P,
    <P as PartPosition<Part>>::Index,
    InitialSourceConnectionIdIndex<P>,
    OriginalDestinationConnectionIdIndex<P>,
    RetrySourceConnectionIdIndex<P>,
    MaxUdpPayloadSizeIndex<P>,
    MaxAckDelayIndex<P>,
    Check,
>;

/// Version 1's witness for checking the peer's seven 0-RTT limits.
#[doc(hidden)]
pub type CheckV1ZeroRtt<P> = ((
    <P as TransportParameterPosition<Part, ActiveConnectionIdLimit>>::Index,
    <P as TransportParameterPosition<Part, InitialMaxData>>::Index,
    <P as TransportParameterPosition<Part, InitialMaxStreamDataBidiLocal>>::Index,
    <P as TransportParameterPosition<Part, InitialMaxStreamDataBidiRemote>>::Index,
    <P as TransportParameterPosition<Part, InitialMaxStreamDataUni>>::Index,
    <P as TransportParameterPosition<Part, InitialMaxStreamsBidi>>::Index,
    <P as TransportParameterPosition<Part, InitialMaxStreamsUni>>::Index,
),);

/// Bind the client handshake to a named call in a declared composition.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_client_handshake {
    (
        $name:ident; for [$q:ty, $choices:ident, $parts:ident];
        side [$($own:tt)+]; writers [$writers:ty]; resumers [$resumers:ty];
        check [$check:ty]; $(op [$op:ty];)?
    ) => {
        $crate::__v1_client_handshake! {
            @gen [[] [] [] []];
            $name; for [$q, $choices, $parts];
            side [$($own)+]; writers [$writers]; resumers [$resumers];
            check [$check]; $(op [$op];)?
        }
    };
    (
        @gen [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]];
        $name:ident; for [$q:ty, $choices:ident, $parts:ident];
        side [$($own:tt)+]; writers [$writers:ty]; resumers [$resumers:ty];
        check [$check:ty]; $(op [$op:ty];)?
    ) => {
        $crate::__v1_client_handshake! { @marker [[$($g_decl_trail)*]] $name }

        #[$crate::composition::__private::nitori_driver::export_needs]
        impl<$($g_decl_trail)*> $crate::composition::__private::nitori_driver::call::CallKind<$q, kind::Connection<$choices, $parts>> for $name $($g_args)* {
            type Needs = Cap<HandshakeBatch<
                $choices,
                $parts,
                $q,
                $($own)+,
                ZeroRttSending<<$choices as StateMakerChoices>::Crypto>,
                NoNewTokens,
                $writers,
                $resumers,
            >>;
            type Plan = $crate::composition::__private::nitori_driver::call::Declared<Self>;
            type Op = $crate::__v1_client_handshake!(
                @operation [$choices, $parts, $check] $([$op])?
            );

            fn start(start: &mut $crate::start::ConnectionStartOf<$choices, $parts>) -> Self::Op {
                Self::Op::from_start(start)
            }
        }
    };
    (@marker [[]] $name:ident) => {
        #[doc(hidden)]
        pub struct $name;
    };
    (@marker [[$($g_decl_trail:tt)+]] $name:ident) => {
        #[doc(hidden)]
        pub struct $name<$($g_decl_trail)+>(::core::marker::PhantomData<fn() -> Choices>);
    };
    (@operation [$choices:ident, $parts:ident, $check:ty] [$op:ty]) => { $op };
    (@operation [$choices:ident, $parts:ident, $check:ty]) => {
        $crate::v1::advancing::client_driver::RunClientHandshakeIn<$choices, $parts, $check>
    };
}
