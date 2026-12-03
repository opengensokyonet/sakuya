//! The connection driver's client handshake transport.

use core::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use futures_util::future::{AbortRegistration, Abortable};
use kasen_handshake::{
    client::engine::{ClientHandshakeSteps, ClientTransport},
    engine::HandshakeError,
    extension::{OpaqueData, alpn::ProtocolName},
    schedule::Exporter,
};
use nitori_call::{LentAccess, call};
use nitori_driver::call::{CallFamily, CallKind, Composition, Declared, LoanHost, LoanNeeds};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::{Alternative, Lookup};
use sakuya_wire_v1::{
    role::Role,
    transport_parameters::{
        TransportParameterSlots,
        connection_id::{
            InitialSourceConnectionId, OriginalDestinationConnectionId, RetrySourceConnectionId,
        },
        integer::{MaxAckDelay, MaxUdpPayloadSize},
    },
};

use crate::{
    clock::InstantOf,
    error::{ConnectionErrorOf, ConnectionErrorsOf, TransportParameterValueErrorsOf},
    kind,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, FindPartStart, part_start},
    v1::{
        Choices, EventsOf, Part, Side,
        application_handles::connection::ClientHandshakeFacts,
        close::LocalCloseCause,
        common_choices::{CommonSide, V1Choices},
        error::{ConnectionError, V1ConnectionErrorOf},
        events::{EventInitiator, PacketEvents},
        keys::ZeroRttSending,
        parameters::{AcceptedZeroRttParameters, check_initial_source, check_server_destination},
        receive::v1_error,
        recovery::timeout_driver::RecoveryPeerLimits,
        state_choices::StateSide,
    },
};

use super::client_early_driver::start_client_early;
use super::client_finish_driver::complete_client;
use super::crypto_driver::{HandshakeCallView, HandshakeCrypto};
use super::keys_driver::install_handshake;
use super::phases::{HandshakeInputs, HandshakeNeeds, HandshakePlans, ParameterInputs};
use super::{client_parameters, encode, read_peer, send_local};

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
                send_local(fields.parameters, |configured| {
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
            encode::<P>(written.slots, Role::Client)
        })
    }

    fn peer<'v>(view: Pin<&mut Self::ReceiverView<'v>>, peer: &[u8]) -> Result<(), Self::Error>
    where
        Self: 'v,
    {
        let slots = read_peer::<P, I>(peer, Role::Server)?;
        view.get_mut().with(|mut driver| {
            let phases = driver.needs();
            phases.with_peer_ids(|fields| {
                check_server_destination::<_, Jo, Jr>(
                    &slots,
                    fields.initial.original(),
                    fields.initial.retry_source(),
                )
                .and_then(|()| check_initial_source::<_, Ja>(&slots, fields.chosen.get()))
                .map_err(|source| {
                    v1_error::<P, I>(ConnectionError::PeerTransportParameters { source })
                })
            })?;
            phases.with_events(|fields| {
                if let Some(events) = fields.events.active() {
                    events.parameters_set(fields.clock.now(), EventInitiator::Remote, &slots);
                }
            });
            if phases.with_peer_parameters(|fields| {
                if fields.parameters.receive(slots).is_none() {
                    return false;
                }
                *fields.limits = RecoveryPeerLimits::read::<P, Iu, Ia>(fields.parameters);
                true
            }) {
                phases.notify_peer_parameters();
            }
            Ok(())
        })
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

        let (read, state) = Box::pin(Tls::<T>::read_server_hello(
            state,
            &mut Engine::<W, T, P, I, Ja, Jo, Jr, Iu, Ia>::access(host),
        ))
        .await?;
        let aead = read.aead;
        host.with(|mut driver| {
            install_handshake::<T, P>(driver.needs(), aead, &read.secrets);
        });

        let (completed, state) = Box::pin(Tls::<T>::read_server_finished(
            state,
            &mut Engine::<W, T, P, I, Ja, Jo, Jr, Iu, Ia>::access(host),
        ))
        .await?;
        let established = host
            .with(|mut driver| {
                complete_client::<T, P, Tls<T>, Check, Iu, Ia>(driver.needs(), aead, completed)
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
        if phases.with_close_record(|record| record.record(reason).is_some()) {
            phases.notify_close_written();
        }
    });
}

impl<Q, T, P, I, Ja, Jo, Jr, Iu, Ia, Check> CallKind<Q, kind::Connection<T, P>>
    for RunClientHandshake<T, P, I, Ja, Jo, Jr, Iu, Ia, Check>
where
    Q: HandshakePlans<T, P>,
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
    type Needs = HandshakeNeeds<Q, T, P>;
    type Plan = Declared<Q::Plan>;
    type Op = Self;

    fn start(start: &mut ConnectionStartOf<T, P>) -> Self {
        Self::from_start(start)
    }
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

/// Bind the client handshake to a named call in a declared composition.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_client_handshake {
    (
        $name:ident; owner [$($owner:tt)+]; side [$($own:tt)+]; $(op [$op:ty];)?
    ) => {
        $crate::__v1_client_handshake! {
            $name; for [Q, Choices, Protocol]; owner [$($owner)+]; side [$($own)+];
            $(op [$op];)?
        }
    };
    (
        $name:ident; for [$q:ident, $choices:ident, $parts:ident];
        owner [$($owner:tt)+]; side [$($own:tt)+]; $(op [$op:ty];)?
    ) => {
        #[doc(hidden)]
        pub struct $name;

        #[::nitori_driver::export_needs]
        impl ::nitori_driver::call::CallKind<$q, kind::Connection<$choices, $parts>> for $name {
            type Needs = Cap<HandshakeBatch<
                $choices,
                $parts,
                $q,
                $($own)+,
                ZeroRttSending<<$choices as StateMakerChoices>::Crypto>,
                NoNewTokens,
                PartNeeds<LocalParameterWriters, $q, $($owner)+>,
                ::nitori_driver::nitori_hetero::List![],
            >>;
            type Plan = ::nitori_driver::call::Declared<Self>;
            type Op = $crate::__v1_client_handshake!(@operation [$choices] $([$op])?);

            fn start(start: &mut $crate::start::ConnectionStartOf<$choices, $parts>) -> Self::Op {
                Self::Op::from_start(start)
            }
        }
    };
    (@operation [$choices:ident] [$op:ty]) => { $op };
    (@operation [$choices:ident]) => {
        <<$choices as $crate::v1::common_choices::V1Choices>::Side as
            $crate::v1::driver_declarations::HandshakeCall<$choices>>::Call
    };
}
