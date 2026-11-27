//! The connection driver's client handshake transport.

use core::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use frunk_core::{HList, hlist_pat};
use futures_util::future::{AbortRegistration, Abortable};
use kasen_handshake::{
    client::engine::{ClientHandshakeSteps, ClientTransport},
    engine::HandshakeError,
    extension::{OpaqueData, alpn::ProtocolName},
    schedule::Exporter,
};
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, LoanHost, LoanNeeds},
    capability::{Contributed, PieceList, PiecesOf},
    need::{Cap, Clock, Mut, Ref},
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::{CoprodInjector, Selector};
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
    error::{ConnectionErrorOf, TransportParameterValueErrorsOf},
    kind,
    part::ProtocolContributions,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, FindPartStart, part_start},
    v1::{
        Choices, CloseCauseOf, EventsOf, Part, Side,
        application_handles::connection::ClientHandshakeFacts,
        close::{CloseReasonRecord, LocalCloseCause},
        common_choices::{CommonSide, V1Choices},
        component_events::{
            CloseReasonWritten, LocalTransportParametersSent, PeerTransportParametersKnown,
        },
        connection_ids::{
            FirstLocalConnectionId, InitialDestinationConnectionIds, PeerHandshakeConnectionId,
        },
        error::{ConnectionError, V1ConnectionErrorOf},
        events::{ConnectionEventSink, EventInitiator, PacketEvents},
        parameters::{
            AcceptedZeroRttParameters, LocalParameterWriters, LocalTransportParameters,
            PeerTransportParameters, WriteLocalParameters, check_initial_source,
            check_server_destination,
        },
        receive::v1_error,
        recovery::timeout_driver::RecoveryPeerLimits,
    },
};

use super::client_early_driver::{StartClientEarly, start_client_early};
use super::client_finish_driver::{CompleteClient, complete_client};
use super::crypto_driver::{HandshakeCrypto, HandshakeNeeds};
use super::keys_driver::{InstallHandshake, install_handshake};
use super::{client_parameters, encode, read_peer, send_local};

type Tls<T> = <<T as V1Choices>::Side as Side>::Tls;
type Local = HList![
    Ref<FirstLocalConnectionId>,
    Mut<LocalTransportParameters<Part>>
];
type Writers<Q> = Contributed<LocalParameterWriters, Q>;
type PeerIds = HList![
    Ref<PeerHandshakeConnectionId>,
    Ref<InitialDestinationConnectionIds>
];
type Peer<P> = Mut<PeerTransportParameters<TransportParameterSlots<P>>>;
type Events<T, P> = HList![
    Clock<<T as crate::clock::ConnectionChoices>::Clock>,
    Mut<ConnectionEventSink<EventsOf<T, P>>>
];
type Record<T, P> = Mut<CloseReasonRecord<CloseCauseOf<T, P>>>;

type Rest<T, P, Q> = HList![
    Local,
    Writers<Q>,
    Cap<LocalTransportParametersSent>,
    PeerIds,
    Peer<P>,
    Mut<RecoveryPeerLimits>,
    Cap<PeerTransportParametersKnown>,
    Events<T, P>,
    Record<T, P>,
    Cap<CloseReasonWritten>,
    StartClientEarly<T, P>,
    InstallHandshake<T, P>,
    CompleteClient<T, P>,
];

impl<W, T, P, Q, I, Ja, Jo, Jr, Iu, Ia> ClientTransport
    for HandshakeCrypto<W, T, P, Rest<T, P, Q>, I, (Ja, Jo, Jr, Iu, Ia)>
where
    W: CallFamily<Q = Q>,
    W::C: CallKind<W::Q, W::K, Needs = HandshakeNeeds<T, Rest<T, P, Q>>>,
    Q: Composition + PieceList<LocalParameterWriters>,
    T: Choices,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + TransportParameterValueErrorsOf + 'static,
    ConnectionErrorOf<P>: 'static,
    P::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, I>,
    TransportParameterSlots<P>: Selector<Option<InitialSourceConnectionId>, Ja>
        + Selector<Option<OriginalDestinationConnectionId>, Jo>
        + Selector<Option<RetrySourceConnectionId>, Jr>
        + Selector<Option<MaxUdpPayloadSize>, Iu>
        + Selector<Option<MaxAckDelay>, Ia>
        + 'static,
    for<'t> PiecesOf<'t, Q, LocalParameterWriters>:
        ProtocolContributions<P, Protocol: WriteLocalParameters<P>>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    type Error = ConnectionErrorOf<P>;

    fn local<'v>(view: Pin<&mut Self::ReceiverView<'v>>) -> OpaqueData<Bytes>
    where
        Self: 'v,
    {
        view.get_mut().with(|mut driver| {
            let needs = driver.needs();
            let sent_v1 = {
                let hlist_pat![first, local] = needs.take::<Local, _>();
                send_local(local, |configured| client_parameters(configured, *first))
            };
            let (local, sent_parts) =
                <_ as ProtocolContributions<P>>::into_protocol(needs.take::<Writers<Q>, _>())
                    .write_parameters();
            if sent_v1.is_some() || sent_parts.is_some() {
                needs
                    .take::<Cap<LocalTransportParametersSent>, _>()
                    .fire(());
            }
            if sent_v1.is_some() {
                let hlist_pat![clock, events] = needs.take::<Events<T, P>, _>();
                if let Some(events) = events.active() {
                    events.parameters_set(clock.now(), EventInitiator::Local, &local);
                }
            }
            encode::<P>(local, Role::Client)
        })
    }

    fn peer<'v>(view: Pin<&mut Self::ReceiverView<'v>>, peer: &[u8]) -> Result<(), Self::Error>
    where
        Self: 'v,
    {
        let slots = read_peer::<P, I>(peer, Role::Server)?;
        view.get_mut().with(|mut driver| {
            let needs = driver.needs();
            let hlist_pat![chosen, initial] = needs.take::<PeerIds, _>();
            check_server_destination::<_, Jo, Jr>(
                &slots,
                initial.original(),
                initial.retry_source(),
            )
            .and_then(|()| check_initial_source::<_, Ja>(&slots, chosen.get()))
            .map_err(|source| {
                v1_error::<P, I>(ConnectionError::PeerTransportParameters { source })
            })?;
            {
                let hlist_pat![clock, events] = needs.take::<Events<T, P>, _>();
                if let Some(events) = events.active() {
                    events.parameters_set(clock.now(), EventInitiator::Remote, &slots);
                }
            }
            let peer = needs.take::<Peer<P>, _>();
            if peer.receive(slots).is_some() {
                let limits = RecoveryPeerLimits::read::<P, Iu, Ia>(peer);
                *needs.take::<Mut<RecoveryPeerLimits>, _>() = limits;
                needs
                    .take::<Cap<PeerTransportParametersKnown>, _>()
                    .fire(());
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
    W: CallFamily<
            C = RunClientHandshake<T, P, I, Ja, Jo, Jr, Iu, Ia, Check>,
            K = kind::Connection<T, P>,
        >,
    <W as CallFamily>::Q:
        Composition<Priority = kind::ConnectionPriority> + PieceList<LocalParameterWriters>,
    T: Choices,
    Tls<T>: ClientHandshakeSteps<AlertError = <T::Side as CommonSide>::AlertError, Crypto: 'static>
        + 'static,
    T::Side: CommonSide<
            LayerSelection = Option<ProtocolName<Bytes>>,
            HandshakeFacts = ClientHandshakeFacts,
            Exporter = Exporter<<Tls<T> as ClientHandshakeSteps>::Crypto>,
        >,
    P: LogicalPathKeys
        + FindPartStart<Part, T, P>
        + TransportParameterValueErrorsOf
        + AcceptedZeroRttParameters<Check>
        + 'static,
    I: 'static,
    Ja: 'static,
    Jo: 'static,
    Jr: 'static,
    Iu: 'static,
    Ia: 'static,
    Check: 'static,
    ConnectionErrorOf<P>: 'static,
    P::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, I>,
    TransportParameterSlots<P>: Selector<Option<InitialSourceConnectionId>, Ja>
        + Selector<Option<OriginalDestinationConnectionId>, Jo>
        + Selector<Option<RetrySourceConnectionId>, Jr>
        + Selector<Option<MaxUdpPayloadSize>, Iu>
        + Selector<Option<MaxAckDelay>, Ia>
        + 'static,
    for<'t> PiecesOf<'t, <W as CallFamily>::Q, LocalParameterWriters>:
        ProtocolContributions<P, Protocol: WriteLocalParameters<P>>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    type Engine<W, T, P, I, Ja, Jo, Jr, Iu, Ia> =
        HandshakeCrypto<W, T, P, Rest<T, P, <W as CallFamily>::Q>, I, (Ja, Jo, Jr, Iu, Ia)>;

    let advancing = async {
        let (offered, state) = Box::pin(tls.write_client_hello(&mut host.compose(Engine::<
            W,
            T,
            P,
            I,
            Ja,
            Jo,
            Jr,
            Iu,
            Ia,
        >::new(
        ))))
        .await?;
        let established = host.with(|mut driver| {
            start_client_early::<T, P, _>(
                driver.needs().take::<StartClientEarly<T, P>, _>(),
                offered,
            )
            .then(|| driver.settle(kind::ConnectionPriority::Normal))
        });
        if let Some(established) = established {
            established.await;
        }

        let (read, state) = Box::pin(Tls::<T>::read_server_hello(
            state,
            &mut host.compose(Engine::<W, T, P, I, Ja, Jo, Jr, Iu, Ia>::new()),
        ))
        .await?;
        let aead = read.aead;
        host.with(|mut driver| {
            install_handshake::<T, P, _>(
                driver.needs().take::<InstallHandshake<T, P>, _>(),
                aead,
                &read.secrets,
            );
        });

        let (completed, state) = Box::pin(Tls::<T>::read_server_finished(
            state,
            &mut host.compose(Engine::<W, T, P, I, Ja, Jo, Jr, Iu, Ia>::new()),
        ))
        .await?;
        let established = host
            .with(|mut driver| {
                complete_client::<T, P, Tls<T>, Check, Iu, Ia, _>(
                    driver.needs().take::<CompleteClient<T, P>, _>(),
                    aead,
                    completed,
                )
                .map(|changed| changed.then(|| driver.settle(kind::ConnectionPriority::Normal)))
            })
            .map_err(|source| HandshakeError::Transport { source })?;
        if let Some(established) = established {
            established.await;
        }
        Tls::<T>::read_tickets(
            state,
            &mut host.compose(Engine::<W, T, P, I, Ja, Jo, Jr, Iu, Ia>::new()),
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
        let needs = driver.needs();
        let reason = CloseReason::Local(Arc::new(LocalCloseCause::Handshake(error)));
        if needs.take::<Record<T, P>, _>().record(reason).is_some() {
            needs.take::<Cap<CloseReasonWritten>, _>().fire(());
        }
    });
}

impl<Q, T, P, I, Ja, Jo, Jr, Iu, Ia, Check> CallKind<Q, kind::Connection<T, P>>
    for RunClientHandshake<T, P, I, Ja, Jo, Jr, Iu, Ia, Check>
where
    Q: Composition<Priority = kind::ConnectionPriority> + PieceList<LocalParameterWriters>,
    T: Choices,
    Tls<T>: ClientHandshakeSteps<AlertError = <T::Side as CommonSide>::AlertError, Crypto: 'static>
        + 'static,
    T::Side: CommonSide<
            LayerSelection = Option<ProtocolName<Bytes>>,
            HandshakeFacts = ClientHandshakeFacts,
            Exporter = Exporter<<Tls<T> as ClientHandshakeSteps>::Crypto>,
        >,
    P: LogicalPathKeys
        + FindPartStart<Part, T, P>
        + TransportParameterValueErrorsOf
        + AcceptedZeroRttParameters<Check>
        + 'static,
    I: 'static,
    Ja: 'static,
    Jo: 'static,
    Jr: 'static,
    Iu: 'static,
    Ia: 'static,
    Check: 'static,
    ConnectionErrorOf<P>: 'static,
    P::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, I>,
    TransportParameterSlots<P>: Selector<Option<InitialSourceConnectionId>, Ja>
        + Selector<Option<OriginalDestinationConnectionId>, Jo>
        + Selector<Option<RetrySourceConnectionId>, Jr>
        + Selector<Option<MaxUdpPayloadSize>, Iu>
        + Selector<Option<MaxAckDelay>, Ia>
        + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    type Needs = HandshakeNeeds<T, Rest<T, P, Q>>;
    type Op = Self;

    fn start(start: &mut ConnectionStartOf<T, P>) -> Self {
        let start = part_start::<Part, T, P>(start);
        let (tls, _) = start.handshake.take().expect("the call starts once");
        Self::new(tls, start.handshake_cancellation.take_registration())
    }
}
