//! The connection driver's server handshake transport.

use core::pin::Pin;
use std::sync::Arc;

use frunk_core::{HList, hlist_pat};
use futures_util::future::{AbortRegistration, Abortable};
use kasen_handshake::{
    message::MessageLimits,
    schedule::Exporter,
    server::{
        engine::{
            FirstClientHello, Negotiated, ReadFirstClientHelloError, ServerHandshakeSteps,
            ServerTransport, read_first_client_hello,
        },
        targets::SelectedTarget,
        ticket::TicketState,
    },
};
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, LoanHost, LoanNeeds},
    capability::{Contributed, EachPiece, PieceList, PiecesOf},
    need::{Cap, Clock, Mut, Ref, Requests},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::{CoprodInjector, Selector};
use sakuya_wire_v1::{
    role::Role,
    transport_parameters::{
        TransportParameterSlots,
        connection_id::InitialSourceConnectionId,
        integer::{MaxAckDelay, MaxUdpPayloadSize},
    },
};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    error::{ConnectionErrorOf, TransportParameterValueErrorsOf},
    kind,
    part::ProtocolContributions,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, FindPartStart, part_start},
    v1::{
        Choices, CloseCauseOf, EventsOf, Part, Side,
        address_token::ConnectionNewTokenIssuer,
        application_handles::connection::{ConnectionHandleStateOf, ServerHandshakeFacts},
        close::{CloseReasonRecord, LocalCloseCause},
        common_choices::{CommonSide, V1Choices},
        component_events::{
            CloseReasonWritten, LocalTransportParametersSent, PeerTransportParametersKnown,
        },
        connection_ids::{
            FirstLocalConnectionId, InitialDestinationConnectionIds, PeerHandshakeConnectionId,
            PeerOf,
        },
        error::{ConnectionError, V1ConnectionErrorOf},
        events::{ConnectionEventSink, EventInitiator, PacketEvents},
        handshake_done::HandshakeDoneSource,
        new_token::NewTokenSource,
        parameters::{
            LocalParameterResumers, LocalParameterWriters, LocalTransportParameters,
            PeerTransportParameters, ResumingParameters, WriteLocalParameters,
            check_initial_source,
        },
        receive::v1_error,
        recovery::timeout_driver::RecoveryPeerLimits,
        state_choices::StateSide,
    },
};

use super::crypto_driver::{HandshakeCrypto, HandshakeNeeds};
use super::keys_driver::{
    InstallHandshake, InstallZeroRttReceive, install_handshake, install_zero_rtt_receive,
};
use super::one_rtt_driver::{InstallOneRttSend, install_one_rtt_send};
use super::server_finish_driver::{CompleteServer, complete_server};
use super::{encode, read_peer, send_local, server_parameters};

type Tls<T> = <<T as V1Choices>::Side as Side>::Tls;
type Local = HList![
    Ref<FirstLocalConnectionId>,
    Ref<InitialDestinationConnectionIds>,
    Mut<LocalTransportParameters<Part>>
];
type Writers<Q> = Contributed<LocalParameterWriters, Q>;
type Resumers<Q> = Contributed<LocalParameterResumers, Q>;
type Peer<P> = Mut<PeerTransportParameters<TransportParameterSlots<P>>>;
type Events<T, P> = HList![
    Clock<<T as ConnectionChoices>::Clock>,
    Mut<ConnectionEventSink<EventsOf<T, P>>>
];
type Record<T, P> = Mut<CloseReasonRecord<CloseCauseOf<T, P>>>;
type Root<T, P> = kind::Connection<T, P>;
type Establish<T, P> = Requests<NodeRequest<Root<T, P>, Root<T, P>>>;

type Rest<T, P, Q, Ti> = HList![
    Local,
    Writers<Q>,
    Resumers<Q>,
    Cap<LocalTransportParametersSent>,
    Ref<PeerHandshakeConnectionId>,
    Peer<P>,
    Mut<RecoveryPeerLimits>,
    Cap<PeerTransportParametersKnown>,
    Events<T, P>,
    Record<T, P>,
    Cap<CloseReasonWritten>,
    InstallHandshake<T, P>,
    InstallZeroRttReceive<T, P>,
    Mut<ConnectionHandleStateOf<T, P>>,
    Establish<T, P>,
    InstallOneRttSend<T, P>,
    CompleteServer<T, P, Ti>,
];

impl<W, T, P, Q, I, Ja, Ti, Iu, Ia, Target> ServerTransport<Target>
    for HandshakeCrypto<W, T, P, Rest<T, P, Q, Ti>, I, (Ja, Iu, Ia)>
where
    W: CallFamily<Q = Q>,
    W::C: CallKind<W::Q, W::K, Needs = HandshakeNeeds<T, Rest<T, P, Q, Ti>>>,
    Q: Composition + PieceList<LocalParameterWriters> + PieceList<LocalParameterResumers>,
    T: Choices,
    Ti: 'static,
    Iu: 'static,
    Ia: 'static,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + TransportParameterValueErrorsOf + 'static,
    ConnectionErrorOf<P>: 'static,
    P::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, I>,
    TransportParameterSlots<P>: Selector<Option<InitialSourceConnectionId>, Ja>
        + Selector<Option<MaxUdpPayloadSize>, Iu>
        + Selector<Option<MaxAckDelay>, Ia>
        + 'static,
    for<'t> PiecesOf<'t, Q, LocalParameterWriters>:
        ProtocolContributions<P, Protocol: WriteLocalParameters<P>>,
    for<'t, 's> PiecesOf<'t, Q, LocalParameterResumers>:
        EachPiece<LocalParameterResumers, ResumingParameters<'s>>,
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
        let slots = read_peer::<P, I>(peer, Role::Client)?;
        view.get_mut().with(|mut driver| {
            let needs = driver.needs();
            let chosen = needs.take::<Ref<PeerHandshakeConnectionId>, _>().get();
            check_initial_source::<_, Ja>(&slots, chosen).map_err(|source| {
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
            let early_data = resumed.is_some_and(|resumed| {
                let mut resuming = ResumingParameters::new(
                    &resumed.resumable.transport_parameters,
                    selected.application_protocol.as_ref(),
                );
                needs.take::<Resumers<Q>, _>().each_piece(&mut resuming);
                resuming.accepted()
            });
            let sent_v1 = {
                let hlist_pat![first, destination, local] = needs.take::<Local, _>();
                send_local(local, |settled| {
                    server_parameters(settled, *first, *destination)
                })
            };
            let (local, sent_parts) =
                <_ as ProtocolContributions<P>>::into_protocol(needs.take::<Writers<Q>, _>())
                    .write_parameters();
            if sent_v1.is_some() || sent_parts.is_some() {
                needs
                    .take::<Cap<LocalTransportParametersSent>, _>()
                    .fire(());
            }
            let hlist_pat![clock, events] = needs.take::<Events<T, P>, _>();
            if let Some(events) = events.active() {
                events.parameters_set(clock.now(), EventInitiator::Local, &local);
            }
            Ok(Negotiated {
                local: encode::<P>(local, Role::Server),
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
    W: CallFamily<C = RunServerHandshake<T, P, I, Ja, Ti, Iu, Ia>, K = kind::Connection<T, P>>,
    <W as CallFamily>::Q: Composition<Priority = kind::ConnectionPriority>
        + PieceList<LocalParameterWriters>
        + PieceList<LocalParameterResumers>,
    T: Choices,
    Tls<T>: ServerHandshakeSteps<
            AlertError = <T::Side as CommonSide>::AlertError,
            Crypto: 'static,
            Target: 'static,
        > + 'static,
    T::Side: CommonSide<
            LayerSelection = SelectedTarget<<Tls<T> as ServerHandshakeSteps>::Target>,
            HandshakeFacts = ServerHandshakeFacts<<Tls<T> as ServerHandshakeSteps>::Target>,
            Exporter = Exporter<<Tls<T> as ServerHandshakeSteps>::Crypto>,
        > + Side<Own = HandshakeDoneSource>
        + StateSide<NewTokens = NewTokenSource<Ti>>,
    <T::Side as CommonSide>::AlertError: From<ReadFirstClientHelloError>,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + TransportParameterValueErrorsOf + 'static,
    I: 'static,
    Ja: 'static,
    Iu: 'static,
    Ia: 'static,
    Ti: ConnectionNewTokenIssuer<PeerOf<T>> + 'static,
    ConnectionErrorOf<P>: 'static,
    P::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, I>,
    TransportParameterSlots<P>: Selector<Option<InitialSourceConnectionId>, Ja>
        + Selector<Option<MaxUdpPayloadSize>, Iu>
        + Selector<Option<MaxAckDelay>, Ia>
        + 'static,
    for<'t> PiecesOf<'t, <W as CallFamily>::Q, LocalParameterWriters>:
        ProtocolContributions<P, Protocol: WriteLocalParameters<P>>,
    for<'t, 's> PiecesOf<'t, <W as CallFamily>::Q, LocalParameterResumers>:
        EachPiece<LocalParameterResumers, ResumingParameters<'s>>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    type Engine<W, T, P, I, Ja, Ti, Iu, Ia> =
        HandshakeCrypto<W, T, P, Rest<T, P, <W as CallFamily>::Q, Ti>, I, (Ja, Iu, Ia)>;
    let advancing = async {
        let (written, state) = {
            let mut engine = host.compose(Engine::<W, T, P, I, Ja, Ti, Iu, Ia>::new());
            let first = match first {
                Some(first) => first,
                None => read_first_client_hello(&mut engine, limits)
                    .await
                    .map_err(|error| error.map(Into::into, core::convert::identity))?,
            };
            tls.write_server_hello(first, &mut engine).await?
        };
        let aead = written.aead;
        let established = host.with(|mut driver| {
            let needs = driver.needs();
            needs
                .take::<Mut<ConnectionHandleStateOf<T, P>>, _>()
                .keep_selection(written.selected);
            install_handshake::<T, P, _>(
                needs.take::<InstallHandshake<T, P>, _>(),
                aead,
                &written.secrets,
            );
            install_zero_rtt_receive::<T, P, _>(
                needs.take::<InstallZeroRttReceive<T, P>, _>(),
                aead,
                written.zero_rtt,
            );
            needs.take::<Establish<T, P>, _>().push(NodeRequest::new(
                KeyAddress::here(),
                kind::ConnectionRequest::AddEstablished,
            ));
            driver.settle(kind::ConnectionPriority::Normal)
        });
        established.await;

        let (send, state) = Tls::<T>::write_server_finished(
            state,
            &mut host.compose(Engine::<W, T, P, I, Ja, Ti, Iu, Ia>::new()),
        )
        .await?;
        host.with(|mut driver| {
            install_one_rtt_send::<T, P, _>(
                driver.needs().take::<InstallOneRttSend<T, P>, _>(),
                aead,
                send,
            );
        });
        let (completed, state) = Tls::<T>::read_client_finished(
            state,
            &mut host.compose(Engine::<W, T, P, I, Ja, Ti, Iu, Ia>::new()),
        )
        .await?;
        host.with(|mut driver| {
            complete_server::<T, P, Ti, Tls<T>, _>(
                driver.needs().take::<CompleteServer<T, P, Ti>, _>(),
                completed,
            );
        });
        Tls::<T>::write_tickets(
            state,
            &mut host.compose(Engine::<W, T, P, I, Ja, Ti, Iu, Ia>::new()),
        )
        .await
    };

    let Ok(result) = Abortable::new(advancing, cancellation).await else {
        return;
    };
    if let Err(error) = result {
        host.with(|mut driver| {
            let needs = driver.needs();
            let reason = CloseReason::Local(Arc::new(LocalCloseCause::Handshake(error)));
            if needs.take::<Record<T, P>, _>().record(reason).is_some() {
                needs.take::<Cap<CloseReasonWritten>, _>().fire(());
            }
        });
    }
}

impl<Q, T, P, I, Ja, Ti, Iu, Ia> CallKind<Q, kind::Connection<T, P>>
    for RunServerHandshake<T, P, I, Ja, Ti, Iu, Ia>
where
    Q: Composition<Priority = kind::ConnectionPriority>
        + PieceList<LocalParameterWriters>
        + PieceList<LocalParameterResumers>,
    T: Choices,
    Tls<T>: ServerHandshakeSteps<
            AlertError = <T::Side as CommonSide>::AlertError,
            Crypto: 'static,
            Target: 'static,
        > + 'static,
    T::Side: CommonSide<
            LayerSelection = SelectedTarget<<Tls<T> as ServerHandshakeSteps>::Target>,
            HandshakeFacts = ServerHandshakeFacts<<Tls<T> as ServerHandshakeSteps>::Target>,
            Exporter = Exporter<<Tls<T> as ServerHandshakeSteps>::Crypto>,
        > + Side<Own = HandshakeDoneSource>
        + StateSide<NewTokens = NewTokenSource<Ti>>,
    <T::Side as CommonSide>::AlertError: From<ReadFirstClientHelloError>,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + TransportParameterValueErrorsOf + 'static,
    I: 'static,
    Ja: 'static,
    Iu: 'static,
    Ia: 'static,
    Ti: ConnectionNewTokenIssuer<PeerOf<T>> + 'static,
    ConnectionErrorOf<P>: 'static,
    P::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, I>,
    TransportParameterSlots<P>: Selector<Option<InitialSourceConnectionId>, Ja>
        + Selector<Option<MaxUdpPayloadSize>, Iu>
        + Selector<Option<MaxAckDelay>, Ia>
        + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    type Needs = HandshakeNeeds<T, Rest<T, P, Q, Ti>>;
    type Op = Self;

    fn start(start: &mut ConnectionStartOf<T, P>) -> Self {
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
