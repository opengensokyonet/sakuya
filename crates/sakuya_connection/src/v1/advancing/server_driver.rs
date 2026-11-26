//! The connection driver's server handshake transport.

use core::pin::Pin;
use std::sync::Arc;

use frunk_core::{HList, hlist_pat};
use kasen_handshake::{
    message::MessageLimits,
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
    call::{CallFamily, CallKind, Composition, LoanNeeds},
    capability::{Contributed, EachPiece, PieceList, PiecesOf},
    need::{Cap, Clock, Mut, Ref, Requests},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::{CoprodInjector, Selector};
use sakuya_wire_v1::{
    role::Role,
    transport_parameters::{TransportParameterSlots, connection_id::InitialSourceConnectionId},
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
        application_handles::connection::ConnectionHandleStateOf,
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
            LocalParameterResumers, LocalParameterWriters, LocalTransportParameters,
            PeerTransportParameters, ResumingParameters, WriteLocalParameters,
            check_initial_source,
        },
        receive::v1_error,
    },
};

use super::crypto_driver::{HandshakeCrypto, HandshakeNeeds};
use super::keys_driver::{
    InstallHandshake, InstallZeroRttReceive, install_handshake, install_zero_rtt_receive,
};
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

type Rest<T, P, Q> = HList![
    Local,
    Writers<Q>,
    Resumers<Q>,
    Cap<LocalTransportParametersSent>,
    Ref<PeerHandshakeConnectionId>,
    Peer<P>,
    Cap<PeerTransportParametersKnown>,
    Events<T, P>,
    Record<T, P>,
    Cap<CloseReasonWritten>,
    InstallHandshake<T, P>,
    InstallZeroRttReceive<T, P>,
    Mut<ConnectionHandleStateOf<T, P>>,
    Establish<T, P>,
];

impl<W, T, P, Q, I, Ja, Target> ServerTransport<Target>
    for HandshakeCrypto<W, T, P, Rest<T, P, Q>, I, (Ja,)>
where
    W: CallFamily<Q = Q>,
    W::C: CallKind<W::Q, W::K, Needs = HandshakeNeeds<T, Rest<T, P, Q>>>,
    Q: Composition + PieceList<LocalParameterWriters> + PieceList<LocalParameterResumers>,
    T: Choices,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + TransportParameterValueErrorsOf + 'static,
    ConnectionErrorOf<P>: 'static,
    P::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, I>,
    TransportParameterSlots<P>: Selector<Option<InitialSourceConnectionId>, Ja> + 'static,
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
            if needs.take::<Peer<P>, _>().receive(slots).is_some() {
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

/// Read the ClientHello if needed and write the ServerHello in an integration fixture.
#[call]
#[allow(clippy::type_complexity)]
pub async fn write_server_hello<W, T, P, I, Ja>(
    host: &mut impl LentAccess<Family = W>,
    tls: Tls<T>,
    first: Option<FirstClientHello>,
    limits: MessageLimits,
) where
    W: CallFamily<C = WriteServerHello<T, P, I, Ja>, K = kind::Connection<T, P>>,
    <W as CallFamily>::Q: PieceList<LocalParameterWriters> + PieceList<LocalParameterResumers>,
    T: Choices,
    Tls<T>: ServerHandshakeSteps<AlertError = <T::Side as CommonSide>::AlertError> + 'static,
    T::Side: CommonSide<LayerSelection = SelectedTarget<<Tls<T> as ServerHandshakeSteps>::Target>>,
    <T::Side as CommonSide>::AlertError: From<ReadFirstClientHelloError>,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + TransportParameterValueErrorsOf + 'static,
    I: 'static,
    Ja: 'static,
    ConnectionErrorOf<P>: 'static,
    P::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, I>,
    TransportParameterSlots<P>: Selector<Option<InitialSourceConnectionId>, Ja> + 'static,
    for<'t> PiecesOf<'t, <W as CallFamily>::Q, LocalParameterWriters>:
        ProtocolContributions<P, Protocol: WriteLocalParameters<P>>,
    for<'t, 's> PiecesOf<'t, <W as CallFamily>::Q, LocalParameterResumers>:
        EachPiece<LocalParameterResumers, ResumingParameters<'s>>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    let hello = {
        let mut engine =
            host.compose(HandshakeCrypto::<W, T, P, Rest<T, P, W::Q>, I, (Ja,)>::new());
        async {
            let first = match first {
                Some(first) => first,
                None => read_first_client_hello(&mut engine, limits)
                    .await
                    .map_err(|error| error.map(Into::into, core::convert::identity))?,
            };
            tls.write_server_hello(first, &mut engine).await
        }
        .await
    };
    host.with(|mut driver| {
        let needs = driver.needs();
        match hello {
            Ok((written, _)) => {
                needs
                    .take::<Mut<ConnectionHandleStateOf<T, P>>, _>()
                    .keep_selection(written.selected);
                install_handshake::<T, P, _>(
                    needs.take::<InstallHandshake<T, P>, _>(),
                    written.aead,
                    &written.secrets,
                );
                install_zero_rtt_receive::<T, P, _>(
                    needs.take::<InstallZeroRttReceive<T, P>, _>(),
                    written.aead,
                    written.zero_rtt,
                );
                needs.take::<Establish<T, P>, _>().push(NodeRequest::new(
                    KeyAddress::here(),
                    kind::ConnectionRequest::AddEstablished,
                ));
            }
            Err(error) => {
                let reason = CloseReason::Local(Arc::new(LocalCloseCause::Handshake(error)));
                if needs.take::<Record<T, P>, _>().record(reason).is_some() {
                    needs.take::<Cap<CloseReasonWritten>, _>().fire(());
                }
            }
        }
    });
}

impl<Q, T, P, I, Ja> CallKind<Q, kind::Connection<T, P>> for WriteServerHello<T, P, I, Ja>
where
    Q: Composition + PieceList<LocalParameterWriters> + PieceList<LocalParameterResumers>,
    T: Choices,
    Tls<T>: ServerHandshakeSteps<AlertError = <T::Side as CommonSide>::AlertError> + 'static,
    T::Side: CommonSide<LayerSelection = SelectedTarget<<Tls<T> as ServerHandshakeSteps>::Target>>,
    <T::Side as CommonSide>::AlertError: From<ReadFirstClientHelloError>,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + TransportParameterValueErrorsOf + 'static,
    I: 'static,
    Ja: 'static,
    ConnectionErrorOf<P>: 'static,
    P::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, I>,
    TransportParameterSlots<P>: Selector<Option<InitialSourceConnectionId>, Ja> + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    type Needs = HandshakeNeeds<T, Rest<T, P, Q>>;
    type Op = Self;

    fn start(start: &mut ConnectionStartOf<T, P>) -> Self {
        let start = part_start::<Part, T, P>(start);
        let (tls, limits) = start.handshake.take().expect("the call starts once");
        Self::new(tls, start.first_client_hello.take(), limits)
    }
}
