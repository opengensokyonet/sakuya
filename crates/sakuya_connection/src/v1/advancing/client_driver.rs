//! The connection driver's client handshake transport.

use core::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use frunk_core::{HList, hlist_pat};
use kasen_handshake::{
    client::engine::{ClientHandshakeSteps, ClientTransport},
    extension::OpaqueData,
};
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, LoanNeeds},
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
            LocalParameterWriters, LocalTransportParameters, PeerTransportParameters,
            WriteLocalParameters, check_initial_source, check_server_destination,
        },
        receive::v1_error,
    },
};

use super::crypto_driver::{HandshakeCrypto, HandshakeNeeds};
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
    Cap<PeerTransportParametersKnown>,
    Events<T, P>,
    Record<T, P>,
    Cap<CloseReasonWritten>,
];

impl<W, T, P, Q, I, Ja, Jo, Jr> ClientTransport
    for HandshakeCrypto<W, T, P, Rest<T, P, Q>, I, (Ja, Jo, Jr)>
where
    W: CallFamily<Q = Q>,
    W::C: CallKind<W::Q, W::K, Needs = HandshakeNeeds<T, Rest<T, P, Q>>>,
    Q: Composition + PieceList<LocalParameterWriters>,
    T: Choices,
    P: TransportParameterValueErrorsOf + 'static,
    ConnectionErrorOf<P>: 'static,
    P::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, I>,
    TransportParameterSlots<P>: Selector<Option<InitialSourceConnectionId>, Ja>
        + Selector<Option<OriginalDestinationConnectionId>, Jo>
        + Selector<Option<RetrySourceConnectionId>, Jr>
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
            if needs.take::<Peer<P>, _>().receive(slots).is_some() {
                needs
                    .take::<Cap<PeerTransportParametersKnown>, _>()
                    .fire(());
            }
            Ok(())
        })
    }
}

/// Write the first ClientHello in an integration fixture for the driver.
#[call]
#[allow(clippy::type_complexity)]
pub async fn write_client_hello<W, T, P, I, Ja, Jo, Jr>(
    host: &mut impl LentAccess<Family = W>,
    tls: Tls<T>,
) where
    W: CallFamily<C = WriteClientHello<T, P, I, Ja, Jo, Jr>, K = kind::Connection<T, P>>,
    <W as CallFamily>::Q: PieceList<LocalParameterWriters>,
    T: Choices,
    Tls<T>: ClientHandshakeSteps<AlertError = <T::Side as CommonSide>::AlertError> + 'static,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + TransportParameterValueErrorsOf + 'static,
    I: 'static,
    Ja: 'static,
    Jo: 'static,
    Jr: 'static,
    ConnectionErrorOf<P>: 'static,
    P::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, I>,
    TransportParameterSlots<P>: Selector<Option<InitialSourceConnectionId>, Ja>
        + Selector<Option<OriginalDestinationConnectionId>, Jo>
        + Selector<Option<RetrySourceConnectionId>, Jr>
        + 'static,
    for<'t> PiecesOf<'t, <W as CallFamily>::Q, LocalParameterWriters>:
        ProtocolContributions<P, Protocol: WriteLocalParameters<P>>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    let hello = tls
        .write_client_hello(&mut host.compose(HandshakeCrypto::<
            W,
            T,
            P,
            Rest<T, P, W::Q>,
            I,
            (Ja, Jo, Jr),
        >::new()))
        .await;
    if let Err(error) = hello {
        host.with(|mut driver| {
            let needs = driver.needs();
            let reason = CloseReason::Local(Arc::new(LocalCloseCause::Handshake(error)));
            if needs.take::<Record<T, P>, _>().record(reason).is_some() {
                needs.take::<Cap<CloseReasonWritten>, _>().fire(());
            }
        });
    }
}

impl<Q, T, P, I, Ja, Jo, Jr> CallKind<Q, kind::Connection<T, P>>
    for WriteClientHello<T, P, I, Ja, Jo, Jr>
where
    Q: Composition + PieceList<LocalParameterWriters>,
    T: Choices,
    Tls<T>: ClientHandshakeSteps<AlertError = <T::Side as CommonSide>::AlertError> + 'static,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + TransportParameterValueErrorsOf + 'static,
    I: 'static,
    Ja: 'static,
    Jo: 'static,
    Jr: 'static,
    ConnectionErrorOf<P>: 'static,
    P::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, I>,
    TransportParameterSlots<P>: Selector<Option<InitialSourceConnectionId>, Ja>
        + Selector<Option<OriginalDestinationConnectionId>, Jo>
        + Selector<Option<RetrySourceConnectionId>, Jr>
        + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    type Needs = HandshakeNeeds<T, Rest<T, P, Q>>;
    type Op = Self;

    fn start(start: &mut ConnectionStartOf<T, P>) -> Self {
        let (tls, _) = part_start::<Part, T, P>(start)
            .handshake
            .take()
            .expect("the call starts once");
        Self::new(tls)
    }
}
