//! Complete the client's handshake and settle the early application layer.

use bytes::Bytes;
use frunk_core::{HList, hlist_pat};
use kasen_handshake::{
    client::engine::{ClientHandshakeCompleted, ClientHandshakeSteps, EarlyDataOutcome},
    extension::alpn::ProtocolName,
    schedule::Exporter,
};
use nitori_crypto::AeadAlgorithm;
use nitori_driver::{
    need::{Cap, Clock, Mut, Plus, Pos, Ref, Requests, View},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_wire::parts::Selector;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    role::Role,
    transport_parameters::{
        TransportParameterSlots,
        integer::{MaxAckDelay, MaxUdpPayloadSize},
    },
};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    error::ConnectionErrorOf,
    kind,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf,
        application_handles::connection::{
            ClientHandshakeFacts, ConnectionHandleStateOf, ExporterOf,
        },
        close::CloseReasonRecord,
        common_choices::CommonSide,
        component_events::{
            KeysDiscarded, KeysInstalled, PeerTransportParametersKnown, ZeroRttRejected,
            level::{OneRtt, ZeroRtt},
        },
        events::{ConnectionEventSink, ConnectionEvents, ConnectionState, KeyChange},
        keys::{OneRttKeys, PacketProtectionBackend, ZeroRttSending},
        parameters::{AcceptedZeroRttParameters, PeerTransportParameters},
        recovery::timeout_driver::RecoveryPeerLimits,
        send_planning::core_driver::SendKeysChanged,
        state_choices::StateMakerChoices,
    },
};

use super::{ConnectionExporter, EarlyLayerFate, keys_installed};

type Root<T, P> = kind::Connection<T, P>;
type Establish<T, P> = Requests<NodeRequest<Root<T, P>, Root<T, P>>>;
type Peer<P> = Mut<PeerTransportParameters<TransportParameterSlots<P>>>;
type Record<T, P> = Ref<CloseReasonRecord<CloseCauseOf<T, P>>>;
type Keys<T> = HList![
    Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>,
    Mut<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
    Mut<ZeroRttSending<<T as StateMakerChoices>::Crypto>>,
];
type Events<T, P> = HList![
    Clock<<T as ConnectionChoices>::Clock>,
    Mut<ConnectionEventSink<EventsOf<T, P>>>
];
type Keep<T, P> = HList![
    Mut<ConnectionExporter<ExporterOf<T>>>,
    Mut<ConnectionHandleStateOf<T, P>>
];

pub(super) type CompleteClient<T, P> = Plus<
    HList![
        Peer<P>,
        Mut<RecoveryPeerLimits>,
        Keys<T>,
        Cap<KeysInstalled<OneRtt>>,
        Cap<KeysDiscarded<ZeroRtt>>,
        Cap<SendKeysChanged>,
        Cap<ZeroRttRejected>,
        Cap<PeerTransportParametersKnown>,
        Events<T, P>,
        Keep<T, P>,
        Record<T, P>,
        Establish<T, P>,
    ],
>;

pub(super) fn complete_client<T, P, E, Check, Iu, Ia, I>(
    mut needs: View<'_, CompleteClient<T, P>, I>,
    aead: AeadAlgorithm,
    completed: ClientHandshakeCompleted<E::Crypto>,
) -> Result<bool, ConnectionErrorOf<P>>
where
    T: Choices<
        Side: CommonSide<
            HandshakeFacts = ClientHandshakeFacts,
            LayerSelection = Option<ProtocolName<Bytes>>,
            Exporter = Exporter<E::Crypto>,
        >,
    >,
    P: LogicalPathKeys + PartStarts<T, P> + AcceptedZeroRttParameters<Check> + 'static,
    E: ClientHandshakeSteps<Crypto: 'static>,
    TransportParameterSlots<P>:
        Selector<Option<MaxUdpPayloadSize>, Iu> + Selector<Option<MaxAckDelay>, Ia> + 'static,
    EventsOf<T, P>: 'static,
    I: Pos,
{
    let ClientHandshakeCompleted {
        secrets,
        exporter,
        identity,
        application_protocol,
        early_data,
    } = completed;
    let early = match (
        needs.take::<Peer<P>, _>().remembered_and_received(),
        early_data,
    ) {
        (None, _) => None,
        (Some((remembered, received)), EarlyDataOutcome::Accepted) => {
            P::check_accepted(remembered, received)?;
            Some(EarlyLayerFate::Kept)
        }
        (Some(_), EarlyDataOutcome::Rejected | EarlyDataOutcome::NotOffered) => {
            Some(EarlyLayerFate::Rejected)
        }
    };
    let closed_early = {
        let hlist_pat![backend, one, early] = needs.take::<Keys<T>, _>();
        let _ = one.install(backend.0.clone(), aead, secrets.send, secrets.receive);
        early.close().is_some()
    };
    needs.take::<Cap<KeysInstalled<OneRtt>>, _>().fire(());
    if closed_early {
        needs.take::<Cap<KeysDiscarded<ZeroRtt>>, _>().fire(());
    }
    needs.take::<Cap<SendKeysChanged>, _>().fire(());
    if early == Some(EarlyLayerFate::Rejected) {
        needs.take::<Cap<ZeroRttRejected>, _>().fire(());
    }
    let peer = needs.take::<Peer<P>, _>();
    if peer.settle_received().is_some() {
        let limits = RecoveryPeerLimits::read::<P, Iu, Ia>(peer);
        *needs.take::<Mut<RecoveryPeerLimits>, _>() = limits;
        needs
            .take::<Cap<PeerTransportParametersKnown>, _>()
            .fire(());
    }
    {
        let hlist_pat![clock, events] = needs.take::<Events<T, P>, _>();
        if let Some(events) = events.active() {
            let now = clock.now();
            if early.is_some() {
                events.key_discarded(now, KeyChange::new(EncryptionLevel::ZeroRtt, Role::Client));
            }
            keys_installed(events, now, EncryptionLevel::OneRtt);
            let chosen = application_protocol.as_ref();
            events.alpn_information(now, chosen.map(|name| name.name().as_ref()));
            events.connection_state(now, ConnectionState::HandshakeComplete);
        }
    }
    {
        let hlist_pat![kept, state] = needs.take::<Keep<T, P>, _>();
        kept.hold(exporter);
        if early != Some(EarlyLayerFate::Kept) {
            state.keep_selection(application_protocol.clone());
        }
        state.handshake_completed(
            ClientHandshakeFacts {
                identity,
                application_protocol,
                early_data,
            },
            kept.exporter().cloned(),
        );
    }
    let request = match early {
        None => kind::ConnectionRequest::AddEstablished,
        Some(EarlyLayerFate::Rejected) if !needs.take::<Record<T, P>, _>().is_written() => {
            kind::ConnectionRequest::RebuildEstablished
        }
        Some(EarlyLayerFate::Kept | EarlyLayerFate::Rejected) => return Ok(false),
    };
    needs
        .take::<Establish<T, P>, _>()
        .push(NodeRequest::new(KeyAddress::here(), request));
    Ok(true)
}
