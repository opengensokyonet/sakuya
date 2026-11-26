//! Start a client's early layer from the parameters a ticket remembers.

use core::marker::PhantomData;

use bytes::Bytes;
use frunk_core::{HList, hlist_pat};
use kasen_handshake::{client::engine::EarlyDataOffered, extension::alpn::ProtocolName};
use nitori_driver::{
    need::{Cap, Clock, Mut, Plus, Pos, Ref, Requests, View},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    parameters::ParametersOf,
    role::Role,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace,
        codec::read_remembered_transport_parameters,
    },
};

use crate::{
    clock::ConnectionChoices,
    error::ConnectionErrorsOf,
    kind,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf,
        application_handles::connection::ConnectionHandleStateOf,
        close::CloseReasonRecord,
        common_choices::CommonSide,
        component_events::{KeysInstalled, PeerTransportParametersKnown, level::ZeroRtt},
        events::{ConnectionEventSink, ConnectionEvents, KeyChange},
        keys::{DirectionKeys, PacketProtectionBackend, ZeroRttSending},
        parameters::PeerTransportParameters,
        send_planning::core_driver::SendKeysChanged,
        state_choices::StateMakerChoices,
    },
};

type Root<T, P> = kind::Connection<T, P>;
type Establish<T, P> = Requests<NodeRequest<Root<T, P>, Root<T, P>>>;
type Record<T, P> = Ref<CloseReasonRecord<CloseCauseOf<T, P>>>;
type Handle<T, P> = Mut<ConnectionHandleStateOf<T, P>>;
type Peer<P> = Mut<PeerTransportParameters<TransportParameterSlots<P>>>;
type EarlyKeys<T, P> = HList![
    Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>,
    Mut<ZeroRttSending<<T as StateMakerChoices>::Crypto>>,
    Mut<ConnectionEventSink<EventsOf<T, P>>>,
    Clock<<T as ConnectionChoices>::Clock>,
];

pub(super) type StartClientEarly<T, P> = Plus<
    HList![
        Record<T, P>,
        Handle<T, P>,
        Peer<P>,
        Cap<PeerTransportParametersKnown>,
        EarlyKeys<T, P>,
        Cap<KeysInstalled<ZeroRtt>>,
        Cap<SendKeysChanged>,
        Establish<T, P>,
    ],
>;

pub(super) fn start_client_early<T, P, I>(
    mut needs: View<'_, StartClientEarly<T, P>, I>,
    offered: Option<EarlyDataOffered>,
) -> bool
where
    T: Choices<Side: CommonSide<LayerSelection = Option<ProtocolName<Bytes>>>>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
    TransportParameterSlots<P>: 'static,
    EventsOf<T, P>: 'static,
    I: Pos,
{
    let usable = offered.filter(|_| !needs.take::<Record<T, P>, _>().is_written());
    let remembered = usable.and_then(|offered| {
        let mut source = offered.transport_parameters.clone();
        read_remembered_transport_parameters::<P, _>(&mut source, PhantomData)
            .ok()
            .map(|parameters| (offered, parameters))
    });
    let Some((offered, remembered)) = remembered else {
        needs.take::<Handle<T, P>, _>().no_early_layer();
        return false;
    };

    let _ = needs.take::<Peer<P>, _>().remember(remembered);
    needs
        .take::<Cap<PeerTransportParametersKnown>, _>()
        .fire(());
    {
        let hlist_pat![backend, keys, events, clock] = needs.take::<EarlyKeys<T, P>, _>();
        let _ = keys.open(DirectionKeys::derive(
            &backend.0,
            offered.aead,
            &offered.secret.0,
        ));
        if let Some(events) = events.active() {
            events.key_updated(
                clock.now(),
                KeyChange::new(EncryptionLevel::ZeroRtt, Role::Client),
            );
        }
    }
    needs.take::<Cap<KeysInstalled<ZeroRtt>>, _>().fire(());
    needs.take::<Cap<SendKeysChanged>, _>().fire(());
    needs
        .take::<Handle<T, P>, _>()
        .keep_selection(offered.application_protocol);
    needs.take::<Establish<T, P>, _>().push(NodeRequest::new(
        KeyAddress::here(),
        kind::ConnectionRequest::AddEstablished,
    ));
    true
}
