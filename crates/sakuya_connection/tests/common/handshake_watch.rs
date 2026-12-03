//! The part that records handshake observations and applies test controls.
//!
//! Handshake targets define this part locally so each composition can
//! assign a number to its own part type.

use std::{fmt::Debug, task::Waker, time::Duration};

use crate::common::{self, TestClock, TestLink};
use sakuya_connection::{
    call::CallBundle,
    clock::{ConnectionChoices, InstantOf},
    component::{ArgsOf, Build, DataComponent, LineageOf, ParentsOf, RequestOf},
    component_event::{EventSubscriptions, Happened, NodeStarted, TriggeredEvents},
    connection_id::DestinationConnectionIdStrategy,
    dispatch::{DispatchFacts, FrameDispatch, FrameFieldsErrorPart},
    error::ConnectionErrorsOf,
    layer,
    others::OtherNodes,
    role::{LinkPathRole, LinkPathRoleChanged},
    share::{
        LayerShare, LineageLists, LineagePartList, LinkPathIdentifierOf, LogicalPathKeyShare,
        LogicalPathKeys,
    },
    take::GetAt,
    v1::{
        self, CloseCauseOf, SendParametersOf, Side,
        advancing::ConnectionExporter,
        close::{CloseReasonRecord, LocalCloseCause},
        common_choices::CommonSide,
        component_events::{
            CloseReasonWritten, DestinationConnectionIdsChanged, HandshakeConfirmed,
            HandshakeDonePendingChanged, KeysDiscarded, KeysInstalled, LocalConnectionIdsChanged,
            RetryReceived, SpaceRetired, level,
        },
        confirmation::HandshakeConfirmation,
        connection_ids::ConnectionIdsOf,
        keys::{HandshakeKeys, InitialKeys},
        streams::StreamsOf,
    },
};
use sakuya_link::LinkId;
use sakuya_packet_protection_ring::RingBackend;
use sakuya_recovery_v1::packet_number_space::{
    PacketNumberSpaceKind, PacketNumberSpaceState, PacketNumberSpaces,
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_test_support::handshake_state::{Noted, client_poll, note};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{List, List0, Sum0};
use sakuya_wire_v1::{
    frame::set::{FrameSetPart, FrameTypeValues},
    parameters::ParametersPart,
    role::Role,
    transport_parameters::TransportParameterSpace,
};

/// The part that notes what the tests look at; it has nothing else.
pub struct Part<F = List0>(core::marker::PhantomData<fn() -> F>);
impl<F: sakuya_wire::parts::list::List> LogicalPathKeyShare for Part<F> {
    type Fields = F;
}
impl<L, F> sakuya_connection::error::ConnectionErrorPart<L> for Part<F> {
    type ConnectionError = core::convert::Infallible;
}
impl<F> sakuya_stream_sets::resets::StreamResetsPart for Part<F> {
    type Fold<Prev: sakuya_stream_sets::resets::StreamResets> = Prev;
}
impl<F> ParametersPart<TransportParameterSpace> for Part<F> {
    type Parameters = List0;
}
impl<F> sakuya_connection::send_strategy::SendIntentPart for Part<F> {
    type SendIntents = Sum0;
    type FrameSources = List0;

    fn intent_item(intent: &Sum0) -> Sum0 {
        match *intent {}
    }
}
impl<T: sakuya_connection::clock::ConnectionChoices, L: LogicalPathKeys, V, F>
    sakuya_connection::frame_source::DriverContentPart<T, L, V, ()> for Part<F>
{
    fn pending<J>(
        _: &sakuya_connection::take::Lineage<'_, V>,
        _: &LinkPathIdentifierOf<T, L>,
        _: &mut sakuya_connection::send_strategy::DriverContent<J>,
        _: impl Fn(Sum0) -> J,
    ) {
    }
}
impl<T, L, F> sakuya_connection::frame_source::EstablishedSourceComponentsPart<T, L> for Part<F> {
    type Components = List0;
}
impl<K: sakuya_connection::frame_source::PacketKind, F>
    sakuya_connection::frame_source::FrameSourcePart<K> for Part<F>
{
    fn item(intent: &Sum0) -> Option<Sum0> {
        match *intent {}
    }
}

const NO_FRAME_TYPES: FrameTypeValues = FrameTypeValues::new(&[]);

impl<F> FrameSetPart for Part<F> {
    type Run<D> = Sum0;
    type Kind = Sum0;
    type TypeValue = Sum0;
    type FieldsError = Sum0;

    const FRAME_TYPE_VALUES: &'static FrameTypeValues = &NO_FRAME_TYPES;

    fn type_value_of(_: VarInt) -> Option<Sum0> {
        None
    }

    fn kind_of(type_value: Sum0) -> Sum0 {
        match type_value {}
    }

    fn run_kind<D>(run: &Sum0) -> Sum0 {
        match *run {}
    }

    fn read_run<S: bytes::Buf + nitori_io::SplitTo>(
        _: &mut S,
        type_value: Sum0,
    ) -> Result<Sum0, Sum0> {
        match type_value {}
    }
}
impl<T: ConnectionChoices, L, F> FrameDispatch<T, L, ()> for Part<F>
where
    for<'v> L: LineageLists<'v, T>,
{
    fn dispatch<'v, B: CallBundle>(
        _: &mut LineageOf<'v, T, L, layer::LogicalPath>,
        _: &mut OtherNodes<'v, T, L, B>,
        run: Sum0,
        _: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, L>>,
    ) -> Result<(), core::convert::Infallible> {
        match run {}
    }
}

impl<L, F> FrameFieldsErrorPart<L> for Part<F> {
    fn fields_error(error: Sum0) -> core::convert::Infallible {
        match error {}
    }
}

/// In the connection node: notes the confirmation, the keys of the
/// Initial and Handshake levels, the record and what only the side has
/// whenever one changes.
#[derive(Debug)]
pub struct Watch;
impl<T: v1::Choices, L> Build<T, L, layer::Connection, ()> for Watch
where
    for<'v> L: LineageLists<'v, T>,
{
    fn build<'v>(
        _: &mut ParentsOf<'v, T, L, layer::Connection>,
        _: &mut ArgsOf<T, L, layer::Connection>,
    ) -> Self {
        Watch
    }
}
impl<T, L, Ic, Ii, Ih, Ir, Io, Ie> DataComponent<T, L, layer::Connection, (Ic, Ii, Ih, Ir, Io, Ie)>
    for Watch
where
    T: v1::Choices<Crypto = RingBackend, Clock = TestClock>,
    L: LineagePartList<T> + ConnectionErrorsOf,
    <T::Side as Side>::Own: Debug,
    CloseCauseOf<T, L>: Debug,
    for<'v> <L as LineageLists<'v, T>>::Connection: GetAt<HandshakeConfirmation, Ic>
        + GetAt<InitialKeys<RingBackend>, Ii>
        + GetAt<HandshakeKeys<RingBackend>, Ih>
        + GetAt<CloseReasonRecord<CloseCauseOf<T, L>>, Ir>
        + GetAt<<T::Side as Side>::Own, Io>
        + GetAt<ConnectionExporter<<T::Side as CommonSide>::Exporter>, Ie>,
{
    fn subscribes(out: &mut EventSubscriptions) {
        // what changes the confirmation, the keys, the record, the
        // side's own data and the exporter, which the handshake holds
        // as it installs the 1-RTT keys
        out.add::<HandshakeConfirmed>()
            .add::<KeysInstalled<level::Initial>>()
            .add::<KeysDiscarded<level::Initial>>()
            .add::<KeysInstalled<level::Handshake>>()
            .add::<KeysDiscarded<level::Handshake>>()
            .add::<KeysInstalled<level::OneRtt>>()
            .add::<CloseReasonWritten>()
            .add::<HandshakeDonePendingChanged>()
            .add::<RetryReceived>()
            .add::<NodeStarted<layer::Connection>>();
    }
    fn on_events<'v, B: CallBundle>(
        _: TriggeredEvents<'_>,
        lineage: LineageOf<'v, T, L, layer::Connection>,
        _: &mut OtherNodes<'v, T, L, B>,
        _: Duration,
    ) -> Option<RequestOf<T, L>> {
        let reason = lineage
            .get::<CloseReasonRecord<CloseCauseOf<T, L>>, Ir>()
            .reason();
        let alert = match reason {
            Some(CloseReason::Local(cause)) => match &**cause {
                LocalCloseCause::Handshake(error) => error.alert().map(|alert| alert.get()),
                LocalCloseCause::Connection(_)
                | LocalCloseCause::Application(_)
                | LocalCloseCause::LinkEnded(_) => None,
            },
            _ => None,
        };
        let peer_close = match reason {
            Some(CloseReason::Peer(close)) => Some(close.clone()),
            _ => None,
        };
        let snapshot = Noted {
            confirmed: *lineage.get::<HandshakeConfirmation, Ic>()
                == HandshakeConfirmation::Confirmed,
            initial_keys: format!("{:?}", lineage.get::<InitialKeys<RingBackend>, Ii>()),
            handshake_keys: format!("{:?}", lineage.get::<HandshakeKeys<RingBackend>, Ih>()),
            record: reason.map(|reason| format!("{reason:?}")),
            alert,
            peer_close,
            own: format!("{:?}", lineage.get::<<T::Side as Side>::Own, Io>()),
            exporter: format!(
                "{:?}",
                lineage.get::<ConnectionExporter<<T::Side as CommonSide>::Exporter>, Ie>()
            ),
            spaces: Vec::new(),
            streams: false,
            local_connection_ids: 0,
            offered_connection_ids: 0,
        };
        note(<T::Side as CommonSide>::ROLE, |noted| {
            *noted = Noted {
                spaces: core::mem::take(&mut noted.spaces),
                streams: noted.streams,
                local_connection_ids: noted.local_connection_ids,
                offered_connection_ids: noted.offered_connection_ids,
                ..snapshot
            };
        });
        None
    }
}

/// In the logical path: notes the packet number spaces it keeps
/// whenever they change.
#[derive(Debug)]
pub struct SpaceWatch;
impl<T: v1::Choices, L> Build<T, L, layer::LogicalPath, ()> for SpaceWatch
where
    for<'v> L: LineageLists<'v, T>,
{
    fn build<'v>(
        _: &mut ParentsOf<'v, T, L, layer::LogicalPath>,
        _: &mut ArgsOf<T, L, layer::LogicalPath>,
    ) -> Self {
        SpaceWatch
    }
}
impl<T, L, Is> DataComponent<T, L, layer::LogicalPath, Is> for SpaceWatch
where
    T: v1::Choices<Clock = TestClock>,
    for<'v> L: LineageLists<'v, T>,
    for<'v> <L as LineageLists<'v, T>>::LogicalPath:
        GetAt<PacketNumberSpaces<PacketNumberSpaceState>, Is>,
{
    fn subscribes(out: &mut EventSubscriptions) {
        out.add::<SpaceRetired>()
            .add::<NodeStarted<layer::LogicalPath>>();
    }
    fn on_events<'v, B: CallBundle>(
        _: TriggeredEvents<'_>,
        lineage: LineageOf<'v, T, L, layer::LogicalPath>,
        _: &mut OtherNodes<'v, T, L, B>,
        _: Duration,
    ) -> Option<RequestOf<T, L>> {
        let spaces = lineage.get::<PacketNumberSpaces<PacketNumberSpaceState>, Is>();
        let kept = PacketNumberSpaceKind::ALL
            .into_iter()
            .filter(|kind| spaces.get(*kind).is_some())
            .collect();
        note(<T::Side as CommonSide>::ROLE, |noted| noted.spaces = kept);
        None
    }
}

/// In the logical path: notes how many connection IDs of this side the
/// local connection ID strategy keeps active, and how many of the
/// peer's the destination strategy offers for the first link path,
/// whenever the connection IDs change.
#[derive(Debug)]
pub struct ConnectionIdsWatch;
impl<T: v1::Choices, L> Build<T, L, layer::LogicalPath, ()> for ConnectionIdsWatch
where
    for<'v> L: LineageLists<'v, T>,
{
    fn build<'v>(
        _: &mut ParentsOf<'v, T, L, layer::LogicalPath>,
        _: &mut ArgsOf<T, L, layer::LogicalPath>,
    ) -> Self {
        ConnectionIdsWatch
    }
}
impl<T, L, Ii> DataComponent<T, L, layer::LogicalPath, Ii> for ConnectionIdsWatch
where
    T: v1::Choices<
            Clock = TestClock,
            Link = TestLink,
            Host: v1::HostChoices<
                T,
                DestinationConnectionIds = common::TestDestinationConnectionIds,
                LocalConnectionIds = common::TestLocalConnectionIds,
            >,
        >,
    for<'v> L: LineageLists<'v, T>,
    for<'v> <L as LineageLists<'v, T>>::LogicalPath: GetAt<ConnectionIdsOf<T>, Ii>,
{
    fn subscribes(out: &mut EventSubscriptions) {
        out.add::<DestinationConnectionIdsChanged>()
            .add::<LocalConnectionIdsChanged>()
            .add::<NodeStarted<layer::LogicalPath>>()
            .add::<NodeStarted<layer::LinkPath>>();
    }
    fn on_events<'v, B: CallBundle>(
        _: TriggeredEvents<'_>,
        lineage: LineageOf<'v, T, L, layer::LogicalPath>,
        others: &mut OtherNodes<'v, T, L, B>,
        _: Duration,
    ) -> Option<RequestOf<T, L>> {
        let ids = lineage.get::<ConnectionIdsOf<T>, Ii>();
        let local = ids.local_strategy().inner().active().count();
        let offered = others
            .link_path_keys()
            .find_map(|key| match key {
                layer::NodeKey::LinkPath(_, link) => Some(link.clone()),
                _ => None,
            })
            .map_or(0, |link| {
                <common::TestDestinationConnectionIds as DestinationConnectionIdStrategy<
                    LinkId<(), ()>,
                    Duration,
                    common::TestResetTokenRegistrar,
                >>::offer(ids.destination(), &link)
                .count()
            });
        note(<T::Side as CommonSide>::ROLE, |noted| {
            noted.local_connection_ids = local;
            noted.offered_connection_ids = offered;
        });
        None
    }
}

/// In the established layer: notes that the layer holds the stream set
/// once it is built, subscribing to the layer built.
#[derive(Debug)]
pub struct StreamsWatch;
impl<T: v1::Choices, L> Build<T, L, layer::Established, ()> for StreamsWatch
where
    for<'v> L: LineageLists<'v, T>,
{
    fn build<'v>(
        _: &mut ParentsOf<'v, T, L, layer::Established>,
        _: &mut ArgsOf<T, L, layer::Established>,
    ) -> Self {
        StreamsWatch
    }
}
impl<T, L, Is> DataComponent<T, L, layer::Established, (Is,)> for StreamsWatch
where
    T: v1::Choices<Clock = TestClock>,
    L: LineagePartList<T> + ConnectionErrorsOf,
    v1::send::SendTypes<T, L>: v1::send_planning::HostSendStrategyTypes,
    v1::StreamSetFamilyOf<T>: v1::send_planning::ComponentPublishing<
            v1::send::SendTypes<T, L>,
            v1::streams::send::StreamIntent<SendParametersOf<T>>,
        >,
    for<'v> <L as LineageLists<'v, T>>::Established: GetAt<StreamsOf<T, L>, Is>,
{
    fn subscribes(out: &mut EventSubscriptions) {
        out.add::<NodeStarted<layer::Established>>();
    }
    fn on_events<'v, B: CallBundle>(
        _: TriggeredEvents<'_>,
        lineage: LineageOf<'v, T, L, layer::Established>,
        _: &mut OtherNodes<'v, T, L, B>,
        _: Duration,
    ) -> Option<RequestOf<T, L>> {
        let _ = lineage.get::<StreamsOf<T, L>, Is>();
        note(<T::Side as CommonSide>::ROLE, |noted| noted.streams = true);
        None
    }
}

/// Request a panic in the client's next poll.
#[cfg(test)]
pub fn panic_client() {
    sakuya_test_support::handshake_state::panic_client();
}

/// Set the client's link-path role in its next poll.
#[cfg(test)]
pub fn set_client_role(role: fn(Duration) -> LinkPathRole<Duration>) {
    sakuya_test_support::handshake_state::set_client_role(role);
}

/// In the link path: applies the requested client role or panic from
/// [the handshake controls](sakuya_test_support::handshake_state).
#[derive(Debug)]
pub struct RoleSetter;
impl<T: v1::Choices, L> Build<T, L, layer::LinkPath, ()> for RoleSetter
where
    for<'v> L: LineageLists<'v, T>,
{
    fn build<'v>(
        _: &mut ParentsOf<'v, T, L, layer::LinkPath>,
        _: &mut ArgsOf<T, L, layer::LinkPath>,
    ) -> Self {
        RoleSetter
    }
}
impl<T, L, Ir> DataComponent<T, L, layer::LinkPath, (Ir,)> for RoleSetter
where
    T: v1::Choices<Clock = TestClock>,
    for<'v> L: LineageLists<'v, T>,
    for<'v> <L as LineageLists<'v, T>>::LinkPath: GetAt<LinkPathRole<Duration>, Ir>,
{
    const ACTS_BEFORE_CALLS: bool = true;

    fn before_calls<'v, B: CallBundle>(
        mut lineage: LineageOf<'v, T, L, layer::LinkPath>,
        _: &mut OtherNodes<'v, T, L, B>,
        now: Duration,
        waker: &Waker,
    ) -> Option<RequestOf<T, L>> {
        if <T::Side as CommonSide>::ROLE == Role::Client
            && let Some(role) = client_poll(waker)
        {
            *lineage.get_mut::<LinkPathRole<Duration>, Ir>() = role(now);
            lineage.publish(Happened::<LinkPathRoleChanged>::new());
        }
        None
    }
}

macro_rules! none {
    ($($lv:ident),*) => {$(
        impl<T: v1::Choices, L, F> LayerShare<T, L, layer::$lv> for Part<F> {
            type Data = List0;
            type Calls = List0;
        }
    )*};
}
none!(LinkEntry, Recovery);
impl<T: v1::Choices, L, F> LayerShare<T, L, layer::LinkPath> for Part<F> {
    type Data = List![RoleSetter];
    type Calls = List0;
}
impl<T: v1::Choices, L, F> LayerShare<T, L, layer::Established> for Part<F> {
    type Data = List![StreamsWatch];
    type Calls = List0;
}
impl<T: v1::Choices, L, F> LayerShare<T, L, layer::Connection> for Part<F> {
    type Data = List![Watch];
    type Calls = List0;
}
impl<T: v1::Choices, L, F> LayerShare<T, L, layer::LogicalPath> for Part<F> {
    type Data = List![SpaceWatch, ConnectionIdsWatch];
    type Calls = List0;
}
