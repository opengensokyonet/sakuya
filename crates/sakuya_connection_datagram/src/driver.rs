//! The datagram queues of an established layer in the connection driver.

mod feedback;
mod receiving;
mod sending;
pub use feedback::DatagramFrameFeedback;
pub use receiving::{ReceiveDatagram, infer_datagram_receiver};
pub use sending::{DatagramWriteFields, DatagramWriter, WriteDatagram, infer_datagram_writer};

use core::marker::PhantomData;

use nitori_driver::nitori_hetero::{
    List, list,
    list::{FullList, List0, NonEmpty, for_list_shapes},
    list_pat,
};
use nitori_driver::{
    capability::{CompositionContributions, Contribute, ContributionsOf},
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{Mut, Need, Pos, Ref, View},
    react::Reaction,
};
use sakuya_connection::{
    error::ConnectionErrorsOf,
    kind,
    layer::EstablishedEnd,
    part::{ConnectionPart, DriverComposition, DriverPart},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf, SharedEventsOf,
        application_handles::connection::ConnectionHandleStateOf,
        close::CloseReasonRecord,
        component_events::PeerTransportParametersKnown,
        events::{ConnectionEventSink, ConnectionEvents, PartEventSum, SharedEvents},
        parameters::PeerTransportParameters,
        send::SendTypes,
        send_planning::{
            ComponentIntake, ComponentPublishing, HostSendStrategyTypes, PublisherOf,
            SendStrategyCore, SendStrategyOf, SendStrategyPublisher, StrategyPublisherFor,
        },
    },
};
use sakuya_stream_v1::connection::LayerEnd;
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use super::{
    DatagramChoices, DatagramEvent, DatagramEventSink, DatagramIntent, DatagramLayerRemainsOf,
    DatagramQueues, DatagramQueuesConfig, DatagramQueuesConfigOf, DatagramQueuesFacts,
    DatagramQueuesFamilyOf, DatagramQueuesOf, DatagramQueuesRemainsOf, DatagramSide, Lookup,
    MaxDatagramFrameSize, Part, Urgency,
};

/// The contribution that locates the DATAGRAM parameter, intent and event.
#[derive(nitori_driver::id::Numbered)]
pub struct DatagramQueueBinding;

/// The DATAGRAM contribution with the three positions inferred by the
/// composition. The binding carries types and has no component needs.
pub struct DatagramQueueContribution<B>(PhantomData<fn() -> B>);

impl<B: 'static> Contribute<DatagramQueueBinding> for DatagramQueueContribution<B> {
    type Needs = List0;
}

/// The DATAGRAM queues owned by an established layer in the driver.
pub struct DriverDatagramQueues<X>(pub X);

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct DriverDatagramQueues;
}

impl<X> Numbered for DriverDatagramQueues<X> {
    type Number = <number::DriverDatagramQueues as Numbered>::Number;
}

/// Borrow the queues of the current established layer when one exists.
#[doc(hidden)]
pub struct OptionalDatagramQueues<Q>(PhantomData<fn() -> Q>);

impl<Q: 'static> Need for OptionalDatagramQueues<Q> {
    type View<'a, I: Pos> = Option<&'a mut DriverDatagramQueues<Q>>;
}

type PeerParameters<P> = PeerTransportParameters<TransportParameterSlots<P>>;
type StrategyCore<T, P> = SendStrategyCore<SendStrategyOf<T, P>>;
type ConfiguredQueues<T> = DatagramQueuesConfig<DatagramQueuesConfigOf<T>>;
type Queues<T, P> = DatagramQueuesOf<T, P>;

/// The ending phase before notifying the rest of the connection.
#[doc(hidden)]
pub struct DatagramEndNeeds<T, P>(PhantomData<fn() -> (T, P)>);

/// The publisher fields and the follow-up requested by the component.
#[doc(hidden)]
pub struct DatagramEndFields<'a, T, P>
where
    T: Choices,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
{
    pub record: &'a CloseReasonRecord<CloseCauseOf<T, P>>,
    pub publish: &'a mut SendStrategyPublisher<PublisherOf<T, P>>,
    pub ended: &'a mut Option<bool>,
}

impl<T, P> Need for DatagramEndNeeds<T, P>
where
    T: Choices,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: 'static,
{
    type View<'a, I: Pos> = DatagramEndFields<'a, T, P>;
}

/// Save the ending layer's remaining datagrams after notifying send planners.
#[doc(hidden)]
pub fn keep_datagram_remains<T, P>(
    queues: &mut DriverDatagramQueues<Queues<T, P>>,
    handle: &ConnectionHandleStateOf<T, P>,
    store: &mut DatagramQueuesRemainsOf<T>,
) where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + ParametersOf<TransportParameterSpace>,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>:
        DatagramQueues<CloseCauseOf<T, P>, SendTypes<T, P>, Remains = DatagramLayerRemainsOf<T>>,
{
    let Some(id) = handle.latest_layer() else {
        debug_assert!(false, "the queues ended before their layer was built");
        return;
    };
    let remains = queues.0.remains();
    store.keep(id, remains);
}

/// The peer's parameters and the established layer, if one still exists.
#[doc(hidden)]
pub struct DatagramPeerNeeds<T, P>(PhantomData<fn() -> (T, P)>);

/// Fields projected together by the root parameter reaction.
#[doc(hidden)]
pub struct DatagramPeerFields<'a, T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + ParametersOf<TransportParameterSpace>,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
{
    pub parameters: &'a PeerParameters<P>,
    pub queues: Option<&'a mut DriverDatagramQueues<Queues<T, P>>>,
}

impl<T, P> Need for DatagramPeerNeeds<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + ParametersOf<TransportParameterSpace> + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: 'static,
{
    type View<'a, I: Pos> = DatagramPeerFields<'a, T, P>;
}

/// Slot-dependent operations on DATAGRAM queues. Their positions are
/// inferred by [`infer_queue_binding`].
pub trait BoundDatagramQueues<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + ParametersOf<TransportParameterSpace>,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
{
    /// Read the peer's limit from the parameters the layer currently uses.
    fn peer(slots: &TransportParameterSlots<P>) -> MaxDatagramFrameSize;

    /// Construct the queues from the peer's limit and the connection's components.
    fn build(
        peer: MaxDatagramFrameSize,
        config: &ConfiguredQueues<T>,
        events: &ConnectionEventSink<EventsOf<T, P>>,
        core: &mut StrategyCore<T, P>,
    ) -> Queues<T, P>;

    /// End the queues through the publisher.
    fn end(
        queues: &mut Queues<T, P>,
        publish: &mut PublisherOf<T, P>,
        end: LayerEnd<CloseCauseOf<T, P>>,
    );
}

#[allow(clippy::type_complexity)]
#[doc(hidden)]
pub struct Bind<T, P, Ip, Ii, Ie>(PhantomData<fn() -> (T, P, Ip, Ii, Ie)>);

/// Infer all three positions where the choices and protocol parts are known.
pub const fn infer_queue_binding<T, P, Ip, Ii, Ie>() -> Bind<T, P, Ip, Ii, Ie>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + ParametersOf<TransportParameterSpace>,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentIntake<SendTypes<T, P>, DatagramIntent<Urgency>, Ii>,
    Queues<T, P>: DatagramQueues<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            Config = DatagramQueuesConfigOf<T>,
            Events = SharedEventsOf<T, P>,
            Intake = <DatagramQueuesFamilyOf<T> as ComponentPublishing<
                SendTypes<T, P>,
                DatagramIntent<Urgency>,
            >>::Intake,
        >,
    TransportParameterSlots<P>: Lookup<Option<MaxDatagramFrameSize>, Ip>,
    PublisherOf<T, P>: StrategyPublisherFor<DatagramIntent<Urgency>, Ii>,
    <SharedEventsOf<T, P> as SharedEvents>::PartEvents: PartEventSum<DatagramEvent, Ie>,
{
    Bind::<T, P, Ip, Ii, Ie>(PhantomData)
}

impl<T, P, Ip, Ii, Ie> BoundDatagramQueues<T, P> for Bind<T, P, Ip, Ii, Ie>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + ParametersOf<TransportParameterSpace>,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentIntake<SendTypes<T, P>, DatagramIntent<Urgency>, Ii>,
    Queues<T, P>: DatagramQueues<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            Config = DatagramQueuesConfigOf<T>,
            Events = SharedEventsOf<T, P>,
            Intake = <DatagramQueuesFamilyOf<T> as ComponentPublishing<
                SendTypes<T, P>,
                DatagramIntent<Urgency>,
            >>::Intake,
        >,
    TransportParameterSlots<P>: Lookup<Option<MaxDatagramFrameSize>, Ip>,
    PublisherOf<T, P>: StrategyPublisherFor<DatagramIntent<Urgency>, Ii>,
    <SharedEventsOf<T, P> as SharedEvents>::PartEvents: PartEventSum<DatagramEvent, Ie>,
{
    fn peer(slots: &TransportParameterSlots<P>) -> MaxDatagramFrameSize {
        Lookup::<Option<MaxDatagramFrameSize>, Ip>::get(slots).unwrap_or_default()
    }

    fn build(
        peer: MaxDatagramFrameSize,
        config: &ConfiguredQueues<T>,
        events: &ConnectionEventSink<EventsOf<T, P>>,
        core: &mut StrategyCore<T, P>,
    ) -> Queues<T, P> {
        let events = DatagramEventSink::new::<Ie>(events.events().shared());
        let mut inactive_strategy;
        let strategy = match core.strategy_mut() {
            Some(strategy) => strategy,
            None => {
                inactive_strategy = SendStrategyOf::<T, P>::default();
                &mut inactive_strategy
            }
        };
        let intake = <DatagramQueuesFamilyOf<T> as ComponentIntake<
            SendTypes<T, P>,
            DatagramIntent<Urgency>,
            Ii,
        >>::intake(strategy);
        Queues::<T, P>::new(
            DatagramQueuesFacts { peer },
            config.0.clone(),
            events,
            intake,
        )
    }

    fn end(
        queues: &mut Queues<T, P>,
        publish: &mut PublisherOf<T, P>,
        end: LayerEnd<CloseCauseOf<T, P>>,
    ) {
        queues.layer_ended::<Ii, _>(publish, end);
    }
}

trait QueueBindings {
    type Bound;
}

macro_rules! queue_bindings {
    (empty $empty:path) => {};
    (segment $root:ident::list::$shape:ident; $tail:ident $remaining:ident;
        ($first:ident $value:ident) $(($item:ident $field:ident))*
    ) => {
        impl<$($item,)* $tail: FullList> QueueBindings
            for $root::list::$shape<(), $($item,)* $tail>
        where
            Self: NonEmpty<Tail: QueueBindings>,
        {
            type Bound = <<Self as NonEmpty>::Tail as QueueBindings>::Bound;
        }

        impl<Binding, $($item,)* $tail: FullList> QueueBindings
            for $root::list::$shape<DatagramQueueContribution<Binding>, $($item,)* $tail>
        {
            type Bound = Binding;
        }
    };
}
for_list_shapes!(queue_bindings);

type Bound<Q> = <ContributionsOf<Q, DatagramQueueBinding> as QueueBindings>::Bound;

/// Build the extension's queues in the established layer.
#[doc(hidden)]
pub struct BuildDatagramQueues<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Established<T, P>>
    for BuildDatagramQueues<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: 'static,
    EventsOf<T, P>: 'static,
    SendStrategyOf<T, P>: 'static,
    L: PartList<L> + DriverComposition,
    L::Composition: CompositionContributions<
            DatagramQueueBinding,
            Contributions: QueueBindings<Bound: BoundDatagramQueues<T, P>>,
        >,
{
    type BuildNeeds = List![
        Ref<PeerParameters<P>>,
        Ref<ConfiguredQueues<T>>,
        Ref<ConnectionEventSink<EventsOf<T, P>>>,
        Mut<StrategyCore<T, P>>,
    ];
    type Output = List![DriverDatagramQueues<Queues<T, P>>];

    fn build<I: Pos>(
        _: &mut (),
        _: &<Part as ConnectionPart<T, P, L>>::Args,
        _: &ArgsOf<L>,
        list_pat![parameters, config, events, core]: View<'_, Self::BuildNeeds, I>,
    ) -> Self::Output {
        type Q<L> = <L as DriverComposition>::Composition;
        let peer = parameters
            .slots()
            .map(Bound::<Q<L>>::peer)
            .unwrap_or_default();
        list![DriverDatagramQueues(Bound::<Q<L>>::build(
            peer, config, events, core
        ))]
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Established<T, P>>
    for DriverDatagramQueues<Queues<T, P>>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: DatagramQueues<CloseCauseOf<T, P>, SendTypes<T, P>, Remains = DatagramLayerRemainsOf<T>>
        + 'static,
    PublisherOf<T, P>: 'static,
    L: PartList<L> + DriverComposition,
    L::Composition: CompositionContributions<
            DatagramQueueBinding,
            Contributions: QueueBindings<Bound: BoundDatagramQueues<T, P>>,
        >,
{
    type Needs = DatagramEndNeeds<T, P>;

    fn end<I: Pos>(
        ComponentView {
            state: queues,
            needs,
        }: ComponentView<'_, Self, Self::Needs, I>,
        cause: EndCause<'_, EstablishedEnd>,
    ) {
        type Q<L> = <L as DriverComposition>::Composition;
        let changed = if let Some(end) = needs.record.established_end(cause) {
            Bound::<Q<L>>::end(&mut queues.0, needs.publish.publisher_mut(), end);
            needs.publish.take_changed().is_some()
        } else {
            false
        };
        *needs.ended = Some(changed);
    }
}

/// Update the current layer when the peer's parameters become known.
#[allow(clippy::type_complexity)]
pub struct UpdateDatagramPeer<T, P, L>(PhantomData<fn() -> (T, P, L)>);

impl<T, P, L> Reaction<PeerTransportParametersKnown> for UpdateDatagramPeer<T, P, L>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys + ConnectionErrorsOf + ParametersOf<TransportParameterSpace> + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: DatagramQueues<CloseCauseOf<T, P>, SendTypes<T, P>> + 'static,
    L: DriverComposition + 'static,
    L::Composition: CompositionContributions<
            DatagramQueueBinding,
            Contributions: QueueBindings<Bound: BoundDatagramQueues<T, P>>,
        >,
{
    type Needs = DatagramPeerNeeds<T, P>;

    fn run<I: Pos>(fields: View<'_, Self::Needs, I>, _: ()) {
        type Q<L> = <L as DriverComposition>::Composition;
        if let Some(slots) = fields.parameters.known() {
            let peer = Bound::<Q<L>>::peer(slots);
            if let Some(queues) = fields.queues {
                queues.0.peer_transport_parameters_known(peer);
            }
        }
    }
}
