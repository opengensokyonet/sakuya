//! The datagram queues of an established layer in the connection driver.

mod feedback;
mod receiving;
mod sending;
pub use feedback::DatagramFrameFeedback;
pub use receiving::{ReceiveDatagram, infer_datagram_receiver};
pub use sending::{DatagramWriter, WriteDatagram, infer_datagram_writer};

use core::marker::PhantomData;

use frunk_core::{
    HList, hlist,
    hlist::{HCons, HNil},
    hlist_pat,
};
use nitori_driver::{
    capability::{Capability, Contribute, Contributed, ContributionNeeds},
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{At, AtTarget, Cap, ExactlyOne, Members, Mut, Pos, Ref, Under, View},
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
        component_events::{PeerTransportParametersKnown, SendIntentsChanged},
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
    DatagramQueuesFamilyOf, DatagramQueuesOf, DatagramQueuesRemainsOf, DatagramSide,
    MaxDatagramFrameSize, Part, Selector, Urgency,
};

/// The contribution that locates the DATAGRAM parameter, intent and event.
#[derive(nitori_driver::id::Numbered)]
pub struct DatagramQueueBinding;

/// The DATAGRAM contribution with the three positions inferred by the
/// composition. The binding carries types and has no component needs.
pub struct DatagramQueueContribution<B>(PhantomData<fn() -> B>);

impl<B: 'static> Contribute<DatagramQueueBinding> for DatagramQueueContribution<B> {
    type Needs = Cap<Self>;
}

impl<B: 'static> Capability for DatagramQueueContribution<B> {
    type Needs = HNil;
    type Object<'t, I: Pos> = ();

    fn assemble<'t, I: Pos>(_: View<'t, Self::Needs, I>) -> Self::Object<'t, I> {}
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

impl<X> AtTarget for DriverDatagramQueues<X> {
    type Count = ExactlyOne;
}

type PeerParameters<P> = PeerTransportParameters<TransportParameterSlots<P>>;
type StrategyCore<T, P> = SendStrategyCore<SendStrategyOf<T, P>>;
type ConfiguredQueues<T> = DatagramQueuesConfig<DatagramQueuesConfigOf<T>>;
type Queues<T, P> = DatagramQueuesOf<T, P>;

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
    TransportParameterSlots<P>: Selector<Option<MaxDatagramFrameSize>, Ip>,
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
    TransportParameterSlots<P>: Selector<Option<MaxDatagramFrameSize>, Ip>,
    PublisherOf<T, P>: StrategyPublisherFor<DatagramIntent<Urgency>, Ii>,
    <SharedEventsOf<T, P> as SharedEvents>::PartEvents: PartEventSum<DatagramEvent, Ie>,
{
    fn peer(slots: &TransportParameterSlots<P>) -> MaxDatagramFrameSize {
        Selector::<Option<MaxDatagramFrameSize>, Ip>::get(slots).unwrap_or_default()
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

impl<Tail: QueueBindings> QueueBindings for HCons<HNil, Tail> {
    type Bound = Tail::Bound;
}

impl<B, Tail> QueueBindings for HCons<Cap<DatagramQueueContribution<B>>, Tail> {
    type Bound = B;
}

type Bindings<Q> = Contributed<DatagramQueueBinding, Q>;
type Bound<Q> = <<Q as ContributionNeeds<DatagramQueueBinding>>::Needs as QueueBindings>::Bound;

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
    L::Composition: ContributionNeeds<
            DatagramQueueBinding,
            Needs: QueueBindings<Bound: BoundDatagramQueues<T, P>>,
        >,
{
    type BuildNeeds = HList![
        Bindings<L::Composition>,
        Ref<PeerParameters<P>>,
        Ref<ConfiguredQueues<T>>,
        Ref<ConnectionEventSink<EventsOf<T, P>>>,
        Mut<StrategyCore<T, P>>,
    ];
    type Output = HList![DriverDatagramQueues<Queues<T, P>>];

    fn build<I: Pos>(
        _: &mut (),
        _: &<Part as ConnectionPart<T, P, L>>::Args,
        _: &ArgsOf<L>,
        hlist_pat![_, parameters, config, events, core]: View<'_, Self::BuildNeeds, I>,
    ) -> Self::Output {
        type Q<L> = <L as DriverComposition>::Composition;
        let peer = parameters
            .slots()
            .map(Bound::<Q<L>>::peer)
            .unwrap_or_default();
        hlist![DriverDatagramQueues(Bound::<Q<L>>::build(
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
    L::Composition: ContributionNeeds<
            DatagramQueueBinding,
            Needs: QueueBindings<Bound: BoundDatagramQueues<T, P>>,
        >,
{
    type Needs = HList![
        Bindings<L::Composition>,
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
        Ref<ConnectionHandleStateOf<T, P>>,
        Mut<DatagramQueuesRemainsOf<T>>,
        Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
        Cap<SendIntentsChanged>,
    ];

    fn end<I: Pos>(
        hlist_pat![queues, _, record, handle, remains, publish, mut changed]: ComponentView<
            '_,
            Self,
            Self::Needs,
            I,
        >,
        cause: EndCause<'_, EstablishedEnd>,
    ) {
        type Q<L> = <L as DriverComposition>::Composition;
        if let Some(end) = record.established_end(cause) {
            Bound::<Q<L>>::end(&mut queues.0, publish.publisher_mut(), end);
            if publish.take_changed().is_some() {
                changed.fire(());
            }
        }
        let Some(id) = handle.latest_layer() else {
            debug_assert!(false, "the queues ended before their layer was built");
            return;
        };
        remains.keep(id, queues.0.remains());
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
    L::Composition: ContributionNeeds<
            DatagramQueueBinding,
            Needs: QueueBindings<Bound: BoundDatagramQueues<T, P>>,
        >,
{
    type Needs = HList![
        Bindings<L::Composition>,
        Ref<PeerParameters<P>>,
        Under<
            ConfiguredQueues<T>,
            At<DriverDatagramQueues<Queues<T, P>>, Mut<DriverDatagramQueues<Queues<T, P>>>>,
        >,
    ];

    fn run<I: Pos>(hlist_pat![_, parameters, mut queues]: View<'_, Self::Needs, I>, _: ()) {
        type Q<L> = <L as DriverComposition>::Composition;
        if let Some(slots) = parameters.known() {
            let peer = Bound::<Q<L>>::peer(slots);
            for (_, queues) in queues.iter_mut() {
                queues.0.peer_transport_parameters_known(peer);
            }
        }
    }
}
