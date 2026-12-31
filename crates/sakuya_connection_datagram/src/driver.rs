//! The datagram queues of an established layer in the connection driver.

mod feedback;
mod payload_wait;
mod receiving;
mod retained_feedback;
mod sending;
#[nitori_driver::reexport_declarations(Contribute)]
pub use feedback::DatagramFrameFeedback;
#[doc(hidden)]
#[nitori_driver::reexport_declarations(Contribute)]
pub use feedback::ReturnDatagramEndedIntent;
#[nitori_driver::reexport_declarations(Contribute)]
pub use receiving::ReceiveDatagram;
pub use receiving::infer_datagram_receiver;
#[doc(hidden)]
#[nitori_driver::reexport_declarations(Capability)]
pub use retained_feedback::DatagramRetainedFeedback;
#[nitori_driver::reexport_declarations(Contribute)]
pub use sending::WriteDatagram;
pub use sending::{DatagramWriter, infer_datagram_writer};

use crate::control::{Control, InTree, PlacementOf};
use core::marker::PhantomData;
use payload_wait::PayloadWaiters;

use super::application::DatagramFrameLimits;
use nitori_driver::nitori_hetero::{
    List, list,
    list::{FullList, List0, NonEmpty, for_list_shapes},
    list_pat,
};
use nitori_driver::{
    capability::{CompositionContributions, Contribute, ContributionsOf},
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{At, Fire, Members, Mut, Pos, Ref, SequentialNeeds, Under, View},
    react::Reaction,
};
use sakuya_connection::{
    connection_driver::Retained,
    error::ConnectionErrorsOf,
    kind,
    layer::EstablishedEnd,
    part::DriverComposition,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf, SharedEventsOf,
        application_handles::connection::{
            ConnectionHandleStateOf, LayerId, RetainedHandleStateOf,
        },
        close::CloseReasonRecord,
        close_request::DatagramAcceptance,
        component_events::{PeerTransportParametersKnown, SendIntentsChanged},
        events::{ConnectionEventSink, ConnectionEvents, PartEventSum, SharedEvents},
        parameters::PeerTransportParameters,
        send::SendTypes,
        send_planning::{
            ComponentIntake, ComponentPublishing, HostSendStrategyTypes, PublisherOf,
            SendDestinationOf, SendStrategyCore, SendStrategyOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
    },
};
use sakuya_stream_v1::connection::{LayerEnd, LayerEndedError};
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use super::{
    DatagramChoices, DatagramConnectionArgs, DatagramEvent, DatagramEventSink, DatagramIntent,
    DatagramLayerRemainsOf, DatagramQueues, DatagramQueuesConfig, DatagramQueuesConfigOf,
    DatagramQueuesFacts, DatagramQueuesFamilyOf, DatagramQueuesOf, DatagramQueuesRemains,
    DatagramResumedParametersPolicyOf, DatagramSide, Lookup, MaxDatagramFrameSize,
    RetainedDatagramQueuesOf, Urgency,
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

/// The inputs kept until the first received frame or application operation
/// needs queues. The peer's current limit is kept separately, so a layer
/// using remembered parameters can replace it before that first use.
#[doc(hidden)]
pub struct QueueInputs<X, Lc, I, Placement = InTree>
where
    I: HostSendStrategyTypes,
    X: Control<Lc, I, Placement>,
{
    /// The configuration for this layer.
    pub config: X::Config,
    /// The event sink with this part's position already bound.
    pub events: DatagramEventSink<X::Events>,
    /// The send strategy's intake for this part.
    pub intake: X::Intake,
}

enum QueueState<X, D> {
    Waiting {
        peer: MaxDatagramFrameSize,
        // Taken only while constructing X. On panic the tree is discarded.
        inputs: Option<D>,
    },
    Ready(X),
}

impl<X, D> QueueState<X, D> {
    /// From now on there are `queues`: what they leave is read outside the
    /// tree once their layer ended.
    fn make_ready<R, Y>(&mut self, queues: X, outside: Option<&OutsideTree<X, R, Y>>) {
        if let Some(outside) = outside {
            (outside.share_remains)(&queues, outside);
        }
        *self = Self::Ready(queues);
    }
}

#[cfg(feature = "test-util")]
std::thread_local! {
    static CONSTRUCTIONS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Count actual driver queue constructions on this test thread.
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub fn test_queue_constructions() -> usize {
    CONSTRUCTIONS.get()
}

/// The DATAGRAM queues `X` of an established layer, or their inputs `D`
/// until the first use. What they leave is in the part's cell outside the tree
/// from then on. If the tree is dropped after a panic, only queues
/// already built are told how their layer ended. `R` is the connection
/// handle's records outside the tree, and `Y` what one layer's queues leave.
#[must_use = "keep the datagram queues with the driver for the lifetime of the layer"]
pub struct DriverDatagramQueues<X, R, Y, D = ()>(
    QueueState<X, D>,
    Option<OutsideTree<X, R, Y>>,
    pub(crate) PayloadWaiters,
);

impl<X, R, Y, D> nitori_driver::driver::ExternalAuthority for DriverDatagramQueues<X, R, Y, D> {
    type Authority = crate::DatagramAuth;
}

impl<X, R, Y, Lc, I> DriverDatagramQueues<X, R, Y, QueueInputs<X, Lc, I>>
where
    I: HostSendStrategyTypes,
    X: DatagramQueues<Lc, I>,
{
    /// The layer is lent exclusively. Only application operations and
    /// validated incoming frames can create its queues.
    pub(crate) fn queues_mut(&mut self) -> &mut X {
        if let QueueState::Waiting { peer, inputs } = &mut self.0 {
            let inputs = inputs.take().expect("the layer owns its queue inputs");
            #[cfg(feature = "test-util")]
            CONSTRUCTIONS.set(CONSTRUCTIONS.get() + 1);
            let mut queues = X::new(
                DatagramQueuesFacts { peer: *peer },
                inputs.config,
                inputs.events,
                inputs.intake,
            );
            if let Some(outside) = &self.1 {
                queues.defer_end_wakes(outside.wakes.clone());
            }
            self.0.make_ready(queues, self.1.as_ref());
        }
        let QueueState::Ready(queues) = &mut self.0 else {
            unreachable!("constructed above")
        };
        queues
    }

    /// Mutable access to the queues for integration tests with `test-util`.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn test_queues_mut(&mut self) -> &mut X {
        self.queues_mut()
    }
}

impl<X, R, Y, D> DriverDatagramQueues<X, R, Y, D> {
    /// Claim this layer once. The real queues stay with the owner while
    /// the tree keeps only the destination for control notifications.
    pub(crate) fn attach_owner<Q>(
        &mut self,
        control: X,
        build: impl FnOnce(
            DatagramQueuesFacts,
            D,
            &R,
            LayerId,
            sakuya_connection::shared::DeferredWakes,
        ) -> Q,
    ) -> Option<Q> {
        let QueueState::Waiting { peer, inputs } = &mut self.0 else {
            return None;
        };
        let outside = self.1.as_ref()?;
        let facts = DatagramQueuesFacts { peer: *peer };
        let inputs = inputs.take()?;
        self.0.make_ready(control, Some(outside));
        #[cfg(feature = "test-util")]
        CONSTRUCTIONS.set(CONSTRUCTIONS.get() + 1);
        Some(build(
            facts,
            inputs,
            &outside.handle,
            outside.layer,
            outside.wakes.clone(),
        ))
    }

    /// Feedback, sending and teardown may only refer to existing queues.
    pub(crate) fn initialized_mut(&mut self) -> Option<&mut X> {
        match &mut self.0 {
            QueueState::Ready(queues) => Some(queues),
            QueueState::Waiting { .. } => None,
        }
    }

    /// The guaranteed and peer payload limits from one observation of the layer.
    /// `None` means the peer advertised no nonzero frame size. A nonzero
    /// frame size can still give `Some` with both payload limits zero.
    ///
    /// # Errors
    ///
    /// Returns [`LayerEndedError`] once the layer ends, regardless of support.
    pub fn limits<Lc, I: HostSendStrategyTypes>(
        &self,
    ) -> Result<Option<DatagramFrameLimits>, LayerEndedError<Lc>>
    where
        X: DatagramQueues<Lc, I>,
    {
        match &self.0 {
            QueueState::Ready(queues) => queues.limits(),
            QueueState::Waiting { peer, .. } => Ok(super::peer_limits(*peer)
                .0
                .map(DatagramFrameLimits::from_peer)),
        }
    }

    /// How many datagrams received were dropped because the receive queue
    /// was full.
    pub fn dropped_datagrams<Lc, I: HostSendStrategyTypes>(&self) -> u64
    where
        X: DatagramQueues<Lc, I>,
    {
        match &self.0 {
            QueueState::Ready(queues) => queues.dropped_datagrams(),
            QueueState::Waiting { .. } => 0,
        }
    }
}

/// The queues of the established layer of the choices `T` and the
/// protocol parts `P` in the driver.
#[doc(hidden)]
pub type DriverDatagramQueuesOf<T, P> = DriverDatagramQueues<
    DatagramQueuesOf<T, P>,
    RetainedHandleStateOf<T, P>,
    DatagramLayerRemainsOf<T>,
    QueueInputsOf<T, P>,
>;

/// What the queues `X` reach outside the tree (`OutsideTree`), until their end
/// hook ran.
struct OutsideTree<X, R, Y> {
    wakes: sakuya_connection::shared::DeferredWakes,
    /// The connection handle's records outside the tree.
    handle: R,
    /// The part's cell outside the tree.
    remains: Retained<DatagramQueuesRemains<Y>>,
    /// The layer the queues are of.
    layer: LayerId,
    /// Adds what the queues leave to the cell; this and the next are written
    /// where the queues' operations are known.
    share_remains: fn(&X, &Self),
    /// Tells the queues their end after a panic.
    notify: fn(&mut X, &Self),
}

/// Dropped without the end hook having run, which happens only after a
/// panic through an entry of the driver: the queues are told the layer
/// ended.
impl<X, R, Y, D> Drop for DriverDatagramQueues<X, R, Y, D> {
    fn drop(&mut self) {
        if let (Some(outside), QueueState::Ready(queues)) = (self.1.take(), &mut self.0) {
            (outside.notify)(queues, &outside);
        }
    }
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct DriverDatagramQueues;
}

impl<X, R, Y, D> Numbered for DriverDatagramQueues<X, R, Y, D> {
    type Number = <number::DriverDatagramQueues as Numbered>::Number;
}

type StrategyCore<T, P> = SendStrategyCore<SendStrategyOf<T, P>>;
type ConfiguredQueues<T> = DatagramQueuesConfig<DatagramQueuesConfigOf<T>>;
type Queues<T, P> = DatagramQueuesOf<T, P>;
type QueueInputsOf<T, P> =
    QueueInputs<Queues<T, P>, CloseCauseOf<T, P>, SendTypes<T, P>, PlacementOf<T>>;

/// The queues are dropped with the tree after a panic: they are told the
/// layer's end.
///
/// It does not panic, as it runs while the panic unwinds: the queues'
/// `driver_panicked` only marks, and the records take their lock whatever a
/// holder that panicked left of them.
fn queues_panicked<T, P>(
    queues: &mut Queues<T, P>,
    outside: &OutsideTree<Queues<T, P>, RetainedHandleStateOf<T, P>, DatagramLayerRemainsOf<T>>,
) where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + ParametersOf<TransportParameterSpace>,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: Control<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            PlacementOf<T>,
            Remains = DatagramLayerRemainsOf<T>,
        >,
{
    // Both the layer end and the first close reason are retained as they
    // are recorded, before the tree is dropped.
    queues.driver_panicked(outside.handle.layer_end_after_panic(Some(outside.layer)));
}

/// The queues share what they leave with the part's cell, as their layer's.
fn share_datagram_remains<T, P>(
    queues: &Queues<T, P>,
    outside: &OutsideTree<Queues<T, P>, RetainedHandleStateOf<T, P>, DatagramLayerRemainsOf<T>>,
) where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + ParametersOf<TransportParameterSpace>,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: Control<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            PlacementOf<T>,
            Remains = DatagramLayerRemainsOf<T>,
        >,
{
    let remains = queues.remains();
    outside
        .remains
        .keep_with(|kept| kept.keep(outside.layer, remains));
}

/// Slot-dependent operations on DATAGRAM queues. Their positions are
/// inferred by [`infer_queue_binding`].
pub trait BoundDatagramQueues<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + ParametersOf<TransportParameterSpace>,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: Control<CloseCauseOf<T, P>, SendTypes<T, P>, PlacementOf<T>>,
{
    /// Read the peer's limit from the parameters the layer currently uses.
    fn peer(slots: &TransportParameterSlots<P>) -> MaxDatagramFrameSize;

    /// Take the inputs available while building the layer.
    fn prepare(
        config: &ConfiguredQueues<T>,
        events: &mut ConnectionEventSink<EventsOf<T, P>>,
        core: &mut StrategyCore<T, P>,
    ) -> QueueInputsOf<T, P>;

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
    Queues<T, P>: Control<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            PlacementOf<T>,
            Config = DatagramQueuesConfigOf<T>,
            Events = SharedEventsOf<T, P>,
            Intake = <DatagramQueuesFamilyOf<T> as ComponentPublishing<
                SendTypes<T, P>,
                DatagramIntent<Urgency>,
            >>::Intake,
        >,
    TransportParameterSlots<P>: Lookup<Option<MaxDatagramFrameSize>, Ip>,
    PublisherOf<T, P>: StrategyPublisherFor<DatagramIntent<Urgency>, Ii, SendDestinationOf<T, P>>,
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
    Queues<T, P>: Control<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            PlacementOf<T>,
            Config = DatagramQueuesConfigOf<T>,
            Events = SharedEventsOf<T, P>,
            Intake = <DatagramQueuesFamilyOf<T> as ComponentPublishing<
                SendTypes<T, P>,
                DatagramIntent<Urgency>,
            >>::Intake,
        >,
    TransportParameterSlots<P>: Lookup<Option<MaxDatagramFrameSize>, Ip>,
    PublisherOf<T, P>: StrategyPublisherFor<DatagramIntent<Urgency>, Ii, SendDestinationOf<T, P>>,
    <SharedEventsOf<T, P> as SharedEvents>::PartEvents: PartEventSum<DatagramEvent, Ie>,
{
    fn peer(slots: &TransportParameterSlots<P>) -> MaxDatagramFrameSize {
        Lookup::<Option<MaxDatagramFrameSize>, Ip>::get(slots).unwrap_or_default()
    }

    fn prepare(
        config: &ConfiguredQueues<T>,
        events: &mut ConnectionEventSink<EventsOf<T, P>>,
        core: &mut StrategyCore<T, P>,
    ) -> QueueInputsOf<T, P> {
        let events = DatagramEventSink::new::<Ie>(events.events_mut().shared());
        let strategy = core.strategy_mut();
        let intake = <DatagramQueuesFamilyOf<T> as ComponentIntake<
            SendTypes<T, P>,
            DatagramIntent<Urgency>,
            Ii,
        >>::intake(strategy);
        QueueInputs {
            config: config.0.clone(),
            events,
            intake,
        }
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

/// Prepare the inputs for the queues of an established layer.
#[doc(hidden)]
pub struct BuildDatagramQueues<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P, L, Owner> Build<Owner, L, kind::Established<T, P>> for BuildDatagramQueues<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: Control<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            PlacementOf<T>,
            Remains = DatagramLayerRemainsOf<T>,
        > + 'static,
    EventsOf<T, P>: 'static,
    SendStrategyOf<T, P>: 'static,
    Owner: nitori_driver::component::Part<
            L,
            Args = DatagramConnectionArgs<
                DatagramQueuesConfigOf<T>,
                DatagramResumedParametersPolicyOf<T>,
            >,
        >,
    L: PartList<L> + DriverComposition,
    L::Composition: CompositionContributions<
            DatagramQueueBinding,
            Contributions: QueueBindings<Bound: BoundDatagramQueues<T, P>>,
        >,
{
    type BuildNeeds = List![
        Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
        Ref<DatagramQueuesConfig<DatagramQueuesConfigOf<T>>>,
        Mut<ConnectionEventSink<EventsOf<T, P>>>,
        Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
        Mut<ConnectionHandleStateOf<T, P>>,
        Ref<RetainedDatagramQueuesOf<T>>,
    ];
    type Output = List![DriverDatagramQueuesOf<T, P>];

    /// Keep what the queues reach outside the tree: the part's cell, which
    /// they share what they leave with, the connection handle's records, which
    /// tell their end if they are dropped after a panic, and the layer's
    /// identity.
    fn build<I: Pos>(
        _: &mut (),
        _: &DatagramConnectionArgs<DatagramQueuesConfigOf<T>, DatagramResumedParametersPolicyOf<T>>,
        _: &ArgsOf<L>,
        list_pat![parameters, config, events, core, handle, retained]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self::Output {
        type Q<L> = <L as DriverComposition>::Composition;
        let peer = parameters
            .slots()
            .map(Bound::<Q<L>>::peer)
            .unwrap_or_default();
        let outside = OutsideTree {
            wakes: handle.deferred_wakes(),
            handle: handle.retain_after_end(),
            remains: retained.cell(),
            layer: handle.building_layer(),
            share_remains: share_datagram_remains::<T, P>,
            notify: queues_panicked::<T, P>,
        };
        list![DriverDatagramQueues(
            QueueState::Waiting {
                peer,
                inputs: Some(Bound::<Q<L>>::prepare(config, events, core)),
            },
            Some(outside),
            PayloadWaiters::new(handle.deferred_wakes()),
        )]
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Owner> Component<Owner, L, kind::Established<T, P>> for DriverDatagramQueuesOf<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: Control<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            PlacementOf<T>,
            Remains = DatagramLayerRemainsOf<T>,
        > + 'static,
    PublisherOf<T, P>: 'static,
    Owner: nitori_driver::component::Part<
            L,
            Args = DatagramConnectionArgs<
                DatagramQueuesConfigOf<T>,
                DatagramResumedParametersPolicyOf<T>,
            >,
        >,
    L: PartList<L> + DriverComposition,
    L::Composition: CompositionContributions<
            DatagramQueueBinding,
            Contributions: QueueBindings<Bound: BoundDatagramQueues<T, P>>,
        >,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<DriverDatagramQueuesOf<T, P>>,
                Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
                Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
            ],
            At<DatagramAcceptance, Fire<SendIntentsChanged>>,
            Mut<DriverDatagramQueuesOf<T, P>>,
        ],
    >;

    /// The queues are told the layer ended, and the reactions to the changed
    /// send intents run if the publisher changed; from then on, dropping the
    /// queues tells them nothing.
    fn end<I: Pos>(needs: View<'_, Self::Needs, I>, cause: EndCause<'_, EstablishedEnd>) {
        type Q<L> = <L as DriverComposition>::Composition;
        let (changed, next) = needs.next(|list_pat![queues, record, publish]| {
            let Some(queues) = queues.initialized_mut() else {
                return false;
            };
            Bound::<Q<L>>::end(
                queues,
                publish.publisher_mut(),
                record.established_end(cause),
            );
            publish.take_changed().is_some()
        });
        let next = if changed {
            next.next(|mut firing| firing.fire(())).1
        } else {
            next.skip()
        };
        next.next(|queues| queues.1 = None);
    }
}

/// Update the current layer when the peer's parameters become known.
#[allow(clippy::type_complexity)]
pub struct UpdateDatagramPeer<T, P, L>(PhantomData<fn() -> (T, P, L)>);

#[nitori_driver::export_needs(export)]
impl<T, P, L> Reaction<PeerTransportParametersKnown> for UpdateDatagramPeer<T, P, L>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys + ConnectionErrorsOf + ParametersOf<TransportParameterSpace> + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: Control<CloseCauseOf<T, P>, SendTypes<T, P>, PlacementOf<T>> + 'static,
    L: DriverComposition + 'static,
    L::Composition: CompositionContributions<
            DatagramQueueBinding,
            Contributions: QueueBindings<Bound: BoundDatagramQueues<T, P>>,
        >,
{
    type Needs = List![
        Under<DatagramAcceptance, Ref<PeerTransportParameters<TransportParameterSlots<P>>>>,
        Under<DatagramAcceptance, Mut<DriverDatagramQueuesOf<T, P>>>,
    ];

    fn run<I: Pos>(list_pat![parameters, mut queues]: View<'_, Self::Needs, I>, _: ()) {
        type Q<L> = <L as DriverComposition>::Composition;
        if let Some(slots) = parameters
            .iter()
            .next()
            .and_then(|(_, parameters)| parameters.known())
        {
            let peer = Bound::<Q<L>>::peer(slots);
            if let Some((_, queues)) = queues.iter_mut().next() {
                match &mut queues.0 {
                    QueueState::Waiting { peer: current, .. } => *current = peer,
                    QueueState::Ready(queues) => queues.peer_transport_parameters_known(peer),
                }
                queues.2.peer_updated();
            }
        }
    }
}

#[test]
fn attaching_without_layer_records_leaves_the_inputs_unclaimed() {
    let mut driver = DriverDatagramQueues::<(), (), (), _>(
        QueueState::Waiting {
            peer: MaxDatagramFrameSize::default(),
            inputs: Some("original"),
        },
        None,
        PayloadWaiters::default(),
    );
    let attached = driver.attach_owner((), |_, _, _, _, _| panic!("unexpected construction"));
    assert_eq!(attached, None::<()>);
    assert!(matches!(
        driver.0,
        QueueState::Waiting {
            inputs: Some("original"),
            ..
        }
    ));
}
