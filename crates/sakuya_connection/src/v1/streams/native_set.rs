//! The established layer's stream set in the driver.

use crate::v1::close_request::DatagramAcceptance;
use core::marker::PhantomData;

use crate::protocol::{StreamResetsOf, StreamResetsOfParts};
use nitori_driver::{
    capability::{CompositionContributions, ContributionsOf, EachByPart},
    component::{ArgsOf, Build, Component, EndCause, Part as DriverPart, PartList},
    id::Numbered,
    need::{At, Fire, Mut, Pos, Ref, SequentialNeeds, View},
    nitori_hetero::{List, list_pat},
};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use crate::{
    error::ConnectionErrorsOf,
    kind,
    layer::EstablishedEnd,
    part::DriverComposition,
    share::LogicalPathKeys,
    v1::{
        Choices, CloseCauseOf, EventsOf, Part, SendParametersOf, SharedEventsOf, StreamSetConfigOf,
        StreamSetFamilyOf,
        application_handles::connection::{
            ConnectionHandleStateOf, LayerId, RetainedHandleStateOf,
        },
        close::CloseReasonRecord,
        common_choices::CommonSide,
        component_events::SendIntentsChanged,
        events::{ConnectionEventSink, ConnectionEvents},
        parameters::{LocalTransportParameters, PeerTransportParameters},
        send::SendTypes,
        send_planning::{
            ComponentIntake, ComponentPublishing, HostSendStrategyTypes, PublisherOf,
            SendStrategyCore, SendStrategyOf, SendStrategyPublisher, StrategyPublisherFor,
        },
    },
};

use super::{
    FlowControlParameterSlots, PlacementOf, StreamSet, StreamSetConfig, StreamSetFacts, StreamsOf,
    control::Control, send::StreamIntent,
};

mod owner;
pub mod peer_reset_support;
pub(in crate::v1) mod position;
mod receive;
mod refresh;
mod send;

use peer_reset_support::{PeerResetReaderLoan, ReadersOf, ReadingOf, read_peer_reset_support};
pub use position::StreamSetPositions;
pub use receive::{Receive, receive_stream_reset_fields};
#[nitori_driver::reexport_declarations(Reaction)]
pub use refresh::RefreshStreamSetFromPeer;
pub(in crate::v1) use send::supply_stream_frame;

/// An established layer keeps the inputs to its stream set until a stream
/// operation, a question to the set or an incoming stream or flow-control
/// frame needs the set.
/// Handshake and congestion updates alone only revise those inputs.
#[must_use = "keep the stream set with the driver for the lifetime of the layer"]
pub struct DriverStreamSet<T, P, Peer, Intent>
where
    T: Choices,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    streams: State<Inputs<T, P>, StreamsOf<T, P>>,
    after_panic: Option<SetAfterPanicOf<T, P>>,
    layer: Option<LayerId>,
    positions: PhantomData<fn() -> (Peer, Intent)>,
    #[cfg(feature = "test-util")]
    constructions: Option<alloc::sync::Arc<core::sync::atomic::AtomicUsize>>,
}

type SetAfterPanicOf<T, P> = SetAfterPanic<StreamsOf<T, P>, RetainedHandleStateOf<T, P>>;

type ConnectQueues<S, E> =
    fn(&mut S, crate::shared::writer_wakes::Queue, super::delivery::Queue<E>);

struct Inputs<T, P>
where
    T: Choices,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    facts: StreamSetFacts<<StreamResetsOfParts<P> as StreamResets>::PeerSupport>,
    config: StreamSetConfigOf<T>,
    events: SharedEventsOf<T, P>,
    intake: Intake<T, P>,
    congestion_window: Option<usize>,
    writers: crate::shared::writer_wakes::Queue,
    batches: super::delivery::Queue<SharedEventsOf<T, P>>,
    connect: ConnectQueues<StreamsOf<T, P>, SharedEventsOf<T, P>>,
}

enum State<A, S> {
    Waiting(A),
    // Only observable during unwinding if the constructor panics.
    Starting,
    Active(S),
}

impl<T, P, Peer, Intent> nitori_driver::driver::ExternalAuthority
    for DriverStreamSet<T, P, Peer, Intent>
where
    T: Choices,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    type Authority = crate::SakuyaAuth;
}

/// What the stream set `S` is told with when it is dropped with the tree
/// after a panic (`SetAfterPanic`).
struct SetAfterPanic<S, R> {
    /// The connection handle's records outside the tree.
    handle: R,
    /// Tells the set its end; written where the set's operations are
    /// known.
    notify: fn(&mut S, &R, Option<LayerId>),
}

/// Dropped without the end hook having run, which happens only after a
/// panic through an entry of the driver: the set is told the layer ended,
/// which wakes who waits to open, accept, write or read.
impl<T, P, Peer, Intent> Drop for DriverStreamSet<T, P, Peer, Intent>
where
    T: Choices,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    fn drop(&mut self) {
        if let State::Active(streams) = &mut self.streams
            && let Some(after) = self.after_panic.take()
        {
            (after.notify)(streams, &after.handle, self.layer);
        }
    }
}

/// The flow-control and intent positions of the established layer's stream set
/// follow from its protocol parts.
#[nitori_driver::reexport_declarations(Build, Component)]
pub type DriverStreamSetOf<T, P> =
    DriverStreamSet<T, P, <P as StreamSetPositions>::Peer, <P as StreamSetPositions>::Intent>;

/// Tell the stream set its end when it is dropped with the tree after a panic.
///
/// It does not panic, as it runs while the panic unwinds: the set's
/// `driver_panicked` only marks and wakes, and the records take their
/// lock whatever a holder that panicked left of it.
fn set_panicked<T, P>(
    streams: &mut StreamsOf<T, P>,
    handle: &RetainedHandleStateOf<T, P>,
    layer: Option<LayerId>,
) where
    T: Choices,
    P: ConnectionErrorsOf + StreamResetsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, P>: Control<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            PlacementOf<T>,
            SendParameters = SendParametersOf<T>,
        >,
{
    // Both the layer end and the first close reason are retained as they
    // are recorded, before the tree is dropped.
    streams.driver_panicked(handle.layer_end_after_panic(layer));
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L, Peer: 'static, Intent: 'static> Component<O, L, kind::Established<T, P>>
    for DriverStreamSet<T, P, Peer, Intent>
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf + StreamResetsOf + 'static,
    O: DriverPart<L>,
    L: PartList<L>,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, Intent> + 'static,
    StreamsOf<T, P>: 'static
        + Control<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            PlacementOf<T>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<Self>,
                Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
                Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
            ],
            At<DatagramAcceptance, Fire<SendIntentsChanged>>,
        ],
    >;

    /// The set is told the layer ended, and the reactions to the changed
    /// send intents run if the publisher changed; from then on, dropping
    /// the set tells it nothing.
    fn end<I: Pos>(needs: View<'_, Self::Needs, I>, cause: EndCause<'_, EstablishedEnd>) {
        let (changed, notify) = needs.next(|list_pat![state, record, publisher]| {
            let State::Active(streams) = &mut state.streams else {
                state.after_panic = None;
                return false;
            };
            streams
                .layer_ended::<Intent, _>(publisher.publisher_mut(), record.established_end(cause));
            state.after_panic = None;
            publisher.take_changed().is_some()
        });
        if changed {
            notify.next(|mut firing| firing.fire(()));
        }
    }
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct DriverStreamSet;
}

impl<T, P, Peer, Intent> Numbered for DriverStreamSet<T, P, Peer, Intent>
where
    T: Choices,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    type Number = <number::DriverStreamSet as Numbered>::Number;
}

impl<T, P, Peer, Intent> DriverStreamSet<T, P, Peer, Intent>
where
    T: Choices,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    /// Feedback and packet writers only visit streams that already exist.
    /// In particular, stale feedback from an early layer must not start
    /// the replacement set.
    pub(in crate::v1) fn active_mut(&mut self) -> Option<&mut StreamsOf<T, P>> {
        match &mut self.streams {
            State::Active(streams) => Some(streams),
            State::Waiting(_) | State::Starting => None,
        }
    }

    pub(in crate::v1) fn update_congestion_window(&mut self, window: usize)
    where
        StreamsOf<T, P>: Control<
                CloseCauseOf<T, P>,
                SendTypes<T, P>,
                StreamResetsOfParts<P>,
                PlacementOf<T>,
                SendParameters = SendParametersOf<T>,
            >,
    {
        match &mut self.streams {
            State::Waiting(inputs) => inputs.congestion_window = Some(window),
            State::Active(streams) => streams.update_congestion_window(window),
            State::Starting => unreachable!("construction has the exclusive borrow"),
        }
    }

    /// Observe constructions for this layer, including one that already
    /// happened before observation. The count survives layer teardown.
    #[cfg(feature = "test-util")]
    pub fn construction_count(&mut self) -> alloc::sync::Arc<core::sync::atomic::AtomicUsize> {
        let built = matches!(self.streams, State::Active(_));
        self.constructions
            .get_or_insert_with(|| {
                alloc::sync::Arc::new(core::sync::atomic::AtomicUsize::new(usize::from(built)))
            })
            .clone()
    }

    /// Borrow the stream set of this layer, constructing it on first use.
    pub fn streams_mut(&mut self) -> &mut StreamsOf<T, P>
    where
        StreamsOf<T, P>: StreamSet<
                CloseCauseOf<T, P>,
                SendTypes<T, P>,
                StreamResetsOfParts<P>,
                Config = StreamSetConfigOf<T>,
                Events = SharedEventsOf<T, P>,
                Intake = Intake<T, P>,
            >,
    {
        let window = if matches!(self.streams, State::Waiting(_)) {
            let State::Waiting(inputs) = core::mem::replace(&mut self.streams, State::Starting)
            else {
                unreachable!("this borrow just matched the pending inputs");
            };
            #[cfg(feature = "test-util")]
            if let Some(count) = &self.constructions {
                count.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            }
            let mut streams =
                StreamsOf::<T, P>::new(inputs.facts, inputs.config, inputs.events, inputs.intake);
            (inputs.connect)(&mut streams, inputs.writers, inputs.batches);
            self.streams = State::Active(streams);
            inputs.congestion_window
        } else {
            None
        };
        // Install the set before calling into it so the panic hook also
        // covers applying the latest window.
        let streams = self.active_mut().expect("the stream set was just started");
        if let Some(window) = window {
            <StreamsOf<T, P> as StreamSet<
                CloseCauseOf<T, P>,
                SendTypes<T, P>,
                StreamResetsOfParts<P>,
            >>::update_congestion_window(streams, window);
        }
        streams
    }
}

type Intake<T, P> = <StreamSetFamilyOf<T> as ComponentPublishing<
    SendTypes<T, P>,
    StreamIntent<SendParametersOf<T>>,
>>::Intake;

#[nitori_driver::export_needs(export)]
impl<T, P, O, L, Peer: 'static, Intent: 'static> Build<O, L, kind::Established<T, P>>
    for DriverStreamSet<T, P, Peer, Intent>
where
    T: Choices,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + StreamResetsOf
        + 'static,
    O: DriverPart<L>,
    L: PartList<L> + DriverComposition,
    L::Composition: CompositionContributions<ReadersOf<P>>,
    ContributionsOf<L::Composition, ReadersOf<P>>:
        for<'s> EachByPart<PeerResetReaderLoan, ReadingOf<'s, P>>,
    TransportParameterSlots<P>: FlowControlParameterSlots<Peer> + 'static,
    StreamSetFamilyOf<T>:
        ComponentIntake<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>, Intent>,
    SendTypes<T, P>: HostSendStrategyTypes,
    SendStrategyOf<T, P>: 'static,
    EventsOf<T, P>: 'static,
    StreamsOf<T, P>: 'static
        + Control<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            PlacementOf<T>,
            SendParameters = SendParametersOf<T>,
        >,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<LocalTransportParameters<Part>>,
        Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
        Ref<StreamSetConfig<StreamSetConfigOf<T>>>,
        Ref<ConnectionEventSink<EventsOf<T, P>>>,
        Mut<SendStrategyCore<SendStrategyOf<T, P>>>,
        Mut<ConnectionHandleStateOf<T, P>>,
        Ref<crate::shared::loans::LoanQueues<T, P>>,
    ];

    fn build<I: Pos>(
        _: &mut (),
        _: &O::Args,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![local, peer, config, events, core, handle, loans]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self {
        let layer = handle.building_layer();
        let mut set = build_stream_set::<T, P, Peer, Intent>(
            local,
            peer,
            config,
            events,
            core,
            handle.retain_after_end(),
            read_peer_reset_support::<L::Composition, _, _>,
        );
        if let State::Waiting(inputs) = &mut set.streams {
            inputs.batches = loans.events.clone();
        }
        set.layer = Some(layer);
        set
    }
}

/// Keeps the parent's declared inputs for the first use of the stream set,
/// with the connection handle's records outside the tree `handle`, which
/// tell it its end if it is dropped with the tree after a panic.
#[doc(hidden)]
#[allow(
    clippy::too_many_arguments,
    reason = "the parent's inputs, each lent apart"
)]
pub fn build_stream_set<T, P, Peer, Intent>(
    local: &LocalTransportParameters<Part>,
    peer: &PeerTransportParameters<TransportParameterSlots<P>>,
    config: &StreamSetConfig<StreamSetConfigOf<T>>,
    events: &ConnectionEventSink<EventsOf<T, P>>,
    core: &mut SendStrategyCore<SendStrategyOf<T, P>>,
    handle: RetainedHandleStateOf<T, P>,
    read_peer: impl FnOnce(
        &TransportParameterSlots<P>,
    ) -> <StreamResetsOfParts<P> as StreamResets>::PeerSupport,
) -> DriverStreamSet<T, P, Peer, Intent>
where
    T: Choices,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + StreamResetsOf
        + 'static,
    TransportParameterSlots<P>: FlowControlParameterSlots<Peer> + 'static,
    StreamSetFamilyOf<T>:
        ComponentIntake<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>, Intent>,
    SendTypes<T, P>: HostSendStrategyTypes,
    SendStrategyOf<T, P>: 'static,
    EventsOf<T, P>: 'static,
    StreamsOf<T, P>: 'static
        + Control<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            PlacementOf<T>,
            SendParameters = SendParametersOf<T>,
        >,
{
    let granted_to_peer = match local {
        LocalTransportParameters::Sent(sent) => sent,
        LocalTransportParameters::Configured(configured) => configured,
    }
    .flow_control_parameters();
    // A client's early layer uses the remembered parameters.
    let peer = peer.slots();
    let granted_by_peer = peer
        .map(FlowControlParameterSlots::flow_control_parameters)
        .unwrap_or_default();
    let peer_reset_support = peer.map(read_peer).unwrap_or_default();
    let intake = StreamSetFamilyOf::<T>::intake(core.strategy_mut());
    let facts = StreamSetFacts {
        role: <T::Side as CommonSide>::ROLE,
        granted_to_peer,
        granted_by_peer,
        peer_reset_support,
    };
    DriverStreamSet {
        streams: State::Waiting(Inputs {
            facts,
            config: config.0.clone(),
            events: events.events().shared(),
            intake,
            congestion_window: None,
            writers: handle.writers(),
            batches: super::delivery::Queue::new(),
            connect: |streams, queue, batches| {
                // StreamSet is open to third parties. Only the two built-in
                // sets use this connection's private writer notifications.
                type Ticket<T, P> = <StreamSetFamilyOf<T> as ComponentPublishing<
                    SendTypes<T, P>,
                    StreamIntent<SendParametersOf<T>>,
                >>::Ticket;
                type Owned<T, P> = super::owned::OwnedStreamSet<
                    CloseCauseOf<T, P>,
                    Ticket<T, P>,
                    StreamResetsOfParts<P>,
                    SendParametersOf<T>,
                    SharedEventsOf<T, P>,
                >;
                type Locked<T, P> = super::locked::LockedStreamSet<
                    CloseCauseOf<T, P>,
                    Ticket<T, P>,
                    Intake<T, P>,
                    StreamResetsOfParts<P>,
                    SendParametersOf<T>,
                    SharedEventsOf<T, P>,
                >;
                let set = streams as &mut dyn core::any::Any;
                if let Some(owned) = set.downcast_mut::<Owned<T, P>>() {
                    owned.writers = queue;
                    owned.events.batches = batches;
                } else if let Some(locked) = set.downcast_mut::<Locked<T, P>>() {
                    locked.use_writer_queue(queue, batches);
                }
            },
        }),
        #[cfg(feature = "test-util")]
        constructions: None,
        after_panic: Some(SetAfterPanic {
            handle,
            notify: set_panicked::<T, P>,
        }),
        layer: None,
        positions: PhantomData,
    }
}
