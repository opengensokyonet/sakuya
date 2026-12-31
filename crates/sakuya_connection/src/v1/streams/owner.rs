//! The host chooses a stream implementation for an established layer.
//! The driver keeps the initial facts until the first operation needs a
//! set. Afterwards it owns only a record of control notifications.

mod borrowed;
mod held;
mod notices;
mod tasks;
pub use borrowed::{SelectedReader, SelectedWriter};
pub use held::{HeldReader, HeldStream, HeldWriter, SelectedStreamAccess};
pub use notices::StreamNotices;
use notices::{Delivery, Notice};

use core::{marker::PhantomData, task::Waker};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::send_options::urgency::Urgency;

use super::{
    StreamSet, StreamSetFamily, StreamSetFrameErrorOf,
    access::{Access, Receive},
    control::ByOwner,
    held_ends::HeldEnds,
    native_set::{DriverStreamSetOf, StreamSetPositions, supply_stream_frame},
    send::{StreamFrameKind, StreamIntent},
};
use crate::{
    error::ConnectionErrorsOf,
    feedback::InjectSummary,
    frame_source::driver::PacketForFrameSource,
    protocol::StreamResetsOfParts,
    v1::{
        Choices, CloseCauseOf, SendParametersOf, SharedEventsOf,
        common_choices::CommonHostChoices,
        events::SharedEvents,
        send::SendTypes,
        send_planning::{
            ComponentIntake, ComponentPublishing, HostSendStrategyTypes, PublisherOf,
            StrategyPublisherFor,
        },
    },
    write::{ClassOfSource, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

/// Reserve stream intent parameters while leaving the set to its owner.
pub struct DeferredStreams<Params = Urgency>(PhantomData<fn() -> Params>);

impl<Params: Clone + PartialEq + Default + 'static> StreamSetFamily for DeferredStreams<Params> {
    type Placement = ByOwner;
    type Config = ();
    type SendParameters = Params;
    type Set<Lc, I: HostSendStrategyTypes, X: StreamResets, E: SharedEvents + Clone + 'static>
        = StreamNotices<Lc, X::PeerSupport, Params>
    where
        Self: ComponentPublishing<I, StreamIntent<Params>>;
}

impl<I: HostSendStrategyTypes, Params> ComponentPublishing<I, StreamIntent<Params>>
    for DeferredStreams<Params>
{
    type Ticket = ();
    type Intake = ();
}

impl<I: HostSendStrategyTypes, Params, Idx> ComponentIntake<I, StreamIntent<Params>, Idx>
    for DeferredStreams<Params>
{
    fn intake(_: &mut I::Strategy) {}
}

/// The selected implementation's publishing intake, obtained from this
/// connection's send strategy when the host chooses the implementation.
pub type SelectedIntakeOf<T, P, F> =
    <F as ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>>::Intake;

/// The concrete stream set held outside the connection tree.
pub type SelectedSetOf<T, P, F> = <F as StreamSetFamily>::Set<
    CloseCauseOf<T, P>,
    SendTypes<T, P>,
    StreamResetsOfParts<P>,
    SharedEventsOf<T, P>,
>;

type NoticesOf<T, P> = StreamNotices<
    CloseCauseOf<T, P>,
    <StreamResetsOfParts<P> as StreamResets>::PeerSupport,
    SendParametersOf<T>,
>;

/// The parts an owner transfers before a set has been constructed.
pub struct StreamStart<Config, Intake> {
    /// Configuration for the first use.
    pub config: Config,
    /// The publishing intake of the selected implementation.
    pub intake: Intake,
}

enum Selection<Start, Set, Notices, Layer> {
    Dormant {
        start: Start,
        driver: Option<Waker>,
    },
    Active {
        streams: Set,
        notices: Notices,
        layer: Layer,
    },
}

type SelectionOf<T, P, F> = Selection<
    StreamStart<<F as StreamSetFamily>::Config, SelectedIntakeOf<T, P, F>>,
    SelectedSetOf<T, P, F>,
    NoticesOf<T, P>,
    crate::v1::application_handles::connection::RetainedLayerOf<T, P>,
>;

/// One owner's implementation for one layer. Moving this value transfers
/// the set and the outstanding notifications together. Synchronize before
/// releasing it at the end of its layer.
///
/// The set is one of this crate's, as
/// [`UseStreams`](crate::v1::continuation::UseStreams) says.
pub struct SelectedStreams<T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    // Absent only while the constructor owns the inputs, or if it unwound.
    state: Option<SelectionOf<T, P, F>>,
}

impl<T, P, F> SelectedStreams<T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    /// Select a family without building a stream set.
    pub fn new(config: F::Config, intake: SelectedIntakeOf<T, P, F>) -> Self {
        Self {
            state: Some(Selection::Dormant {
                start: StreamStart { config, intake },
                driver: None,
            }),
        }
    }

    /// Route the return of held halves to the latest driving task.
    pub(in crate::v1) fn register(&mut self, waker: &Waker) {
        match &mut self.state {
            Some(Selection::Dormant { driver, .. }) => match driver {
                Some(previous) => previous.clone_from(waker),
                None => *driver = Some(waker.clone()),
            },
            Some(Selection::Active { notices, .. }) => notices.register(waker),
            None => {}
        }
    }

    /// Change representation by moving either the unconsumed start or the
    /// live set. An active conversion must preserve all stream state and
    /// tickets. The notification record stays with its original layer.
    pub fn map<G>(
        self,
        dormant: impl FnOnce(
            F::Config,
            SelectedIntakeOf<T, P, F>,
        ) -> StreamStart<G::Config, SelectedIntakeOf<T, P, G>>,
        active: impl FnOnce(SelectedSetOf<T, P, F>) -> SelectedSetOf<T, P, G>,
    ) -> SelectedStreams<T, P, G>
    where
        G: StreamSetFamily<SendParameters = SendParametersOf<T>>
            + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    {
        SelectedStreams {
            state: self.state.map(|state| match state {
                Selection::Dormant { start, driver } => Selection::Dormant {
                    start: dormant(start.config, start.intake),
                    driver,
                },
                Selection::Active {
                    streams,
                    notices,
                    layer,
                } => Selection::Active {
                    streams: active(streams),
                    notices,
                    layer,
                },
            }),
        }
    }
}

impl<T, P, F> SelectedStreams<T, P, F>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = SendParametersOf<T>>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        >,
{
    /// Deliver outstanding notifications in order. Use the original
    /// publisher while available. After its loss or a panic, pass `None`
    /// to wake waiters with the layer's recorded end without publishing.
    pub fn synchronize(&mut self, publisher: Option<&mut PublisherOf<T, P>>) {
        self.synchronize_active(publisher);
    }

    // Return true only when this activation is still available for work.
    fn synchronize_active(&mut self, mut publisher: Option<&mut PublisherOf<T, P>>) -> bool {
        let Some(Selection::Active {
            streams,
            notices,
            layer,
        }) = &mut self.state
        else {
            return false;
        };
        loop {
            let delivery = if publisher.is_some() {
                notices.take(true)
            } else {
                notices.take_after_loss(layer)
            };
            match delivery {
                Delivery::Idle => return true,
                Delivery::Finished => return false,
                Delivery::Wake(end) => {
                    streams.driver_panicked(end);
                    return false;
                }
                Delivery::End(end) => {
                    let publish = publisher.expect("normal end requires the layer publisher");
                    notices
                        .deliver_end(end, |end| streams.layer_ended::<P::Intent, _>(publish, end));
                    return false;
                }
                Delivery::Next(notice) => {
                    let publish = publisher
                        .as_deref_mut()
                        .expect("feedback requires a publisher");
                    match notice {
                        Notice::Parameters(granted, support) => streams
                            .peer_transport_parameters_known::<P::Intent, _>(
                                publish, granted, support,
                            ),
                        Notice::Window(window) => streams.update_congestion_window(window),
                        Notice::ReclaimWriter(id) => {
                            streams.reclaim_writer::<P::Intent, _>(publish, id);
                        }
                        Notice::ReclaimReader(id) => {
                            streams.reclaim_reader::<P::Intent, _>(publish, id);
                        }
                        Notice::Delivered(summary) => {
                            streams.on_frame_delivered::<P::Intent, _>(publish, summary);
                        }
                        Notice::Lost(summary) => {
                            streams.on_frame_lost::<P::Intent, _>(publish, summary);
                        }
                        Notice::Unfulfilled(key, cause) => {
                            streams.on_intent_unfulfilled::<P::Intent, _>(publish, key, cause);
                        }
                    }
                }
            }
        }
    }
}

impl<T, P, F, Params> SelectedStreams<T, P, F>
where
    T: Choices,
    T::Host: CommonHostChoices<T, Streams = DeferredStreams<Params>>,
    Params: Clone + PartialEq + Default + 'static,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = Params>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<Params>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<Params>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = Params,
            Config = F::Config,
            Events = SharedEventsOf<T, P>,
            Intake = SelectedIntakeOf<T, P, F>,
        >,
{
    /// Start the set on first use and apply outstanding notifications before
    /// lending it. Return `None` for a different activation or a layer that
    /// ended. The caller remains responsible for reporting publisher changes.
    pub fn with_set<R>(
        &mut self,
        driver: &mut DriverStreamSetOf<T, P>,
        publisher: &mut PublisherOf<T, P>,
        op: impl FnOnce(&mut SelectedSetOf<T, P, F>, &mut PublisherOf<T, P>) -> R,
    ) -> Option<R> {
        self.with_access(driver, publisher, |access| access.with_set(op))
    }

    pub(in crate::v1) fn with_access<R>(
        &mut self,
        driver: &mut DriverStreamSetOf<T, P>,
        publisher: &mut PublisherOf<T, P>,
        op: impl FnOnce(&mut SelectedStreamAccess<'_, T, P, F>) -> R,
    ) -> Option<R> {
        if matches!(self.state, Some(Selection::Dormant { .. })) {
            driver.start_selected(|facts, events, window, queue, batches, layer| {
                let Some(Selection::Dormant {
                    start,
                    driver: registered,
                }) = self.state.take()
                else {
                    unreachable!("the selected start is exclusively borrowed")
                };
                let mut streams =
                    SelectedSetOf::<T, P, F>::new(facts, start.config, events, start.intake);
                streams.use_writer_queue(queue.clone(), batches);
                let notices = StreamNotices::new(window, queue);
                if let Some(waker) = registered {
                    notices.register(&waker);
                }
                let control = notices.share();
                self.state = Some(Selection::Active {
                    streams,
                    notices,
                    layer,
                });
                control
            });
        }
        let streams = self.current(driver, publisher)?;
        Some(op(&mut SelectedStreamAccess {
            streams,
            publisher,
            notices: driver.active_mut()?,
        }))
    }

    // Never publish an old layer's feedback through a new layer. Verify
    // identity before synchronization, including on the supply path.
    fn current(
        &mut self,
        driver: &mut DriverStreamSetOf<T, P>,
        publisher: &mut PublisherOf<T, P>,
    ) -> Option<&mut SelectedSetOf<T, P, F>> {
        let Selection::Active { notices, .. } = self.state.as_ref()? else {
            return None;
        };
        if !notices.same_layer(driver.active_mut()?) || !self.synchronize_active(Some(publisher)) {
            return None;
        }
        match self.state.as_mut()? {
            Selection::Active { streams, .. } => Some(streams),
            Selection::Dormant { .. } => None,
        }
    }
}

impl<T, P, F, Params> Access<T, P, ByOwner> for SelectedStreams<T, P, F>
where
    T: Choices,
    T::Host: CommonHostChoices<T, Streams = DeferredStreams<Params>>,
    Params: Clone + PartialEq + Default + 'static,
    P: ConnectionErrorsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = Params>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<Params>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<Params>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = Params,
            Config = F::Config,
            Events = SharedEventsOf<T, P>,
            Intake = SelectedIntakeOf<T, P, F>,
        > + 'static,
{
    fn receive(
        &mut self,
        set: &mut DriverStreamSetOf<T, P>,
        publisher: &mut PublisherOf<T, P>,
        frame: Receive<'_, StreamResetsOfParts<P>>,
    ) -> Option<Result<(), StreamSetFrameErrorOf<StreamResetsOfParts<P>>>> {
        self.with_set(set, publisher, |streams, publish| {
            frame.apply::<T, P, _>(streams, publish)
        })
    }

    fn supply<K, W, Position, S>(
        &mut self,
        set: &mut DriverStreamSetOf<T, P>,
        publisher: &mut PublisherOf<T, P>,
        item: K::Item<'_>,
        packet: PacketForFrameSource<'_, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position>
    where
        K: StreamFrameKind,
        W: PacketWriting,
        Position: PacketPosition,
        SummaryOf<W>: InjectSummary<K::FrameSummary, S>,
    {
        let Some(streams) = self.current(set, publisher) else {
            return packet.unchanged();
        };
        supply_stream_frame::<T, P, K, W, Position, S, _>(streams, publisher, item, packet)
    }
}

#[cfg(test)]
pub(crate) fn reclaim_for_test(
    queue: crate::shared::writer_wakes::Queue,
    driver: &core::task::Waker,
) {
    use sakuya_wire_v1::stream_id::{Directionality, Initiator, StreamId};
    // Deliver a Held I/O task as well as its owner's reclaim notification.
    queue.wake(tasks::Slot::default().prepare(driver, &queue));
    let notices = notices::StreamNotices::<(), (), ()>::new(None, queue);
    notices.register(driver);
    let id = StreamId::new(Initiator::Client, Directionality::Bidirectional, 0).unwrap();
    notices.reclaim(notices::Notice::ReclaimWriter(id));
}
