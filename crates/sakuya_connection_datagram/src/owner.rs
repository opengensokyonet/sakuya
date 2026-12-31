//! Select DATAGRAM queues after starting the connection.
//!
//! Use [`DeferredDatagrams`] as the endpoint host's queue family. It does
//! not change the local DATAGRAM limit advertised to the peer. Drive the
//! connection with [`Running`](sakuya_connection::v1::continuation::Running).
//! Supply [`UseDatagrams`] when a queue is first needed for early data or
//! at the final choice if it has not been selected yet. An accepted early
//! layer retains its original selection, queues and outstanding tickets.
//!
//! [`RunningDatagrams::with_datagram_access`] issues a ticket for a send
//! and lends it back to the queues for inspection or withdrawal. A ticket
//! belongs to that activation alone. Its settled result remains available
//! through [`SelectedDatagramTicket`] after the layer ends. Dropping a
//! ticket withdraws nothing.
//!
//! To drain unread datagrams after the layer ends, call
//! [`RunningDatagrams::with_datagram_remains`] on the driver owner or a
//! shared application handle. Each call borrows the same records. Once
//! one holder reads a datagram, other holders see the next one.

mod continuation;
mod notifications;
#[cfg(test)]
mod tests;
mod ticket;

pub use continuation::{RunningDatagrams, UseDatagrams};
use ticket::Tickets;
pub use ticket::{DatagramAccess, SelectedDatagramTicket};

use std::{mem, sync::Arc};

use sakuya_connection::{
    error::ConnectionErrorsOf,
    feedback::InjectSummary,
    frame_source::driver::PacketForFrameSource,
    part::PartPosition,
    v1::{
        Choices, CloseCauseOf, SharedEventsOf,
        common_choices::V1Choices,
        events::SharedEvents,
        send::SendTypes,
        send_planning::{
            ComponentIntake, ComponentPublishing, HostSendStrategyTypes, PublisherOf,
            SendDestinationOf, SendStrategyPublisher, StrategyDestinationOf, StrategyPublisherFor,
            StrategyPublisherOf,
        },
    },
    write::{ClassOfSource, PacketPosition, PacketWriting, SummaryOf, Supplied},
};
use sakuya_stream_v1::send_options::urgency::Urgency;
use sakuya_wire::parts::In;
use sakuya_wire_datagram::DatagramFrame;
use sakuya_wire_v1::encryption_level::EncryptionLevel;

use crate::{
    ConnectionError, DatagramChoices, DatagramQueues, DatagramQueuesFamily, DatagramSide, Part,
    access::{Access, receive_datagram, write_datagram},
    control::ByOwner,
    driver::DriverDatagramQueuesOf,
    send::{DatagramIntent, DatagramSummary},
};
#[doc(hidden)]
pub use notifications::Notifications;
use notifications::{Inbox, Notice, Stop, lock};

/// A DATAGRAM family that leaves the implementation choice to the owner.
pub struct DeferredDatagrams;

impl DatagramQueuesFamily for DeferredDatagrams {
    type Placement = ByOwner;
    type Config = ();
    type Remains<S: DatagramSide> = ();
    type Queues<Lc, I: HostSendStrategyTypes, S: DatagramSide, E: SharedEvents + Clone + 'static>
        = Notifications<Lc, E>
    where
        Self: ComponentPublishing<I, DatagramIntent<Urgency>>;
}

impl<I: HostSendStrategyTypes> ComponentPublishing<I, DatagramIntent<Urgency>>
    for DeferredDatagrams
{
    type Ticket = ();
    type Intake = ();
}

impl<I: HostSendStrategyTypes, Idx> ComponentIntake<I, DatagramIntent<Urgency>, Idx>
    for DeferredDatagrams
{
    fn intake(_: &mut I::Strategy) -> Self::Intake {}
}

/// The selected family's intake for this connection.
pub type SelectedIntakeOf<T, P, F> =
    <F as ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>>::Intake;

/// The actual queues selected for one established layer.
pub type SelectedQueuesOf<T, P, F> = <F as DatagramQueuesFamily>::Queues<
    CloseCauseOf<T, P>,
    SendTypes<T, P>,
    <T as V1Choices>::Side,
    SharedEventsOf<T, P>,
>;

/// What the owner supplies before the first use of a layer's queues.
pub struct DatagramStart<Config, Intake> {
    /// The selected queue family's configuration.
    pub config: Config,
    /// Its intake from this connection's send strategy.
    pub intake: Intake,
}

type Slot<P> = (<P as PartPosition<Part>>::Index, In<0>);

/// The short application loan for one selected family and composition.
pub type SelectedAccess<'a, T, P, F> =
    DatagramAccess<'a, SelectedQueuesOf<T, P, F>, CloseCauseOf<T, P>, SendTypes<T, P>, Slot<P>>;

enum State<D, Q, Lc, R, Layer> {
    Dormant(D),
    Active {
        queues: Q,
        inbox: Inbox<Lc>,
        layer: Layer,
    },
    Ended(R),
    Taken,
}

impl<D, Q, Lc, R, Layer> State<D, Q, Lc, R, Layer> {
    fn synchronize<I, Idx>(
        &mut self,
        publisher: Option<&mut StrategyPublisherOf<I>>,
        tickets: &mut Tickets,
    ) where
        I: HostSendStrategyTypes,
        Q: DatagramQueues<Lc, I, Remains = R>,
        R: crate::DatagramLayerRemains,
        StrategyPublisherOf<I>:
            StrategyPublisherFor<DatagramIntent<Urgency>, Idx, StrategyDestinationOf<I>>,
    {
        let State::Active { queues, inbox, .. } = self else {
            return;
        };
        if Self::apply::<I, Idx>(queues, inbox, publisher, tickets) {
            let mut remains = queues.remains();
            tickets.finish(&mut remains);
            *self = State::Ended(remains);
        }
    }

    // The layer end is the last operation on live queues. Only after that
    // call returns can the owner take the final records for its holders.
    fn apply<I, Idx>(
        queues: &mut Q,
        inbox: &Inbox<Lc>,
        mut publisher: Option<&mut StrategyPublisherOf<I>>,
        tickets: &mut Tickets,
    ) -> bool
    where
        I: HostSendStrategyTypes,
        Q: DatagramQueues<Lc, I>,
        StrategyPublisherOf<I>:
            StrategyPublisherFor<DatagramIntent<Urgency>, Idx, StrategyDestinationOf<I>>,
    {
        let pending = {
            let mut pending = lock(inbox);
            if publisher.is_none() && pending.stop.is_none() {
                return false;
            }
            let mut batch = mem::take(&mut *pending);
            if let Some(ref stop) = batch.stop {
                // If a queue callback unwinds, the tree may already have
                // released its copy of this inbox. Preserve the actual end
                // until cleanup can wake the remaining holders.
                let (Stop::End(end) | Stop::Panic(end)) = stop;
                pending.stop = Some(Stop::Panic(end.clone()));
                if matches!(stop, Stop::Panic(_)) || std::thread::panicking() {
                    publisher = None;
                    batch.changes.clear();
                }
            }
            batch
        };
        for notice in pending.changes {
            match notice {
                Notice::Peer(peer) => queues.peer_transport_parameters_known(peer),
                Notice::Delivered(summary) => queues.on_frame_delivered(summary),
                Notice::Lost(summary) => queues.on_frame_lost(summary),
                Notice::Unfulfilled(key, cause) => {
                    if let Some(publish) = publisher.as_deref_mut() {
                        queues.on_intent_unfulfilled::<Idx, _>(publish, key, cause);
                    }
                }
            }
        }
        if let Some(stop) = pending.stop {
            match (stop, publisher) {
                (Stop::End(end), Some(publish)) => queues.layer_ended::<Idx, _>(publish, end),
                (Stop::End(end), None) | (Stop::Panic(end), _) => queues.driver_panicked(end),
            }
            let saved = lock(inbox).stop.take();
            drop(saved);
            return true;
        }
        if publisher.is_some() {
            tickets.drain(|key| queues.release_held(key));
        }
        false
    }

    fn take_remains(&mut self) -> Option<R> {
        if !matches!(self, State::Ended(_)) {
            return None;
        }
        let State::Ended(remains) = mem::replace(self, State::Taken) else {
            unreachable!("checked above")
        };
        Some(remains)
    }
}

type StateOf<T, P, F> = State<
    DatagramStart<<F as DatagramQueuesFamily>::Config, SelectedIntakeOf<T, P, F>>,
    SelectedQueuesOf<T, P, F>,
    CloseCauseOf<T, P>,
    <F as DatagramQueuesFamily>::Remains<<T as V1Choices>::Side>,
    sakuya_connection::v1::application_handles::connection::RetainedLayerOf<T, P>,
>;

/// One owner's queues and their connection to this layer's notifications.
///
/// Keep this value with the same connection and layer. Changing the owner
/// uses [`map`](Self::map) so the pending notifications follow the queues.
pub struct SelectedDatagrams<T, P, F>
where
    T: Choices<Side: DatagramSide>,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: DatagramQueuesFamily + ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
{
    state: StateOf<T, P, F>,
    tickets: Tickets,
}

impl<T, P, F> SelectedDatagrams<T, P, F>
where
    T: Choices<Side: DatagramSide>,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: DatagramQueuesFamily + ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
{
    /// Select the implementation without constructing its queues.
    pub fn new(config: F::Config, intake: SelectedIntakeOf<T, P, F>) -> Self {
        Self {
            state: State::Dormant(DatagramStart { config, intake }),
            tickets: Tickets::default(),
        }
    }

    /// Move to another implementation without changing layers. Only the
    /// applicable conversion runs. Preserve outstanding operations, tickets,
    /// queued datagrams and the original keys in the built queues. The
    /// ended branch receives all records except those already transferred
    /// to individual tickets.
    pub fn map<G>(
        self,
        dormant: impl FnOnce(
            DatagramStart<F::Config, SelectedIntakeOf<T, P, F>>,
        ) -> DatagramStart<G::Config, SelectedIntakeOf<T, P, G>>,
        active: impl FnOnce(SelectedQueuesOf<T, P, F>) -> SelectedQueuesOf<T, P, G>,
        ended: impl FnOnce(F::Remains<T::Side>) -> G::Remains<T::Side>,
    ) -> SelectedDatagrams<T, P, G>
    where
        G: DatagramQueuesFamily + ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    {
        let state = match self.state {
            State::Dormant(start) => State::Dormant(dormant(start)),
            State::Active {
                queues,
                inbox,
                layer,
            } => State::Active {
                layer,
                queues: active(queues),
                inbox,
            },
            State::Ended(remains) => State::Ended(ended(remains)),
            State::Taken => State::Taken,
        };
        SelectedDatagrams {
            state,
            tickets: self.tickets,
        }
    }
}

impl<T, P, F> SelectedDatagrams<T, P, F>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices<DatagramQueues = DeferredDatagrams>>,
    P: ConnectionErrorsOf + PartPosition<Part>,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: DatagramQueuesFamily + ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    F::Remains<T::Side>: crate::DatagramLayerRemains,
    SelectedQueuesOf<T, P, F>: DatagramQueues<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            Config = F::Config,
            Events = SharedEventsOf<T, P>,
            Intake = SelectedIntakeOf<T, P, F>,
            Remains = F::Remains<T::Side>,
        >,
    PublisherOf<T, P>:
        StrategyPublisherFor<DatagramIntent<Urgency>, Slot<P>, SendDestinationOf<T, P>>,
{
    /// Deliver pending notifications in order. Supply the publisher from
    /// the same connection and report its plan changes after the borrow.
    ///
    /// Use `None` only when the publisher is gone. Without a publisher,
    /// work waits for a recorded end. At that point a failed intent cannot
    /// be published again, and [`DatagramQueues::driver_panicked`] marks
    /// the end and wakes waiters without touching publisher tickets.
    pub fn synchronize(&mut self, publisher: Option<&mut PublisherOf<T, P>>) {
        if publisher.is_none()
            && let State::Active { layer, inbox, .. } = &self.state
            && let Some(end) = layer.end()
        {
            lock(inbox).stop.get_or_insert(Stop::Panic(end));
        }
        self.state
            .synchronize::<SendTypes<T, P>, Slot<P>>(publisher, &mut self.tickets);
    }

    /// After synchronizing the end, take the records for earlier handles
    /// once. An unused layer has no queues and leaves no records.
    pub fn take_remains(&mut self) -> Option<F::Remains<T::Side>> {
        self.state.take_remains()
    }

    // Compare identities before touching the publisher. A stale owner must
    // not drain old intents through a new layer's loan.
    fn active(
        &mut self,
        layer: &mut DriverDatagramQueuesOf<T, P>,
        publisher: &mut PublisherOf<T, P>,
    ) -> Option<(&mut SelectedQueuesOf<T, P, F>, &mut Tickets)> {
        let State::Active { inbox, .. } = &self.state else {
            return None;
        };
        if !Arc::ptr_eq(inbox, &layer.initialized_mut()?.inbox) {
            return None;
        }
        self.synchronize(Some(publisher));
        match &mut self.state {
            State::Active { queues, .. } => Some((queues, &mut self.tickets)),
            _ => None,
        }
    }

    /// Access this layer's queues, creating them on first use. The caller
    /// reports publisher changes after the borrow. A foreign or ended layer
    /// cannot use these queues and gives `None`.
    pub fn with_queues<R>(
        &mut self,
        layer: &mut DriverDatagramQueuesOf<T, P>,
        publisher: &mut PublisherOf<T, P>,
        op: impl FnOnce(&mut SelectedQueuesOf<T, P, F>, &mut PublisherOf<T, P>) -> R,
    ) -> Option<R> {
        self.with_access(layer, publisher, |access| access.with_queues(op))
    }

    fn with_access<R>(
        &mut self,
        layer: &mut DriverDatagramQueuesOf<T, P>,
        publisher: &mut PublisherOf<T, P>,
        op: impl FnOnce(SelectedAccess<'_, T, P, F>) -> R,
    ) -> Option<R> {
        if matches!(self.state, State::Dormant(_)) {
            let inbox = Inbox::default();
            let control = Notifications::new(Arc::clone(&inbox));
            self.state = layer.attach_owner(control, |facts, inputs, handle, id, wakes| {
                let State::Dormant(start) = mem::replace(&mut self.state, State::Taken) else {
                    unreachable!("only a dormant owner starts queues")
                };
                let mut queues = SelectedQueuesOf::<T, P, F>::new(
                    facts,
                    start.config,
                    inputs.events,
                    start.intake,
                );
                queues.defer_end_wakes(wakes);
                State::Active {
                    queues,
                    inbox,
                    layer: handle.retain_layer(Some(id)),
                }
            })?;
        }
        let (queues, tickets) = self.active(layer, publisher)?;
        Some(op(DatagramAccess::new(queues, publisher, tickets)))
    }
}

impl<T, P, F> Access<T, P, ByOwner> for SelectedDatagrams<T, P, F>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices<DatagramQueues = DeferredDatagrams>>,
    P: ConnectionErrorsOf + PartPosition<Part>,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: DatagramQueuesFamily + ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    F::Remains<T::Side>: crate::DatagramLayerRemains,
    SelectedQueuesOf<T, P, F>: DatagramQueues<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            Config = F::Config,
            Events = SharedEventsOf<T, P>,
            Intake = SelectedIntakeOf<T, P, F>,
            Remains = F::Remains<T::Side>,
        >,
    PublisherOf<T, P>:
        StrategyPublisherFor<DatagramIntent<Urgency>, Slot<P>, SendDestinationOf<T, P>>,
{
    fn receive(
        &mut self,
        layer: &mut DriverDatagramQueuesOf<T, P>,
        publisher: &mut PublisherOf<T, P>,
        closing: bool,
        level: EncryptionLevel,
        frame: DatagramFrame<&[u8]>,
    ) -> Result<(), ConnectionError> {
        self.with_queues(layer, publisher, |queues, _| {
            receive_datagram::<T, P, _>(Some(queues), closing, level, frame)
        })
        .unwrap_or_else(|| crate::access::unavailable(closing, &frame))
    }

    fn write<I, S, W, Position>(
        &mut self,
        layer: &mut DriverDatagramQueuesOf<T, P>,
        publisher: &mut SendStrategyPublisher<PublisherOf<T, P>>,
        intent: &DatagramIntent<Urgency>,
        packet: PacketForFrameSource<'_, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position>
    where
        PublisherOf<T, P>:
            StrategyPublisherFor<DatagramIntent<Urgency>, I, SendDestinationOf<T, P>>,
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<DatagramSummary, S>,
        Position: PacketPosition,
    {
        let queues = self
            .active(layer, publisher.publisher_mut())
            .map(|(queues, _)| queues);
        write_datagram::<T, P, I, S, _, _, _>(queues, publisher, intent, packet)
    }
}
