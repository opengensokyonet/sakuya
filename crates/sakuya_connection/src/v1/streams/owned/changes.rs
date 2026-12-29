use super::*;

impl<Lc, K, Rs: StreamResets, P, E> OwnedStreamSet<Lc, K, Rs, P, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    // ---- changing a part ----

    /// Change the sending part of `id`, found as `find` says, with
    /// `change`, which also gets the events, publisher, data refresh
    /// decision (by default, refresh), and what it has the writers that wait
    /// woken through. Bring its intents to what is due, reclaim the stream if
    /// it is done, wake who the change has woken, and then give the events,
    /// the state change on the action of `trigger` among them.
    /// `None` when the part is not found.
    ///
    /// The events come last, as their receiver may panic, or stay in the part if
    /// `change` notes that the operation goes on. If `change` or the
    /// publisher panics, the budget is settled and who waits is woken; the
    /// receiver is not called, and the publisher only for what a loan held
    /// that `change` gave back before it panicked.
    pub(super) fn change_sending<H, R>(
        &mut self,
        id: StreamId,
        find: Find,
        publish: &mut H,
        trigger: EventInitiator,
        change: impl FnOnce(
            &mut SendingEnd<Lc, K, Rs, P>,
            &StreamEvents<E>,
            &mut H,
            &mut DataIntentSync,
            &mut WriterWakes,
        ) -> R,
    ) -> Option<R>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let Self {
            set,
            events,
            panic_end,
            send_buffer_budget,
            connection_send,
            ..
        } = self;
        let end = found(&mut set.senders, &mut set.held_senders, id, find)?;
        let before = state_before(events, end);
        let settle = |wakes: &mut WriterWakes| {
            wakes.settle(send_buffer_budget, connection_send, &self.writers)
        };
        let mut wakes = WriterWakes::default();
        let mut changed = OnPanic::new((end, publish, &mut wakes), |(end, publish, wakes)| {
            end.after_change(wakes);
            if wakes.publish_prefix {
                // A prefix was committed before the input or policy panicked.
                end.sync_intents_after(publish, DataIntentSync::Refresh);
            }
            settle(wakes);
        });
        let (end, publish, wakes) = changed.held();
        let mut data_sync = DataIntentSync::Refresh;
        let result = change(end, events, publish, &mut data_sync, wakes);
        wakes.publish_prefix = false;
        end.after_change(wakes);
        state_after(events, before, *end, trigger);
        let only_lent = wakes.only_lent;
        if std::thread::panicking() {
            // A dropped view or writer cannot acknowledge a frame. Keep
            // the queue here and let the outstanding STREAM ticket bring
            // the driver back, even when abandonment now requires a reset.
            // With no such ticket a new frame still needs publishing.
            if !only_lent && end.data.is_none() && end.sends() {
                end.sync_intents_after(*publish, data_sync);
            }
            let (_, _, wakes) = changed.disarm();
            settle(wakes);
            return Some(result);
        }
        if !only_lent {
            end.sync_intents_after(*publish, data_sync);
        }
        // what the operation goes on to do comes before them
        let mut due = if wakes.goes_on {
            EventsDue::new()
        } else {
            end.events_due().take_ready()
        };
        let (_, publish, wakes) = changed.disarm();
        let unsettled = OnPanic::new(wakes, settle);
        if !only_lent {
            Self::reclaim_if_done(set, events, &mut due, panic_end.is_some(), id, publish);
        }
        settle(unsettled.disarm());
        events.give(id, &mut due);
        Some(result)
    }

    /// Change the receiving part of `id`, as
    /// [`change_sending`](Self::change_sending) the sending part; `change`
    /// is also given what the receive flow controller is kept with. When
    /// `releases`, what the stream released is reported to the controller
    /// before the intents are brought to what is due, the MAX_DATA one
    /// first. The readers `change` has woken go into what it is given last.
    #[allow(clippy::too_many_arguments)] // the change, and where it goes
    pub(super) fn change_receiving<H, R>(
        &mut self,
        id: StreamId,
        find: Find,
        releases: bool,
        publish: &mut H,
        trigger: EventInitiator,
        change: impl FnOnce(
            &mut ReceivingEnd<Lc, K, Rs, P>,
            &StreamEvents<E>,
            &mut H,
            &mut ReaderWakes,
        ) -> R,
    ) -> Option<R>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let Self {
            set,
            connection_receive,
            events,
            panic_end,
            ..
        } = self;
        let end = found(&mut set.receivers, &mut set.held_receivers, id, find)?;
        let before = state_before(events, end);
        let mut readers = OnPanic::new(ReaderWakes::default(), |taken: ReaderWakes| {
            taken.notify(&self.writers)
        });
        let result = end.changing(readers.held(), |end, readers| {
            change(end, events, publish, readers)
        });
        state_after(events, before, end, trigger);
        if releases {
            let released = end.receiver.report_release(&mut connection_receive.flow);
            // invariant: every stream of the set accounts its data with the
            // set's one controller
            debug_assert!(
                released.is_ok(),
                "a stream releases what it accounted: {released:?}"
            );
            connection_receive.sync_intents(publish);
        }
        end.sync_intents(id, publish);
        let mut due = core::mem::take(end.events_due());
        Self::reclaim_if_done(set, events, &mut due, panic_end.is_some(), id, publish);
        readers.disarm().notify(&self.writers);
        events.give(id, &mut due);
        Some(result)
    }

    /// The panic's end, if the driver panicked, as an operation of the
    /// application reports it.
    pub(super) fn panicked(&self) -> Result<(), LayerEndedError<Lc>> {
        match &self.panic_end {
            Some(end) => Err(LayerEndedError::new(end.clone())),
            None => Ok(()),
        }
    }

    /// Change the sending part of `held` for an operation of its holder, as
    /// [`change_sending`](Self::change_sending) does, on this side's action.
    /// Once the driver panicked, the end it marked, and nothing changes;
    /// once the part was given back, an end of the layer it does not know.
    pub(super) fn change_held_sending<H, R>(
        &mut self,
        id: StreamId,
        publish: &mut H,
        change: impl FnOnce(&mut SendingEnd<Lc, K, Rs, P>, &StreamEvents<E>, &mut WriterWakes) -> R,
    ) -> Result<R, LayerEndedError<Lc>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        self.panicked()?;
        self.change_sending(
            id,
            Find::Held,
            publish,
            EventInitiator::Local,
            |end, events, _, _, wakes| change(end, events, wakes),
        )
        .ok_or_else(|| held_part_gone(id))
    }

    /// Change the receiving part of `held` for an operation of its holder,
    /// as [`change_held_sending`](Self::change_held_sending) the sending
    /// part; what the stream released is reported.
    pub(super) fn change_held_receiving<H, R>(
        &mut self,
        id: StreamId,
        publish: &mut H,
        change: impl FnOnce(&mut ReceivingEnd<Lc, K, Rs, P>, &StreamEvents<E>, &mut ReaderWakes) -> R,
    ) -> Result<R, LayerEndedError<Lc>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        self.panicked()?;
        self.change_receiving(
            id,
            Find::Held,
            true,
            publish,
            EventInitiator::Local,
            |end, events, _, readers| change(end, events, readers),
        )
        .ok_or_else(|| held_part_gone(id))
    }
}
