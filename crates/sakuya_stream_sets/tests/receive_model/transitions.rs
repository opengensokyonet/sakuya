use super::*;

impl Model {
    pub(super) fn new(total: u64, script: Script, opened_limit: u64) -> Self {
        Self {
            total,
            script,
            held: vec![false; 600],
            received_end: 0,
            delivered: 0,
            accounted: 0,
            final_size: None,
            reset: None,
            frozen: None,
            stop: Stop::None,
            acceptance: None,
            delivery: None,
            presentation: ResetPresentation::Report,
            phase: Phase::Live,
            link: Link::Open,
            reading: Reading::Open,
            data_complete_notified: false,
            opened_limit,
            released: 0,
        }
    }

    pub(super) fn closed(&self) -> bool {
        self.link == Link::Closed
    }

    fn takes_frames(&self) -> bool {
        self.link == Link::Open
    }

    pub(super) fn destroyed(&self) -> bool {
        self.phase != Phase::Live || matches!(self.reading, Reading::End)
    }

    pub(super) fn committed(&self) -> bool {
        match self.reading {
            Reading::Open => false,
            Reading::End | Reading::Error(_) => true,
            Reading::Dropped { committed } => committed,
        }
    }

    pub(super) fn reader_dropped(&self) -> bool {
        matches!(self.reading, Reading::Dropped { .. })
    }

    fn fully_received(&self) -> bool {
        self.final_size
            .is_some_and(|size| self.received_end >= size)
    }

    pub(super) fn stop_not_needed(&self) -> Option<StopNotNeededReason> {
        if self.fully_received() {
            return Some(StopNotNeededReason::DataComplete);
        }
        let reset = self.reset?;
        (self.received_end >= reset.owed).then_some(StopNotNeededReason::PeerReset)
    }

    pub(super) fn terminal(&self) -> bool {
        let stop_waits = matches!(self.stop, Stop::Pending(_)) && self.stop_not_needed().is_none();
        self.final_size.is_some() && self.committed_or_dropped() && !stop_waits
    }

    pub(super) fn committed_or_dropped(&self) -> bool {
        self.committed() || self.reader_dropped()
    }

    fn facts(&self) -> PolicyFacts {
        PolicyFacts {
            final_size: self.final_size,
            delivered: self.delivered,
            owed: self.reset.map(|reset| reset.owed),
            acceptance: self.acceptance.map(|limit| limit.at),
            delivery: self.delivery.map(|limit| limit.at),
            destroyed: self.destroyed(),
            committed: self.committed(),
            stop_sent: matches!(self.stop, Stop::Sent(_)),
            reader_dropped: self.reader_dropped(),
            failed: self.closed(),
            stop_allowed: self.stop.code().is_none()
                && !self.closed()
                && self.stop_not_needed().is_none(),
        }
    }

    fn clear_held(&mut self) {
        self.held.fill(false);
    }

    pub(super) fn destroy(&mut self, cause: Option<(u32, Event)>) {
        if !self.destroyed() {
            self.clear_held();
            self.phase = Phase::Destroyed(cause);
        }
    }

    pub(super) fn event(&mut self, event: Event) {
        let choice = self.script.decide(event, &self.facts());
        if let Some(presentation) = choice.presentation
            && !self.committed()
        {
            self.presentation = presentation;
        }
        match choice.action {
            Action::Keep => {}
            Action::Destroy { reason } => self.destroy(Some((reason, event))),
            Action::Restrict {
                acceptance,
                delivery,
                reason,
            } => {
                let apply = |current: &mut Option<Limit>, wanted: Option<u64>| {
                    let Some(at) = wanted else { return false };
                    if current.is_none_or(|limit| at < limit.at) {
                        *current = Some(Limit {
                            at,
                            reason,
                            trigger: event,
                        });
                        return true;
                    }
                    false
                };
                apply(&mut self.acceptance, acceptance);
                if apply(&mut self.delivery, delivery) {
                    let from = self.delivery.unwrap().at.max(self.delivered) as usize;
                    self.held[from..].fill(false);
                }
            }
        }
        if let Some(stop) = choice.stop {
            assert!(self.stop.code().is_none_or(|installed| installed == stop));
            if self.stop == Stop::None {
                self.stop = Stop::Pending(stop);
            }
        }
    }

    fn progress(&self) -> u64 {
        if self.destroyed() || self.committed() {
            return self.accounted;
        }
        let limit = self.delivery.map_or(u64::MAX, |limit| limit.at);
        let retained = limit.min(self.accounted).saturating_sub(self.delivered);
        self.accounted - retained
    }

    pub(super) fn report(&mut self, connection: &mut ModelConnection) {
        if self.closed() {
            return;
        }
        let progress = self.progress();
        if progress > self.released {
            connection.released += progress - self.released;
            self.released = progress;
        }
    }

    fn after_input(&mut self, event: Option<Event>, connection: &mut ModelConnection) {
        if let Some(event) = event {
            self.event(event);
        }
        if !self.data_complete_notified && self.fully_received() {
            self.data_complete_notified = true;
            self.event(TerminationEvent::DataComplete);
        }
        self.report(connection);
    }

    pub(super) fn close(&mut self) {
        self.link = Link::Closed;
        self.destroy(None);
        self.event(TerminationEvent::ConnectionClosed);
    }

    /// Checks the stream limit and the connection limit for an accounted end
    /// of `accounted`; changes nothing.
    fn check_account(&self, accounted: u64, connection: &ModelConnection) -> Result<(), Violation> {
        StreamLimitExceededError::check(v(accounted), v(self.opened_limit))
            .map_err(Violation::StreamLimitExceeded)?;
        let increase = accounted.max(self.accounted) - self.accounted;
        if connection.used + increase > connection.limit {
            return Err(Violation::ConnectionLimitExceeded(RecordUsageError {
                used: v(connection.used),
                increase: v(increase),
                limit: v(connection.limit),
            }));
        }
        Ok(())
    }

    pub(super) fn on_frame(
        &mut self,
        offset: u64,
        len: u64,
        fin: bool,
        connection: &mut ModelConnection,
    ) -> Result<(), Violation> {
        if !self.takes_frames() {
            return Ok(());
        }
        let end = offset + len;
        let checked = match self.final_size {
            Some(final_size) if fin && end != final_size => Err(Violation::FinalSizeChanged(
                FinalSizeChangeError::check(v(final_size), v(end)).unwrap_err(),
            )),
            Some(final_size) if end > final_size => Err(Violation::BeyondFinalSize(
                BeyondFinalSizeError::check(v(final_size), v(end)).unwrap_err(),
            )),
            None if fin && end < self.accounted => Err(Violation::FinalSizeBelowReceived(
                FinalSizeBelowReceivedError::check(v(end), v(self.accounted)).unwrap_err(),
            )),
            _ => Ok(()),
        }
        .and_then(|()| self.check_account(self.accounted.max(end), connection));
        if let Err(violation) = checked {
            // The violating frame leaves nothing behind.
            self.link = Link::Violated;
            return Err(violation);
        }
        if !self.destroyed() {
            let limit = [self.acceptance, self.delivery]
                .iter()
                .flatten()
                .map(|limit| limit.at)
                .min()
                .unwrap_or(u64::MAX);
            let kept_end = end.min(limit);
            for at in offset.max(self.delivered)..kept_end {
                self.held[at as usize] = true;
            }
            let contiguous = (self.delivered..600)
                .find(|&at| !self.held[at as usize])
                .unwrap_or(600);
            self.received_end = self.received_end.max(contiguous);
        }
        connection.used += end.max(self.accounted) - self.accounted;
        self.accounted = self.accounted.max(end);
        if fin && self.final_size.is_none() {
            self.final_size = Some(end);
        }
        self.after_input(None, connection);
        Ok(())
    }

    pub(super) fn on_reset(
        &mut self,
        code_value: u32,
        final_size: u64,
        owed: u64,
        plain: bool,
        connection: &mut ModelConnection,
    ) -> Result<(), Violation> {
        if !self.takes_frames() {
            return Ok(());
        }
        let checked = match self.final_size {
            Some(known) if final_size != known => Err(Violation::FinalSizeChanged(
                FinalSizeChangeError::check(v(known), v(final_size)).unwrap_err(),
            )),
            None if final_size < self.accounted => Err(Violation::FinalSizeBelowReceived(
                FinalSizeBelowReceivedError::check(v(final_size), v(self.accounted)).unwrap_err(),
            )),
            _ => match self.reset {
                Some(facts) => {
                    dialect::check_code(facts.code, code_value).map_err(Violation::Extra)
                }
                None => Ok(()),
            },
        }
        .and_then(|()| self.check_account(self.accounted.max(final_size), connection));
        if let Err(violation) = checked {
            // The violating frame leaves nothing behind.
            self.link = Link::Violated;
            return Err(violation);
        }
        connection.used += final_size.max(self.accounted) - self.accounted;
        self.accounted = self.accounted.max(final_size);
        self.final_size.get_or_insert(final_size);
        let event = match &mut self.reset {
            None => {
                self.reset = Some(Reset {
                    code: code_value,
                    final_size,
                    owed,
                    plain,
                });
                Some(TerminationEvent::RemoteReset)
            }
            Some(facts) if owed < facts.owed => {
                facts.owed = owed;
                facts.plain |= plain;
                Some(dialect::lowered())
            }
            Some(facts) => {
                facts.plain |= plain;
                None
            }
        };
        self.after_input(event, connection);
        Ok(())
    }

    pub(super) fn commit_error(&mut self, error: Expected) -> Expected {
        self.reading = Reading::Error(error.clone());
        self.destroy(None);
        self.event(TerminationEvent::ReadResultCommitted);
        error
    }

    /// The first read priorities, those that need no look at the data.
    pub(super) fn settled(&mut self) -> Option<Result<Settled, Expected>> {
        if self.reader_dropped() {
            return Some(Err(Expected::ReaderDropped));
        }
        if self.closed() {
            return Some(Err(Expected::ConnectionClosed(LayerEndedError::new(
                LayerEnd::ConnectionClosed(close_reason()),
            ))));
        }
        match &self.reading {
            Reading::End => return Some(Ok(Settled::End)),
            Reading::Error(error) => return Some(Err(error.clone())),
            Reading::Open | Reading::Dropped { .. } => {}
        }
        if self.link == Link::Violated {
            return Some(Ok(Settled::Wait));
        }
        if let Phase::Destroyed(Some((reason, trigger))) = self.phase {
            let error = Expected::Local {
                cause: LocalCause::BufferDestroyed,
                reason,
                trigger,
                remote: self.reset.map(Reset::remote),
            };
            return Some(Err(self.commit_error(error)));
        }
        None
    }

    pub(super) fn deliverable(&self) -> u64 {
        let limit = self.delivery.map_or(u64::MAX, |limit| limit.at);
        (self.delivered..limit.min(self.held.len() as u64))
            .take_while(|&at| self.held[at as usize])
            .count() as u64
    }

    pub(super) fn end_or_wait(&mut self) -> Result<ReadOutcome<()>, Expected> {
        let remote = self.reset.map(Reset::remote);
        if self.final_size == Some(self.delivered) {
            return match remote {
                Some(reset) if self.presentation == ResetPresentation::Report => Err(self
                    .commit_error(Expected::Reset {
                        reset,
                        complete: true,
                    })),
                _ => {
                    self.reading = Reading::End;
                    self.event(TerminationEvent::ReadResultCommitted);
                    Ok(ReadOutcome::End)
                }
            };
        }
        let local = |cause: LocalCause, limit: Limit| Expected::Local {
            cause,
            reason: limit.reason,
            trigger: limit.trigger,
            remote,
        };
        if let Some(limit) = self.delivery.filter(|limit| self.delivered >= limit.at) {
            return Err(self.commit_error(local(LocalCause::DeliveryLimitReached, limit)));
        }
        if let Some(reset) = remote.filter(|reset| self.delivered >= reset.owed_end().get()) {
            return Err(self.commit_error(Expected::Reset {
                reset,
                complete: false,
            }));
        }
        if let Some(limit) = self.acceptance.filter(|limit| self.delivered >= limit.at) {
            return Err(self.commit_error(local(LocalCause::AcceptanceLimitReached, limit)));
        }
        Ok(ReadOutcome::Wait)
    }

    /// What a wait for the peer's reset gives now, without reading.
    pub(super) fn reset_received(&self) -> Option<Expected> {
        match &self.reading {
            Reading::Dropped { .. } => return Some(Expected::ReaderDropped),
            _ if self.closed() => {
                return Some(Expected::ConnectionClosed(LayerEndedError::new(
                    LayerEnd::ConnectionClosed(close_reason()),
                )));
            }
            Reading::Error(error) => return Some(error.clone()),
            Reading::End => return None,
            Reading::Open => {}
        }
        if self.link == Link::Violated {
            return None;
        }
        let remote = self.reset.map(Reset::remote);
        let local = |cause, reason, trigger| {
            Some(Expected::Local {
                cause,
                reason,
                trigger,
                remote,
            })
        };
        if let Phase::Destroyed(Some((reason, trigger))) = self.phase {
            return local(LocalCause::BufferDestroyed, reason, trigger);
        }
        let complete = self.final_size == Some(self.delivered);
        if let Some(limit) = self.delivery
            && self.delivered >= limit.at
            && !complete
        {
            return local(
                LocalCause::DeliveryLimitReached,
                limit.reason,
                limit.trigger,
            );
        }
        if let Some(reset) = self.reset {
            let ends_normally =
                self.fully_received() && self.presentation == ResetPresentation::Suppress;
            if self.delivered >= reset.owed && !ends_normally {
                return Some(Expected::Reset {
                    reset: reset.remote(),
                    complete,
                });
            }
        }
        if let Some(limit) = self.acceptance
            && self.delivered >= limit.at
            && self.deliverable() == 0
            && !complete
        {
            return local(
                LocalCause::AcceptanceLimitReached,
                limit.reason,
                limit.trigger,
            );
        }
        None
    }

    pub(super) fn take_delivered(&mut self, len: u64) {
        for at in self.delivered..self.delivered + len {
            self.held[at as usize] = false;
        }
        self.delivered += len;
    }
}
