//! Events are appended at the same linearization point as the queue
//! change. Exactly one caller drains, without holding the queue lock.

use super::*;
use alloc::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

/// Space for a full turnover of both queues, plus the incoming record.
/// Even a tiny queue allows a burst of reentrant diagnostics. A stalled
/// observer cannot make transport storage grow without bound.
pub(super) struct EventsDue {
    pending: VecDeque<Option<DatagramEvent>>,
    limit: usize,
    draining: bool,
    withdrawals: usize,
}

/// Tracks an in-flight strategy withdrawal barrier. Even when the diagnostic
/// backlog is full and the slot is omitted (`None`), the withdrawal still
/// blocks draining until [`EventsDue::finish`] completes.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct WithdrawalSlot(Option<usize>);

impl EventsDue {
    pub(super) fn new(config: &LockedDatagramQueuesConfig) -> Self {
        let sends = config.send.bytes / crate::SEND_DATAGRAM_OVERHEAD;
        let receives = config.receive.bytes / crate::RECEIVE_DATAGRAM_OVERHEAD;
        Self {
            pending: VecDeque::new(),
            limit: (sends + receives + 1).max(1024),
            draining: false,
            withdrawals: 0,
        }
    }

    pub(super) fn push<E: SharedEvents>(&mut self, event: DatagramEvent) {
        if E::ENABLED && self.pending.len() < self.limit {
            self.pending.push_back(Some(event));
        }
    }

    /// A strategy withdrawal may itself reenter the queues. Always record the
    /// withdrawal barrier so a drainer cannot pass it while it is in flight,
    /// even when the diagnostic backlog is full and its own slot is omitted.
    pub(super) fn reserve<E: SharedEvents>(&mut self) -> Option<WithdrawalSlot> {
        if !E::ENABLED {
            return None;
        }
        self.withdrawals = self
            .withdrawals
            .checked_add(1)
            .expect("in-flight withdrawal count overflow");
        let slot = if self.pending.len() < self.limit {
            self.pending.push_back(None);
            Some(self.pending.len() - 1)
        } else {
            None
        };
        Some(WithdrawalSlot(slot))
    }

    pub(super) fn finish(&mut self, slot: Option<WithdrawalSlot>, event: Option<DatagramEvent>) {
        let Some(WithdrawalSlot(position)) = slot else {
            return;
        };
        if let Some(index) = position {
            // No pop while any withdrawal is outstanding, so the index
            // remains valid even when other sends append more events.
            self.pending[index] = event;
        }
        self.withdrawals -= 1;
    }

    #[cfg(test)]
    pub(super) fn backlog_len(&self) -> usize {
        self.pending.len()
    }

    #[cfg(test)]
    pub(super) fn in_flight_withdrawals(&self) -> usize {
        self.withdrawals
    }
}

impl<Lc, K, S: DatagramSide, H, E: SharedEvents, D> QueuesShare<Lc, K, S, H, E, D> {
    pub(super) fn drain_events(&self) {
        if !E::ENABLED {
            return;
        }
        let mut state = lock(&self.state);
        if state.events.draining {
            return;
        }
        state.events.draining = true;
        while state.events.withdrawals == 0 {
            let Some(event) = state.events.pending.pop_front() else {
                break;
            };
            let Some(event) = event else { continue };
            drop(state);
            let delivered = catch_unwind(AssertUnwindSafe(|| {
                if self.events.enabled() {
                    self.events.give(event);
                }
            }));
            state = lock(&self.state);
            if let Err(panic) = delivered {
                // Never retry an attempted callback. The next drainer
                // starts with the untouched suffix before any new events.
                state.events.draining = false;
                drop(state);
                resume_unwind(panic);
            }
        }
        // Observing the empty queue and relinquishing it are atomic.
        state.events.draining = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::locked::tests::Recording;

    #[test]
    fn a_stalled_receiver_cannot_grow_the_backlog_past_its_budget() {
        let mut due = EventsDue::new(&LockedDatagramQueuesConfig::default());
        let first = due.reserve::<Recording>().unwrap();
        for length in 1..=due.limit {
            due.push::<Recording>(DatagramEvent::Dropped {
                length,
                dropped: DatagramDropped::ReceiveQueueFull,
            });
        }
        assert_eq!(due.pending.len(), due.limit);
        let overflow = due.reserve::<Recording>().unwrap();
        assert_eq!(overflow, WithdrawalSlot(None));
        assert_eq!(due.withdrawals, 2);
        due.finish(Some(first), None);
        assert_eq!(due.withdrawals, 1);
        due.finish(Some(overflow), None);
        assert_eq!(due.withdrawals, 0);
        assert_eq!(due.pending.front(), Some(&None));
        assert_eq!(
            due.pending.back(),
            Some(&Some(DatagramEvent::Dropped {
                length: due.limit - 1,
                dropped: DatagramDropped::ReceiveQueueFull,
            }))
        );
    }
}
