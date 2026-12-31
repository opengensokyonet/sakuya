//! Per-attempt results. The connection retains only its pending probe.

use core::mem;
use std::sync::{Arc, Mutex, PoisonError};

use sakuya_stream_v1::connection::CloseReason;

use super::driver::Subscriptions;
use crate::shared::writer_wakes::Queue;

/// The first terminal result of one accepted probe. Times are readings of
/// the connection clock at the corresponding notifications.
#[derive(Debug)]
pub enum PreferredAddressOutcome<I, C, R> {
    /// The candidate became active and passed both validation checks.
    Switched {
        /// Address validation succeeded.
        address_validated_at: I,
        /// The candidate became the active link path.
        switched_at: I,
        /// Support for the minimum datagram size was confirmed. This can
        /// follow activation when the first challenge was not expanded.
        minimum_validated_at: I,
    },
    /// Address validation gave up.
    AddressFailed {
        /// The failure was reported at this time.
        at: I,
    },
    /// The address responded but minimum datagram validation failed.
    MinimumUnsupported {
        /// The failure was reported at this time.
        at: I,
    },
    /// Another migration superseded this candidate.
    Superseded {
        /// This candidate ceased to be eligible to switch at this time.
        at: I,
    },
    /// The transport reported the end of the candidate's link.
    LinkEnded {
        /// Time the connection processed the end of the link.
        at: I,
        /// The original receive error, shared with the link's end watcher.
        reason: R,
    },
    /// The candidate's link path ended before the switch was confirmed.
    LinkPathEnded {
        /// Time of the ending notification.
        at: I,
    },
    /// The logical path stopped sending.
    SendSideEnded {
        /// Time of the ending notification.
        at: I,
    },
    /// The connection closed while validation was pending.
    Closed {
        /// Time the close reason was reported.
        at: I,
        /// The connection's original close reason.
        reason: CloseReason<C>,
    },
    /// The tree was destroyed without a closing notification or a clock reading.
    Dropped,
}

enum Record<I, C, R> {
    Waiting(Subscriptions),
    Finished(Arc<PreferredAddressOutcome<I, C, R>>),
}

/// A single preferred-address probe. Clones refer to the same attempt,
/// even if the link is later used again. No clone keeps a connection alive.
pub struct PreferredAddressProbe<Id, I, C, R> {
    link: Id,
    record: Arc<Mutex<Record<I, C, R>>>,
}

impl<Id: Clone, I, C, R> Clone for PreferredAddressProbe<Id, I, C, R> {
    fn clone(&self) -> Self {
        Self {
            link: self.link.clone(),
            record: Arc::clone(&self.record),
        }
    }
}

impl<Id, I, C, R> PreferredAddressProbe<Id, I, C, R> {
    pub(super) fn new(link: Id, queue: Queue) -> Self {
        Self {
            link,
            record: Arc::new(Mutex::new(Record::Waiting(Subscriptions::new(queue)))),
        }
    }

    /// The actual candidate link's identity.
    pub fn link(&self) -> &Id {
        &self.link
    }

    /// Whether both observers track the same submission.
    pub fn same_attempt(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.record, &other.record)
    }

    /// The terminal result, if already known. Reading never consumes it.
    pub fn outcome(&self) -> Option<Arc<PreferredAddressOutcome<I, C, R>>> {
        match &*self.record.lock().unwrap_or_else(PoisonError::into_inner) {
            Record::Waiting(_) => None,
            Record::Finished(outcome) => Some(Arc::clone(outcome)),
        }
    }

    /// Wait for this attempt only. Cancelling this wait leaves the probe
    /// and every other wait intact.
    pub async fn finished(&self) -> Arc<PreferredAddressOutcome<I, C, R>> {
        loop {
            let changed = {
                let mut record = self.record.lock().unwrap_or_else(PoisonError::into_inner);
                match &mut *record {
                    Record::Waiting(subscriptions) => subscriptions.subscribe(),
                    Record::Finished(outcome) => return Arc::clone(outcome),
                }
            };
            changed.await;
        }
    }

    /// Publish under the record lock and return the detached waiters to the driver.
    pub(super) fn finish(
        &self,
        outcome: PreferredAddressOutcome<I, C, R>,
    ) -> Option<Subscriptions> {
        let mut record = self.record.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(*record, Record::Finished(_)) {
            return None;
        }
        let Record::Waiting(waiting) =
            mem::replace(&mut *record, Record::Finished(Arc::new(outcome)))
        else {
            unreachable!("the pending record is locked")
        };
        Some(waiting)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{Context, Poll, Waker};
    use std::task::Wake;

    struct Task(Arc<AtomicUsize>);
    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn cancelling_releases_only_that_waiter_and_the_first_result_survives() {
        let queue = Queue::default();
        let probe = PreferredAddressProbe::<_, _, (), ()>::new(7, queue.clone());
        let other = probe.clone();
        let cancelled = Arc::new(AtomicUsize::new(0));
        let task = Arc::new(Task(Arc::clone(&cancelled)));
        let weak = Arc::downgrade(&task);
        {
            let mut waiting = core::pin::pin!(other.finished());
            let waker = Waker::from(task);
            assert!(
                waiting
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            drop(waker);
            assert!(weak.upgrade().is_some());
        }
        assert!(weak.upgrade().is_none());
        let mut waiting = core::pin::pin!(probe.finished());
        let active = Arc::new(AtomicUsize::new(0));
        let waker = Waker::from(Arc::new(Task(Arc::clone(&active))));
        let mut cx = Context::from_waker(&waker);
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        let outer = queue.hold();
        let inner = queue.hold();
        probe
            .finish(PreferredAddressOutcome::AddressFailed { at: 42 })
            .unwrap()
            .notify();
        drop(inner);
        assert!(probe.outcome().is_some());
        assert_eq!(active.load(Ordering::Relaxed), 0);
        drop(outer);
        assert!(probe.finish(PreferredAddressOutcome::Dropped).is_none());
        assert_eq!(cancelled.load(Ordering::Relaxed), 0);
        assert_eq!(active.load(Ordering::Relaxed), 1);
        let Poll::Ready(result) = waiting.as_mut().poll(&mut cx) else {
            panic!("finished")
        };
        assert!(matches!(
            *result,
            PreferredAddressOutcome::AddressFailed { at: 42 }
        ));
        assert!(Arc::ptr_eq(&result, &other.outcome().unwrap()));
        assert!(!probe.same_attempt(&PreferredAddressProbe::new(7, Queue::default())));
    }
}
