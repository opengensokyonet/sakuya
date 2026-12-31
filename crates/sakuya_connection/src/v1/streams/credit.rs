//! Independent subscriptions to the availability of local stream numbers.
use crate::{shared::writer_wakes::Queue, v1::application_handles::layer_call::LayerLender};
use sakuya_stream_v1::{
    connection::LayerEndedError,
    waker_registration::{WakerRegistration, WakerRegistry},
};
use sakuya_wire_v1::{stream_count::StreamCount, stream_id::Directionality};
use std::{
    sync::Arc,
    task::{Poll, Wake, Waker},
};

pub(super) struct Observers {
    queue: Queue,
    waiting: WakerRegistry,
}
impl Observers {
    pub(super) fn new(queue: Queue) -> Self {
        Self {
            queue,
            waiting: WakerRegistry::default(),
        }
    }
    pub(super) fn notify(self) {
        self.queue.broadcast(self.waiting);
    }
    pub(super) fn register(&self, waker: &Waker) -> WakerRegistration {
        // `independent` already cloned the executor outside the loan.
        // Withdrawal removes the entry immediately, but the connection
        // owns the final release even after the registry was detached.
        self.waiting.register_owned(self.queue.terminal_task(waker))
    }
}

#[derive(Default)]
pub(super) struct Waiting {
    pub(super) tasks: Vec<Waker>,
    pub(super) broadcasts: Vec<Observers>,
}
impl From<Vec<Waker>> for Waiting {
    fn from(tasks: Vec<Waker>) -> Self {
        Self {
            tasks,
            ..Self::default()
        }
    }
}
impl Waiting {
    pub(super) fn extend(&mut self, other: Self) {
        self.tasks.extend(other.tasks);
        self.broadcasts.extend(other.broadcasts);
    }
}

pub(crate) trait StreamLimits {
    fn can_open(&self, dir: Directionality) -> bool;
    fn peer_limit(&self, dir: Directionality) -> StreamCount;
    fn observe(&mut self, dir: Directionality, waker: &Waker) -> Option<WakerRegistration>;
}

// Clone the executor's waker before borrowing the connection. The registry
// under the set lock only clones this Arc. Withdrawal needs no layer access.
pub(crate) fn independent(task: &Waker) -> Waker {
    let observer = Arc::new(Observer {
        task: Some(task.clone()),
    });
    Waker::from(observer)
}
struct Observer {
    task: Option<Waker>,
}
impl Wake for Observer {
    fn wake(self: Arc<Self>) {
        self.task.as_ref().expect("live observer").wake_by_ref();
    }
}
impl Drop for Observer {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            crate::shared::writer_wakes::isolate(|| drop(task));
        }
    }
}

pub(crate) async fn wait<A: LayerLender<Set: StreamLimits>>(
    lender: A,
    dir: Directionality,
) -> Result<(), LayerEndedError<A::CloseCause>> {
    let mut registration = None;
    core::future::poll_fn(move |cx| {
        drop(registration.take());
        let waker = independent(cx.waker());
        lender.with(|set, _| registration = set.observe(dir, &waker))?;
        if registration.is_some() {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    })
    .await
}

// A LayerCall can also run through a custom lender with no driver wrapper.
pub(crate) trait LayerNotifications {
    fn event_scope(&self) -> Option<super::delivery::Scope>;
    fn hold_notifications(&self) -> Option<crate::shared::writer_wakes::Hold>;
}
impl<S> LayerNotifications for S {
    default fn event_scope(&self) -> Option<super::delivery::Scope> {
        None
    }
    default fn hold_notifications(&self) -> Option<crate::shared::writer_wakes::Hold> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Task(AtomicUsize);
    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn withdrawal_removes_the_entry_before_releasing_the_executor() {
        let queue = Queue::default();
        let observers = Observers::new(queue.clone());
        let task = Arc::new(Task::default());
        let wait = observers.register(&independent(&Waker::from(task.clone())));
        let loan = queue.hold();
        drop(wait);
        observers
            .waiting
            .wake_all_with(|_| panic!("cancelled entry still selectable"));
        assert_eq!(Arc::strong_count(&task), 2);
        drop(loan);
        assert_eq!(Arc::strong_count(&task), 1);
        assert_eq!(task.0.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_later_loan_cannot_delay_a_credit_broadcast() {
        let queue = Queue::default();
        let observers = Observers::new(queue.clone());
        let task = Arc::new(Task::default());
        let _wait = observers.register(&independent(&Waker::from(task.clone())));
        let first = queue.hold();
        observers.notify();
        let later = queue.hold();
        assert_eq!(task.0.load(Ordering::Relaxed), 0);
        drop(first);
        assert_eq!(task.0.load(Ordering::Relaxed), 1);
        assert_eq!(Arc::strong_count(&task), 1);
        drop(later);
        assert_eq!(task.0.load(Ordering::Relaxed), 1);
    }
}
