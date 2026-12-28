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
        self.waiting.register(waker)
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
    Waker::from(Arc::new(Observer(task.clone())))
}
struct Observer(Waker);
impl Wake for Observer {
    fn wake(self: Arc<Self>) {
        self.0.wake_by_ref();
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
    fn hold_notifications(&self) -> Option<crate::shared::writer_wakes::Hold>;
}
impl<S> LayerNotifications for S {
    default fn hold_notifications(&self) -> Option<crate::shared::writer_wakes::Hold> {
        None
    }
}
