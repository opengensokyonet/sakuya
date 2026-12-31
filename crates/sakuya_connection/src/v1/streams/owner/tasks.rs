//! A borrowed half registers a proxy. The direction owns its lifetime,
//! while the holder can remove the task without borrowing the direction.
use crate::shared::writer_wakes::{DeferredTask, Queue};
use std::{
    sync::{Mutex, PoisonError, Weak},
    task::Waker,
};

#[derive(Default)]
pub(super) struct ReaderTasks {
    pub(super) io: Slot,
    pub(super) end: Slot,
}

impl ReaderTasks {
    pub(super) fn cancel(&self) {
        self.io.cancel();
        self.end.cancel();
    }
}

#[derive(Default)]
pub(super) struct WriterTasks {
    pub(super) io: Slot,
    pub(super) end: Slot,
    pub(super) stop: Slot,
}

impl WriterTasks {
    pub(super) fn cancel(&self) {
        self.io.cancel();
        self.end.cancel();
        self.stop.cancel();
    }
}

#[derive(Default)]
pub(super) struct Slot(Mutex<Weak<DeferredTask>>);

impl Slot {
    pub(super) fn prepare(&self, task: &Waker, queue: &Queue) -> Waker {
        let next = queue.cancellable(task);
        let previous = core::mem::replace(
            &mut *self.0.lock().unwrap_or_else(PoisonError::into_inner),
            std::sync::Arc::downgrade(&next),
        );
        if let Some(previous) = previous.upgrade() {
            previous.cancel();
        }
        next.waker()
    }

    fn cancel(&self) {
        let task = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .upgrade();
        if let Some(task) = task {
            task.cancel();
        }
    }
}
