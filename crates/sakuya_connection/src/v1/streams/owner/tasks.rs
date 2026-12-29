//! A borrowed half registers a proxy. The direction owns its lifetime,
//! while the holder can remove the task without borrowing the direction.
use crate::shared::writer_wakes::{Proxy, Queue};
use std::{
    sync::{Arc, Mutex, PoisonError, Weak},
    task::{Wake, Waker},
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
pub(super) struct Slot(Mutex<Weak<Task>>);

impl Slot {
    pub(super) fn prepare(&self, task: &Waker, queue: &Queue) -> Waker {
        let next = Arc::new(Task {
            proxy: Proxy::default(),
            task: Mutex::new(Some(queue.terminal_task(task))),
            queue: queue.clone(),
        });
        let previous = core::mem::replace(
            &mut *self.0.lock().unwrap_or_else(PoisonError::into_inner),
            Arc::downgrade(&next),
        );
        if let Some(previous) = previous.upgrade() {
            previous.cancel();
        }
        next.proxy.waker(&next)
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

struct Task {
    proxy: Proxy,
    task: Mutex<Option<Waker>>,
    queue: Queue,
}

impl Task {
    fn take(&self) -> Option<Waker> {
        self.task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    fn cancel(&self) {
        if let Some(task) = self.take() {
            self.queue.release(task);
        }
    }
}

impl Wake for Task {
    fn wake(self: Arc<Self>) {
        // A shared budget wait may still have a local registration.
        // Clone only the proxy, never the executor task under this lock.
        let task = self
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(task) = task {
            self.queue.forward_wake(&self.proxy, task);
        }
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        if let Some(task) = self.take() {
            self.queue.forward_release(&self.proxy, task);
        }
    }
}
