//! A connection's pending writer notifications. The driver, a borrowed
//! application slot and an owned stream handle hold the same queue across
//! their respective borrows. Only acquired borrows participate. A later
//! borrow cannot delay notifications selected before it entered.

use alloc::{sync::Arc, task::Wake};
use core::task::Waker;
use sakuya_stream_v1::waker_registration::WakerRegistry;
use smallvec::SmallVec;

use crate::connection_driver::{Retained, RetainedCell};

#[derive(Clone, Default)]
/// Pending notifications for the stream sets of one connection.
pub struct Queue(Retained<Pending>);

const SPARES: usize = 8;

#[derive(Default)]
struct Pending {
    // Outer application slot, connection and any nested operations.
    active: SmallVec<[Borrow; 3]>,
    spare: SmallVec<[Arc<Slot>; SPARES]>,
    #[cfg(test)]
    slots_created: usize,
}

struct Borrow {
    id: u64,
    batch: SmallVec<[Notification; 2]>,
}

enum Notification {
    Wake(Waker),
    Release(Waker),
    Broadcast(WakerRegistry),
    Discard(WakerRegistry),
}

impl Notification {
    fn deliver(self) {
        match self {
            Self::Wake(task) => task.wake(),
            Self::Release(task) => drop(task),
            Self::Broadcast(registry) => registry.wake_all(),
            Self::Discard(registry) => drop(registry),
        }
    }
}

/// A cleanup callback may fail normally. During unwind preserve the
/// original failure and allow the remaining cleanup to run.
pub(crate) fn isolate<R>(call: impl FnOnce() -> R) -> Option<R> {
    if std::thread::panicking() {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(call)).ok()
    } else {
        Some(call())
    }
}

pub(crate) fn wake_each(tasks: impl IntoIterator<Item = Waker>) {
    deliver(tasks.into_iter().map(Notification::Wake));
}

fn deliver(batch: impl IntoIterator<Item = Notification>) {
    let mut first = None;
    for item in batch {
        if let Err(payload) =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| item.deliver()))
        {
            first.get_or_insert(payload);
        }
    }
    if !std::thread::panicking()
        && let Some(payload) = first
    {
        std::panic::resume_unwind(payload);
    }
}

#[must_use]
pub(crate) struct Hold {
    queue: Queue,
    id: u64,
}

impl Drop for Hold {
    fn drop(&mut self) {
        let ready = self.queue.0.lend_filled(|pending| {
            let at = pending
                .active
                .iter()
                .position(|entry| entry.id == self.id)
                .expect("each acquired borrow exits once");
            let mut leaving = pending.active.remove(at);
            // At selection, every earlier live borrow also protected
            // these tasks. If one remains, pass the batch to the nearest
            // such borrow. Later entrants never inherit older tasks.
            if at > 0 {
                pending.active[at - 1].batch.append(&mut leaving.batch);
            }
            leaving.batch
        });
        deliver(ready);
    }
}

impl Queue {
    /// Acquire inside the lender's callback. The caller keeps the guard
    /// outside it, so the wrapper unlocks before any notifications run.
    pub(crate) fn hold(&self) -> Hold {
        let id = self.0.lend_filled(|pending| {
            let id = pending
                .active
                .last()
                .map_or(Some(0), |entry| entry.id.checked_add(1))
                .expect("writer wake borrow identifiers exhausted");
            pending.active.push(Borrow {
                id,
                batch: SmallVec::new(),
            });
            id
        });
        Hold {
            queue: self.clone(),
            id,
        }
    }

    fn submit(&self, action: Notification) {
        let ready = self.0.lend_filled(|pending| {
            if let Some(owner) = pending.active.last_mut() {
                owner.batch.push(action);
                None
            } else {
                Some(action)
            }
        });
        deliver(ready);
    }

    pub(crate) fn wake(&self, task: Waker) {
        self.submit(Notification::Wake(task));
    }

    pub(crate) fn release(&self, task: Waker) {
        self.submit(Notification::Release(task));
    }

    pub(crate) fn discard(&self, registry: WakerRegistry) {
        self.submit(Notification::Discard(registry));
    }

    pub(crate) fn broadcast(&self, registry: WakerRegistry) {
        self.submit(Notification::Broadcast(registry));
    }

    /// Clone before locking a direction. The registry only sees the Arc.
    /// Cancellation still removes its entry immediately, including when
    /// a borrowed future is dropped inside a connection operation.
    pub(crate) fn terminal_task(&self, task: &Waker) -> Waker {
        Waker::from(Arc::new(TerminalTask {
            task: Some(task.clone()),
            queue: self.clone(),
        }))
    }

    /// The budget and credit registries take a Waker and may select it
    /// from another thread. Give them a reusable slot. The executor's
    /// original waker moves out of the slot exactly once, on selection
    /// or withdrawal. Only the registry clones the slot reference.
    pub(crate) fn register(&self, task: Waker) -> Registration {
        let mut slot = self
            .0
            .lend_filled(|pending| {
                let slot = pending.spare.pop();
                #[cfg(test)]
                if slot.is_none() {
                    pending.slots_created += 1;
                }
                slot
            })
            .unwrap_or_default();
        // A slot is recycled only after the registry let its reference go.
        let vacant = Arc::get_mut(&mut slot).expect("an idle slot is exclusive");
        vacant.queue = Some(self.clone());
        vacant.task.keep(task);
        Registration(Some(slot))
    }
}

struct TerminalTask {
    task: Option<Waker>,
    queue: Queue,
}

impl Wake for TerminalTask {
    fn wake(self: Arc<Self>) {
        self.task.as_ref().expect("live task").wake_by_ref();
    }
}

impl Drop for TerminalTask {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            self.queue.release(task);
        }
    }
}

#[derive(Default)]
struct Slot {
    queue: Option<Queue>,
    task: RetainedCell<Waker>,
}

impl Wake for Slot {
    fn wake(self: Arc<Self>) {
        let task = self.task.take();
        if let Some(task) = task {
            self.queue.as_ref().expect("registered").wake(task);
        }
    }
}

/// Dropped after the registry registration, outside the part's lock.
pub(crate) struct Registration(Option<Arc<Slot>>);

impl Registration {
    pub(crate) fn waker(&self) -> Waker {
        Waker::from(Arc::clone(self.0.as_ref().expect("live registration")))
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut slot = self.0.take().expect("one withdrawal");
        let Some(vacant) = Arc::get_mut(&mut slot) else {
            // A concurrent wake owns the task. Do not reuse its slot.
            return;
        };
        let queue = vacant.queue.take().expect("registered");
        let task = vacant.task.take();
        queue.0.keep_with(|pending| {
            if pending.spare.len() < SPARES {
                pending.spare.push(slot);
            }
        });
        if let Some(task) = task {
            queue.release(task);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        panic::{AssertUnwindSafe, catch_unwind},
        sync::atomic::{AtomicUsize, Ordering},
        thread,
    };

    #[test]
    fn repeated_registration_reuses_the_withdrawn_slot() {
        let queue = Queue::default();
        let registry = WakerRegistry::default();
        let register = || {
            let slot = queue.register(Waker::noop().clone());
            (registry.register(&slot.waker()), slot)
        };
        let mut old = register();
        for _ in 0..32 {
            let new = register();
            let address = Arc::as_ptr(old.1.0.as_ref().unwrap());
            drop(old);
            assert_eq!(
                queue
                    .0
                    .lend_filled(|pending| Arc::as_ptr(pending.spare.last().unwrap())),
                address
            );
            let next = register();
            assert_eq!(Arc::as_ptr(next.1.0.as_ref().unwrap()), address);
            drop(new);
            old = next;
        }
    }

    #[test]
    fn repeated_batches_reuse_all_eight_slots_and_bound_the_pool() {
        let queue = Queue::default();
        let registry = WakerRegistry::default();
        let register = || {
            let slot = queue.register(Waker::noop().clone());
            (registry.register(&slot.waker()), slot)
        };
        // First burst exceeds the capacity. Count the distinct allocations
        // that survive it and check their identity before and after reuse.
        drop([(); SPARES + 3].map(|()| register()));
        let addresses = || {
            queue.0.lend_filled(|pending| {
                // Only the initial burst should allocate, even after
                // alternating broadcast and withdrawal of whole batches.
                assert_eq!(pending.slots_created, SPARES + 3);
                assert_eq!(pending.spare.len(), SPARES);
                assert!(!pending.spare.spilled());
                let mut pointers =
                    core::array::from_fn::<_, SPARES, _>(|i| Arc::as_ptr(&pending.spare[i]));
                pointers.sort_unstable();
                pointers
            })
        };
        let original = addresses();
        for round in 0..32 {
            let batch = [(); SPARES].map(|()| register());
            let mut pointers = batch
                .each_ref()
                .map(|(_, slot)| Arc::as_ptr(slot.0.as_ref().unwrap()));
            pointers.sort_unstable();
            assert_eq!(pointers, original);
            assert!(queue.0.lend_filled(|pending| pending.spare.is_empty()));
            if round % 2 == 0 {
                registry.wake_all();
            }
            drop(batch);
            assert_eq!(addresses(), original);
        }
    }

    #[test]
    fn selection_on_another_thread_waits_for_the_outer_borrow_even_on_panic() {
        struct Task(AtomicUsize);
        impl Wake for Task {
            fn wake(self: Arc<Self>) {
                let at = self.0.fetch_add(1, Ordering::Relaxed);
                assert_ne!(at, 0, "first wake");
            }
        }
        let task = Arc::new(Task(AtomicUsize::new(0)));
        let queue = Queue::default();
        let hold = queue.hold();
        let registry = WakerRegistry::default();
        let waits = [(); 3].map(|()| {
            let slot = queue.register(Waker::from(task.clone()));
            (registry.register(&slot.waker()), slot)
        });
        thread::spawn(move || registry.wake_all()).join().unwrap();
        drop(waits);
        assert_eq!(task.0.load(Ordering::Relaxed), 0);
        assert!(catch_unwind(AssertUnwindSafe(|| drop(hold))).is_err());
        assert_eq!(task.0.load(Ordering::Relaxed), 3);
        assert_eq!(Arc::strong_count(&task), 1);
    }

    #[test]
    fn failing_releases_during_unwind_preserve_original_panic() {
        struct Fails(Arc<AtomicUsize>);
        impl Wake for Fails {
            fn wake(self: Arc<Self>) {
                unreachable!()
            }
        }
        impl Drop for Fails {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
                panic!("release");
            }
        }
        let queue = Queue::default();
        let drops = Arc::new(AtomicUsize::new(0));
        let payload = catch_unwind(AssertUnwindSafe(|| {
            let _hold = queue.hold();
            for _ in 0..2 {
                queue.release(Waker::from(Arc::new(Fails(drops.clone()))));
            }
            panic!("borrow");
        }))
        .unwrap_err();
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"borrow"));
        assert_eq!(drops.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn hold_rejects_borrow_id_exhaustion_without_mutating_active() {
        struct Count(AtomicUsize);
        impl Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let queue = Queue::default();
        let seeded = queue.0.lend_filled(|pending| {
            pending.active.push(Borrow {
                id: u64::MAX - 1,
                batch: SmallVec::new(),
            });
            Hold {
                queue: queue.clone(),
                id: u64::MAX - 1,
            }
        });
        let last = queue.hold();
        assert_eq!(last.id, u64::MAX);
        let task = Arc::new(Count(AtomicUsize::new(0)));
        queue.wake(Waker::from(task.clone()));

        let exhausted = catch_unwind(AssertUnwindSafe(|| queue.hold()));
        assert!(exhausted.is_err());
        let ids: SmallVec<[u64; 3]> = queue
            .0
            .lend_filled(|pending| pending.active.iter().map(|entry| entry.id).collect());
        assert_eq!(ids.as_slice(), &[u64::MAX - 1, u64::MAX]);
        assert_eq!(task.0.load(Ordering::Relaxed), 0);

        drop(last);
        assert_eq!(task.0.load(Ordering::Relaxed), 0);
        drop(seeded);
        assert_eq!(task.0.load(Ordering::Relaxed), 1);
        assert!(queue.0.lend_filled(|pending| pending.active.is_empty()));
    }
}
