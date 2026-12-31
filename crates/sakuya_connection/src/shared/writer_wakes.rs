//! A connection's pending writer notifications. The driver, a borrowed
//! application slot and an owned stream handle hold the same queue across
//! their respective borrows. Only acquired borrows participate. A later
//! borrow cannot delay notifications selected before it entered.

use alloc::{sync::Arc, task::Wake};
use core::task::Waker;
use sakuya_stream_v1::waker_registration::{WakerRegistration, WakerRegistry};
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
    WakeRef(Arc<DeferredTask>),
    Release(Waker),
    Broadcast(WakerRegistry),
}

impl Notification {
    fn deliver(self, queue: *const ()) {
        match self {
            Self::Wake(task) => selected(queue, Target::of(&task), || task.wake()),
            Self::WakeRef(task) => task.finish(),
            Self::Release(task) => selected(queue, Target::of(&task), || drop(task)),
            Self::Broadcast(registry) => {
                registry.wake_all_with(|task| Self::Wake(task).deliver(queue))
            }
        }
    }
}

// Compare both components of the actual Waker created for a proxy. The
// addresses are identity tokens only. A typed WakeRef never passes through
// a Waker, so its final release can name the proxy directly.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Waker { data: usize, vtable: usize },
    Direct(usize),
}

impl Target {
    fn of(task: &Waker) -> Self {
        Self::Waker {
            data: task.data().addr(),
            vtable: core::ptr::from_ref(task.vtable()).addr(),
        }
    }
}

type Selection = Option<(*const (), Target)>;
std::thread_local! {
    static SELECTED: core::cell::Cell<Selection> = const {core::cell::Cell::new(None)};
}

/// Records the identity before the first handle escapes. Drop needs the
/// same check as wake, even when there is no longer an Arc to clone.
#[derive(Default)]
pub(crate) struct Proxy(std::sync::OnceLock<Target>);

impl Proxy {
    pub(crate) fn waker<T: Wake + Send + Sync + 'static>(&self, owner: &Arc<T>) -> Waker {
        let task = Waker::from(owner.clone());
        self.0.get_or_init(|| Target::of(&task));
        task
    }

    fn direct(&self) -> Target {
        Target::Direct(core::ptr::from_ref(self).addr())
    }

    fn selected_queue(&self) -> Option<*const ()> {
        let (queue, target) = SELECTED.try_with(core::cell::Cell::get).ok()??;
        (target == self.direct() || self.0.get() == Some(&target)).then_some(queue)
    }

    // A queue-independent observer forwards only the current selection.
    pub(crate) fn wake_by_ref(&self, task: &Waker) {
        if let Some(queue) = self.selected_queue() {
            selected(queue, Target::of(task), || task.wake_by_ref());
        } else {
            task.wake_by_ref();
        }
    }

    pub(crate) fn release(&self, task: Waker) {
        // The enclosing delivery owns a normal release failure. A wake
        // already unwinding through this proxy must keep its original panic.
        isolate(|| {
            if let Some(queue) = self.selected_queue() {
                Notification::Release(task).deliver(queue);
            } else {
                drop(task);
            }
        });
    }
}

fn selected(queue: *const (), id: Target, call: impl FnOnce()) {
    struct Restore(Selection);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = SELECTED.try_with(|slot| slot.set(self.0));
        }
    }
    let previous = SELECTED
        .try_with(|slot| slot.replace(Some((queue, id))))
        .ok()
        .flatten();
    let _restore = Restore(previous);
    call();
}

/// A cleanup callback may fail normally. During unwind preserve the
/// original failure and allow the remaining cleanup to run.
pub(crate) fn isolate<R>(call: impl FnOnce() -> R) -> Option<R> {
    if std::thread::panicking() {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(call)) {
            Ok(result) => Some(result),
            Err(payload) => {
                discard(payload);
                None
            }
        }
    } else {
        Some(call())
    }
}

fn discard(payload: Box<dyn core::any::Any + Send>) {
    if let Err(nested) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(payload))) {
        core::mem::forget(nested);
    }
}

/// Each notification runs even if an earlier one failed. A guard dropped
/// normally still owes the caller the first panic. Only an unwind already
/// in progress takes precedence over it.
#[derive(Default)]
pub(crate) struct WakeBatch {
    first: Option<Box<dyn core::any::Any + Send>>,
}

impl WakeBatch {
    pub(crate) fn run(&mut self, notify: impl FnOnce()) {
        if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(notify)) {
            if self.first.is_none() && !std::thread::panicking() {
                self.first = Some(payload);
            } else {
                discard(payload);
            }
        }
    }

    pub(crate) fn wake(&mut self, task: Waker) {
        self.run(|| Notification::Wake(task).deliver(core::ptr::null()));
    }
}

impl Drop for WakeBatch {
    fn drop(&mut self) {
        if let Some(payload) = self.first.take() {
            if std::thread::panicking() {
                discard(payload);
            } else {
                std::panic::resume_unwind(payload);
            }
        }
    }
}

pub(crate) fn wake_each(tasks: impl IntoIterator<Item = Waker>) {
    let mut batch = WakeBatch::default();
    for task in tasks {
        batch.wake(task);
    }
}

fn deliver(queue: *const (), batch: impl IntoIterator<Item = Notification>) {
    let mut wakes = WakeBatch::default();
    for item in batch {
        wakes.run(|| item.deliver(queue));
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
        deliver(self.queue.0.identity(), ready);
    }
}

impl Queue {
    /// Acquire inside the lender's callback. The caller keeps the guard
    /// outside it, so the wrapper unlocks before any notifications run.
    pub(crate) fn hold(&self) -> Hold {
        // An executor callback may reenter the driver or an application
        // slot. Revoke its selection before the new loan does any work.
        // Only the enclosing delivery frame can restore its caller's token.
        let _ = SELECTED.try_with(|slot| slot.set(None));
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
        deliver(self.0.identity(), ready);
    }

    fn selected(&self, proxy: &Proxy) -> bool {
        proxy.selected_queue() == Some(self.0.identity())
    }

    // Preserve ownership through a chain of proxies, including the final
    // release of a Held task after a by-reference wake.
    fn forward(&self, proxy: &Proxy, action: Notification) {
        if self.selected(proxy) {
            action.deliver(self.0.identity());
        } else {
            self.submit(action);
        }
    }

    pub(crate) fn forward_wake(&self, proxy: &Proxy, task: Waker) {
        self.forward(proxy, Notification::Wake(task));
    }

    pub(crate) fn forward_release(&self, proxy: &Proxy, task: Waker) {
        isolate(|| self.forward(proxy, Notification::Release(task)));
    }

    pub(crate) fn wake(&self, task: Waker) {
        self.submit(Notification::Wake(task));
    }

    /// Select every task before running any callback, including without a lender.
    pub(crate) fn wake_batch(&self, mut tasks: impl Iterator<Item = Waker>) {
        let Some(first) = tasks.next() else {
            return;
        };
        let _batch = self.hold();
        self.wake(first);
        for task in tasks {
            self.wake(task);
        }
    }

    pub(crate) fn release(&self, task: Waker) {
        self.submit(Notification::Release(task));
    }

    pub(crate) fn broadcast(&self, registry: WakerRegistry) {
        self.submit(Notification::Broadcast(registry));
    }

    pub(crate) fn deferred_task(&self, task: Waker) -> Arc<DeferredTask> {
        Arc::new(DeferredTask {
            proxy: Proxy::default(),
            task: Some(task),
            queue: self.clone(),
        })
    }

    /// Clone before locking a direction. The registry only sees the Arc.
    /// Cancellation still removes its entry immediately, including when
    /// a borrowed future is dropped inside a connection operation.
    pub(crate) fn terminal_task(&self, task: &Waker) -> Waker {
        self.deferred_task(task.clone()).waker()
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

/// Delivery for one connection. Extensions obtain this from
/// [`ConnectionHandleState::deferred_wakes`](crate::v1::application_handles::connection::ConnectionHandleState::deferred_wakes)
/// during a loan. Clones share the same pending notifications.
/// The shared driver, library handle entries, shared application slots,
/// direct `ConnectionDriver` loan entries, and blanket
/// [`SharedConnection::with`](super::SharedConnection::with)
/// hold notifications until their enclosing borrows return or unwind.
/// Calling a custom wrapper directly without an enclosing protected entry
/// does not install a hold. Delivery may then be synchronous. Release
/// private locks before submitting.
/// A later loan does not inherit an earlier selection.
#[derive(Clone)]
pub struct DeferredWakes(pub(crate) Queue);

impl core::fmt::Debug for DeferredWakes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeferredWakes").finish_non_exhaustive()
    }
}

impl DeferredWakes {
    /// Exercise a synchronous loan on this connection's notification queue
    /// in tests. Holds new notifications until return or unwind, without
    /// locking the driver or delaying an earlier loan's selections.
    #[cfg(feature = "test-util")]
    pub fn with_loan<R>(&self, op: impl FnOnce() -> R) -> R {
        let _hold = self.0.hold();
        op()
    }

    /// Wake a selected task.
    pub fn wake(&self, task: Waker) {
        self.0.wake(task);
    }

    /// Release a replaced or cancelled task without waking it.
    pub fn release(&self, task: Waker) {
        self.0.release(task);
    }

    /// Register an executor task for a subsequent [`Self::broadcast`].
    /// Withdrawal releases it through this connection even if the batch
    /// has already been transferred. Clone the task before the loan.
    pub fn register(&self, registry: &WakerRegistry, task: Waker) -> WakerRegistration {
        registry.register(&self.wrap(task))
    }

    /// Transfer a detached batch. Withdrawal before selection by the
    /// registry cancels a wait. Use [`Self::register`] or [`Self::wrap`]
    /// for every registration that can be cancelled under a loan. A raw
    /// registration's destructor is outside the control of this method.
    pub fn broadcast(&self, batch: WakerRegistry) {
        self.0.broadcast(batch);
    }

    /// A proxy whose clones, notifications and final release are safe inside
    /// a loan. Clone the executor waker before borrowing the connection.
    pub fn wrap(&self, task: Waker) -> Waker {
        self.0.deferred_task(task).waker()
    }
}

pub(crate) struct DeferredTask {
    proxy: Proxy,
    task: Option<Waker>,
    queue: Queue,
}

impl DeferredTask {
    fn waker(self: Arc<Self>) -> Waker {
        self.proxy.waker(&self)
    }

    fn finish(self: Arc<Self>) {
        // A by-reference wake may still have a retained registration.
        // If this is the final reference, release it in the same delivery.
        let queue = self.queue.0.identity();
        selected(queue, self.proxy.direct(), move || {
            let target = self.task.as_ref().expect("registered task");
            selected(queue, Target::of(target), || target.wake_by_ref());
        });
    }

    pub(crate) fn will_wake(&self, other: &Waker) -> bool {
        self.task.as_ref().is_some_and(|task| task.will_wake(other))
    }
}

impl Wake for DeferredTask {
    fn wake(self: Arc<Self>) {
        if self.queue.selected(&self.proxy) {
            self.finish();
        } else {
            self.queue.clone().submit(Notification::WakeRef(self));
        }
    }
}

impl Drop for DeferredTask {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            self.queue.forward_release(&self.proxy, task);
        }
    }
}

#[derive(Default)]
struct Slot {
    proxy: Proxy,
    queue: Option<Queue>,
    task: RetainedCell<Waker>,
}

impl Wake for Slot {
    fn wake(self: Arc<Self>) {
        let task = self.task.take();
        if let Some(task) = task {
            self.queue
                .as_ref()
                .expect("registered")
                .forward_wake(&self.proxy, task);
        }
    }
}

/// Dropped after the registry registration, outside the part's lock.
pub(crate) struct Registration(Option<Arc<Slot>>);

impl Registration {
    pub(crate) fn waker(&self) -> Waker {
        let slot = self.0.as_ref().expect("live registration");
        slot.proxy.waker(slot)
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
mod panic_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        panic::{AssertUnwindSafe, catch_unwind},
        sync::atomic::{AtomicUsize, Ordering},
        thread,
    };

    #[test]
    fn an_adapter_sharing_the_proxy_address_cannot_wake_or_release_inside_a_new_loan() {
        use core::task::{RawWaker, RawWakerVTable};
        struct Probe(Arc<AtomicUsize>);
        impl Wake for Probe {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        impl Drop for Probe {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        thread_local! {
            static CALLBACK: core::cell::Cell<Option<Box<dyn FnOnce()>>> = const {core::cell::Cell::new(None)};
        }
        fn run(_: *const ()) {
            if let Some(callback) = CALLBACK.take() {
                callback();
            }
        }
        static TABLE: RawWakerVTable =
            RawWakerVTable::new(|data| RawWaker::new(data, &TABLE), run, run, |_| {});
        for wake in [false, true] {
            let wakes = DeferredWakes(Queue::default());
            let calls = Arc::new(AtomicUsize::new(0));
            let proxy = wakes.wrap(Waker::from(Arc::new(Probe(calls.clone()))));
            // SAFETY: the adapter never dereferences data. Each thread has
            // its own callback, which owns the proxy until invocation.
            let adapter = unsafe { Waker::from_raw(RawWaker::new(proxy.data(), &TABLE)) };
            assert!(!proxy.will_wake(&adapter));
            let queue = wakes.0.clone();
            let seen = calls.clone();
            CALLBACK.set(Some(Box::new(move || {
                let loan = queue.hold();
                if wake {
                    proxy.wake_by_ref();
                    assert_eq!(seen.load(Ordering::Relaxed), 0);
                }
                drop(proxy);
                assert_eq!(seen.load(Ordering::Relaxed), 0);
                drop(loan);
                assert_eq!(seen.load(Ordering::Relaxed), 1 + usize::from(wake));
            })));
            let loan = wakes.0.hold();
            wakes.wake(adapter);
            assert_eq!(calls.load(Ordering::Relaxed), 0);
            drop(loan);
            assert_eq!(calls.load(Ordering::Relaxed), 1 + usize::from(wake));
        }
    }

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

    #[derive(Default)]
    struct Counter(AtomicUsize);
    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn cancellation_before_selection_and_last_proxy_release_respect_the_loan() {
        let wakes = DeferredWakes(Queue::default());
        let task = Arc::new(Counter::default());
        for inside in [false, true] {
            let registry = WakerRegistry::default();
            let wait = wakes.register(&registry, Waker::from(task.clone()));
            let loan = inside.then(|| wakes.0.hold());
            if inside {
                wakes.broadcast(registry);
                drop(wait);
                assert_eq!(Arc::strong_count(&task), 2);
            } else {
                drop(wait);
                assert_eq!(Arc::strong_count(&task), 1);
                wakes.broadcast(registry);
            }
            drop(loan);
            assert_eq!(Arc::strong_count(&task), 1);
            assert_eq!(task.0.load(Ordering::Relaxed), 0);
        }
        let proxy = wakes.wrap(Waker::from(task.clone()));
        let copies = [proxy.clone(), proxy.clone()];
        let hold = wakes.0.hold();
        drop(proxy);
        copies[0].wake_by_ref();
        drop(copies);
        assert_eq!(task.0.load(Ordering::Relaxed), 0);
        assert_eq!(Arc::strong_count(&task), 2);
        drop(hold);
        assert_eq!(task.0.load(Ordering::Relaxed), 1);
        assert_eq!(Arc::strong_count(&task), 1);
    }

    #[test]
    fn a_different_connection_still_protects_its_proxy() {
        let first = DeferredWakes(Queue::default());
        let second = DeferredWakes(Queue::default());
        let task = Arc::new(Counter::default());
        let hold = second.0.hold();
        first.wake(second.wrap(Waker::from(task.clone())));
        assert_eq!(task.0.load(Ordering::Relaxed), 0);
        drop(hold);
        assert_eq!(task.0.load(Ordering::Relaxed), 1);
        assert_eq!(Arc::strong_count(&task), 1);
    }

    #[test]
    fn discarding_a_later_panic_payload_cannot_replace_the_first_failure() {
        struct Fails(bool);
        struct Payload;
        impl Drop for Payload {
            fn drop(&mut self) {
                std::panic::panic_any(Payload);
            }
        }
        impl Wake for Fails {
            fn wake(self: Arc<Self>) {
                if self.0 {
                    panic!("first wake")
                }
                std::panic::panic_any(Payload);
            }
        }
        for unwind in [false, true] {
            let queue = Queue::default();
            let last = Arc::new(Counter::default());
            let error = catch_unwind(AssertUnwindSafe(|| {
                let _loan = queue.hold();
                queue.wake(Waker::from(Arc::new(Fails(true))));
                queue.wake(Waker::from(Arc::new(Fails(false))));
                queue.wake(Waker::from(last.clone()));
                if unwind {
                    panic!("borrow")
                }
            }))
            .unwrap_err();
            assert_eq!(
                error.downcast_ref::<&str>().copied(),
                Some(if unwind { "borrow" } else { "first wake" })
            );
            assert_eq!(last.0.load(Ordering::Relaxed), 1);
        }
    }
}
