//! Withdrawable registrations of wakers ([`WakerRegistry`]): for those who
//! wait for something a connection shares among its streams, the credit of
//! the connection send flow controller or the room of the send buffer
//! budget, and for those who wait for something of the connection itself.
use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::fmt;
use core::task::Waker;
use std::sync::PoisonError;

use crate::sync::{Mutex, MutexGuard};

#[cfg(test)]
mod tests;

/// The registered wakers, by the place of each registration and then by the
/// number it was given. A number is never given twice, so a registration
/// withdrawn after its waker was woken withdraws no other.
#[derive(Default)]
struct Waiting {
    next: u64,
    wakers: BTreeMap<(WaitPlace, u64), Waker>,
    /// Those woken that still have their registration: they have not come back
    /// yet for what they waited for. One is here no more either once a
    /// registration made after it, at the same or a later place, was woken and
    /// dropped: who made that one could give way to it before, or gave up
    /// ([`WakerRegistration::is_woken_ahead`]).
    // Reuse the map nodes on a broadcast. Only the keys matter here.
    woken: BTreeMap<(WaitPlace, u64), Waker>,
    /// The one of `woken` that has the next one woken once it comes back
    /// ([`WakerRegistry::wake_next`]).
    awaited: Option<(WaitPlace, u64)>,
}

/// Where a wait stands among those of its [`WakerRegistry`] (`WaitPlace`):
/// a smaller one is woken earlier. Whoever was woken and has to wait again,
/// as what it waits for went to others, registers at the place it had
/// ([`WakerRegistry::register_at`]), and so stays ahead of those who came
/// later.
///
/// It says nothing about the waits of another registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct WaitPlace(u64);

/// The wakers of those who wait for one thing (`WakerRegistry`), each kept
/// until it is woken or its registration is withdrawn.
///
/// They are under a lock of their own, which takes no other lock; wakers are
/// woken and dropped after it is let go. Withdrawing the registration may destroy its task synchronously.
/// Use a deferred proxy if the executor may reenter an enclosing loan.
#[derive(Default)]
pub struct WakerRegistry {
    waiting: Arc<Mutex<Waiting>>,
}

impl WakerRegistry {
    #[cfg(feature = "test-util")]
    pub(crate) fn exhaust_registrations(&self) {
        lock(&self.waiting).next = u64::MAX;
    }

    /// Keeps `waker` until it is woken or the returned registration is
    /// dropped, at a place after all given before.
    pub fn register(&self, waker: &Waker) -> WakerRegistration {
        self.register_owned(waker.clone())
    }

    /// Register a task cloned before acquiring an outer lock. Ownership
    /// passes directly to the registry without invoking its clone callback.
    pub fn register_owned(&self, waker: Waker) -> WakerRegistration {
        self.register_prepared(&mut Some(waker))
            .expect("prepared task")
    }

    /// Take a prepared task only when the registration commits. An empty
    /// slot returns `None`. If identifier allocation fails, the caller
    /// still owns the task and can release it after its outer lock.
    pub fn register_prepared(&self, task: &mut Option<Waker>) -> Option<WakerRegistration> {
        self.register_where(task, WaitPlace)
    }

    /// Keeps `waker` as [`register`](Self::register) does, at `place`, which
    /// an earlier registration here had ([`WakerRegistration::place`]).
    pub fn register_at(&self, waker: &Waker, place: WaitPlace) -> WakerRegistration {
        self.register_where(&mut Some(waker.clone()), |_| place)
            .expect("prepared task")
    }

    /// Keeps `waker` at the place `choose` gives for the number of the
    /// registration.
    fn register_where(
        &self,
        waker: &mut Option<Waker>,
        choose: impl FnOnce(u64) -> WaitPlace,
    ) -> Option<WakerRegistration> {
        waker.as_ref()?;
        let mut waiting = lock(&self.waiting);
        let number = waiting.next;
        let Some(next) = number.checked_add(1) else {
            drop(waiting);
            panic!("waker registration identifiers exhausted");
        };
        waiting.next = next;
        let place = choose(number);
        waiting
            .wakers
            .insert((place, number), waker.take().expect("prepared task"));
        drop(waiting);
        Some(WakerRegistration {
            waiting: Arc::clone(&self.waiting),
            place,
            number,
        })
    }

    /// Wakes every registered waker once, in the order of their places, and
    /// at one place in the order they were registered; none stays registered.
    pub fn wake_all(&self) {
        self.wake_all_with(Waker::wake);
    }

    /// Like [`Self::wake_all`], handing each selected task to the lender
    /// for final delivery after releasing the registry lock.
    pub fn wake_all_with(&self, notify: impl Fn(Waker)) {
        let (first, rest) = {
            let mut waiting = lock(&self.waiting);
            if waiting.wakers.is_empty() {
                return;
            }
            // Move the tasks out in order, retaining the place index. No
            // second tree is built, even for waits that never ask their place.
            let mut selected = core::mem::take(&mut waiting.wakers);
            let mut tasks = selected
                .values_mut()
                .map(|task| core::mem::replace(task, Waker::noop().clone()));
            // One waiter needs no allocation for the batch.
            let first = tasks.next().expect("nonempty above");
            let rest = tasks.collect::<Vec<_>>();
            waiting.woken = selected;
            waiting.awaited = None;
            (first, rest)
        };
        // If any callback panics the remaining notifications still run,
        // with the registry already unlocked.
        let mut failure = None;
        for task in core::iter::once(first).chain(rest) {
            if let Err(payload) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| notify(task)))
            {
                if failure.is_none() && !std::thread::panicking() {
                    failure = Some(payload);
                } else if let Err(nested) =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(payload)))
                {
                    core::mem::forget(nested);
                }
            }
        }
        if !std::thread::panicking()
            && let Some(payload) = failure
        {
            std::panic::resume_unwind(payload);
        }
    }

    /// Wakes the registered waker with the first place, unless the one woken
    /// last this way has not come back yet: whoever comes back has the next one
    /// woken.
    pub(crate) fn wake_next(&self) {
        let waiting = lock(&self.waiting);
        if waiting.awaited.is_none() {
            wake_first(waiting);
        }
    }

    /// Wakes the registered waker with the first place, whether or not those
    /// woken before came back: the next one waits for this one alone.
    pub(crate) fn wake_another(&self) {
        wake_first(lock(&self.waiting));
    }

    /// How many wakers are registered.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        lock(&self.waiting).wakers.len()
    }
}

impl fmt::Debug for WakerRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WakerRegistry").finish_non_exhaustive()
    }
}

/// One registration of a waker in a [`WakerRegistry`]
/// (`WakerRegistration`). The waker is woken at most once; dropping
/// the registration before that withdraws it, and nothing keeps the waker
/// any more. Dropping it afterwards tells the others woken that whoever made
/// it came back ([`is_woken_ahead`](Self::is_woken_ahead)).
#[must_use = "dropping a registration withdraws it"]
pub struct WakerRegistration {
    waiting: Arc<Mutex<Waiting>>,
    place: WaitPlace,
    number: u64,
}

impl WakerRegistration {
    /// The place it has among those registered, to register at again
    /// ([`WakerRegistry::register_at`]).
    pub fn place(&self) -> WaitPlace {
        self.place
    }

    /// Whether another registration at an earlier place, or made before it at
    /// the same one, was woken too, and still is there: whoever made it has not
    /// come back yet. An executor may run the task woken last first, so whoever
    /// finds itself ahead of its turn can give way.
    ///
    /// Once a registration that was woken is dropped, nothing is said any more
    /// of those made before it at the same or an earlier place, and once all are
    /// woken ([`WakerRegistry::wake_all`]), nothing of those woken before.
    pub fn is_woken_ahead(&self) -> bool {
        let this = (self.place, self.number);
        let waiting = lock(&self.waiting);
        waiting
            .woken
            .first_key_value()
            .is_some_and(|(first, _)| *first < this)
            && waiting.woken.contains_key(&this)
    }
}

impl Drop for WakerRegistration {
    fn drop(&mut self) {
        // the lock is let go before the waker is dropped, which may run the
        // code of whoever made it
        let this = (self.place, self.number);
        let mut waiting = lock(&self.waiting);
        let waker = waiting.wakers.remove(&this);
        if waiting.woken.remove(&this).is_some() {
            waiting
                .woken
                .extract_if(..this, |other, _| other.1 < this.1)
                .for_each(drop);
        }
        if waiting.awaited == Some(this) {
            waiting.awaited = None;
        }
        drop(waiting);
        if std::thread::panicking() {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(waker)));
        } else {
            drop(waker);
        }
    }
}

impl fmt::Debug for WakerRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WakerRegistration").finish_non_exhaustive()
    }
}

/// Wakes the registered waker with the first place, once the lock is let go.
fn wake_first(mut waiting: MutexGuard<'_, Waiting>) {
    let Some((this, waker)) = waiting.wakers.pop_first() else {
        return;
    };
    waiting.woken.insert(this, Waker::noop().clone());
    waiting.awaited = Some(this);
    drop(waiting);
    if std::thread::panicking() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| waker.wake()));
    } else {
        waker.wake();
    }
}

fn lock(waiting: &Mutex<Waiting>) -> MutexGuard<'_, Waiting> {
    waiting.lock().unwrap_or_else(PoisonError::into_inner)
}
