//! Withdrawable registrations of wakers ([`WakerRegistry`]): for those who
//! wait for something a connection shares among its streams, the credit of
//! the connection send flow controller or the room of the send buffer
//! budget, and for those who wait for something of the connection itself.
use core::fmt;
use core::task::Waker;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[cfg(test)]
mod tests;

/// The registered wakers, by the number each registration was given. A
/// number is never given twice, so a registration withdrawn after its waker
/// was woken withdraws no other.
#[derive(Default)]
struct Waiting {
    next: u64,
    wakers: BTreeMap<u64, Waker>,
}

/// The wakers of those who wait for one thing (`WakerRegistry`), each kept
/// until it is woken or its registration is withdrawn.
///
/// They are under a lock of their own, which takes no other lock; wakers are
/// woken and dropped after it is let go. So a registration can be dropped
/// anywhere, also while what the registry belongs to is borrowed.
#[derive(Default)]
pub struct WakerRegistry {
    waiting: Arc<Mutex<Waiting>>,
}

impl WakerRegistry {
    /// Keeps `waker` until it is woken or the returned registration is
    /// dropped.
    pub fn register(&self, waker: &Waker) -> WakerRegistration {
        let waker = waker.clone();
        let mut waiting = lock(&self.waiting);
        let number = waiting.next;
        waiting.next += 1;
        waiting.wakers.insert(number, waker);
        drop(waiting);
        WakerRegistration {
            waiting: Arc::clone(&self.waiting),
            number,
        }
    }

    /// Wakes every registered waker once, in the order they were
    /// registered; none stays registered.
    pub fn wake_all(&self) {
        let wakers = {
            let mut waiting = lock(&self.waiting);
            if waiting.wakers.is_empty() {
                return;
            }
            core::mem::take(&mut waiting.wakers)
        };
        for waker in wakers.into_values() {
            waker.wake();
        }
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
/// any more. Dropping it afterwards changes nothing.
#[must_use = "dropping a registration withdraws it"]
pub struct WakerRegistration {
    waiting: Arc<Mutex<Waiting>>,
    number: u64,
}

impl Drop for WakerRegistration {
    fn drop(&mut self) {
        // the lock is let go before the waker is dropped, which may run the
        // code of whoever made it
        let waker = lock(&self.waiting).wakers.remove(&self.number);
        drop(waker);
    }
}

impl fmt::Debug for WakerRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WakerRegistration").finish_non_exhaustive()
    }
}

fn lock(waiting: &Mutex<Waiting>) -> MutexGuard<'_, Waiting> {
    waiting.lock().unwrap_or_else(PoisonError::into_inner)
}
