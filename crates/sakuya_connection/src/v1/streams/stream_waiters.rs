//! The tasks that wait to open a stream at the peer's `MAX_STREAMS` limit or
//! to accept one, first come first woken, and the registration each keeps so
//! that a dropped wait leaves nothing behind.

use alloc::vec::Vec;
use core::task::Waker;

use sakuya_wire_v1::stream_id::Directionality;

/// The registration of a task that waits to open or to accept a stream
/// (`StreamWaiterToken`), which withdraws it
/// ([`SelectedStreamAccess::cancel_wait`](super::owner::SelectedStreamAccess::cancel_wait)).
///
/// It stays with the wait after the wait was woken: a woken wait that is
/// given up passes its wake on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamWaiterToken {
    pub(super) wait: StreamWait,
    pub(super) directionality: Directionality,
    pub(super) key: WaiterKey,
}

/// What a task waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StreamWait {
    /// To open a stream of this side.
    Open,
    /// To accept a stream of the peer.
    Accept,
}

/// How a try to open or to accept a stream waits when there is none
/// (`StreamWaiter`): with the waker of its task, and the place its
/// registration is kept in between two tries.
pub struct StreamWaiter<'a> {
    pub(super) token: &'a mut Option<StreamWaiterToken>,
    pub(super) waker: &'a Waker,
}

impl<'a> StreamWaiter<'a> {
    /// A wait with `waker` whose registration is kept in `token`, `None` at
    /// first. The same `token` goes with every try of one wait, and is
    /// handed to [`SelectedStreamAccess::cancel_wait`](super::owner::SelectedStreamAccess::cancel_wait)
    /// if the wait is given up.
    ///
    /// A wait is for one operation and one directionality. A `token` is not
    /// used for another before its wait is over: its registration would stay
    /// in the queue it is in, with nothing left to withdraw it.
    /// When passed directly to a borrowed set, prepare the waker before
    /// borrowing. Its clone callback must not reenter that set or connection.
    pub fn new(token: &'a mut Option<StreamWaiterToken>, waker: &'a Waker) -> Self {
        Self { token, waker }
    }

    /// The set keeps no registration any more, as its layer ended.
    pub(super) fn forget(self) {
        *self.token = None;
    }
}

/// The place of a waiter in its queue, never given to another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct WaiterKey {
    index: usize,
    generation: u64,
}

enum Slot {
    Vacant {
        next_free: Option<usize>,
    },
    Occupied {
        generation: u64,
        waker: Waker,
        prev: Option<usize>,
        next: Option<usize>,
    },
}

/// A queue of waiting tasks (`StreamWaiters`), with insertion, replacement
/// of a waker in its place, withdrawal, and taking from the front in O(1).
///
/// It wakes and drops no waker itself: each is given to the caller, who does
/// it under no lock.
#[derive(Default)]
pub(super) struct StreamWaiters {
    slots: Vec<Slot>,
    free_head: Option<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    len: usize,
    /// Counts up, so that a key never names another waiter in a slot used
    /// again, even after the slots were cleared.
    next_generation: u64,
}

impl StreamWaiters {
    /// How many tasks wait.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.len
    }

    /// Keep `waker` in the place `key` names if it still waits there, or at
    /// the end; its place, and the waker it took the place of.
    #[must_use]
    pub(super) fn register(
        &mut self,
        key: Option<WaiterKey>,
        waker: &Waker,
    ) -> (WaiterKey, Option<Waker>) {
        if let Some(key) = key
            && let Some(Slot::Occupied {
                generation,
                waker: kept,
                ..
            }) = self.slots.get_mut(key.index)
            && *generation == key.generation
        {
            let replaced =
                (!kept.will_wake(waker)).then(|| core::mem::replace(kept, waker.clone()));
            return (key, replaced);
        }
        (self.push_back(waker.clone()), None)
    }

    /// Take out the waiter `key` names, if it still waits.
    #[must_use]
    pub(super) fn remove(&mut self, key: WaiterKey) -> Option<Waker> {
        let waits = matches!(
            self.slots.get(key.index),
            Some(Slot::Occupied { generation, .. }) if *generation == key.generation
        );
        waits.then(|| self.unlink_and_free(key.index))
    }

    /// Take up to `count` waiters from the front, in order.
    #[must_use]
    pub(super) fn take_up_to(&mut self, count: usize) -> Vec<Waker> {
        let take = count.min(self.len);
        let mut out = Vec::with_capacity(take);
        for _ in 0..take {
            let Some(waker) = self.pop_front() else {
                break;
            };
            out.push(waker);
        }
        out
    }

    /// Take every waiter, in order.
    #[must_use]
    pub(super) fn take_all(&mut self) -> Vec<Waker> {
        self.take_up_to(self.len)
    }

    /// Take the waiter that waited longest, if any.
    #[must_use]
    pub(super) fn pop_front(&mut self) -> Option<Waker> {
        let head = self.head?;
        Some(self.unlink_and_free(head))
    }

    fn push_back(&mut self, waker: Waker) -> WaiterKey {
        let generation = self.next_generation;
        let Some(next) = generation.checked_add(1) else {
            panic!("stream waiter identifiers exhausted")
        };
        self.next_generation = next;
        let prev = self.tail;
        let slot = Slot::Occupied {
            generation,
            waker,
            prev,
            next: None,
        };
        let index = if let Some(free) = self.free_head {
            let Slot::Vacant { next_free } = core::mem::replace(&mut self.slots[free], slot) else {
                unreachable!("free_head must point to a vacant slot");
            };
            self.free_head = next_free;
            free
        } else {
            self.slots.push(slot);
            self.slots.len() - 1
        };
        if let Some(prev_idx) = prev {
            if let Slot::Occupied { next, .. } = &mut self.slots[prev_idx] {
                *next = Some(index);
            }
        } else {
            self.head = Some(index);
        }
        self.tail = Some(index);
        self.len += 1;
        WaiterKey { index, generation }
    }

    fn unlink_and_free(&mut self, index: usize) -> Waker {
        let Slot::Occupied {
            waker, prev, next, ..
        } = core::mem::replace(
            &mut self.slots[index],
            Slot::Vacant {
                next_free: self.free_head,
            },
        )
        else {
            unreachable!("caller verified slot is occupied");
        };
        self.free_head = Some(index);
        match prev {
            Some(prev_idx) => {
                if let Slot::Occupied {
                    next: prev_next, ..
                } = &mut self.slots[prev_idx]
                {
                    *prev_next = next;
                }
            }
            None => self.head = next,
        }
        match next {
            Some(next_idx) => {
                if let Slot::Occupied {
                    prev: next_prev, ..
                } = &mut self.slots[next_idx]
                {
                    *next_prev = prev;
                }
            }
            None => self.tail = prev,
        }
        self.len -= 1;
        if self.len == 0 {
            if self.slots.capacity() > 64 {
                self.slots = Vec::new();
            } else {
                self.slots.clear();
            }
            self.free_head = None;
        }
        waker
    }
}
