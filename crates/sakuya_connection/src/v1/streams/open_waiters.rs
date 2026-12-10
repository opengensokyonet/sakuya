//! FIFO waiter queue with O(1) generational handles for tasks waiting to
//! open local streams when at the peer's `MAX_STREAMS` limit.

use alloc::vec::Vec;
use core::task::Waker;

/// An opaque handle identifying a pending open-stream wait entry in
/// [`OpenWaiters`].
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenWaiterToken {
    index: usize,
    generation: u64,
}

/// How an open-stream attempt provides its waker when blocked at the limit.
pub(super) enum OpenWaiter<'a> {
    /// Non-blocking try (`try_open_*`); no waker is recorded.
    None,
    /// Legacy untokenized registration from [`super::StreamSet::open_held`].
    Unkeyed(&'a Waker),
    /// Tokenized registration from a cancellable open future.
    Keyed {
        token: &'a mut Option<OpenWaiterToken>,
        waker: &'a Waker,
    },
}

impl<'a> From<Option<&'a Waker>> for OpenWaiter<'a> {
    fn from(waker: Option<&'a Waker>) -> Self {
        match waker {
            Some(waker) => Self::Unkeyed(waker),
            None => Self::None,
        }
    }
}

enum Slot {
    Vacant {
        next_free: Option<usize>,
    },
    Occupied {
        generation: u64,
        waker: Waker,
        keyed: bool,
        prev: Option<usize>,
        next: Option<usize>,
    },
}

/// FIFO queue of open-stream waiters with O(1) insertion, in-place waker
/// replacement, cancellation, and prefix popping.
#[derive(Default)]
pub(super) struct OpenWaiters {
    slots: Vec<Slot>,
    free_head: Option<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    len: usize,
    /// Monotonic counter so tokens never collide with reused slots even after
    /// the backing `Vec` is cleared.
    next_generation: u64,
}

impl OpenWaiters {
    /// How many waiters are currently queued.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.len
    }

    /// Registers or updates the waker for a cancellable future in O(1) time.
    pub(super) fn register(&mut self, token: &mut Option<OpenWaiterToken>, waker: &Waker) {
        if let Some(existing) = *token
            && let Some(Slot::Occupied {
                generation,
                waker: kept,
                ..
            }) = self.slots.get_mut(existing.index)
            && *generation == existing.generation
        {
            if !kept.will_wake(waker) {
                *kept = waker.clone();
            }
            return;
        }
        *token = Some(self.push_back(waker.clone(), true));
    }

    /// Appends an untokenized waker in O(1) time, skipping an immediate
    /// duplicate at the tail.
    pub(super) fn register_unkeyed(&mut self, waker: &Waker) {
        if let Some(tail) = self.tail
            && let Some(Slot::Occupied {
                waker: kept,
                keyed: false,
                ..
            }) = self.slots.get(tail)
            && kept.will_wake(waker)
        {
            return;
        }
        let _ = self.push_back(waker.clone(), false);
    }

    /// Removes the waiter identified by `token` if it is still queued,
    /// returning whether an entry was removed.
    pub(super) fn remove(&mut self, token: OpenWaiterToken) -> bool {
        let is_occupied = matches!(
            self.slots.get(token.index),
            Some(Slot::Occupied { generation, .. }) if *generation == token.generation
        );
        if !is_occupied {
            return false;
        }
        drop(self.unlink_and_free(token.index));
        true
    }

    /// Pops up to `count` waiters from the front in FIFO order.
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

    /// Pops all queued waiters in FIFO order.
    pub(super) fn take_all(&mut self) -> Vec<Waker> {
        self.take_up_to(self.len)
    }

    /// Pops the oldest queued waiter, if any.
    pub(super) fn pop_front(&mut self) -> Option<Waker> {
        let head = self.head?;
        Some(self.unlink_and_free(head))
    }

    fn push_back(&mut self, waker: Waker, keyed: bool) -> OpenWaiterToken {
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1);
        let prev = self.tail;
        let index = if let Some(free) = self.free_head {
            let Slot::Vacant { next_free } = self.slots[free] else {
                unreachable!("free_head must point to a vacant slot");
            };
            self.free_head = next_free;
            self.slots[free] = Slot::Occupied {
                generation,
                waker,
                keyed,
                prev,
                next: None,
            };
            free
        } else {
            let index = self.slots.len();
            self.slots.push(Slot::Occupied {
                generation,
                waker,
                keyed,
                prev,
                next: None,
            });
            index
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
        OpenWaiterToken { index, generation }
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
