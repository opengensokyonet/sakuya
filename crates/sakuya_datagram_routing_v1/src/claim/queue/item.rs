//! A queue of whole items, bounded by their number, for the tests of routing:
//! it carries the unclaimed work of a routing domain to the test that plays
//! the reflow driver.

use alloc::collections::VecDeque;
use alloc::rc::{Rc, Weak};
use core::cell::RefCell;
use core::fmt;
use core::num::NonZeroUsize;
use core::task::{Context, Poll, Waker};

use snafu::{Snafu, ensure};

/// The fewest slots an item queue keeps once the receiver has taken every
/// item.
const MIN_SLOTS_KEPT_WHEN_EMPTY: usize = 4;

/// The state of a queue of whole items, bounded by their number, which a
/// receiver takes from and posters reach through a weak reference
/// (`ItemQueueState`); it carries the unclaimed work of a routing domain.
///
/// None of its methods drops an item or wakes a task, so that a queue can do
/// both after it lets go of the state.
///
/// The items lie in a deque that grows as they come, up to the capacity;
/// nothing is set aside in advance. Each time the receiver has taken every
/// item, the deque shrinks to the room the stretch just taken needed: its
/// deepest length rounded up to a power of two, and at least four slots.
pub struct ItemQueueState<T> {
    items: VecDeque<T>,
    /// The most items queued at once since the deque was last emptied.
    deepest: usize,
    /// The queue was dropped: nothing is queued any more.
    closed: bool,
    /// The receiver waiting for an item.
    waker: Option<Waker>,
    capacity: usize,
}

impl<T> ItemQueueState<T> {
    /// The largest capacity a queue can have.
    pub const MAX_CAPACITY: usize = usize::MAX >> 3;

    /// The state of an open, empty queue that holds at most `capacity`
    /// items.
    ///
    /// # Errors
    ///
    /// [`QueueCapacityError`] if `capacity` exceeds
    /// [`MAX_CAPACITY`](Self::MAX_CAPACITY).
    pub fn new(capacity: NonZeroUsize) -> Result<Self, QueueCapacityError> {
        ensure!(
            capacity.get() <= Self::MAX_CAPACITY,
            QueueCapacitySnafu { capacity }
        );
        Ok(Self {
            items: VecDeque::new(),
            deepest: 0,
            closed: false,
            waker: None,
            capacity: capacity.get(),
        })
    }

    /// Queues `item`, unless the queue is closed or full: then the item
    /// comes back. On success, the waker of the receiver that waited, which
    /// the caller wakes.
    ///
    /// # Errors
    ///
    /// The item, when the queue is closed or full.
    pub fn try_post(&mut self, item: T) -> Result<Option<Waker>, T> {
        if self.closed || self.items.len() >= self.capacity {
            return Err(item);
        }
        self.items.push_back(item);
        self.deepest = self.deepest.max(self.items.len());
        Ok(self.waker.take())
    }

    /// Takes the next item; once the last is taken, the deque shrinks to the
    /// room the stretch just taken needed.
    pub fn try_recv(&mut self) -> Option<T> {
        let item = self.items.pop_front();
        if item.is_some() && self.items.is_empty() {
            let needed = self
                .deepest
                .checked_next_power_of_two()
                .unwrap_or(usize::MAX)
                .max(MIN_SLOTS_KEPT_WHEN_EMPTY);
            if self.items.capacity() > needed {
                self.items.shrink_to(needed);
            }
            self.deepest = 0;
        }
        item
    }

    /// Takes the next item, or arranges for the task of `cx` to be woken
    /// when one is posted.
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<T> {
        if let Some(item) = self.try_recv() {
            return Poll::Ready(item);
        }
        match &mut self.waker {
            Some(waker) if waker.will_wake(cx.waker()) => {}
            waker => *waker = Some(cx.waker().clone()),
        }
        Poll::Pending
    }

    /// Closes the queue: nothing is queued any more. The items still queued
    /// and the waker of the receiver come back, for the caller to drop.
    pub fn close(&mut self) -> (VecDeque<T>, Option<Waker>) {
        self.closed = true;
        (core::mem::take(&mut self.items), self.waker.take())
    }

    /// Whether the queue was closed.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// How many items are queued.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// The room the deque has now.
    #[cfg(test)]
    pub(crate) fn room(&self) -> usize {
        self.items.capacity()
    }
}

impl<T> fmt::Debug for ItemQueueState<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemQueueState")
            .field("queued", &self.items.len())
            .field("capacity", &self.capacity)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

/// An item queue capacity exceeds [`ItemQueueState::MAX_CAPACITY`].
///
/// Only [`ItemQueueState::new`] constructs it, for a capacity it refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display(
    "queue capacity of {capacity} items exceeds the maximum of {} items",
    ItemQueueState::<()>::MAX_CAPACITY
))]
pub struct QueueCapacityError {
    capacity: NonZeroUsize,
}

impl QueueCapacityError {
    /// The rejected capacity, above [`ItemQueueState::MAX_CAPACITY`].
    pub const fn capacity(self) -> NonZeroUsize {
        self.capacity
    }
}

/// An item queue of a receiver on one thread (`RefCellItemQueue`): its
/// state in a cell, which the queue holds through an `Rc` and its posters
/// through a weak one. Dropping it closes the queue.
///
/// It is neither `Send` nor `Sync`, and nor are its posters.
pub struct RefCellItemQueue<T> {
    shared: Rc<RefCell<ItemQueueState<T>>>,
}

impl<T> RefCellItemQueue<T> {
    /// Creates a queue that holds at most `capacity` items.
    ///
    /// # Errors
    ///
    /// [`QueueCapacityError`] if `capacity` exceeds
    /// [`ItemQueueState::MAX_CAPACITY`].
    pub fn new(capacity: NonZeroUsize) -> Result<Self, QueueCapacityError> {
        Ok(Self {
            shared: Rc::new(RefCell::new(ItemQueueState::new(capacity)?)),
        })
    }

    /// Returns a poster that feeds this queue.
    pub fn poster(&self) -> RefCellItemPoster<T> {
        RefCellItemPoster {
            shared: Rc::downgrade(&self.shared),
        }
    }

    /// Takes the next queued item, if any, without waiting.
    pub fn try_recv(&mut self) -> Option<T> {
        self.shared.borrow_mut().try_recv()
    }

    /// Polls for the next queued item; the queue never reports an end while
    /// it is alive.
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<T> {
        self.shared.borrow_mut().poll_recv(cx)
    }
}

impl<T> Drop for RefCellItemQueue<T> {
    fn drop(&mut self) {
        let closed = self.shared.borrow_mut().close();
        // the items and the waker go outside the cell: dropping them may
        // run code that posts again
        drop(closed);
    }
}

impl<T> fmt::Debug for RefCellItemQueue<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefCellItemQueue")
            .field("queued", &self.shared.borrow().len())
            .finish_non_exhaustive()
    }
}

/// The poster of a [`RefCellItemQueue`]; it does not keep the queue open.
pub struct RefCellItemPoster<T> {
    shared: Weak<RefCell<ItemQueueState<T>>>,
}

impl<T> RefCellItemPoster<T> {
    /// Posts one item, or drops it if the queue is closed or full.
    pub fn post(&self, item: T) {
        let Some(shared) = self.shared.upgrade() else {
            return;
        };
        let posted = shared.borrow_mut().try_post(item);
        // A closed or full queue hands the item back, dropped here, outside
        // the cell.
        if let Ok(Some(waker)) = posted {
            waker.wake();
        }
    }

    /// Whether the queue is known to be closed; `true` is final.
    pub fn is_closed(&self) -> bool {
        self.shared
            .upgrade()
            .is_none_or(|shared| shared.borrow().is_closed())
    }
}

impl<T> Clone for RefCellItemPoster<T> {
    fn clone(&self) -> Self {
        Self {
            shared: Weak::clone(&self.shared),
        }
    }
}

impl<T> fmt::Debug for RefCellItemPoster<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefCellItemPoster")
            .field("closed", &self.is_closed())
            .finish()
    }
}

#[cfg(test)]
mod tests;
