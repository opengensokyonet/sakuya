//! The delivery queue a deliverer copies into, and the view its receiver
//! takes each datagram through
//!
//! A queue-style deliverer copies each datagram it is given into the storage
//! of its datagram receiver instead of processing it on the dispatch stack.
//! The deliverer belongs to its route entry, and route entries and query
//! snapshots may keep it alive after the receiver is gone; the receiver's
//! storage must not live as long as that. So the receiver owns the queue, a
//! [`DatagramDeliveryQueue`], which holds the only long-lived reference to
//! the queued records, and the deliverer holds its
//! [`Poster`](DatagramDeliveryQueue::Poster), which reaches them through a
//! weak reference and upgrades it only for the duration of one post.
//!
//! The storage is the receive area of the receiver: a
//! [`BlockRecordQueue`], into which each datagram is copied as one record
//! whose metadata is the datagram's arrival facts and its candidate. It is
//! bounded by bytes: its blocks are allocated when needed, up to the byte
//! capacity, and freed once read, so an idle receiver holds no block. A
//! datagram that does not fit is dropped, with its candidate, and counted
//! ([`dropped`](DatagramDeliveryQueueState::dropped)). Posting and closing
//! go through the same synchronization, along with the one waker of the
//! receiver.
//!
//! Closing is dropping the queue. A successful upgrade does not mean the
//! queue still accepts, and a post after the queue closed copies nothing and
//! drops the candidate at once. A record queued just before the close goes
//! with the closed queue, so a late post never keeps the receiver's
//! authorization alive. The receiver remains responsible for revoking its
//! route registrations when it closes; the weak reference does not do that.
//!
//! The receiver reads the oldest record through a [`DatagramDelivery`], a
//! view whose bytes are read-only until it [claims](DatagramDelivery::claim)
//! them, and then removes the record with
//! [`discard_front`](DatagramDeliveryQueueState::discard_front), which drops
//! the candidate: not wanting a datagram is discarding it without claiming.
//! A record the receiver cannot judge yet moves out, copied into an
//! allocation of exactly its size, as a [`BoxedDatagramDelivery`], which
//! gives the same view.
//!
//! The queue is a trait because how its state is synchronized is a property
//! of the queue, not of the receiver: [`RefCellDatagramDeliveryQueue`] is the
//! queue of a receiver on one thread, and a crate with the locks of `std`
//! gives the one whose deliverers post from other threads. The state itself,
//! and what posting and receiving do to it, is the same for every queue
//! ([`DatagramDeliveryQueueState`]).
//!
//! A deliverer built on this module, and a receiver that judges the queued
//! records itself:
//!
//! ```
//! use std::sync::Arc;
//!
//! use sakuya_datagram_routing_v1::claim::candidate::DatagramClaimCandidate;
//! use sakuya_datagram_routing_v1::claim::deliverer::DatagramDeliverer;
//! use sakuya_datagram_routing_v1::claim::finish::ReleaseUnclaimed;
//! use sakuya_datagram_routing_v1::claim::queue::{
//!     DatagramDeliveryPoster, DatagramDeliveryQueue, RefCellDatagramDeliveryPoster,
//!     RefCellDatagramDeliveryQueue,
//! };
//! use sakuya_link::{Link, ReceivedDatagram};
//!
//! /// Copies every datagram into its receiver's queue.
//! struct Queued<L: Link> {
//!     poster: RefCellDatagramDeliveryPoster<Vec<u8>, L, ReleaseUnclaimed>,
//! }
//!
//! impl<L: Link> DatagramDeliverer<Vec<u8>, L> for Queued<L> {
//!     fn deliver(
//!         &self,
//!         datagram: &ReceivedDatagram<&[u8], L>,
//!         candidate: DatagramClaimCandidate<Vec<u8>, L::Local, ReleaseUnclaimed>,
//!     ) {
//!         // After the receiver closed, this copies nothing and drops the
//!         // candidate.
//!         self.poster.post(datagram, candidate);
//!     }
//! }
//!
//! /// What the receiver does with the oldest queued datagram: it wants
//! /// those whose first byte is `first_byte`, and processes them in place.
//! fn receive<L: Link>(
//!     queue: &mut RefCellDatagramDeliveryQueue<Vec<u8>, L, ReleaseUnclaimed>,
//!     first_byte: u8,
//! ) -> Option<usize> {
//!     let mut area = queue.lock();
//!     let delivery = area.front()?;
//!     let processed = if delivery.bytes().first() == Some(&first_byte) {
//!         let bytes = delivery.claim();
//!         bytes.fill(0);
//!         Some(bytes.len())
//!     } else {
//!         None
//!     };
//!     let candidate = area.discard_front();
//!     drop(area);
//!     // a candidate not claimed says it is not wanted as it drops
//!     drop(candidate);
//!     processed
//! }
//!
//! fn make<L: Link>() -> (RefCellDatagramDeliveryQueue<Vec<u8>, L, ReleaseUnclaimed>, Queued<L>) {
//!     let queue = RefCellDatagramDeliveryQueue::new(64 * 1024).unwrap();
//!     let deliverer = Queued { poster: queue.poster() };
//!     (queue, deliverer)
//! }
//! ```

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::rc::{Rc, Weak};
use core::cell::{RefCell, RefMut};
use core::fmt;
use core::future::{Future, poll_fn};
use core::num::NonZeroUsize;
use core::ops::DerefMut;
use core::task::{Context, Poll, Waker};

use sakuya_link::record_queue::{BlockRecordQueue, RecordQueue};
use sakuya_link::{ArrivalFacts, Link, ReceivedDatagram};
use snafu::{Snafu, ensure};

use super::candidate::DatagramClaimCandidate;
use super::finish::UnclaimedHandoff;
use super::route_match::DatagramRouteMatchInfo;

/// The largest byte capacity a delivery queue can have: no allocation can be
/// larger.
pub const MAX_QUEUE_BYTE_CAPACITY: usize = isize::MAX as usize;

/// The receiving end of a delivery queue, owned by a datagram receiver
/// (`DatagramDeliveryQueue`).
///
/// It holds the only long-lived reference to the queued records; its poster
/// reaches them only for the duration of one post. Dropping it closes the
/// queue and drops the records still queued, outside the queue's
/// synchronization, since dropping a candidate may hand a datagram off.
/// Every implementation keeps a [`DatagramDeliveryQueueState`] and does to it
/// what its methods say; only how the receiver and the posters reach the
/// state differs.
pub trait DatagramDeliveryQueue<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>>: Sized {
    /// The deliverer's handle for posting into the queue.
    type Poster: DatagramDeliveryPoster<Inner, L, Handoff>;

    /// The state of the queue, held so that no poster reaches it meanwhile.
    type Locked<'a>: DerefMut<Target = DatagramDeliveryQueueState<Inner, L, Handoff>>
    where
        Self: 'a;

    /// Creates a queue whose receive area allocates at most
    /// `byte_capacity` bytes.
    ///
    /// # Errors
    ///
    /// [`QueueByteCapacityError`] if `byte_capacity` exceeds
    /// [`MAX_QUEUE_BYTE_CAPACITY`].
    fn new(byte_capacity: usize) -> Result<Self, QueueByteCapacityError>;

    /// Returns a poster for a deliverer that feeds this queue.
    fn poster(&self) -> Self::Poster;

    /// Holds the state of the queue, until the value returned is dropped.
    ///
    /// Posters wait for it, or, on one thread, must not post meanwhile; the
    /// receiver keeps it only while it reads, copies out or removes records.
    fn lock(&mut self) -> Self::Locked<'_>;
}

/// The deliverer's handle for posting into a [`DatagramDeliveryQueue`]
/// (`DatagramDeliveryPoster`).
///
/// It does not keep the queue open: it reaches the queued records only
/// through a weak reference.
pub trait DatagramDeliveryPoster<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>>: Clone {
    /// Copies `datagram` into the queue as one record with `candidate`, or
    /// drops the candidate if the queue cannot take the datagram.
    ///
    /// The candidate is dropped when the queue is closed or its receive area
    /// is full; a full area is the receiver's admission limit, and the post
    /// neither waits nor retries. There is no failure to report: like
    /// [`DatagramDeliverer::deliver`](super::deliverer::DatagramDeliverer::deliver),
    /// a post always takes the candidate over.
    fn post(
        &self,
        datagram: &ReceivedDatagram<&[u8], L>,
        candidate: DatagramClaimCandidate<Inner, L::Local, Handoff>,
    );

    /// Whether the queue is known to be closed.
    ///
    /// `true` is final. `false` does not promise that the next post will be
    /// queued, because the queue may close at any time.
    fn is_closed(&self) -> bool;
}

/// What a record keeps besides its bytes: the arrival facts of the datagram
/// and its candidate.
struct DeliveryMeta<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> {
    arrival: ArrivalFacts<L>,
    candidate: DatagramClaimCandidate<Inner, L::Local, Handoff>,
}

/// One delivered datagram, as its receiver reads it (`DatagramDelivery`): a
/// view of a record in a receive area, or of a [`BoxedDatagramDelivery`].
///
/// Its bytes are the receiver's own copy of the datagram. They are read-only
/// until [`claim`](Self::claim), which is the only way to the writable
/// bytes, for removing header protection and decrypting in place. Copying the
/// read-only bytes away before claiming is not prevented; claiming is the
/// contract, not a proof. Not wanting the datagram is removing the record
/// without claiming, which drops its candidate.
pub struct DatagramDelivery<'a, Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> {
    bytes: &'a mut [u8],
    arrival: &'a ArrivalFacts<L>,
    candidate: &'a mut DatagramClaimCandidate<Inner, L::Local, Handoff>,
}

impl<'a, Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> DatagramDelivery<'a, Inner, L, Handoff> {
    fn new(bytes: &'a mut [u8], meta: &'a mut DeliveryMeta<Inner, L, Handoff>) -> Self {
        Self {
            bytes,
            arrival: &meta.arrival,
            candidate: &mut meta.candidate,
        }
    }

    /// The bytes of the datagram, for reading.
    pub fn bytes(&self) -> &[u8] {
        self.bytes
    }

    /// The facts of the datagram's arrival.
    pub fn arrival(&self) -> &ArrivalFacts<L> {
        self.arrival
    }

    /// What routing recorded about this datagram's match.
    pub fn route_match(&self) -> &DatagramRouteMatchInfo<L::Local> {
        self.candidate.route_match()
    }

    /// Says that the receiver wants the datagram, as
    /// [`DatagramClaimCandidate::claim`] does, and gives its bytes for
    /// processing in place.
    ///
    /// The record stays where it is until the receiver removes it; removing
    /// it then no longer says anything about the datagram.
    pub fn claim(self) -> &'a mut [u8] {
        self.candidate.claim_in_place();
        self.bytes
    }
}

impl<Inner, L, Handoff> fmt::Debug for DatagramDelivery<'_, Inner, L, Handoff>
where
    L: Link,
    L::Local: fmt::Debug,
    Handoff: UnclaimedHandoff<Inner>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramDelivery")
            .field("len", &self.bytes.len())
            .field("candidate", &self.candidate)
            .finish_non_exhaustive()
    }
}

/// A delivered datagram moved out of a receive area into an allocation of
/// exactly its size (`BoxedDatagramDelivery`), with its arrival facts and its
/// candidate.
///
/// A receiver that cannot judge a datagram yet keeps it this way; it reads
/// and claims it through the same view as in the receive area
/// ([`delivery`](Self::delivery)). The allocation is its own storage: it
/// does not keep a block of the receive area. Dropping it without claiming
/// says the datagram is not wanted.
pub struct BoxedDatagramDelivery<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> {
    bytes: Box<[u8]>,
    meta: DeliveryMeta<Inner, L, Handoff>,
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> BoxedDatagramDelivery<Inner, L, Handoff> {
    /// The bytes of the datagram, for reading.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The facts of the datagram's arrival.
    pub fn arrival(&self) -> &ArrivalFacts<L> {
        &self.meta.arrival
    }

    /// What routing recorded about this datagram's match.
    pub fn route_match(&self) -> &DatagramRouteMatchInfo<L::Local> {
        self.meta.candidate.route_match()
    }

    /// The view of the datagram, through which it is claimed.
    pub fn delivery(&mut self) -> DatagramDelivery<'_, Inner, L, Handoff> {
        DatagramDelivery::new(&mut self.bytes, &mut self.meta)
    }
}

impl<Inner, L, Handoff> fmt::Debug for BoxedDatagramDelivery<Inner, L, Handoff>
where
    L: Link,
    L::Local: fmt::Debug,
    Handoff: UnclaimedHandoff<Inner>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoxedDatagramDelivery")
            .field("len", &self.bytes.len())
            .field("candidate", &self.meta.candidate)
            .finish_non_exhaustive()
    }
}

/// What a delivery queue and its posters share: the receive area, the
/// receiver waiting for a record, and whether the queue was closed
/// (`DatagramDeliveryQueueState`).
///
/// A queue keeps it behind its own synchronization; none of its methods
/// drops a candidate or wakes a task, so that a queue can do both after it
/// lets go of the state.
pub struct DatagramDeliveryQueueState<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> {
    records: BlockRecordQueue<DeliveryMeta<Inner, L, Handoff>>,
    /// The queue was dropped: nothing is queued any more.
    closed: bool,
    /// The receiver waiting for a record.
    waker: Option<Waker>,
    /// The datagrams dropped because the receive area was full.
    dropped: u64,
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>>
    DatagramDeliveryQueueState<Inner, L, Handoff>
{
    /// The state of an open, empty queue whose receive area allocates at
    /// most `byte_capacity` bytes.
    ///
    /// The receive area allocates blocks of 16 KiB, or of a datagram's
    /// length when it is longer, each counted in full; a capacity below one
    /// block holds nothing.
    ///
    /// # Errors
    ///
    /// [`QueueByteCapacityError`] if `byte_capacity` exceeds
    /// [`MAX_QUEUE_BYTE_CAPACITY`].
    pub fn new(byte_capacity: usize) -> Result<Self, QueueByteCapacityError> {
        ensure!(
            byte_capacity <= MAX_QUEUE_BYTE_CAPACITY,
            QueueByteCapacitySnafu { byte_capacity }
        );
        Ok(Self {
            records: BlockRecordQueue::new(byte_capacity),
            closed: false,
            waker: None,
            dropped: 0,
        })
    }

    /// Copies `datagram` in as the newest record, with `candidate`, unless
    /// the queue is closed or the datagram does not fit: then the candidate
    /// comes back, and a datagram that did not fit is counted as dropped. On
    /// success, the waker of the receiver that waited, which the caller
    /// wakes.
    ///
    /// # Errors
    ///
    /// The candidate, when the queue is closed or full.
    pub fn try_post(
        &mut self,
        datagram: &ReceivedDatagram<&[u8], L>,
        candidate: DatagramClaimCandidate<Inner, L::Local, Handoff>,
    ) -> Result<Option<Waker>, DatagramClaimCandidate<Inner, L::Local, Handoff>> {
        if self.closed {
            return Err(candidate);
        }
        let meta = DeliveryMeta {
            arrival: datagram.arrival().clone(),
            candidate,
        };
        match self.records.push(meta, datagram.payload()) {
            Ok(()) => Ok(self.waker.take()),
            Err(full) => {
                self.dropped += 1;
                Err(full.into_meta().candidate)
            }
        }
    }

    /// Ready when a record is queued; otherwise arranges for the task of
    /// `cx` to be woken when one is posted.
    pub fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if !self.records.is_empty() {
            return Poll::Ready(());
        }
        match &mut self.waker {
            Some(waker) if waker.will_wake(cx.waker()) => {}
            waker => *waker = Some(cx.waker().clone()),
        }
        Poll::Pending
    }

    /// The oldest record, as a view, or `None` when nothing is queued.
    pub fn front(&mut self) -> Option<DatagramDelivery<'_, Inner, L, Handoff>> {
        let record = self.records.front_mut()?;
        Some(DatagramDelivery::new(record.bytes, record.meta))
    }

    /// Removes the oldest record, freeing its block once the block's last
    /// record is gone, and gives its candidate back, for the caller to drop
    /// once it let go of the state; `None` when nothing is queued.
    ///
    /// Dropping a candidate that was not claimed says that the datagram is
    /// not wanted; one that was claimed through the view has decided
    /// already.
    pub fn discard_front(&mut self) -> Option<DatagramClaimCandidate<Inner, L::Local, Handoff>> {
        self.records.discard_front().map(|meta| meta.candidate)
    }

    /// Moves the oldest record out, its bytes copied into an allocation of
    /// exactly their size; `None` when nothing is queued.
    pub fn box_front(&mut self) -> Option<BoxedDatagramDelivery<Inner, L, Handoff>> {
        let bytes = Box::<[u8]>::from(&*self.records.front_mut()?.bytes);
        let meta = self.records.discard_front()?;
        Some(BoxedDatagramDelivery { bytes, meta })
    }

    /// Closes the queue: nothing is queued any more. What it held comes
    /// back, the records and the waker of the receiver, for the caller to
    /// drop once it let go of the state.
    #[must_use = "what the queue held is dropped outside its synchronization"]
    pub fn close(&mut self) -> Self {
        self.closed = true;
        let emptied = BlockRecordQueue::new(self.records.byte_capacity());
        Self {
            records: core::mem::replace(&mut self.records, emptied),
            closed: true,
            waker: self.waker.take(),
            dropped: self.dropped,
        }
    }

    /// Whether the queue was closed.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// How many records are queued.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether no record is queued.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// The bytes the receive area holds: its blocks, each counted in full.
    pub fn held_bytes(&self) -> usize {
        self.records.held_bytes()
    }

    /// How many datagrams the queue dropped because its receive area was
    /// full.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> fmt::Debug
    for DatagramDeliveryQueueState<Inner, L, Handoff>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramDeliveryQueueState")
            .field("queued", &self.records.len())
            .field("held_bytes", &self.records.held_bytes())
            .field("byte_capacity", &self.records.byte_capacity())
            .field("closed", &self.closed)
            .field("dropped", &self.dropped)
            .finish_non_exhaustive()
    }
}

/// A queue byte capacity exceeds [`MAX_QUEUE_BYTE_CAPACITY`].
///
/// Only [`DatagramDeliveryQueueState::new`] constructs it, for a capacity it
/// refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display(
    "queue byte capacity of {byte_capacity} bytes exceeds the maximum of {MAX_QUEUE_BYTE_CAPACITY} bytes"
))]
pub struct QueueByteCapacityError {
    byte_capacity: usize,
}

impl QueueByteCapacityError {
    /// The rejected capacity, above [`MAX_QUEUE_BYTE_CAPACITY`].
    pub const fn byte_capacity(self) -> usize {
        self.byte_capacity
    }
}

/// The delivery queue of a receiver on one thread
/// (`RefCellDatagramDeliveryQueue`): its state in a cell, which the queue
/// holds through an `Rc` and its posters through a weak one.
///
/// It is neither `Send` nor `Sync`, and nor are its posters.
pub struct RefCellDatagramDeliveryQueue<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> {
    shared: Rc<RefCell<DatagramDeliveryQueueState<Inner, L, Handoff>>>,
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> DatagramDeliveryQueue<Inner, L, Handoff>
    for RefCellDatagramDeliveryQueue<Inner, L, Handoff>
{
    type Poster = RefCellDatagramDeliveryPoster<Inner, L, Handoff>;
    type Locked<'a>
        = RefMut<'a, DatagramDeliveryQueueState<Inner, L, Handoff>>
    where
        Self: 'a;

    fn new(byte_capacity: usize) -> Result<Self, QueueByteCapacityError> {
        Ok(Self {
            shared: Rc::new(RefCell::new(DatagramDeliveryQueueState::new(
                byte_capacity,
            )?)),
        })
    }

    fn poster(&self) -> RefCellDatagramDeliveryPoster<Inner, L, Handoff> {
        RefCellDatagramDeliveryPoster {
            shared: Rc::downgrade(&self.shared),
        }
    }

    fn lock(&mut self) -> RefMut<'_, DatagramDeliveryQueueState<Inner, L, Handoff>> {
        self.shared.borrow_mut()
    }
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> Drop
    for RefCellDatagramDeliveryQueue<Inner, L, Handoff>
{
    fn drop(&mut self) {
        let closed = self.shared.borrow_mut().close();
        // the records and the waker go outside the cell: dropping a
        // candidate may hand a datagram off
        drop(closed);
    }
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> fmt::Debug
    for RefCellDatagramDeliveryQueue<Inner, L, Handoff>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefCellDatagramDeliveryQueue")
            .field("queued", &self.shared.borrow().len())
            .finish_non_exhaustive()
    }
}

/// The poster of a [`RefCellDatagramDeliveryQueue`].
pub struct RefCellDatagramDeliveryPoster<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> {
    shared: Weak<RefCell<DatagramDeliveryQueueState<Inner, L, Handoff>>>,
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> DatagramDeliveryPoster<Inner, L, Handoff>
    for RefCellDatagramDeliveryPoster<Inner, L, Handoff>
{
    fn post(
        &self,
        datagram: &ReceivedDatagram<&[u8], L>,
        candidate: DatagramClaimCandidate<Inner, L::Local, Handoff>,
    ) {
        let Some(shared) = self.shared.upgrade() else {
            return;
        };
        let posted = shared.borrow_mut().try_post(datagram, candidate);
        // A closed or full queue hands the candidate back, dropped here,
        // outside the cell.
        if let Ok(Some(waker)) = posted {
            waker.wake();
        }
    }

    fn is_closed(&self) -> bool {
        self.shared
            .upgrade()
            .is_none_or(|shared| shared.borrow().is_closed())
    }
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> Clone
    for RefCellDatagramDeliveryPoster<Inner, L, Handoff>
{
    fn clone(&self) -> Self {
        Self {
            shared: Weak::clone(&self.shared),
        }
    }
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> fmt::Debug
    for RefCellDatagramDeliveryPoster<Inner, L, Handoff>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefCellDatagramDeliveryPoster")
            .field("closed", &self.is_closed())
            .finish()
    }
}

// Transitional: the queue of whole items below carries the unclaimed work of
// a routing domain until reflow keeps its datagrams in a record queue of its
// own (step 8 of the transport efficiency work).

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

    /// Whether no item is queued.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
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

    /// Waits for the next queued item. Cancelling the wait loses no item.
    pub fn recv(&mut self) -> impl Future<Output = T> {
        poll_fn(move |cx| self.poll_recv(cx))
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
