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
//! A receiver that processes its records at length takes every record
//! queued out at once instead
//! ([`take_all`](DatagramDeliveryQueueState::take_all)), as
//! [`TakenDatagramDeliveries`]: only the list of blocks moves, so the
//! synchronization is held only for that, and the receiver reads, claims
//! and processes the records it took without it, while the deliverers go on
//! posting. The bytes the taken records hold count against the byte
//! capacity together with those still queued, until they are freed: each
//! block the receiver frees gives its bytes back at once, without the
//! synchronization. Records taken out and not read can be put back in front
//! of those posted since
//! ([`put_back`](DatagramDeliveryQueueState::put_back)).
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
use alloc::rc::{Rc, Weak};
use alloc::sync::Arc;
use core::cell::{RefCell, RefMut};
use core::fmt;
use core::ops::DerefMut;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};

use sakuya_link::byte_quota::ByteQuota;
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
    /// receiver keeps it only while it reads, copies out or removes records,
    /// or takes them all out to process them without it
    /// ([`take_all`](DatagramDeliveryQueueState::take_all)).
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
    /// The candidate is dropped when the queue is closed, when its receive
    /// area is full (the receiver's admission limit) or when the byte quota
    /// it is charged to is; the post neither waits nor retries, and says
    /// which it was. A post always takes the candidate over, whether it
    /// queues the datagram or not, as
    /// [`DatagramDeliverer::deliver`](super::deliverer::DatagramDeliverer::deliver)
    /// does.
    ///
    /// # Errors
    ///
    /// [`PostRefusedError`] when the datagram was not queued.
    fn post(
        &self,
        datagram: &ReceivedDatagram<&[u8], L>,
        candidate: DatagramClaimCandidate<Inner, L::Local, Handoff>,
    ) -> Result<(), PostRefusedError>;

    /// Whether the queue is known to be closed.
    ///
    /// `true` is final. `false` does not promise that the next post will be
    /// queued, because the queue may close at any time.
    fn is_closed(&self) -> bool;
}

/// Why a post did not queue its datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PostRefusedError {
    /// The queue was closed: its receiver is gone.
    Closed,
    /// The receive area of the queue could not hold the datagram.
    AreaFull,
    /// The byte quota the queue is charged to could not take the datagram
    /// ([`DatagramDeliveryQueueState::charge_to`]).
    QuotaFull,
}

impl fmt::Display for PostRefusedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Closed => "the delivery queue is closed",
            Self::AreaFull => "the receive area of the delivery queue is full",
            Self::QuotaFull => "the byte quota of the delivery queue is full",
        })
    }
}

impl core::error::Error for PostRefusedError {}

/// A datagram [`DatagramDeliveryQueueState::try_post`] did not queue: why
/// not, and the candidate, for the caller to drop outside the state.
pub struct RefusedPost<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> {
    /// Why the datagram was not queued.
    pub error: PostRefusedError,
    /// The candidate that came with the datagram.
    pub candidate: DatagramClaimCandidate<Inner, L::Local, Handoff>,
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
    /// The quota the memory of the receive area is charged to, while it is.
    sponsor: Option<Sponsor>,
    /// What the records taken out of the queue still hold.
    taken: Arc<TakenBytes>,
}

/// A byte quota the receive area is charged to, and what it is charged now.
struct Sponsor {
    quota: Arc<ByteQuota>,
    /// The bytes reserved for the records queued: what the receive area
    /// held when it last changed.
    charged: usize,
}

/// The bytes the records taken out of a receive area still hold, which the
/// area and the receiver that took them share.
///
/// The area adds to it when records are taken out, under its
/// synchronization; the receiver subtracts what it frees, without it.
#[derive(Debug, Default)]
struct TakenBytes {
    /// The bytes the blocks of the records taken out hold, each counted in
    /// full, until the block is freed. They count against the byte capacity
    /// of the area.
    held: AtomicUsize,
    /// Of `held`, the bytes still charged to the quota of the area: none
    /// once the area stops being charged.
    charged: AtomicUsize,
}

impl TakenBytes {
    /// Gives back `freed` bytes the records taken out no longer hold, and
    /// what of them is still charged to `quota`.
    fn give_back(&self, freed: usize, quota: Option<&ByteQuota>) {
        if freed == 0 {
            return;
        }
        self.held.fetch_sub(freed, Ordering::Relaxed);
        if let Some(quota) = quota {
            quota.release(self.uncharge(freed));
        }
    }

    /// Takes up to `bytes` off what is charged, and says how much that was.
    fn uncharge(&self, bytes: usize) -> usize {
        let before = self
            .charged
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |charged| {
                Some(charged.saturating_sub(bytes))
            })
            .unwrap_or_else(|charged| charged);
        before.min(bytes)
    }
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
            sponsor: None,
            taken: Arc::default(),
        })
    }

    /// Charges the memory the receive area holds, its blocks counted in
    /// full, to `quota` from now on: a datagram that would grow it past
    /// what `quota` has left is refused ([`PostRefusedError::QuotaFull`]) and
    /// counted with [`ByteQuota::count_refused`], and what the area frees is
    /// given back.
    ///
    /// Call it on an empty queue with no records taken out, since what the
    /// area holds already is not charged; the queue of an endpoint's
    /// incoming connection is charged until the connection is accepted, so
    /// that all of them together hold no more than the quota allows. The
    /// records [taken out](Self::take_all) while the area is charged stay
    /// charged until they are freed or it stops being charged.
    /// # Errors
    ///
    /// [`QueueNotEmptyError`] if the queue already holds queued records or
    /// records [taken out](Self::take_all).
    pub fn charge_to(&mut self, quota: Arc<ByteQuota>) -> Result<(), QueueNotEmptyError> {
        ensure!(
            self.records.is_empty() && self.taken.held.load(Ordering::Relaxed) == 0,
            QueueNotEmptySnafu
        );
        self.stop_charging();
        self.sponsor = Some(Sponsor { quota, charged: 0 });
        Ok(())
    }

    /// Stops charging the receive area to a quota, and gives back what it
    /// holds there now, the records taken out included. It does nothing for
    /// an area that is not charged.
    pub fn stop_charging(&mut self) {
        if let Some(sponsor) = self.sponsor.take() {
            sponsor.quota.release(sponsor.charged);
            let taken = self.taken.charged.swap(0, Ordering::Relaxed);
            sponsor.quota.release(taken);
        }
    }

    /// Gives back to the quota what the receive area freed.
    fn give_back_freed(&mut self) {
        if let Some(sponsor) = &mut self.sponsor {
            let held = self.records.held_bytes();
            if held < sponsor.charged {
                sponsor.quota.release(sponsor.charged - held);
                sponsor.charged = held;
            }
        }
    }

    /// Copies `datagram` in as the newest record, with `candidate`, unless
    /// the queue is closed, the datagram does not fit or its quota does not
    /// allow it: then the candidate comes back with the reason, and a
    /// datagram that did not fit is counted as dropped. On success, the waker
    /// of the receiver that waited, which the caller wakes.
    ///
    /// The datagram fits when the area, with the records taken out that it
    /// still counts, stays within its byte capacity.
    ///
    /// # Errors
    ///
    /// [`RefusedPost`], which has the candidate, when the queue is closed or
    /// full, or its quota is.
    pub fn try_post(
        &mut self,
        datagram: &ReceivedDatagram<&[u8], L>,
        candidate: DatagramClaimCandidate<Inner, L::Local, Handoff>,
    ) -> Result<Option<Waker>, RefusedPost<Inner, L, Handoff>> {
        if self.closed {
            return Err(RefusedPost {
                error: PostRefusedError::Closed,
                candidate,
            });
        }
        let growth = self.records.growth_for(datagram.payload().len());
        if growth > 0 && !self.has_room_for(growth) {
            self.dropped += 1;
            return Err(RefusedPost {
                error: PostRefusedError::AreaFull,
                candidate,
            });
        }
        if let Some(sponsor) = &self.sponsor
            && growth > 0
            && !sponsor.quota.try_reserve(growth)
        {
            sponsor.quota.count_refused();
            return Err(RefusedPost {
                error: PostRefusedError::QuotaFull,
                candidate,
            });
        }
        let meta = DeliveryMeta {
            arrival: datagram.arrival().clone(),
            candidate,
        };
        match self.records.push(meta, datagram.payload()) {
            Ok(()) => {
                if let Some(sponsor) = &mut self.sponsor {
                    sponsor.charged += growth;
                }
                Ok(self.waker.take())
            }
            Err(full) => {
                if let Some(sponsor) = &self.sponsor {
                    sponsor.quota.release(growth);
                }
                self.dropped += 1;
                Err(RefusedPost {
                    error: PostRefusedError::AreaFull,
                    candidate: full.into_meta().candidate,
                })
            }
        }
    }

    /// Whether the area can grow by `growth` bytes: what it holds, what the
    /// records taken out still hold, and the growth together are within its
    /// byte capacity.
    fn has_room_for(&self, growth: usize) -> bool {
        // what is taken out grows only under the synchronization the caller
        // holds; a stale count is one the receiver freed since, which
        // refuses a post that would have fitted, never the other way
        self.records
            .held_bytes()
            .checked_add(self.taken.held.load(Ordering::Relaxed))
            .and_then(|held| held.checked_add(growth))
            .is_some_and(|total| total <= self.records.byte_capacity())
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
        let meta = self.records.discard_front();
        self.give_back_freed();
        meta.map(|meta| meta.candidate)
    }

    /// Moves the oldest record out, its bytes copied into an allocation of
    /// exactly their size; `None` when nothing is queued.
    pub fn box_front(&mut self) -> Option<BoxedDatagramDelivery<Inner, L, Handoff>> {
        let bytes = Box::<[u8]>::from(&*self.records.front_mut()?.bytes);
        let meta = self.records.discard_front()?;
        self.give_back_freed();
        Some(BoxedDatagramDelivery { bytes, meta })
    }

    /// Takes every record queued out at once, for the receiver to read,
    /// claim and remove without the synchronization of the queue; the queue
    /// is left empty. Only the list of the blocks moves, not their bytes.
    ///
    /// What the records taken out hold still counts against the byte
    /// capacity, and against the quota the area is charged to, until the
    /// receiver frees it.
    pub fn take_all(&mut self) -> TakenDatagramDeliveries<Inner, L, Handoff> {
        let emptied = BlockRecordQueue::new(self.records.byte_capacity());
        let records = core::mem::replace(&mut self.records, emptied);
        let held = records.held_bytes();
        self.taken.held.fetch_add(held, Ordering::Relaxed);
        let quota = self.sponsor.as_mut().map(|sponsor| {
            debug_assert_eq!(
                sponsor.charged, held,
                "a charged area is charged what it holds"
            );
            sponsor.charged = 0;
            self.taken.charged.fetch_add(held, Ordering::Relaxed);
            Arc::clone(&sponsor.quota)
        });
        TakenDatagramDeliveries {
            records,
            bytes: Arc::clone(&self.taken),
            quota,
        }
    }

    /// Puts the records of `taken`, which [`take_all`](Self::take_all) took
    /// out of this queue, back in front of those posted since, in their
    /// order. Only the list of the blocks moves.
    ///
    /// The waiting receiver is not woken: it is the one putting them back.
    pub fn put_back(&mut self, mut taken: TakenDatagramDeliveries<Inner, L, Handoff>) {
        debug_assert!(
            Arc::ptr_eq(&taken.bytes, &self.taken),
            "records are put back into the queue they were taken out of"
        );
        debug_assert!(!self.closed, "a queue is closed only once it is dropped");
        let records = core::mem::replace(&mut taken.records, BlockRecordQueue::new(0));
        let held = records.held_bytes();
        self.taken.held.fetch_sub(held, Ordering::Relaxed);
        if let Some(quota) = &taken.quota {
            let charged = self.taken.uncharge(held);
            match &mut self.sponsor {
                Some(sponsor) => sponsor.charged += charged,
                None => quota.release(charged),
            }
        }
        self.records.prepend(records);
    }

    /// Closes the queue: nothing is queued any more. What it held comes
    /// back, the records and the waker of the receiver, for the caller to
    /// drop once it let go of the state.
    #[must_use = "what the queue held is dropped outside its synchronization"]
    pub fn close(&mut self) -> Self {
        self.closed = true;
        // what the records held is no longer the quota's to count
        self.stop_charging();
        let emptied = BlockRecordQueue::new(self.records.byte_capacity());
        Self {
            records: core::mem::replace(&mut self.records, emptied),
            closed: true,
            waker: self.waker.take(),
            dropped: self.dropped,
            sponsor: None,
            taken: Arc::clone(&self.taken),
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

    /// The bytes the receive area holds for the records queued: its blocks,
    /// each counted in full.
    pub fn held_bytes(&self) -> usize {
        self.records.held_bytes()
    }

    /// The bytes the records [taken out](Self::take_all) still hold, their
    /// blocks each counted in full, which count against the byte capacity
    /// with [`held_bytes`](Self::held_bytes).
    pub fn taken_bytes(&self) -> usize {
        self.taken.held.load(Ordering::Relaxed)
    }

    /// How many datagrams the queue dropped because its receive area was
    /// full.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> Drop
    for DatagramDeliveryQueueState<Inner, L, Handoff>
{
    fn drop(&mut self) {
        self.stop_charging();
    }
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> fmt::Debug
    for DatagramDeliveryQueueState<Inner, L, Handoff>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramDeliveryQueueState")
            .field("queued", &self.records.len())
            .field("held_bytes", &self.records.held_bytes())
            .field("taken_bytes", &self.taken_bytes())
            .field("byte_capacity", &self.records.byte_capacity())
            .field("closed", &self.closed)
            .field("dropped", &self.dropped)
            .finish_non_exhaustive()
    }
}

/// The records a receiver took out of its receive area at once
/// (`TakenDatagramDeliveries`), oldest first, which it reads, claims and
/// removes without the synchronization of the queue.
///
/// [`DatagramDeliveryQueueState::take_all`] makes it. Its records are read
/// as the queue's are: the oldest through a [`DatagramDelivery`], removed
/// with [`discard_front`](Self::discard_front) or moved out with
/// [`box_front`](Self::box_front). The bytes they hold count against the
/// byte capacity of the area they came from until their block is freed,
/// which gives them back at once, to the area and to the quota it is
/// charged to. Dropping it drops the records left, with their candidates,
/// and gives back what they held.
pub struct TakenDatagramDeliveries<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> {
    records: BlockRecordQueue<DeliveryMeta<Inner, L, Handoff>>,
    bytes: Arc<TakenBytes>,
    /// The quota of the area, when it was charged as the records were
    /// taken out.
    quota: Option<Arc<ByteQuota>>,
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> TakenDatagramDeliveries<Inner, L, Handoff> {
    /// The oldest record, as a view, or `None` when none is left.
    pub fn front(&mut self) -> Option<DatagramDelivery<'_, Inner, L, Handoff>> {
        let record = self.records.front_mut()?;
        Some(DatagramDelivery::new(record.bytes, record.meta))
    }

    /// Removes the oldest record, freeing its block once the block's last
    /// record is gone and giving its bytes back, and gives its candidate
    /// back; `None` when none is left.
    ///
    /// Dropping a candidate that was not claimed says that the datagram is
    /// not wanted; one that was claimed through the view has decided
    /// already.
    pub fn discard_front(&mut self) -> Option<DatagramClaimCandidate<Inner, L::Local, Handoff>> {
        let held = self.records.held_bytes();
        let meta = self.records.discard_front();
        self.give_back_freed(held);
        meta.map(|meta| meta.candidate)
    }

    /// Moves the oldest record out, its bytes copied into an allocation of
    /// exactly their size; `None` when none is left.
    pub fn box_front(&mut self) -> Option<BoxedDatagramDelivery<Inner, L, Handoff>> {
        let bytes = Box::<[u8]>::from(&*self.records.front_mut()?.bytes);
        let held = self.records.held_bytes();
        let meta = self.records.discard_front()?;
        self.give_back_freed(held);
        Some(BoxedDatagramDelivery { bytes, meta })
    }

    /// Gives back what the records freed since they held `held` bytes.
    fn give_back_freed(&self, held: usize) {
        self.bytes
            .give_back(held - self.records.held_bytes(), self.quota.as_deref());
    }

    /// How many records are left.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether no record is left.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// The bytes the records left hold: their blocks, each counted in full.
    pub fn held_bytes(&self) -> usize {
        self.records.held_bytes()
    }
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> Drop
    for TakenDatagramDeliveries<Inner, L, Handoff>
{
    fn drop(&mut self) {
        let records = core::mem::replace(&mut self.records, BlockRecordQueue::new(0));
        let held = records.held_bytes();
        // the blocks are freed, and the candidates dropped, before the
        // bytes are given back
        drop(records);
        self.bytes.give_back(held, self.quota.as_deref());
    }
}

impl<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>> fmt::Debug
    for TakenDatagramDeliveries<Inner, L, Handoff>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TakenDatagramDeliveries")
            .field("len", &self.records.len())
            .field("held_bytes", &self.records.held_bytes())
            .field("charged", &self.quota.is_some())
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

/// A delivery queue already holds queued or taken records when asked to
/// [`charge_to`](DatagramDeliveryQueueState::charge_to) a quota.
///
/// Only [`DatagramDeliveryQueueState::charge_to`] constructs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the delivery queue is not empty"))]
pub struct QueueNotEmptyError;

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
    ) -> Result<(), PostRefusedError> {
        let Some(shared) = self.shared.upgrade() else {
            return Err(PostRefusedError::Closed);
        };
        let posted = shared.borrow_mut().try_post(datagram, candidate);
        // A closed or full queue hands the candidate back, dropped here,
        // outside the cell.
        match posted {
            Ok(waker) => {
                if let Some(waker) = waker {
                    waker.wake();
                }
                Ok(())
            }
            Err(refused) => Err(refused.error),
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

// The queue of whole items, which the tests of routing use for the work of a
// reflow provider, is test-only.
#[cfg(test)]
mod item;
#[cfg(test)]
pub(crate) use item::{RefCellItemPoster, RefCellItemQueue};
