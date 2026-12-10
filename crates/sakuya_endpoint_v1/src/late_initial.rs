//! The Initials that arrive late, for an incoming connection born from
//! 0-RTT: they go back to the reflow driver, which checks them as it checks
//! the first datagram of every other incoming connection, so the stateless
//! steps and the record of used NEW_TOKEN tokens stay in one place.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    fmt,
    future::poll_fn,
    num::NonZeroUsize,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll},
};

use bytes::{Bytes, BytesMut};
use futures_util::task::AtomicWaker;
use nitori_sync::{SharedState as _, Synchronization as _};
use sakuya_link::{
    ArrivalFacts, ReceivedDatagram,
    record_queue::{BoxedRecordQueue, Record, RecordQueue as _},
};

use crate::{
    choices::{DatagramOf, EndpointChoices, LinkOf, SharedStateOf, SynchronizationOf},
    stateless_check::ReturnedToken,
};

/// The queue of late Initials the reflow driver checks.
///
/// Its datagrams are copied into allocations of exactly their size, and the
/// queue holds no more bytes of them than the byte capacity given to
/// [`new`](Self::new), apart from the number it holds.
pub(crate) struct LateInitials<E: EndpointChoices> {
    /// The queued late Initials, in the wrapper the host chose.
    queue: SharedStateOf<E, LateQueue<E>>,
    capacity: NonZeroUsize,
    /// The reflow driver's waker.
    waker: AtomicWaker,
    /// How many were dropped because the queue was full.
    dropped: AtomicU64,
    /// How many were dropped because the queue held as many bytes as
    /// allowed.
    dropped_bytes: AtomicU64,
}

/// The queued late Initials, whether the reflow driver is gone, after
/// which none is queued, and the wakers of the incoming connections waiting
/// for an Initial, woken when it goes.
struct LateQueue<E: EndpointChoices> {
    /// The datagrams, each with where it arrived and where its answer goes.
    waiting: BoxedRecordQueue<LateMeta<E>>,
    closed: bool,
    /// Listed by [`GoneWatch`]es; one whose watch was dropped is pruned
    /// before the list grows.
    watches: Vec<Weak<AtomicWaker>>,
}

/// What a queued late Initial keeps besides its bytes.
struct LateMeta<E: EndpointChoices> {
    arrival: ArrivalFacts<LinkOf<E>>,
    reply: Arc<LateReply<E>>,
}

/// What an incoming connection waiting for its Initial watches the reflow
/// driver with, to be woken when it goes.
#[derive(Debug, Default)]
pub(crate) struct GoneWatch {
    waker: Arc<AtomicWaker>,
    listed: bool,
}

/// What [`LateInitials::check`] did with a datagram: the parts of the
/// datagram not queued are given back, to be dropped outside the wrapper.
enum Push<E: EndpointChoices> {
    Queued,
    /// The queue was full.
    Full(ArrivalFacts<LinkOf<E>>),
    /// The queue held as many bytes as allowed.
    BytesFull(LateMeta<E>),
    /// The reflow driver is gone.
    Closed(ArrivalFacts<LinkOf<E>>),
}

/// A late Initial waiting to be checked, with where the answer goes.
pub(crate) struct LateInitial<E: EndpointChoices> {
    pub(crate) datagram: DatagramOf<E>,
    pub(crate) reply: Arc<LateReply<E>>,
}

/// What the reflow driver answers for one late Initial.
pub(crate) enum Answer<E: EndpointChoices> {
    /// The datagram may go to the connection, with the token it returned.
    Admitted(ReturnedToken, DatagramOf<E>),
    /// The datagram was dropped: the queue was full, or the check failed.
    Dropped,
    /// The reflow driver is gone, and nothing checks a late Initial.
    Gone,
}

/// The answer to one late Initial: the token it returned and the datagram,
/// when it may go to the connection.
pub(crate) struct LateReply<E: EndpointChoices> {
    /// The answer, in the wrapper the host chose.
    slot: SharedStateOf<E, Option<Answer<E>>>,
    waker: AtomicWaker,
}

impl<E: EndpointChoices> LateReply<E> {
    /// Answers the late Initial.
    pub(crate) fn answer(&self, answer: Answer<E>) {
        // Only the reflow driver answers, once.
        let earlier = self.slot.with(|slot| slot.replace(answer));
        drop(earlier);
        self.waker.wake();
    }

    fn poll_answer(&self, cx: &mut Context<'_>) -> Poll<Answer<E>> {
        if let Some(answer) = self.slot.with(Option::take) {
            return Poll::Ready(answer);
        }
        self.waker.register(cx.waker());
        match self.slot.with(Option::take) {
            Some(answer) => Poll::Ready(answer),
            None => Poll::Pending,
        }
    }
}

impl<E: EndpointChoices> LateInitials<E> {
    /// A queue of at most `capacity` late Initials, holding at most
    /// `byte_capacity` bytes of their datagrams.
    pub(crate) fn new(capacity: NonZeroUsize, byte_capacity: usize) -> Self {
        Self {
            queue: SynchronizationOf::<E>::share(LateQueue {
                waiting: BoxedRecordQueue::new(byte_capacity),
                closed: false,
                watches: Vec::new(),
            }),
            capacity,
            waker: AtomicWaker::new(),
            dropped: AtomicU64::new(0),
            dropped_bytes: AtomicU64::new(0),
        }
    }

    /// Has the reflow driver check `datagram`, and waits for its answer.
    pub(crate) async fn check(&self, datagram: DatagramOf<E>) -> Answer<E> {
        let reply = Arc::new(LateReply {
            slot: SynchronizationOf::<E>::share(None),
            waker: AtomicWaker::new(),
        });
        let (payload, arrival) = datagram.into_parts();
        let queued = self.queue.with(|queue| {
            if queue.closed {
                return Push::<E>::Closed(arrival);
            }
            if queue.waiting.len() >= self.capacity.get() {
                return Push::Full(arrival);
            }
            let meta = LateMeta {
                arrival,
                reply: Arc::clone(&reply),
            };
            match queue.waiting.push(meta, &payload) {
                Ok(()) => Push::Queued,
                Err(full) => Push::BytesFull(full.into_meta()),
            }
        });
        drop(payload);
        match queued {
            Push::Queued => {}
            Push::Full(arrival) => {
                drop(arrival);
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return Answer::Dropped;
            }
            Push::BytesFull(meta) => {
                drop(meta);
                self.dropped_bytes.fetch_add(1, Ordering::Relaxed);
                return Answer::Dropped;
            }
            Push::Closed(arrival) => {
                drop(arrival);
                return Answer::Gone;
            }
        }
        self.waker.wake();
        poll_fn(|cx| reply.poll_answer(cx)).await
    }

    /// The oldest late Initial, or `Pending` until one is queued.
    pub(crate) fn poll_pop(&self, cx: &mut Context<'_>) -> Poll<LateInitial<E>> {
        if let Some(record) = self.queue.with(|queue| queue.waiting.pop_front()) {
            return Poll::Ready(late_initial(record));
        }
        self.waker.register(cx.waker());
        match self.queue.with(|queue| queue.waiting.pop_front()) {
            Some(record) => Poll::Ready(late_initial(record)),
            None => Poll::Pending,
        }
    }

    /// Ready once the reflow driver is gone; otherwise arranges for the
    /// task of `cx` to be woken when it goes.
    pub(crate) fn poll_gone(&self, watch: &mut GoneWatch, cx: &mut Context<'_>) -> Poll<()> {
        watch.waker.register(cx.waker());
        let gone = self.queue.with(|queue| {
            if queue.closed {
                return true;
            }
            if !watch.listed {
                let watches = &mut queue.watches;
                if watches.len() == watches.capacity() {
                    watches.retain(|listed| listed.strong_count() > 0);
                    // room for as many again, so that pruning stays
                    // amortized when most of the listed still wait
                    watches.reserve(watches.len());
                }
                watches.push(Arc::downgrade(&watch.waker));
                watch.listed = true;
            }
            false
        });
        if gone { Poll::Ready(()) } else { Poll::Pending }
    }

    /// The reflow driver is gone: the queued late Initials are dropped and
    /// answered [`Answer::Gone`], later ones are dropped at once, and the
    /// incoming connections watching for it are woken.
    pub(crate) fn close(&self) {
        let (mut waiting, watches) = self.queue.with(|queue| {
            queue.closed = true;
            (
                core::mem::replace(&mut queue.waiting, BoxedRecordQueue::new(0)),
                core::mem::take(&mut queue.watches),
            )
        });
        while let Some(Record { meta, bytes }) = waiting.pop_front() {
            drop(bytes);
            meta.reply.answer(Answer::Gone);
        }
        for watch in watches.iter().filter_map(Weak::upgrade) {
            watch.wake();
        }
    }

    /// How many late Initials were dropped because the queue was full.
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// How many late Initials were dropped because the queue held as many
    /// bytes as allowed.
    pub(crate) fn dropped_bytes(&self) -> u64 {
        self.dropped_bytes.load(Ordering::Relaxed)
    }

    /// The bytes currently held in the late-Initial queue.
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn waiting_held_bytes(&self) -> usize {
        self.queue.with(|queue| queue.waiting.held_bytes())
    }
}

/// The late Initial of a record taken out of the queue.
fn late_initial<E: EndpointChoices>(record: Record<LateMeta<E>, Bytes>) -> LateInitial<E> {
    let Record { meta, bytes } = record;
    // The record's allocation is its own, so this does not copy.
    let payload = bytes
        .try_into_mut()
        .unwrap_or_else(|shared| BytesMut::from(&shared[..]));
    LateInitial {
        datagram: ReceivedDatagram::new(payload, meta.arrival),
        reply: meta.reply,
    }
}

impl<E: EndpointChoices> fmt::Debug for LateInitials<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LateInitials")
            .field("waiting", &self.queue.with(|queue| queue.waiting.len()))
            .field("dropped", &self.dropped())
            .field("dropped_bytes", &self.dropped_bytes())
            .finish_non_exhaustive()
    }
}
