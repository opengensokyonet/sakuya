//! What a binding and its links share: the socket, the table that routes
//! what arrives to each link, and the reading of the socket by whichever
//! of them holds the reader permit.

use core::{
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    task::{Context, Poll},
    time::Duration,
};
use std::{
    collections::{HashMap, VecDeque},
    io,
    os::fd::AsFd,
    sync::{Arc, Mutex, MutexGuard, OnceLock},
};

use nitori_bytes::ReclaimableSlice;
use nitori_clock::MonotonicClock;
use nix::errno::Errno;
use sakuya_link::{BindingId, EcnCodepoint, LinkId};
use tokio::{io::Interest, sync::Notify, sync::Semaphore};

use crate::{
    SocketFailedError, UdpBindingConfig, UdpLink, UdpLocal, receive_pool::ReceivePool, sys,
};

/// How many receives the reader makes before it lets its task do other
/// work.
const RECEIVES_PER_TURN: usize = 32;

/// The first wait after a transient receive error; each further one
/// doubles, up to [`MAX_BACKOFF`].
const FIRST_BACKOFF: Duration = Duration::from_millis(1);
const MAX_BACKOFF: Duration = Duration::from_millis(100);

/// Where a link's datagrams go: this side's IP address and the peer.
pub(crate) type Key = (IpAddr, SocketAddr);

/// A datagram waiting in its link's queue. It holds no clone of the link:
/// a queued datagram does not keep its link open.
pub(crate) struct Arrived<I> {
    pub(crate) payload: QueuedPayload,
    pub(crate) at: I,
    pub(crate) ecn: Option<EcnCodepoint>,
}

/// The bytes of a queued datagram.
pub(crate) enum QueuedPayload {
    /// A slice of the block the socket was read into, for a link that was
    /// accepted or connected to: its receiver takes it promptly, and the
    /// block is reused once no slice of it is left.
    Pooled(ReclaimableSlice),
    /// A copy in an allocation of its own, for a link not yet accepted,
    /// which may wait long: it pins no block. It stays a copy when the link
    /// is taken.
    Copied(Box<[u8]>),
}

impl QueuedPayload {
    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            Self::Pooled(bytes) => bytes,
            Self::Copied(bytes) => bytes,
        }
    }

    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Pooled(bytes) => bytes,
            Self::Copied(bytes) => bytes,
        }
    }
}

/// One link: its identity, the datagrams that arrived for it, and how many
/// clones of it exist.
pub(crate) struct LinkEntry<I> {
    pub(crate) id: LinkId<UdpLocal, SocketAddr>,
    pub(crate) queue: Mutex<VecDeque<Arrived<I>>>,
    /// Notified once for each datagram queued, and for all waiters when the
    /// socket fails.
    pub(crate) arrived: Notify,
    /// How many clones of the link exist. Once it is zero under the demux
    /// lock the link is closed for good: it rises again only from a clone,
    /// or from the table under that lock.
    pub(crate) clones: AtomicUsize,
    pub(crate) conclusion: AtomicUsize,
    /// Locked only under the demux lock.
    charge: Mutex<Charge>,
}

/// Whether a link's datagrams count against the binding's budget for links
/// not yet accepted.
pub(crate) enum Charge {
    /// The link waits to be accepted, with this many datagrams and bytes
    /// counted.
    Unaccepted { datagrams: usize, bytes: usize },
    /// The link was accepted or connected to: its datagrams are not
    /// counted.
    Taken,
}

impl<I> LinkEntry<I> {
    pub(crate) fn key(&self) -> Key {
        (self.id.local.address().ip(), self.id.peer)
    }

    pub(crate) fn pop(&self) -> Option<Arrived<I>> {
        lock(&self.queue).pop_front()
    }

    fn has_queued(&self) -> bool {
        !lock(&self.queue).is_empty()
    }
}

pub(crate) struct Demux<C: MonotonicClock + 'static> {
    pub(crate) links: HashMap<Key, Arc<LinkEntry<C::Instant>>>,
    /// Links made for new peers and not yet taken by `accept`.
    pub(crate) unaccepted: VecDeque<UdpLink<C>>,
    /// Whether new peers get links: off when the binding is told not to
    /// take them, or has been dropped.
    pub(crate) accepting: bool,
    /// The datagrams counted against the links not yet accepted.
    unaccepted_datagrams: usize,
    /// The bytes of those datagrams.
    unaccepted_bytes: usize,
}

impl<C: MonotonicClock + 'static> Demux<C> {
    /// The live link of `key`: an entry whose clones are all dropped is a
    /// closed link, even before its last clone has taken it out.
    pub(crate) fn live(&self, key: &Key) -> Option<Arc<LinkEntry<C::Instant>>> {
        self.links
            .get(key)
            .filter(|entry| entry.clones.load(Ordering::Acquire) > 0)
            .map(Arc::clone)
    }

    /// Whether the budget of the links not yet accepted takes one more
    /// datagram, of `len` bytes.
    fn unaccepted_room(&self, config: &UdpBindingConfig, len: usize) -> bool {
        self.unaccepted_datagrams < config.max_unaccepted_datagrams
            && self
                .unaccepted_bytes
                .checked_add(len)
                .is_some_and(|bytes| bytes <= config.max_unaccepted_datagram_bytes)
    }

    /// `entry` is accepted or connected to: its datagrams, copied while it
    /// waited, stay in its queue and stop counting against the budget of
    /// links not yet accepted.
    pub(crate) fn take(&mut self, entry: &LinkEntry<C::Instant>) {
        let mut charge = lock(&entry.charge);
        if let Charge::Unaccepted { datagrams, bytes } = *charge {
            self.unaccepted_datagrams -= datagrams;
            self.unaccepted_bytes -= bytes;
        }
        *charge = Charge::Taken;
    }
}

/// The buffers of the reader, used only by the holder of the reader
/// permit.
struct ReadBuffers {
    pool: ReceivePool,
    control: Vec<u8>,
}

pub(crate) struct Shared<C: MonotonicClock + 'static> {
    pub(crate) socket: tokio::net::UdpSocket,
    pub(crate) clock: C,
    pub(crate) id: BindingId,
    pub(crate) bound: SocketAddr,
    /// The binding's own end: its identity and the bound address.
    pub(crate) local: UdpLocal,
    pub(crate) config: UdpBindingConfig,
    pub(crate) no_fragment_v4: bool,
    pub(crate) no_fragment_v6: bool,
    pub(crate) may_mark_ecn: AtomicBool,
    pub(crate) gso: AtomicBool,
    /// One permit: whoever holds it reads the socket for everyone.
    pub(crate) reader: Semaphore,
    buffers: Mutex<ReadBuffers>,
    pub(crate) demux: Mutex<Demux<C>>,
    pub(crate) new_link: Notify,
    pub(crate) ended: Arc<Notify>,
    pub(crate) end: OnceLock<SocketFailedError>,
}

impl<C: MonotonicClock + 'static> Shared<C> {
    pub(crate) fn new(opened: sys::Opened, config: UdpBindingConfig, clock: C) -> io::Result<Self> {
        let accepting = config.accept_new_peers;
        let id = BindingId::new();
        Ok(Self {
            socket: tokio::net::UdpSocket::from_std(opened.socket)?,
            clock,
            local: UdpLocal::new(id.clone(), opened.local),
            id,
            bound: opened.local,
            config,
            no_fragment_v4: opened.no_fragment_v4,
            no_fragment_v6: opened.no_fragment_v6,
            may_mark_ecn: AtomicBool::new(true),
            gso: AtomicBool::new(true),
            reader: Semaphore::new(1),
            buffers: Mutex::new(ReadBuffers {
                pool: ReceivePool::new(),
                control: sys::control_space(),
            }),
            demux: Mutex::new(Demux {
                links: HashMap::new(),
                unaccepted: VecDeque::new(),
                accepting,
                unaccepted_datagrams: 0,
                unaccepted_bytes: 0,
            }),
            new_link: Notify::new(),
            ended: Arc::new(Notify::new()),
            end: OnceLock::new(),
        })
    }

    /// Whether the socket is on the unspecified address, so that each
    /// datagram says which local address it arrived at.
    pub(crate) fn unspecified(&self) -> bool {
        self.bound.ip().is_unspecified()
    }

    pub(crate) fn demux(&self) -> MutexGuard<'_, Demux<C>> {
        lock(&self.demux)
    }

    /// The next link waiting to be accepted, which stops counting against
    /// the budget of links not yet accepted.
    pub(crate) fn take_unaccepted(&self) -> Option<UdpLink<C>> {
        let mut demux = self.demux();
        let link = demux.unaccepted.pop_front()?;
        demux.take(link.entry());
        Some(link)
    }

    /// The socket failed: every link and the binding end with `errno`.
    pub(crate) fn fail(&self, errno: Errno) {
        if self.end.set(SocketFailedError { source: errno }).is_err() {
            return;
        }
        self.reader.close();
        let demux = self.demux();
        for entry in demux.links.values() {
            entry.arrived.notify_waiters();
        }
        drop(demux);
        self.new_link.notify_waiters();
        self.ended.notify_waiters();
    }

    /// Reads the socket until `own` has a datagram queued (for a link's
    /// receive), until a link waits to be accepted (for `accept`, with
    /// `own` `None`), or until the socket fails. The caller holds the
    /// reader permit.
    pub(crate) async fn read(self: &Arc<Self>, own: Option<&LinkEntry<C::Instant>>) {
        let mut backoff = FIRST_BACKOFF;
        let mut turn = 0;
        loop {
            let done = match own {
                Some(entry) => entry.has_queued(),
                None => !self.demux().unaccepted.is_empty(),
            };
            if done || self.end.get().is_some() {
                return;
            }
            if turn == RECEIVES_PER_TURN {
                turn = 0;
                YieldOnce(false).await;
            }
            if let Err(error) = self.socket.readable().await {
                self.fail(error.raw_os_error().map_or(Errno::EBADF, Errno::from_raw));
                return;
            }
            turn += 1;
            match self.socket.try_io(Interest::READABLE, || {
                self.receive_once().map_err(io::Error::from)
            }) {
                Ok(()) => backoff = FIRST_BACKOFF,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    let errno = error.raw_os_error().map_or(Errno::EIO, Errno::from_raw);
                    if errno == Errno::EINTR {
                        continue;
                    }
                    if sys::is_fatal(errno) {
                        self.fail(errno);
                        return;
                    }
                    self.clock.sleep_until(self.clock.now() + backoff).await;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
            }
        }
    }

    /// One receive, and the routing of its datagrams to their links.
    fn receive_once(self: &Arc<Self>) -> Result<(), Errno> {
        let mut buffers = lock(&self.buffers);
        let ReadBuffers { pool, control } = &mut *buffers;
        let block = pool.room();
        let received = sys::receive(
            self.socket.as_fd(),
            &mut block[..sys::RECEIVE_SIZE],
            control,
        )?;
        let at = self.clock.now();
        // On the unspecified address, a datagram that does not say where it
        // arrived is dropped: a link's local end is then always a specific
        // address, never the binding's own.
        let local_ip = match received.local_ip {
            Some(ip) if self.unspecified() => ip,
            None if self.unspecified() => return Ok(()),
            _ => self.bound.ip(),
        };
        if !received.replyable() {
            return Ok(());
        }
        let key = (local_ip, received.peer);
        let config = &self.config;
        // A datagram of zero bytes is a message too: it is one segment.
        let first_len = received.stride.min(received.len);
        // The datagrams go into their link's queue under the demux lock,
        // which also closes a link and makes a new one: a datagram never
        // goes to a link that has closed.
        let mut demux = self.demux();
        let entry = match demux.live(&key) {
            Some(entry) => entry,
            // A new link is made only when its first datagram fits the
            // budget and its queue can hold it, so that its first receive
            // delivers it.
            None if config.max_queued_datagrams > 0
                && demux.accepting
                && demux.unaccepted.len() < config.max_unaccepted_links
                && demux.unaccepted_room(config, first_len) =>
            {
                let local = UdpLocal::new(
                    self.id.clone(),
                    SocketAddr::new(local_ip, self.bound.port()),
                );
                let charge = Charge::Unaccepted {
                    datagrams: 0,
                    bytes: 0,
                };
                let entry = new_entry::<C>(local, received.peer, &self.id, charge);
                demux.links.insert(key, Arc::clone(&entry));
                demux
                    .unaccepted
                    .push_back(UdpLink::from_entry(Arc::clone(&entry), self));
                self.new_link.notify_one();
                entry
            }
            None => return Ok(()),
        };
        let mut queue = lock(&entry.queue);
        let mut charge = lock(&entry.charge);
        let mut offset = 0;
        loop {
            if queue.len() >= config.max_queued_datagrams {
                return Ok(());
            }
            let seg_len = received.stride.min(received.len - offset);
            let payload = match &mut *charge {
                Charge::Taken => {
                    // `charge` stays `Taken` for the whole loop, so `offset`
                    // advances only by what `split_to` removes from `block`.
                    offset += seg_len;
                    Some(QueuedPayload::Pooled(block.split_to(seg_len)))
                }
                Charge::Unaccepted { datagrams, bytes } => {
                    let segment = &block[offset..offset + seg_len];
                    offset += seg_len;
                    demux.unaccepted_room(config, seg_len).then(|| {
                        *datagrams += 1;
                        *bytes += seg_len;
                        demux.unaccepted_datagrams += 1;
                        demux.unaccepted_bytes += seg_len;
                        QueuedPayload::Copied(Box::from(segment))
                    })
                }
            };
            if let Some(payload) = payload {
                queue.push_back(Arrived {
                    payload,
                    at,
                    ecn: received.ecn,
                });
                entry.arrived.notify_one();
            }
            if offset >= received.len {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
impl<C: MonotonicClock + 'static> Shared<C> {
    /// How many blocks the reader's pool has allocated, and how many times
    /// it has reused one.
    pub(crate) fn pool_counts(&self) -> (usize, usize) {
        let buffers = lock(&self.buffers);
        (buffers.pool.allocated, buffers.pool.reclaimed)
    }
}

/// A new link's entry, with one clone counted: the caller makes that
/// clone.
pub(crate) fn new_entry<C: MonotonicClock + 'static>(
    local: UdpLocal,
    peer: SocketAddr,
    binding: &BindingId,
    charge: Charge,
) -> Arc<LinkEntry<C::Instant>> {
    Arc::new(LinkEntry {
        id: LinkId::new::<UdpLink<C>>(local, peer, binding),
        queue: Mutex::new(VecDeque::new()),
        arrived: Notify::new(),
        clones: AtomicUsize::new(0),
        conclusion: AtomicUsize::new(sakuya_link::MIN_DATAGRAM_SIZE),
        charge: Mutex::new(charge),
    })
}

/// Locks a mutex whose data no panic can leave inconsistent: each holder
/// only pushes, pops or replaces whole values.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Returns `Pending` once, waking its task first.
struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

#[cfg(test)]
mod tests;
