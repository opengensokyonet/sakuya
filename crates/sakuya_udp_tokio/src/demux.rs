//! The table of a binding's links: each link's queue and state, and the
//! budget of those not yet accepted.

use core::{
    net::SocketAddr,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, OnceLock, Weak},
};

use nitori_buffer::reclaimable::block::ReclaimableSlice;
use nitori_clock::MonotonicClock;
use sakuya_link::{BindingId, EcnCodepoint, LinkId, MIN_DATAGRAM_SIZE};
use tokio::sync::Notify;

use crate::{
    LinkEndedError, UdpBindingConfig, UdpLink,
    end::End,
    gso::LinkGsoState,
    network::{Attachment, KnownMtu, Network, NetworkListener},
    shared::lock,
    sockets::Socket,
};

/// Where a link's datagrams go: this side's end and the peer.
pub(crate) type Key = (SocketAddr, SocketAddr);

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
    pub(crate) id: LinkId<SocketAddr, SocketAddr>,
    pub(crate) queue: Mutex<VecDeque<Arrived<I>>>,
    /// Notified once for each datagram queued, and for all waiters when the
    /// link ends.
    pub(crate) arrived: Notify,
    /// The interface it belongs to, and what it depends on there.
    pub(crate) attachment: Attachment,
    /// The end of this link alone; it also ends with its binding.
    pub(crate) end: Arc<End<LinkEndedError>>,
    /// The socket that sends for it, once it has sent. A link that has ended
    /// does not keep the socket of an interface that is gone, and its port,
    /// from being closed.
    pub(crate) sender: OnceLock<Weak<Socket>>,
    /// How many clones of the link exist. Once it is zero under the demux
    /// lock the link is closed for good: it rises again only from a clone,
    /// or from the table under that lock.
    pub(crate) clones: AtomicUsize,
    pub(crate) conclusion: AtomicUsize,
    pub(crate) gso: Mutex<LinkGsoState<I>>,
    pub(crate) gso_paused: AtomicBool,
    /// True until the system has refused a marked datagram and taken it unmarked.
    /// What it refuses can depend on the socket, the version of IP and the way to the peer.
    pub(crate) may_mark_ecn: AtomicBool,
    /// What is known of the size of datagrams it sends.
    size: Mutex<KnownSize>,
    pub(crate) lowered: Arc<Changes>,
    /// Locked only under the demux lock.
    pub(crate) charge: Mutex<Charge>,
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
        (self.id.local, self.id.peer)
    }

    pub(crate) fn pop(&self) -> Option<Arrived<I>> {
        lock(&self.queue).pop_front()
    }

    pub(crate) fn has_queued(&self) -> bool {
        !lock(&self.queue).is_empty()
    }

    /// What is known of the size of datagrams now. The MTU is looked up only
    /// when the interfaces have changed.
    pub(crate) fn known_size<L: NetworkListener>(&self, network: &Network<L>) -> KnownSize {
        let mut size = lock(&self.size);
        if size
            .mtu
            .is_none_or(|mtu| mtu.generation != network.generation())
        {
            *size = KnownSize {
                mtu: Some(network.mtu(self.attachment.interface, self.id.peer.ip())),
                lowered: None,
            };
        }
        *size
    }

    /// The system refused a datagram of `size` bytes as too large while the
    /// interfaces were those of `generation`.
    pub(crate) fn size_refused<L: NetworkListener>(
        &self,
        network: &Network<L>,
        generation: u64,
        size: usize,
    ) {
        self.known_size(network);
        let mut known = lock(&self.size);
        if known.mtu.is_none_or(|mtu| mtu.generation != generation) {
            return;
        }
        let Some(lowered) = SizeLimit::below(size, known.lowered) else {
            return;
        };
        known.lowered = Some(lowered);
        drop(known);
        self.lowered.tell();
    }
}

/// What is known of the size of datagrams on a link, from looking at its
/// interface and from sending.
#[derive(Clone, Copy, Default)]
pub(crate) struct KnownSize {
    pub(crate) mtu: Option<KnownMtu>,
    /// The limit since the system refused a datagram as too large while the
    /// interfaces were the same: something below the link, like IPsec, needs
    /// room of its own that the MTU does not tell.
    pub(crate) lowered: Option<SizeLimit>,
}

/// A limit below a size that the system refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SizeLimit {
    pub(crate) size: usize,
    /// How far it was below the refused size.
    step: usize,
}

impl SizeLimit {
    /// The limit after a datagram of `refused` bytes was refused under
    /// `current`; `None` if that does not lower it.
    ///
    /// Someone who sends as much as the limit allows gets there in steps that
    /// double. It is never below [`MIN_DATAGRAM_SIZE`]: a path that narrows for a
    /// while must not leave a link that is of no use to QUIC afterwards.
    fn below(refused: usize, current: Option<Self>) -> Option<Self> {
        let step = match current {
            Some(Self { size, .. }) if refused > size || size == MIN_DATAGRAM_SIZE => {
                return None;
            }
            Some(Self { size, step }) if refused == size => step * 2,
            Some(_) | None => 1,
        };
        Some(Self {
            size: refused.saturating_sub(step).max(MIN_DATAGRAM_SIZE),
            step,
        })
    }
}

/// How often something a size limit goes by has changed. A wait for the next
/// time can outlive the socket and the queues.
#[derive(Default)]
pub(crate) struct Changes {
    times: AtomicU64,
    notification: Notify,
}

impl Changes {
    /// It has changed once more. This can wake a task.
    pub(crate) fn tell(&self) {
        self.times.fetch_add(1, Ordering::Release);
        self.notification.notify_waiters();
    }

    pub(crate) fn times(&self) -> u64 {
        self.times.load(Ordering::Acquire)
    }

    /// Waits until the number of times is no longer `seen`.
    pub(crate) async fn changed_from(&self, seen: u64) {
        loop {
            // Made before looking, so that a change in between wakes it.
            let changed = self.notification.notified();
            if self.times() != seen {
                return;
            }
            changed.await;
        }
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
    pub(crate) unaccepted_datagrams: usize,
    /// The bytes of those datagrams.
    pub(crate) unaccepted_bytes: usize,
}

impl<C: MonotonicClock + 'static> Demux<C> {
    /// Stops accepting new peers and releases the budget of the links still
    /// waiting. Drop the links after releasing the demux lock.
    pub(crate) fn stop_accepting(&mut self) -> VecDeque<UdpLink<C>> {
        self.accepting = false;
        let unaccepted = core::mem::take(&mut self.unaccepted);
        for link in &unaccepted {
            self.take(link.entry());
        }
        unaccepted
    }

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
    pub(crate) fn unaccepted_room(&self, config: &UdpBindingConfig, len: usize) -> bool {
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

/// A new link's entry, with one clone counted: the caller makes that
/// clone.
pub(crate) fn new_entry<C: MonotonicClock + 'static>(
    local: SocketAddr,
    peer: SocketAddr,
    binding: &BindingId,
    attachment: Attachment,
    charge: Charge,
) -> Arc<LinkEntry<C::Instant>> {
    Arc::new(LinkEntry {
        id: LinkId::new::<UdpLink<C>>(local, peer, binding),
        queue: Mutex::new(VecDeque::new()),
        arrived: Notify::new(),
        attachment,
        end: Arc::new(End::new()),
        sender: OnceLock::new(),
        clones: AtomicUsize::new(0),
        conclusion: AtomicUsize::new(MIN_DATAGRAM_SIZE),
        gso: Mutex::new(LinkGsoState::Enabled),
        gso_paused: AtomicBool::new(false),
        may_mark_ecn: AtomicBool::new(true),
        size: Mutex::default(),
        lowered: Arc::default(),
        charge: Mutex::new(charge),
    })
}

#[cfg(test)]
mod tests;
