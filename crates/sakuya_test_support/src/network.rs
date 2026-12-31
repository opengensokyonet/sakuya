//! A network in memory between a server's address and its clients', with
//! impairments that follow from a seed.
//!
//! A [`MemoryNetwork`] has bindings ([`MemoryBinding`]), one for each
//! address, that accept links as datagrams come from new peers and connect
//! links to given peers, as a UDP socket does. Sending on a
//! [`MemoryLink`] hands each datagram to the network, which numbers it in
//! its direction, decides its fate ([`DirectionImpairments`]) and queues
//! it, maybe changed, maybe twice, on the link of the destination binding
//! to the sender's address, to be received once its delay has passed on the
//! network's clock. With tokio's time paused on a current-thread runtime, a
//! run with the same seed sends the same datagrams and meets the same
//! fates.
//!
//! The network can also change while it runs: the limit the links of one
//! address report ([`set_max_datagram_size`](MemoryNetwork::set_max_datagram_size)),
//! the largest datagram the path carries without saying so
//! ([`set_path_mtu`](MemoryNetwork::set_path_mtu)), the address a
//! client's datagrams come from, as a NAT that rebinds
//! ([`rebind`](MemoryNetwork::rebind)), and the address the datagrams sent
//! to one go to instead ([`redirect`](MemoryNetwork::redirect)). It keeps
//! the datagrams sent to each address ([`sent_to`](MemoryNetwork::sent_to)).
//!
//! The server's side is its IP address: the datagrams to any port of it go
//! towards the server, so that a server can have a preferred address on
//! another port. A binding connects only to a peer of its own IP version.
//!
//! A binding ends when its holder says so ([`end`](LinkBinding::end)), and
//! every link it gave ends with it ([`BindingEndedError`]); datagrams sent
//! to it afterwards go nowhere. Links end in no other way, and do not mark
//! ECN: the network in memory cannot validate ECN or make a CE mark. ECN is covered by the unit tests of
//! `sakuya_connection` and by the runner's `ecn` test case. A link accepts
//! the prefix of a batch within its size limit and gives up a datagram over
//! that limit.

mod connect;
mod end;
mod impairment;
mod random;
mod receive;
#[cfg(test)]
mod tests;
mod wait;

use core::{
    future::{Future, Ready},
    marker::PhantomData,
    net::SocketAddr,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak,
        atomic::{AtomicUsize, Ordering},
    },
};

use bytes::{Bytes, BytesMut};
use nitori_clock::MonotonicClock;
use sakuya_link::{
    AcceptingLinkBinding, BindingId, ConnectingLinkBinding, Link, LinkBinding, LinkId,
    MIN_DATAGRAM_SIZE, OutgoingDatagram, SendAcceptance,
};

pub use connect::{ConnectError, UnreachablePeerError};
pub use end::{BindingEnded, BindingEndedError, MemoryLinkEnded, SendDatagramError};
pub use impairment::{
    Blackhole, DatagramFate, Direction, DirectionImpairments, DropCause, Impairments, Probability,
    RandomLoss, Reorder,
};
pub use random::SplitMix64;
pub use receive::MemoryRecv;
pub use wait::MemoryLimitChanged;

use impairment::{DirectionCount, Verdict, decide};
use wait::{Waiter, Waiters};

/// The limit a link reports until it is set: Ethernet's 1500 bytes less
/// the IPv6 and UDP headers.
const DEFAULT_MAX_DATAGRAM_SIZE: usize = 1452;

/// How many links a binding holds that nobody accepted yet.
const ACCEPT_BACKLOG: usize = 16;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A network in memory; its clones share it.
pub struct MemoryNetwork<C: MonotonicClock + 'static> {
    shared: Arc<NetworkShared<C>>,
}

impl<C: MonotonicClock + 'static> Clone for MemoryNetwork<C> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

struct NetworkShared<C: MonotonicClock + 'static> {
    clock: C,
    seed: u64,
    server: SocketAddr,
    start: C::Instant,
    state: Mutex<NetworkState<C>>,
}

struct NetworkState<C: MonotonicClock + 'static> {
    impairments: Impairments,
    to_server: DirectionCount,
    to_client: DirectionCount,
    fates: Vec<(Direction, DatagramFate)>,
    bindings: HashMap<SocketAddr, Arc<BindingShared<C>>>,
    /// The address a client's datagrams come from instead of its binding's,
    /// by its binding's address.
    rebound_from: HashMap<SocketAddr, SocketAddr>,
    /// The binding a rebound address is delivered to, by that address.
    rebound_to: HashMap<SocketAddr, SocketAddr>,
    /// The address the datagrams sent to an address go to instead, by that
    /// address.
    redirected: HashMap<SocketAddr, SocketAddr>,
    /// The datagrams sent to each address, in order.
    sent_to: HashMap<SocketAddr, Vec<Bytes>>,
}

impl<C: MonotonicClock + 'static> MemoryNetwork<C> {
    /// A network whose server is at `server`, impaired as `impairments`
    /// says with fates that follow from `seed`; it starts now on `clock`.
    pub fn new(clock: C, seed: u64, server: SocketAddr, impairments: Impairments) -> Self {
        let start = clock.now();
        Self {
            shared: Arc::new(NetworkShared {
                clock,
                seed,
                server,
                start,
                state: Mutex::new(NetworkState {
                    impairments,
                    to_server: DirectionCount::default(),
                    to_client: DirectionCount::default(),
                    fates: Vec::new(),
                    bindings: HashMap::new(),
                    rebound_from: HashMap::new(),
                    rebound_to: HashMap::new(),
                    redirected: HashMap::new(),
                    sent_to: HashMap::new(),
                }),
            }),
        }
    }

    /// A binding at `local`, which accepts links from new peers and
    /// connects links to given ones.
    ///
    /// # Panics
    ///
    /// When a binding at `local` exists already.
    pub fn bind(&self, local: SocketAddr) -> MemoryBinding<C> {
        let shared = Arc::new(BindingShared {
            id: BindingId::new(),
            local,
            observations: Arc::new(Observations {
                end: OnceLock::new(),
                state: Mutex::new(ObservationState {
                    enders: Waiters::default(),
                    max_datagram_size: DEFAULT_MAX_DATAGRAM_SIZE,
                    generation: 0,
                    limit_wakers: Waiters::default(),
                }),
                clock: PhantomData,
            }),
            state: Mutex::new(BindingState {
                links: HashMap::new(),
                accepting: true,
                unaccepted: VecDeque::new(),
                acceptors: Waiters::default(),
            }),
        });
        let previous = lock(&self.shared.state)
            .bindings
            .insert(local, Arc::clone(&shared));
        assert!(previous.is_none(), "one binding at {local}");
        MemoryBinding {
            listener: Arc::new(Listener {
                network: Arc::clone(&self.shared),
                shared,
            }),
        }
    }

    /// Unless the binding at `local` has ended, its links report `size`
    /// as their limit from now on, and each of their
    /// [`max_datagram_size_changed`](Link::max_datagram_size_changed) is
    /// ready.
    pub fn set_max_datagram_size(&self, local: SocketAddr, size: usize) {
        let binding = lock(&self.shared.state).bindings.get(&local).cloned();
        let Some(binding) = binding else { return };
        let wakers = {
            let mut state = lock(&binding.observations.state);
            if binding.observations.end.get().is_some() {
                return;
            }
            state.max_datagram_size = size;
            state.generation += 1;
            core::mem::take(&mut state.limit_wakers)
        };
        wakers.wake_all();
    }

    /// The path of `direction` carries datagrams up to `mtu` bytes from now
    /// on, silently dropping larger ones; `None` carries any.
    pub fn set_path_mtu(&self, direction: Direction, mtu: Option<usize>) {
        lock(&self.shared.state)
            .impairments
            .of_mut(direction)
            .path_mtu = mtu;
    }

    /// The datagrams of the binding at `client` come from `to` from now on,
    /// and those to `to` go to it, as when a NAT rebinds; those to its own
    /// address, or to an address it had before, are dropped.
    pub fn rebind(&self, client: SocketAddr, to: SocketAddr) {
        let mut state = lock(&self.shared.state);
        if let Some(old) = state.rebound_from.insert(client, to) {
            state.rebound_to.remove(&old);
        }
        state.rebound_to.insert(to, client);
    }

    /// Delivers `payload` to the binding at `to` as if it came from `from`,
    /// as an attacker that copied a datagram and sends it from another
    /// address does, due at once: it takes no number, has no fate, and is
    /// not among [`sent_to`](Self::sent_to). Nothing happens when no binding
    /// is at `to`.
    pub fn inject(&self, from: SocketAddr, to: SocketAddr, payload: &[u8]) {
        let binding = lock(&self.shared.state).bindings.get(&to).cloned();
        let Some(binding) = binding else { return };
        let now = self.shared.clock.now();
        binding.deliver(from, BytesMut::from(payload), now, 1);
    }

    /// The datagrams sent to `to` go to `instead` from now on, until it is
    /// `None`; their fates and their counts are those of `to`.
    pub fn redirect(&self, to: SocketAddr, instead: Option<SocketAddr>) {
        let mut state = lock(&self.shared.state);
        match instead {
            Some(instead) => state.redirected.insert(to, instead),
            None => state.redirected.remove(&to),
        };
    }

    /// The datagrams sent to `to` so far, in the order they were sent, as
    /// they were sent, whatever became of them.
    pub fn sent_to(&self, to: SocketAddr) -> Vec<Bytes> {
        lock(&self.shared.state)
            .sent_to
            .get(&to)
            .cloned()
            .unwrap_or_default()
    }

    /// The fates of the datagrams of `direction` so far, in the order they
    /// came.
    pub fn fates(&self, direction: Direction) -> Vec<DatagramFate> {
        lock(&self.shared.state)
            .fates
            .iter()
            .filter(|(of, _)| *of == direction)
            .map(|(_, fate)| fate.clone())
            .collect()
    }

    /// The numbers of the datagrams of `direction` dropped so far.
    pub fn dropped(&self, direction: Direction) -> Vec<u64> {
        self.fates(direction)
            .into_iter()
            .filter(|fate| fate.dropped.is_some())
            .map(|fate| fate.number)
            .collect()
    }
}

impl<C: MonotonicClock + 'static> NetworkShared<C> {
    /// Takes `payload`, sent from `from` to `to`.
    fn transmit(self: &Arc<Self>, from: SocketAddr, to: SocketAddr, payload: &[u8]) {
        let now = self.clock.now();
        let mut guard = lock(&self.state);
        let source = guard.rebound_from.get(&from).copied().unwrap_or(from);
        let direction = if to.ip() == self.server.ip() {
            Direction::ToServer
        } else {
            Direction::ToClient
        };
        guard
            .sent_to
            .entry(to)
            .or_default()
            .push(Bytes::copy_from_slice(payload));
        let to = guard.redirected.get(&to).copied().unwrap_or(to);
        let since_start = now - self.start;
        let state = &mut *guard;
        let count = match direction {
            Direction::ToServer => &mut state.to_server,
            Direction::ToClient => &mut state.to_client,
        };
        let (verdict, mut fate) = decide(
            self.seed,
            direction,
            state.impairments.of(direction),
            count,
            payload.len(),
            since_start,
        );
        // a rebound client's own address and its earlier ones are gone
        let destination = match state.rebound_to.get(&to) {
            Some(&client) => Some(client),
            None if state.rebound_from.contains_key(&to) => None,
            None => Some(to),
        };
        let binding = destination
            .and_then(|at| state.bindings.get(&at).cloned())
            .filter(|binding| binding.observations.end.get().is_none());
        let delivery = match (verdict, binding) {
            (Verdict::Drop, _) => None,
            (Verdict::Deliver { .. }, None) => {
                fate.dropped = Some(DropCause::NoDestination);
                fate.corrupted = None;
                fate.duplicated = false;
                fate.reordered = false;
                None
            }
            (
                Verdict::Deliver {
                    delay,
                    corrupt,
                    duplicate,
                },
                Some(binding),
            ) => Some((binding, delay, corrupt, duplicate)),
        };
        let record = state.fates.len();
        state.fates.push((direction, fate));
        drop(guard);
        let Some((binding, delay, corrupt, duplicate)) = delivery else {
            return;
        };
        let mut bytes = BytesMut::from(payload);
        if let Some((offset, change)) = corrupt {
            bytes[offset] = bytes[offset].wrapping_add(change);
        }
        let at = now + delay;
        let copies = if duplicate { 2 } else { 1 };
        if !binding.deliver(source, bytes, at, copies) {
            let mut state = lock(&self.state);
            let fate = &mut state.fates[record].1;
            fate.dropped = Some(DropCause::AcceptBacklog);
        }
    }
}

/// A binding of a [`MemoryNetwork`] at one address. Dropping its last
/// clone stops acceptance and releases queued links without ending live links.
#[must_use = "keep the binding to continue accepting new peers"]
pub struct MemoryBinding<C: MonotonicClock + 'static> {
    listener: Arc<Listener<C>>,
}

// The network retains the binding state to route traffic to live links.
// Only the binding handles own the listener.
struct Listener<C: MonotonicClock + 'static> {
    network: Arc<NetworkShared<C>>,
    shared: Arc<BindingShared<C>>,
}

impl<C: MonotonicClock + 'static> Drop for Listener<C> {
    fn drop(&mut self) {
        let mut state = lock(&self.shared.state);
        state.accepting = false;
        let backlog = core::mem::take(&mut state.unaccepted);
        drop(state);
        drop(backlog);
    }
}

impl<C: MonotonicClock + 'static> Clone for MemoryBinding<C> {
    fn clone(&self) -> Self {
        Self {
            listener: Arc::clone(&self.listener),
        }
    }
}

impl<C: MonotonicClock + 'static> MemoryBinding<C> {
    /// The address of the binding.
    pub fn local_address(&self) -> SocketAddr {
        self.listener.shared.local
    }
}

struct BindingShared<C: MonotonicClock + 'static> {
    id: BindingId,
    local: SocketAddr,
    observations: Arc<Observations<C>>,
    state: Mutex<BindingState<C>>,
}

struct BindingState<C: MonotonicClock + 'static> {
    /// The live links, by their peers.
    links: HashMap<SocketAddr, Weak<LinkShared<C>>>,
    accepting: bool,
    // Holding a MemoryLink here would keep the network that owns us alive.
    unaccepted: VecDeque<Arc<LinkShared<C>>>,
    acceptors: Waiters,
}

/// The binding and all its links have the same end and size limit. A
/// future observing either can outlive every link without owning a queue
/// or keeping a routing entry alive.
struct Observations<C: MonotonicClock + 'static> {
    end: OnceLock<BindingEndedError>,
    state: Mutex<ObservationState>,
    clock: PhantomData<fn() -> C>,
}

struct ObservationState {
    enders: Waiters,
    max_datagram_size: usize,
    /// How many times the limit was set, including when it became an error.
    generation: u64,
    limit_wakers: Waiters,
}

impl<C: MonotonicClock + 'static> BindingShared<C> {
    /// Ends the binding and every link of it with `reason`, unless it has
    /// ended: the first reason is kept.
    fn end(&self, reason: BindingEndedError) {
        let (acceptors, links, unaccepted, enders, limits) = {
            let mut state = lock(&self.state);
            let mut observed = lock(&self.observations.state);
            if self.observations.end.set(reason).is_err() {
                return;
            }
            // Publish the final limit change before waking any observer.
            observed.generation += 1;
            (
                core::mem::take(&mut state.acceptors),
                core::mem::take(&mut state.links),
                core::mem::take(&mut state.unaccepted),
                core::mem::take(&mut observed.enders),
                core::mem::take(&mut observed.limit_wakers),
            )
        };
        drop(unaccepted);
        acceptors.wake_all();
        enders.wake_all();
        limits.wake_all();
        for link in links.into_values().filter_map(|link| link.upgrade()) {
            let receivers = {
                let mut state = lock(&link.state);
                state.queue.clear();
                core::mem::take(&mut state.receivers)
            };
            receivers.wake_all();
        }
    }

    /// The live link to `peer`, made if there is none.
    fn link_to(
        self: &Arc<Self>,
        network: &Arc<NetworkShared<C>>,
        state: &mut BindingState<C>,
        peer: SocketAddr,
    ) -> MemoryLink<C> {
        let shared = match state.links.get(&peer).and_then(Weak::upgrade) {
            Some(link) => {
                // A connect takes the queued link, including its first
                // datagram. A later accept cannot give it a second time.
                state.unaccepted.retain(|entry| !Arc::ptr_eq(entry, &link));
                link
            }
            None => self.new_link(state, peer),
        };
        MemoryLink {
            network: Arc::clone(network),
            shared,
        }
    }

    fn new_link(
        self: &Arc<Self>,
        state: &mut BindingState<C>,
        peer: SocketAddr,
    ) -> Arc<LinkShared<C>> {
        let shared = Arc::new(LinkShared {
            id: LinkId::new::<MemoryLink<C>>(self.local, peer, &self.id),
            local: self.local,
            binding: Arc::downgrade(self),
            observations: Arc::clone(&self.observations),
            conclusion: AtomicUsize::new(MIN_DATAGRAM_SIZE),
            state: Mutex::new(LinkState {
                queue: VecDeque::new(),
                receivers: Waiters::default(),
            }),
        });
        state.links.insert(peer, Arc::downgrade(&shared));
        shared
    }

    /// Queues `copies` of `payload` from `peer`, to be received at `at`;
    /// false when the binding holds too many links not yet accepted to take
    /// a new one.
    fn deliver(
        self: &Arc<Self>,
        peer: SocketAddr,
        payload: BytesMut,
        at: C::Instant,
        copies: usize,
    ) -> bool {
        let mut state = lock(&self.state);
        if self.observations.end.get().is_some() {
            // an ended binding takes nothing, and not for want of room
            return true;
        }
        let existing = state.links.get(&peer).and_then(Weak::upgrade);
        let (link, acceptors) = match existing {
            Some(link) => (link, Waiters::default()),
            None => {
                if !state.accepting {
                    return true;
                }
                if state.unaccepted.len() >= ACCEPT_BACKLOG {
                    return false;
                }
                let link = self.new_link(&mut state, peer);
                state.unaccepted.push_back(Arc::clone(&link));
                (link, core::mem::take(&mut state.acceptors))
            }
        };
        let receivers = {
            // Hand over to the link's lock before the binding can end and
            // drain the queue.
            let mut link_state = lock(&link.state);
            drop(state);
            for _ in 0..copies {
                // after every datagram due no later, so that equal delays
                // keep their order
                let position = link_state.queue.partition_point(|(due, _)| *due <= at);
                link_state.queue.insert(position, (at, payload.clone()));
            }
            core::mem::take(&mut link_state.receivers)
        };
        receivers.wake_all();
        acceptors.wake_all();
        true
    }
}

impl<C: MonotonicClock + 'static> LinkBinding for MemoryBinding<C> {
    type Link = MemoryLink<C>;
    type EndReason = BindingEndedError;
    type Ended = BindingEnded<C>;

    fn id(&self) -> &BindingId {
        &self.listener.shared.id
    }

    fn ended(&self) -> BindingEnded<C> {
        BindingEnded::new(&self.listener.shared.observations)
    }

    /// Ends the binding and all its links, the ones not yet accepted
    /// included, with [`BindingEndedError::Requested`]. The address stays
    /// taken: the network binds an address once.
    fn end(&self) {
        self.listener.shared.end(BindingEndedError::Requested);
    }
}

impl<C: MonotonicClock + 'static> AcceptingLinkBinding for MemoryBinding<C> {
    type AcceptError = BindingEndedError;
    type Accept<'a>
        = MemoryAccept<'a, C>
    where
        Self: 'a;

    fn accept(&self) -> MemoryAccept<'_, C> {
        MemoryAccept {
            binding: self,
            waiter: Waiter::default(),
        }
    }
}

/// The future of [`MemoryBinding::accept`].
#[must_use = "futures do nothing unless polled"]
pub struct MemoryAccept<'a, C: MonotonicClock + 'static> {
    binding: &'a MemoryBinding<C>,
    waiter: Waiter,
}

impl<C: MonotonicClock + 'static> Future for MemoryAccept<'_, C> {
    type Output = Result<MemoryLink<C>, BindingEndedError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let waker = cx.waker().clone();
        let mut state = lock(&this.binding.listener.shared.state);
        if let Some(end) = this.binding.listener.shared.observations.end.get() {
            return Poll::Ready(Err(end.clone()));
        }
        match state.unaccepted.pop_front() {
            Some(shared) => Poll::Ready(Ok(MemoryLink {
                network: Arc::clone(&this.binding.listener.network),
                shared,
            })),
            None => {
                let old = state.acceptors.register(&mut this.waiter, waker);
                drop(state);
                drop(old);
                Poll::Pending
            }
        }
    }
}

impl<C: MonotonicClock + 'static> Drop for MemoryAccept<'_, C> {
    fn drop(&mut self) {
        if self.waiter.registered() {
            let old = lock(&self.binding.listener.shared.state)
                .acceptors
                .remove(&mut self.waiter);
            drop(old);
        }
    }
}

impl<C: MonotonicClock + 'static> ConnectingLinkBinding for MemoryBinding<C> {
    type Remote = SocketAddr;
    type ConnectError = ConnectError;
    type Connect<'a>
        = Ready<Result<MemoryLink<C>, ConnectError>>
    where
        Self: 'a;

    /// The link to `remote`, ready at once; none to a peer of the other IP
    /// version, which a binding at an address of one does not reach, and
    /// none once the binding has ended.
    fn connect(&self, remote: SocketAddr) -> Self::Connect<'_> {
        let mut state = lock(&self.listener.shared.state);
        if let Some(end) = self.listener.shared.observations.end.get() {
            return core::future::ready(Err(ConnectError::Ended {
                source: end.clone(),
            }));
        }
        if remote.is_ipv4() != self.listener.shared.local.is_ipv4() {
            return core::future::ready(Err(ConnectError::Unreachable {
                source: UnreachablePeerError { peer: remote },
            }));
        }
        let link = self
            .listener
            .shared
            .link_to(&self.listener.network, &mut state, remote);
        core::future::ready(Ok(link))
    }
}

/// A link of a [`MemoryNetwork`] between a binding's address and a peer's.
pub struct MemoryLink<C: MonotonicClock + 'static> {
    network: Arc<NetworkShared<C>>,
    shared: Arc<LinkShared<C>>,
}

impl<C: MonotonicClock + 'static> Clone for MemoryLink<C> {
    fn clone(&self) -> Self {
        Self {
            network: Arc::clone(&self.network),
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<C: MonotonicClock + 'static> core::fmt::Debug for MemoryLink<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("MemoryLink").field(&self.shared.id).finish()
    }
}

struct LinkShared<C: MonotonicClock + 'static> {
    id: LinkId<SocketAddr, SocketAddr>,
    local: SocketAddr,
    /// The binding that gave the link. The network keeps every binding, so
    /// it is there as long as the link can be used.
    binding: Weak<BindingShared<C>>,
    observations: Arc<Observations<C>>,
    conclusion: AtomicUsize,
    state: Mutex<LinkState<C>>,
}

impl<C: MonotonicClock + 'static> LinkShared<C> {
    /// Receives read the reason under the queue lock so that an end
    /// published after this check finds the receiver registered there.
    fn end(&self) -> Option<BindingEndedError> {
        self.observations.end.get().cloned()
    }
}

struct LinkState<C: MonotonicClock + 'static> {
    /// The datagrams that arrived or are on their way, with when each is
    /// due, in that order.
    queue: VecDeque<(C::Instant, BytesMut)>,
    receivers: Waiters,
}

impl<C: MonotonicClock + 'static> Link for MemoryLink<C> {
    fn allows_any_first_byte(&self) -> bool {
        // Delivery is by address alone, without a first-byte dispatcher.
        true
    }

    type Local = SocketAddr;
    type Peer = SocketAddr;
    type LentPayload<'a>
        = BytesMut
    where
        Self: 'a;
    type Instant = C::Instant;
    type RecvError = BindingEndedError;
    type Recv<'a>
        = MemoryRecv<'a, C>
    where
        Self: 'a;
    type Ended = MemoryLinkEnded<C>;
    type MaxDatagramSizeError = BindingEndedError;
    type SendError = SendDatagramError;
    type Send<'a> = Ready<Result<SendAcceptance<C::Instant>, Self::SendError>>;
    type MaxDatagramSizeChanged = MemoryLimitChanged<C>;
    type ConnectBeside = Ready<Result<Self, !>>;

    fn id(&self) -> &LinkId<SocketAddr, SocketAddr> {
        &self.shared.id
    }

    fn may_mark_ecn(&self) -> bool {
        // The network in memory carries no ECN, so it cannot validate ECN
        // or deliver a CE mark: the unit tests of `sakuya_connection` and
        // the runner's `ecn` test case cover that.
        false
    }

    fn max_datagram_size(&self) -> Result<usize, BindingEndedError> {
        let state = lock(&self.shared.observations.state);
        match self.shared.end() {
            Some(end) => Err(end),
            None => Ok(state.max_datagram_size),
        }
    }

    fn recv(&self) -> MemoryRecv<'_, C> {
        MemoryRecv {
            link: self,
            sleep: None,
            waiter: Waiter::default(),
        }
    }

    fn ended(&self) -> Self::Ended {
        MemoryLinkEnded {
            ended: BindingEnded::new(&self.shared.observations),
        }
    }

    fn send<'a>(&self, batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        let peer = self.shared.id.peer;
        let limit = match self.max_datagram_size() {
            Ok(limit) => limit,
            Err(source) => return core::future::ready(Err(SendDatagramError::Ended { source })),
        };
        let accepted = batch.iter().take_while(|d| d.payload.len() <= limit);
        let mut count = 0;
        for datagram in accepted {
            count += 1;
            self.network
                .transmit(self.shared.local, peer, datagram.payload);
        }
        let Some(count) = NonZeroUsize::new(count) else {
            return core::future::ready(Err(SendDatagramError::TooLarge));
        };
        core::future::ready(Ok(SendAcceptance {
            count,
            at: self.network.clock.now(),
        }))
    }

    fn max_datagram_size_changed(&self) -> MemoryLimitChanged<C> {
        MemoryLimitChanged {
            waiter: Waiter::default(),
            generation: lock(&self.shared.observations.state).generation,
            observations: Arc::clone(&self.shared.observations),
        }
    }

    fn datagram_size_conclusion(&self) -> usize {
        self.shared.conclusion.load(Ordering::Relaxed)
    }

    /// The link of the same binding from this link's local address to
    /// `peer`, ready at once; none for a peer of the other IP version,
    /// which the binding does not reach, and none once the binding has
    /// ended. Dropping the handle leaves the network's binding in place.
    fn connect_beside(&self, peer: SocketAddr) -> Option<Self::ConnectBeside> {
        let binding = self.shared.binding.upgrade()?;
        let mut state = lock(&binding.state);
        if binding.observations.end.get().is_some() || peer.is_ipv4() != self.shared.local.is_ipv4()
        {
            return None;
        }
        let link = binding.link_to(&self.network, &mut state, peer);
        Some(core::future::ready(Ok(link)))
    }

    fn record_datagram_size_confirmed(&self, size: usize) {
        self.shared.conclusion.fetch_max(size, Ordering::Relaxed);
    }

    fn record_datagram_size_lowered(&self, size: usize) {
        self.shared
            .conclusion
            .fetch_min(size.max(MIN_DATAGRAM_SIZE), Ordering::Relaxed);
    }
}
