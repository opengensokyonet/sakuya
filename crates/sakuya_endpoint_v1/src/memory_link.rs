//! Links and link bindings in memory, for tests.
//!
//! A [`MemoryLink`] receives what its [`MemoryPeer`] sends it and ends when
//! the peer ends it, or when the binding it was given by ends; it never
//! sends. Its type parameter tells link types apart, so that a sum of two
//! members can be built from it. A [`MemoryBinding`] gives the links it is
//! offered when accepting, and a [`DialingBinding`] gives none: it only
//! connects, which tests stand for by admitting links themselves. A link
//! given by either can get another beside it
//! ([`connect_beside`](Link::connect_beside)): the binding keeps the far end
//! of that one for the test to take ([`peer_of`](MemoryBinding::peer_of)).

use core::{
    future::{Future, Pending},
    marker::PhantomData,
    time::Duration,
};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::{
        Arc, Mutex, PoisonError, Weak,
        atomic::{AtomicUsize, Ordering},
    },
};

use sakuya_link::{
    AcceptingLinkBinding, ArrivalFacts, BindingId, Link, LinkBinding, LinkId, MIN_DATAGRAM_SIZE,
    OutgoingDatagram, ReceivedDatagram, SendAcceptance,
};
use snafu::Snafu;
use tokio::sync::{Notify, oneshot};

/// Why a memory binding ended.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
pub(crate) enum BindingEndedError {
    /// The holder ended it.
    #[snafu(display("the binding was ended by its holder"))]
    Requested,
}

/// Why a memory link ended: what its receive and its [`ended`](Link::ended)
/// give.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
pub(crate) enum LinkEndedError {
    /// The far end ended it.
    #[snafu(display("the peer ended the link"))]
    PeerEnded,
    /// The binding it was given by ended.
    #[snafu(display("the binding ended"))]
    BindingEnded {
        /// Why the binding ended.
        source: BindingEndedError,
    },
}

/// Why a memory binding gives no new link: its accept was made to fail, or
/// the binding ended.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
pub(crate) enum AcceptError {
    /// The test made accept fail ([`MemoryBinding::fail`]).
    #[snafu(display("accept was made to fail"))]
    Failed,
    /// The binding ended.
    #[snafu(display("the binding ended"), context(false))]
    Ended {
        /// Why the binding ended.
        source: BindingEndedError,
    },
}

/// What a link and its peer share.
struct Wire {
    id: Arc<LinkId<u16, SocketAddr>>,
    state: Mutex<WireState>,
    receivers: Notify,
    enders: Notify,
    conclusion: AtomicUsize,
    /// How many batches were given to the link to send.
    sends: AtomicUsize,
}

#[derive(Default)]
struct WireState {
    queue: VecDeque<Vec<u8>>,
    /// The payloads of the datagrams given to the link to send.
    sent: Vec<Vec<u8>>,
    ended: Option<LinkEndedError>,
    /// The binding that gave the link, once one did.
    binding: Option<Arc<BindingCore>>,
    /// If set, hold the next link requested beside this one until signalled.
    next_beside: Option<oneshot::Receiver<()>>,
}

impl Wire {
    fn state(&self) -> std::sync::MutexGuard<'_, WireState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn new(id: LinkId<u16, SocketAddr>) -> Arc<Self> {
        Arc::new(Self {
            id: Arc::new(id),
            receivers: Notify::new(),
            enders: Notify::new(),
            state: Mutex::default(),
            conclusion: AtomicUsize::new(MIN_DATAGRAM_SIZE),
            sends: AtomicUsize::new(0),
        })
    }

    /// Ends the link with `reason`, unless it has ended: the first reason is
    /// kept.
    fn end(&self, reason: LinkEndedError) {
        let mut state = self.state();
        if state.ended.is_some() {
            return;
        }
        state.ended = Some(reason);
        drop(state);
        self.receivers.notify_waiters();
        self.enders.notify_waiters();
    }
}

/// What a binding and the links it gave share: its end, and those links.
struct BindingCore {
    id: BindingId,
    state: Mutex<CoreState>,
    enders: Notify,
}

#[derive(Default)]
struct CoreState {
    end: Option<BindingEndedError>,
    /// The links given, by their ends, kept weakly: a binding does not keep
    /// a link open.
    links: HashMap<(u16, SocketAddr), Weak<Wire>>,
}

impl BindingCore {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            id: BindingId::new(),
            enders: Notify::new(),
            state: Mutex::default(),
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, CoreState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `wire` is a link of this binding from now on.
    fn adopt(self: &Arc<Self>, wire: &Arc<Wire>) {
        wire.state().binding = Some(Arc::clone(self));
        let mut state = self.state();
        state
            .links
            .insert((wire.id.local, wire.id.peer), Arc::downgrade(wire));
        let end = state.end.clone();
        drop(state);
        if let Some(source) = end {
            wire.end(LinkEndedError::BindingEnded { source });
        }
    }

    /// The live link from `local` to `peer`, made if there is none; `None`
    /// once the binding has ended.
    fn link_to<T: 'static>(self: &Arc<Self>, local: u16, peer: SocketAddr) -> Option<Arc<Wire>> {
        let mut state = self.state();
        if state.end.is_some() {
            return None;
        }
        let live = state
            .links
            .get(&(local, peer))
            .and_then(Weak::upgrade)
            .filter(|wire| wire.state().ended.is_none());
        if let Some(wire) = live {
            return Some(wire);
        }
        let wire = Wire::new(LinkId::new::<MemoryLink<T>>(local, peer, &self.id));
        wire.state().binding = Some(Arc::clone(self));
        state.links.insert((local, peer), Arc::downgrade(&wire));
        Some(wire)
    }

    /// See [`MemoryBinding::peer_of`].
    fn peer_of(&self, local: u16, peer: SocketAddr) -> Option<MemoryPeer> {
        let wire = self
            .state()
            .links
            .get(&(local, peer))
            .and_then(Weak::upgrade)?;
        Some(MemoryPeer { wire })
    }

    async fn wait_for_end(self: Arc<Self>) -> BindingEndedError {
        loop {
            let ended = self.enders.notified();
            if let Some(reason) = self.state().end.clone() {
                return reason;
            }
            ended.await;
        }
    }

    /// Ends the binding and its links with `reason`, unless it has ended.
    fn end(&self, reason: BindingEndedError) {
        let mut state = self.state();
        if state.end.is_some() {
            return;
        }
        state.end = Some(reason.clone());
        let wires: Vec<Arc<Wire>> = state.links.values().filter_map(Weak::upgrade).collect();
        drop(state);
        self.enders.notify_waiters();
        for wire in wires {
            wire.end(LinkEndedError::BindingEnded {
                source: reason.clone(),
            });
        }
    }
}

/// A link in memory whose local end is a port number and whose peer is an
/// address; `T` names the link type.
pub(crate) struct MemoryLink<T: 'static = ()> {
    id: Arc<LinkId<u16, SocketAddr>>,
    wire: Arc<Wire>,
    kind: PhantomData<fn() -> T>,
}

impl<T: 'static> MemoryLink<T> {
    fn of(wire: Arc<Wire>) -> Self {
        Self {
            id: Arc::clone(&wire.id),
            wire,
            kind: PhantomData,
        }
    }
}

#[cfg(test)]
std::thread_local! {
    pub(crate) static PANIC_ON_CLONE: core::cell::Cell<bool> = const {core::cell::Cell::new(false)};
}
impl<T: 'static> Clone for MemoryLink<T> {
    fn clone(&self) -> Self {
        #[cfg(test)]
        assert!(!PANIC_ON_CLONE.take(), "member clone panic");
        Self {
            id: Arc::clone(&self.id),
            wire: Arc::clone(&self.wire),
            kind: PhantomData,
        }
    }
}

impl<T: 'static> core::fmt::Debug for MemoryLink<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("MemoryLink").field(&self.id).finish()
    }
}

/// The far end of a [`MemoryLink`].
pub(crate) struct MemoryPeer {
    wire: Arc<Wire>,
}

impl MemoryPeer {
    /// Keeps the next attempt to get a link beside this one pending until
    /// the sender signals or is dropped.
    pub(crate) fn hold_next_beside(&self) -> oneshot::Sender<()> {
        let (resume, wait) = oneshot::channel();
        self.wire.state().next_beside = Some(wait);
        resume
    }

    /// Sends `payload` to the link.
    pub(crate) fn send(&self, payload: &[u8]) {
        self.wire.state().queue.push_back(payload.to_vec());
        self.wire.receivers.notify_waiters();
    }

    /// Ends the link.
    pub(crate) fn end(&self) {
        self.wire.end(LinkEndedError::PeerEnded);
    }

    /// How many batches the link was given to send. It sends none: each
    /// waits until the link ends, and fails then.
    pub(crate) fn sends(&self) -> usize {
        self.wire.sends.load(Ordering::Relaxed)
    }

    /// The payloads of the datagrams the link was given to send.
    pub(crate) fn sent(&self) -> Vec<Vec<u8>> {
        self.wire.state().sent.clone()
    }

    /// How many clones of the link exist: none once it is closed. A second
    /// peer of the same link ([`MemoryBinding::peer_of`]) counts as one.
    pub(crate) fn link_clones(&self) -> usize {
        Arc::strong_count(&self.wire) - 1
    }
}

impl<T: 'static> MemoryLink<T> {
    /// A new link of the binding `binding` and its far end.
    pub(crate) fn new(local: u16, peer: SocketAddr, binding: &BindingId) -> (Self, MemoryPeer) {
        let wire = Wire::new(LinkId::new::<Self>(local, peer, binding));
        let link = Self::of(Arc::clone(&wire));
        (link, MemoryPeer { wire })
    }
}

impl<T: 'static> Link for MemoryLink<T> {
    fn allows_any_first_byte(&self) -> bool {
        true
    }

    type Local = u16;
    type Peer = SocketAddr;
    type LentPayload<'a> = Box<[u8]>;
    type Instant = Duration;
    type RecvError = LinkEndedError;
    type Recv<'a>
        = impl Future<Output = Result<ReceivedDatagram<Box<[u8]>, Self>, LinkEndedError>> + 'a
    where
        Self: 'a;
    type Ended = impl Future<Output = LinkEndedError>;
    type MaxDatagramSizeError = ();
    type SendError = LinkEndedError;
    type Send<'a> = impl Future<Output = Result<SendAcceptance<Duration>, LinkEndedError>>;
    type MaxDatagramSizeChanged = Pending<()>;
    type ConnectBeside = impl Future<Output = Result<Self, !>>;

    fn id(&self) -> &LinkId<u16, SocketAddr> {
        &self.id
    }

    fn may_mark_ecn(&self) -> bool {
        false
    }

    fn max_datagram_size(&self) -> Result<usize, ()> {
        Ok(1452)
    }

    fn recv(&self) -> Self::Recv<'_> {
        async move {
            loop {
                // Subscribe before checking the queue so a concurrent send
                // or end cannot fall between the check and the wait.
                let arrived = self.wire.receivers.notified();
                {
                    let mut state = self.wire.state();
                    if let Some(end) = &state.ended {
                        return Err(end.clone());
                    }
                    if let Some(payload) = state.queue.pop_front() {
                        return Ok(ReceivedDatagram::new(
                            payload.into_boxed_slice(),
                            ArrivalFacts::new(self.clone(), Duration::ZERO, None),
                        ));
                    }
                }
                arrived.await;
            }
        }
    }

    fn ended(&self) -> Self::Ended {
        let wire = Arc::clone(&self.wire);
        async move {
            loop {
                let ended = wire.enders.notified();
                if let Some(reason) = wire.state().ended.clone() {
                    return reason;
                }
                ended.await;
            }
        }
    }

    fn send<'a>(&self, batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        self.wire.sends.fetch_add(1, Ordering::Relaxed);
        let payloads = batch.iter().map(|datagram| datagram.payload.to_vec());
        self.wire.state().sent.extend(payloads);
        let ended = self.ended();
        async move { Err(ended.await) }
    }

    fn max_datagram_size_changed(&self) -> Pending<()> {
        core::future::pending()
    }

    fn datagram_size_conclusion(&self) -> usize {
        self.wire.conclusion.load(Ordering::Relaxed)
    }

    fn record_datagram_size_confirmed(&self, size: usize) {
        self.wire.conclusion.fetch_max(size, Ordering::Relaxed);
    }

    /// The link of the same binding from this link's local end to `peer`;
    /// none when this link has ended, was not given by a binding, or its
    /// binding has ended.
    fn connect_beside(&self, peer: SocketAddr) -> Option<Self::ConnectBeside> {
        let (binding, wait) = {
            let mut state = self.wire.state();
            if state.ended.is_some() {
                return None;
            }
            (state.binding.clone()?, state.next_beside.take())
        };
        let wire = binding.link_to::<T>(self.id.local, peer)?;
        Some(async move {
            if let Some(wait) = wait {
                let _ = wait.await;
            }
            Ok(Self::of(wire))
        })
    }
}

/// What a memory binding and its clones share.
#[derive(Default)]
struct Offers {
    links: VecDeque<MemoryLink>,
    failed: bool,
    accepts: usize,
}

/// The end future also used by bindings that delegate to a dialing binding.
pub(crate) type BindingEnded = <DialingBinding as LinkBinding>::Ended;

/// A binding that accepts the links it is offered, until it fails or ends;
/// its clones share it.
#[derive(Clone)]
pub(crate) struct MemoryBinding {
    core: Arc<BindingCore>,
    offers: Arc<Mutex<Offers>>,
    acceptors: Arc<Notify>,
}

impl MemoryBinding {
    pub(crate) fn new() -> Self {
        Self {
            core: BindingCore::new(),
            offers: Arc::default(),
            acceptors: Arc::default(),
        }
    }

    fn offers(&self) -> std::sync::MutexGuard<'_, Offers> {
        self.offers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Lets the next accept give `link`, which is a link of this binding
    /// from now on.
    pub(crate) fn offer(&self, link: MemoryLink) {
        self.core.adopt(&link.wire);
        self.offers().links.push_back(link);
        self.acceptors.notify_waiters();
    }

    /// Makes accept fail once the links offered are taken. It does not end
    /// the binding.
    pub(crate) fn fail(&self) {
        self.offers().failed = true;
        self.acceptors.notify_waiters();
    }

    /// How many accepts were made.
    pub(crate) fn accepts(&self) -> usize {
        self.offers().accepts
    }

    /// The far end of the live link to `peer` from `local`, which is the
    /// one of a link got beside another; none when there is no live link
    /// to it.
    pub(crate) fn peer_of(&self, local: u16, peer: SocketAddr) -> Option<MemoryPeer> {
        self.core.peer_of(local, peer)
    }
}

impl LinkBinding for MemoryBinding {
    type Link = MemoryLink;
    type EndReason = BindingEndedError;
    type Ended = impl Future<Output = BindingEndedError>;

    fn id(&self) -> &BindingId {
        &self.core.id
    }

    fn ended(&self) -> Self::Ended {
        Arc::clone(&self.core).wait_for_end()
    }

    /// Ends the binding and every link offered; a pending accept gets the
    /// end.
    fn end(&self) {
        self.core.end(BindingEndedError::Requested);
        self.acceptors.notify_waiters();
    }
}

impl AcceptingLinkBinding for MemoryBinding {
    type AcceptError = AcceptError;
    type Accept<'a> = impl Future<Output = Result<MemoryLink, AcceptError>> + 'a;

    fn accept(&self) -> Self::Accept<'_> {
        self.offers().accepts += 1;
        async move {
            loop {
                let changed = self.acceptors.notified();
                {
                    let mut offers = self.offers();
                    if let Some(end) = self.core.state().end.clone() {
                        return Err(end.into());
                    }
                    if let Some(link) = offers.links.pop_front() {
                        return Ok(link);
                    }
                    if offers.failed {
                        return Err(AcceptError::Failed);
                    }
                }
                changed.await;
            }
        }
    }
}

/// A binding that only connects: it cannot accept.
pub(crate) struct DialingBinding {
    core: Arc<BindingCore>,
}

impl DialingBinding {
    pub(crate) fn new() -> Self {
        Self {
            core: BindingCore::new(),
        }
    }

    /// `link` is a link of this binding from now on, as when a connect
    /// gave it.
    pub(crate) fn admit(&self, link: &MemoryLink) {
        self.core.adopt(&link.wire);
    }

    /// The far end of the live link to `peer` from `local`, as
    /// [`MemoryBinding::peer_of`] gives it.
    pub(crate) fn peer_of(&self, local: u16, peer: SocketAddr) -> Option<MemoryPeer> {
        self.core.peer_of(local, peer)
    }
}

impl LinkBinding for DialingBinding {
    type Link = MemoryLink;
    type EndReason = BindingEndedError;
    type Ended = impl Future<Output = BindingEndedError>;

    fn id(&self) -> &BindingId {
        &self.core.id
    }

    fn ended(&self) -> Self::Ended {
        Arc::clone(&self.core).wait_for_end()
    }

    fn end(&self) {
        self.core.end(BindingEndedError::Requested);
    }
}

#[cfg(test)]
mod tests;
