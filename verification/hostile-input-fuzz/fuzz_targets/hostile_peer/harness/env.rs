//! Deterministic test environment: session config, real-Waker flags,
//! manual clock, in-memory links, routed delivery, and RAII CID issuer.

use core::{
    future::Future,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, Waker},
    time::Duration,
};
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::Wake,
};

use bytes::{Bytes, BytesMut};
use sakuya_connection::{
    clock::MonotonicClock,
    connection_id::local::{ConnectionIdGenerationError, ConnectionIdIssuer, IssuedConnectionId},
    v1::{
        self,
        connection_ids::{LocalConnectionIdIssuer, delivery::PathDelivery},
    },
};
use sakuya_datagram_routing_v1::{
    claim::{
        candidate::DatagramClaimCandidate,
        deliverer::DatagramDeliverer,
        erased::ErasedDatagramDeliverer,
        finish::ReleaseUnclaimed,
        queue::{
            DatagramDeliveryPoster as _, DatagramDeliveryQueue as _, RefCellDatagramDeliveryPoster,
            RefCellDatagramDeliveryQueue,
        },
    },
    route::{
        association::{MatchAssociation, PacketForms, RouteMatcher},
        index::{HashMapRouteEntryRegistration, HashMapRouteIndex, RouteIndex as _},
        recognizer::ConnectionIdLengths,
        reset::{HashMapStatelessResetTokens, StatelessResetTokens as _},
        router::DatagramRouter,
    },
};
use sakuya_link::{
    ArrivalFacts, BindingId, Link, LinkId, MIN_DATAGRAM_SIZE, OutgoingDatagram, ReceivedDatagram,
    SendAcceptance,
};
use sakuya_wire::parts::{Sum, Sum1};
use sakuya_wire_v1::{
    connection_id::{ConnectionId, ConnectionIdLength, NonEmptyCid, StatelessResetToken},
    header::{V1, VERSION},
    role::Role,
};

use super::super::{
    crypto::{TlsClock, tls_clock},
    memory,
};

// ---- Constants & addresses ----

pub const CLIENT_DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
pub const CLIENT_INITIAL_CID: [u8; 8] = [0xc1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
pub const SERVER_INITIAL_CID: [u8; 8] = [0x5e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
pub const CID_LEN: usize = 8;
pub const RECEIVE_AREA_BYTES: usize = 64 * 1024;
pub const MAX_POLL_ROUNDS: usize = 64;
pub const MAX_SENT_PER_STEP: usize = 128;

pub fn client_addr(index: u8) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1 + index)),
        40000 + u16::from(index),
    )
}

pub fn server_addr(index: u8) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1 + index)),
        4433 + u16::from(index),
    )
}

pub fn cid8(bytes: &[u8; 8]) -> ConnectionId {
    ConnectionId::new(bytes).expect("8-byte CID")
}

// ---- Configuration parsed from fuzz input ----

#[derive(Clone, Copy, Debug)]
pub struct SessionConfig {
    pub sut_role: Role,
    pub sut_multipath: bool,
    pub peer_multipath: bool,
    pub sut_datagram_limit: Option<u16>,
    pub peer_datagram_limit: Option<u16>,
    pub sut_reset_stream_at: bool,
    pub peer_reset_stream_at: bool,
    pub sut_key_update_after: Option<u64>,
    pub sut_disable_active_migration: bool,
    pub sut_zero_len_cid: bool,
    pub near_aead_limit: bool,
    pub initial_max_data: u32,
    pub initial_max_stream_data: u32,
    pub initial_max_streams: u32,
    pub active_cid_limit: u32,
    pub max_idle_timeout_ms: u32,
    pub seed: u64,
}

impl SessionConfig {
    pub fn from_header(header: [u8; 4]) -> Self {
        let flags = header[0];
        let limits = header[1];
        let sut_role = if flags & 0x01 == 0 {
            Role::Server
        } else {
            Role::Client
        };
        let sut_multipath = flags & 0x02 != 0;
        let peer_multipath = flags & 0x04 != 0;
        let sut_datagram_limit = match (flags >> 3) & 0b11 {
            0 => None,
            1 => Some(0),
            2 => Some(128),
            _ => Some(1200),
        };
        let sut_reset_stream_at = flags & 0x40 != 0;
        let peer_reset_stream_at = flags & 0x80 != 0;
        let sut_key_update_after = match limits & 0b11 {
            0 => None,
            1 => Some(4),
            2 => Some(8),
            _ => Some(16),
        };
        let extra = header[3];
        // The smaller one is less than the application sends at most.
        let peer_datagram_limit = match (flags & 0x20 != 0, extra & 0x10 != 0) {
            (false, _) => None,
            (true, false) => Some(1200),
            (true, true) => Some(64),
        };
        // `AeadUsage::having_failed` resets `KeyUpdateThreshold`, so keep the two mutually exclusive.
        let near_aead_limit = (extra & 0x01 != 0) && sut_key_update_after.is_none();
        let sut_disable_active_migration = extra & 0x04 != 0;
        // RFC 10069 multipath requires non-empty CIDs, so zero-length CID is single-path only.
        let sut_zero_len_cid = (extra & 0x08 != 0) && !(sut_multipath && peer_multipath);
        let initial_max_data = match (limits >> 2) & 0b11 {
            0 => 1024,
            1 => 4096,
            2 => 16_384,
            _ => 32_768,
        };
        let initial_max_stream_data = match (limits >> 4) & 0b11 {
            0 => 512,
            1 => 2048,
            2 => 4096,
            _ => 8192,
        };
        let initial_max_streams = 2 + u32::from((limits >> 6) & 0b11) * 2; // 2, 4, 6, 8
        let active_cid_limit = 2 + u32::from(header[2] & 0b11); // 2..=5
        let max_idle_timeout_ms = 5_000 + u32::from(header[2] >> 2) * 250;
        let seed = u64::from(u32::from_be_bytes(header)) ^ 0x5a5a_a5a5_1234_5678;

        Self {
            sut_role,
            sut_multipath,
            peer_multipath,
            sut_datagram_limit,
            peer_datagram_limit,
            sut_reset_stream_at,
            peer_reset_stream_at,
            sut_key_update_after,
            sut_disable_active_migration,
            sut_zero_len_cid,
            near_aead_limit,
            initial_max_data,
            initial_max_stream_data,
            initial_max_streams,
            active_cid_limit,
            max_idle_timeout_ms,
            seed,
        }
    }

    pub fn multipath_negotiated(&self) -> bool {
        self.sut_multipath && self.peer_multipath
    }

    pub fn sut_cid_len(&self) -> usize {
        if self.sut_zero_len_cid { 0 } else { CID_LEN }
    }
}

// ---- Real-Waker flag for event-driven polling ----

#[derive(Default)]
struct WakeInner(AtomicBool);

impl Wake for WakeInner {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

#[derive(Clone, Default)]
pub struct WakeFlag(Arc<WakeInner>);

impl WakeFlag {
    pub fn new(initial: bool) -> Self {
        memory::paused(|| Self(Arc::new(WakeInner(AtomicBool::new(initial)))))
    }

    pub fn waker(&self) -> Waker {
        memory::paused(|| Waker::from(Arc::clone(&self.0)))
    }

    pub fn take(&self) -> bool {
        self.0.0.swap(false, Ordering::AcqRel)
    }

    pub fn mark(&self) {
        self.0.0.store(true, Ordering::Release);
    }

    pub fn is_set(&self) -> bool {
        self.0.0.load(Ordering::Acquire)
    }
}

// ---- Instance-scoped deterministic manual clock ----

struct ClockInner {
    now: Duration,
    next_id: u64,
    sleepers: Vec<(u64, Duration, Waker)>,
    tls: TlsClock,
}

#[derive(Clone)]
pub struct FuzzClock(Rc<RefCell<ClockInner>>);

impl core::fmt::Debug for FuzzClock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FuzzClock")
            .field("now", &self.now())
            .finish()
    }
}

impl FuzzClock {
    pub fn new() -> Self {
        memory::paused(|| {
            Self(Rc::new(RefCell::new(ClockInner {
                now: Duration::ZERO,
                next_id: 1,
                sleepers: Vec::new(),
                tls: tls_clock(),
            })))
        })
    }

    pub fn now(&self) -> Duration {
        self.0.borrow().now
    }

    pub fn tls(&self) -> TlsClock {
        memory::paused(|| Arc::clone(&self.0.borrow().tls))
    }

    pub fn advance_by(&self, delta: Duration) {
        memory::paused(|| {
            let due = {
                let mut inner = self.0.borrow_mut();
                inner.now = inner.now.saturating_add(delta);
                let now = inner.now;
                let _ = inner.tls.advance(delta);
                let (due, waiting): (Vec<_>, Vec<_>) = core::mem::take(&mut inner.sleepers)
                    .into_iter()
                    .partition(|(_, at, _)| *at <= now);
                inner.sleepers = waiting;
                due
            };
            for (_, _, waker) in due {
                waker.wake();
            }
        });
    }

    pub fn next_deadline(&self) -> Option<Duration> {
        self.0.borrow().sleepers.iter().map(|(_, at, _)| *at).min()
    }

    pub fn clear_sleepers(&self) {
        memory::paused(|| self.0.borrow_mut().sleepers.clear());
    }
}

pub struct FuzzSleep {
    clock: Rc<RefCell<ClockInner>>,
    at: Duration,
    id: Option<u64>,
}

impl Drop for FuzzSleep {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            memory::paused(|| {
                self.clock
                    .borrow_mut()
                    .sleepers
                    .retain(|(eid, _, _)| *eid != id);
            });
        }
    }
}

impl Future for FuzzSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        memory::paused(|| {
            let mut inner = this.clock.borrow_mut();
            if inner.now >= this.at {
                if let Some(id) = this.id.take() {
                    inner.sleepers.retain(|(eid, _, _)| *eid != id);
                }
                Poll::Ready(())
            } else {
                if let Some(id) = this.id {
                    if let Some(entry) = inner.sleepers.iter_mut().find(|(eid, _, _)| *eid == id) {
                        entry.2 = cx.waker().clone();
                    } else {
                        inner.sleepers.push((id, this.at, cx.waker().clone()));
                    }
                } else {
                    let id = inner.next_id;
                    inner.next_id = inner.next_id.wrapping_add(1);
                    this.id = Some(id);
                    inner.sleepers.push((id, this.at, cx.waker().clone()));
                }
                Poll::Pending
            }
        })
    }
}

impl MonotonicClock for FuzzClock {
    type Instant = Duration;
    type Sleep = FuzzSleep;

    fn now(&self) -> Duration {
        self.0.borrow().now
    }

    fn checked_add(&self, at: Duration, by: Duration) -> Option<Duration> {
        at.checked_add(by)
    }

    fn sleep_until(&self, at: Duration) -> FuzzSleep {
        FuzzSleep {
            clock: Rc::clone(&self.0),
            at,
            id: None,
        }
    }

    fn timer_granularity(&self) -> Duration {
        Duration::from_millis(1)
    }
}

// ---- Instance-scoped in-memory links ----

pub type FuzzPeer = Sum![SocketAddr];
pub type FuzzLinkId = LinkId<SocketAddr, FuzzPeer>;

pub fn peer_addr(addr: SocketAddr) -> FuzzPeer {
    Sum1::V0(addr)
}

#[derive(Clone, Debug)]
pub struct SentDatagram {
    pub link: FuzzLinkId,
    pub at: Duration,
    pub bytes: Bytes,
}

struct NetOutbox {
    clock: FuzzClock,
    sent: VecDeque<SentDatagram>,
    ceilings: HashMap<FuzzLinkId, usize>,
    ended: HashMap<FuzzLinkId, (bool, Vec<Waker>)>,
    may_mark_ecn: bool,
}

#[derive(Clone)]
pub struct FuzzOutbox(Rc<RefCell<NetOutbox>>);

impl FuzzOutbox {
    pub fn new(clock: FuzzClock) -> Self {
        memory::paused(|| {
            Self(Rc::new(RefCell::new(NetOutbox {
                clock,
                sent: VecDeque::new(),
                ceilings: HashMap::new(),
                ended: HashMap::new(),
                may_mark_ecn: false,
            })))
        })
    }

    pub fn make_link(&self, local: SocketAddr, peer: SocketAddr, binding: &BindingId) -> FuzzLink {
        memory::paused(|| FuzzLink {
            id: LinkId::new::<FuzzLink>(local, peer_addr(peer), binding),
            outbox: self.clone(),
        })
    }

    pub fn drain_sent(&self) -> Vec<SentDatagram> {
        memory::paused(|| self.0.borrow_mut().sent.drain(..).collect())
    }

    pub fn clear_ended(&self) {
        memory::paused(|| self.0.borrow_mut().ended.clear());
    }
}

#[derive(Clone)]
pub struct FuzzLink {
    id: FuzzLinkId,
    outbox: FuzzOutbox,
}

impl core::fmt::Debug for FuzzLink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("FuzzLink").field(&self.id).finish()
    }
}

pub struct FuzzSend<'a> {
    link: FuzzLink,
    batch: &'a [OutgoingDatagram<'a>],
}

impl Future for FuzzSend<'_> {
    type Output = Result<SendAcceptance<Duration>, ()>;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        memory::paused(|| {
            let mut out = self.link.outbox.0.borrow_mut();
            let at = out.clock.now();
            for dg in self.batch {
                out.sent.push_back(SentDatagram {
                    link: self.link.id.clone(),
                    at,
                    bytes: Bytes::copy_from_slice(dg.payload),
                });
            }
            let count = NonZeroUsize::new(self.batch.len()).expect("non-empty batch");
            Poll::Ready(Ok(SendAcceptance { count, at }))
        })
    }
}

pub struct FuzzLinkEnded {
    link: FuzzLink,
}

impl Future for FuzzLinkEnded {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        memory::paused(|| {
            let mut out = self.link.outbox.0.borrow_mut();
            let entry = out.ended.entry(self.link.id.clone()).or_default();
            if entry.0 {
                Poll::Ready(())
            } else {
                entry.1.push(cx.waker().clone());
                Poll::Pending
            }
        })
    }
}

impl Link for FuzzLink {
    type Local = SocketAddr;
    type Peer = FuzzPeer;
    type LentPayload<'a> = Box<[u8]>;
    type Instant = Duration;
    type MaxDatagramSizeError = ();
    type SendError = ();
    type ConnectBesideError = &'static str;
    type ConnectBeside = core::future::Pending<Result<Self, &'static str>>;
    type RecvError = ();
    type Recv<'a> = core::future::Pending<Result<ReceivedDatagram<Box<[u8]>, Self>, ()>>;
    type Ended = FuzzLinkEnded;
    type Send<'a> = FuzzSend<'a>;
    type MaxDatagramSizeChanged = core::future::Pending<()>;

    fn id(&self) -> &FuzzLinkId {
        &self.id
    }

    fn may_mark_ecn(&self) -> bool {
        self.outbox.0.borrow().may_mark_ecn
    }

    fn max_datagram_size(&self) -> Result<usize, ()> {
        Ok(self
            .outbox
            .0
            .borrow()
            .ceilings
            .get(&self.id)
            .copied()
            .unwrap_or(MIN_DATAGRAM_SIZE))
    }

    fn recv(&self) -> Self::Recv<'_> {
        core::future::pending()
    }

    fn ended(&self) -> Self::Ended {
        FuzzLinkEnded { link: self.clone() }
    }

    fn send<'a>(&self, batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        FuzzSend {
            link: self.clone(),
            batch,
        }
    }

    fn connect_beside(&self, _peer: FuzzPeer) -> Option<Self::ConnectBeside> {
        None
    }

    fn max_datagram_size_changed(&self) -> Self::MaxDatagramSizeChanged {
        core::future::pending()
    }
}

// ---- Routed delivery & RAII connection ID registration tracking ----

pub type FuzzDatagram = ReceivedDatagram<BytesMut, FuzzLink>;
pub type FuzzCandidate = DatagramClaimCandidate<FuzzDatagram, SocketAddr, ReleaseUnclaimed>;
pub type FuzzTarget = dyn ErasedDatagramDeliverer<FuzzDatagram, FuzzLink>;
pub type FuzzRouteIndex = HashMapRouteIndex<FuzzTarget, SocketAddr, std::hash::RandomState>;
pub type RawRouteRegistration =
    HashMapRouteEntryRegistration<FuzzTarget, SocketAddr, std::hash::RandomState>;
pub type FuzzResetTokens = HashMapStatelessResetTokens<
    FuzzPeer,
    Arc<sakuya_connection::v1::stateless_reset::StatelessResetSignal>,
    std::hash::RandomState,
>;
pub type FuzzReceiverQueue = RefCellDatagramDeliveryQueue<FuzzDatagram, FuzzLink, ReleaseUnclaimed>;
pub type FuzzPoster = RefCellDatagramDeliveryPoster<FuzzDatagram, FuzzLink, ReleaseUnclaimed>;

pub struct Posting(pub FuzzPoster);

impl DatagramDeliverer<FuzzDatagram, FuzzLink> for Posting {
    type Handoff = ReleaseUnclaimed;

    fn deliver(&self, datagram: &ReceivedDatagram<&[u8], FuzzLink>, candidate: FuzzCandidate) {
        memory::paused(|| {
            let _ = self.0.post(datagram, candidate);
        });
    }
}

/// RAII route registration held by `sakuya`'s local CID strategy so that CID
/// retirement and connection drop MUST release routing entries.
pub struct TrackedRegistration {
    _inner: RawRouteRegistration,
    active_count: Rc<Cell<usize>>,
}

impl Drop for TrackedRegistration {
    fn drop(&mut self) {
        memory::paused(|| {
            let cur = self.active_count.get();
            debug_assert!(cur > 0, "registration drop underflow");
            self.active_count.set(cur - 1);
        });
    }
}

pub struct FuzzRouting {
    pub router: DatagramRouter<
        BytesMut,
        FuzzLink,
        FuzzRouteIndex,
        ConnectionIdLengths,
        FuzzResetTokens,
        (),
        (),
        (),
        V1,
    >,
    pub reset_tokens: FuzzResetTokens,
    pub active_registrations: Rc<Cell<usize>>,
    _initial_regs: Vec<RawRouteRegistration>,
}

impl FuzzRouting {
    #[allow(clippy::arc_with_non_send_sync)]
    pub fn new(
        initial_ids: &[ConnectionId],
        zero_cid_local: Option<SocketAddr>,
    ) -> (Self, FuzzReceiverQueue) {
        memory::paused(|| {
            let queue =
                RefCellDatagramDeliveryQueue::new(RECEIVE_AREA_BYTES).expect("valid queue cap");
            let index = FuzzRouteIndex::new();
            let mut initial_regs: Vec<RawRouteRegistration> = initial_ids
                .iter()
                .map(|id| {
                    index.register(
                        RouteMatcher::for_versions(
                            MatchAssociation::LocalCid(NonEmptyCid::new(*id).expect("non-empty")),
                            PacketForms::ALL,
                            [VERSION],
                        ),
                        Arc::new(Posting(queue.poster())) as Arc<FuzzTarget>,
                    )
                })
                .collect();
            let mut lengths = vec![ConnectionIdLength::new(CID_LEN).expect("8")];
            if let Some(local) = zero_cid_local {
                lengths.push(ConnectionIdLength::ZERO);
                initial_regs.push(index.register(
                    RouteMatcher::for_versions(
                        MatchAssociation::ZeroCid(local),
                        PacketForms::ALL,
                        [VERSION],
                    ),
                    Arc::new(Posting(queue.poster())) as Arc<FuzzTarget>,
                ));
            }
            let reset_tokens = FuzzResetTokens::new();
            let router =
                DatagramRouter::with_recognizer(index, ConnectionIdLengths::new(lengths), V1)
                    .with_stateless_reset(reset_tokens.clone());
            (
                Self {
                    router,
                    reset_tokens,
                    active_registrations: Rc::new(Cell::new(0)),
                    _initial_regs: initial_regs,
                },
                queue,
            )
        })
    }

    pub fn deliver(
        &self,
        payload: &[u8],
        link: &FuzzLink,
        at: Duration,
        ecn: Option<sakuya_link::EcnCodepoint>,
    ) {
        memory::paused(|| {
            self.router.route(ReceivedDatagram::new(
                payload,
                ArrivalFacts::new(link.clone(), at, ecn),
            ));
        });
    }

    pub fn register_tracked(&self, id: NonEmptyCid, poster: FuzzPoster) -> TrackedRegistration {
        #[allow(clippy::arc_with_non_send_sync)]
        memory::paused(|| {
            let reg = self.router.index().register(
                RouteMatcher::for_versions(
                    MatchAssociation::LocalCid(id),
                    PacketForms::ALL,
                    [VERSION],
                ),
                Arc::new(Posting(poster)) as Arc<FuzzTarget>,
            );
            self.active_registrations
                .set(self.active_registrations.get() + 1);
            TrackedRegistration {
                _inner: reg,
                active_count: Rc::clone(&self.active_registrations),
            }
        })
    }
}

pub struct FuzzIssuer {
    index: FuzzRouteIndex,
    initial_poster: FuzzPoster,
    active_registrations: Rc<Cell<usize>>,
    prefix: u8,
    next: u32,
}

impl FuzzIssuer {
    pub fn new(
        routing: &FuzzRouting,
        initial_poster: FuzzPoster,
        prefix: u8,
        first_cid: Option<NonEmptyCid>,
    ) -> LocalConnectionIdIssuer<Self> {
        let first_reg = first_cid.map(|cid| routing.register_tracked(cid, initial_poster.clone()));
        LocalConnectionIdIssuer::new(
            Self {
                index: routing.router.index().clone(),
                initial_poster,
                active_registrations: Rc::clone(&routing.active_registrations),
                prefix,
                next: 1,
            },
            first_reg,
        )
    }

    #[allow(clippy::arc_with_non_send_sync)]
    fn issue_to(
        &mut self,
        poster: FuzzPoster,
    ) -> Result<IssuedConnectionId<TrackedRegistration>, ConnectionIdGenerationError> {
        memory::paused(|| {
            self.next = self
                .next
                .checked_add(1)
                .ok_or(ConnectionIdGenerationError::Exhausted)?;
            let mut bytes = [0u8; CID_LEN];
            bytes[0] = self.prefix;
            bytes[4..8].copy_from_slice(&self.next.to_be_bytes());
            let id = NonEmptyCid::new(ConnectionId::new(&bytes).expect("8 bytes"))
                .expect("non-empty CID");
            let mut tok = [self.prefix; 16];
            tok[12..16].copy_from_slice(&self.next.to_be_bytes());
            let token = StatelessResetToken::new(tok);
            let reg = self.index.register(
                RouteMatcher::for_versions(
                    MatchAssociation::LocalCid(id),
                    PacketForms::ALL,
                    [VERSION],
                ),
                Arc::new(Posting(poster)) as Arc<FuzzTarget>,
            );
            self.active_registrations
                .set(self.active_registrations.get() + 1);
            Ok(IssuedConnectionId {
                id,
                token,
                registration: TrackedRegistration {
                    _inner: reg,
                    active_count: Rc::clone(&self.active_registrations),
                },
            })
        })
    }
}

impl ConnectionIdIssuer for FuzzIssuer {
    type Registration = TrackedRegistration;

    fn issue(
        &mut self,
    ) -> Result<IssuedConnectionId<TrackedRegistration>, ConnectionIdGenerationError> {
        let poster = self.initial_poster.clone();
        self.issue_to(poster)
    }
}

pub struct FuzzReceiver(pub RefCell<FuzzReceiverQueue>);

impl FuzzReceiver {
    pub fn new(queue: FuzzReceiverQueue) -> Self {
        Self(RefCell::new(queue))
    }
}

impl v1::input::LogicalPathDatagramReceiver<FuzzLink> for FuzzReceiver {
    type Handoff = ReleaseUnclaimed;
    type Locked<'a> =
        <FuzzReceiverQueue as v1::input::LogicalPathDatagramReceiver<FuzzLink>>::Locked<'a>;

    fn lock(&mut self) -> Self::Locked<'_> {
        sakuya_datagram_routing_v1::claim::queue::DatagramDeliveryQueue::lock(self.0.get_mut())
    }
}

pub struct FuzzPathDelivery {
    poster: FuzzPoster,
}

impl PathDelivery<FuzzReceiver, FuzzIssuer> for FuzzPathDelivery {
    fn new_receiver(_issuer: &FuzzIssuer) -> Option<FuzzReceiver> {
        memory::paused(|| {
            Some(FuzzReceiver::new(
                RefCellDatagramDeliveryQueue::new(RECEIVE_AREA_BYTES).expect("valid cap"),
            ))
        })
    }

    fn for_receiver(receiver: &FuzzReceiver) -> Self {
        memory::paused(|| Self {
            poster: receiver.0.borrow().poster(),
        })
    }

    fn issue(
        &self,
        issuer: &mut FuzzIssuer,
    ) -> Result<IssuedConnectionId<TrackedRegistration>, ConnectionIdGenerationError> {
        issuer.issue_to(self.poster.clone())
    }
}
