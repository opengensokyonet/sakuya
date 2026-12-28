//! A clock, an outer waker and a log for the tests, all on the test's thread.
#![allow(dead_code)]
use sakuya_connection::v1::common_choices::{
    ClientHandshakeTypes, CommonHostChoices, ServerHandshakeTypes, V1Choices,
};
use sakuya_connection::v1::state_choices::{StateHostChoices, StateMakerChoices};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    future::Future,
    num::NonZeroUsize,
    pin::Pin,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};

use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    clock::{ConnectionChoices, MonotonicClock},
    connection_id::local::{ConnectionIdGenerationError, ConnectionIdIssuer, IssuedConnectionId},
};
use sakuya_link::{EcnMarking, Link, LinkId, MIN_DATAGRAM_SIZE, OutgoingDatagram, SendAcceptance};

pub mod beside;
pub mod ending;
pub mod events;
pub mod strategy;

thread_local! {
    static NOW: Cell<Duration> = const { Cell::new(Duration::ZERO) };
    static SLEEPERS: RefCell<Vec<(Duration, Waker)>> = const { RefCell::new(Vec::new()) };
    static LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    static LINK_CEILING: Cell<usize> = const { Cell::new(MIN_DATAGRAM_SIZE) };
    static CEILING_READS: Cell<usize> = const { Cell::new(0) };
    static REFUSED: Cell<Option<usize>> = const { Cell::new(None) };
    static ENDS_ON_REFUSAL: Cell<bool> = const { Cell::new(false) };
    static SEND_OUTCOMES: RefCell<VecDeque<SendOutcome>> = const { RefCell::new(VecDeque::new()) };
    static SENT: RefCell<Vec<(Duration, Bytes)>> = const { RefCell::new(Vec::new()) };
    static SENT_MARKINGS: RefCell<Vec<(TestLinkId, EcnMarking)>> = const { RefCell::new(Vec::new()) };
    static MARKS_ECN: Cell<bool> = const { Cell::new(false) };
    static GIVEN_UP: RefCell<Vec<Bytes>> = const { RefCell::new(Vec::new()) };
    static HELD: RefCell<Option<Waker>> = const { RefCell::new(None) };
    static WATCHED_BATCH: RefCell<Option<Vec<Bytes>>> = const { RefCell::new(None) };
    static RELEASED: Cell<bool> = const { Cell::new(false) };
    static BATCHES: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    static CEILINGS: RefCell<Vec<(TestLinkId, LinkCeiling)>> = const { RefCell::new(Vec::new()) };
    static ENDS: RefCell<Vec<(TestLinkId, LinkEnd)>> = const { RefCell::new(Vec::new()) };
    static CLOSE_PHRASE: RefCell<Option<Bytes>> = const { RefCell::new(None) };
    static ADJUSTED: RefCell<Vec<sakuya_wire_v1::encryption_level::EncryptionLevel>> = const { RefCell::new(Vec::new()) };
    static USED_BY_PEER: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static ADMISSION: Cell<TestAdmission> = const { Cell::new(TestAdmission::Accept) };
    static SWITCH: Cell<sakuya_connection::v1::migration::SwitchTiming> =
        const { Cell::new(sakuya_connection::v1::migration::SwitchTiming::Now) };
    static KEEPS_RECOVERY: Cell<bool> = const { Cell::new(false) };
    static RESEND_AFTER: Cell<Option<Duration>> = const { Cell::new(None) };
    static NEW_PATH_ABANDON_AFTER: Cell<Option<Duration>> = const { Cell::new(None) };
    static ACCEPTED_AFTER: Cell<Duration> = const { Cell::new(Duration::ZERO) };
    static ISSUES_NEW_TOKENS: Cell<bool> = const { Cell::new(true) };
    static NEW_TOKENS_ISSUED: RefCell<Vec<Bytes>> = const { RefCell::new(Vec::new()) };
    static TOKENS_KEPT: RefCell<Vec<Bytes>> = const { RefCell::new(Vec::new()) };
    static ON_LINK_WAIT_DROP: RefCell<Option<Rc<dyn Fn()>>> = const { RefCell::new(None) };
    static ON_WAKER_DROP: RefCell<Option<Rc<dyn Fn()>>> = const { RefCell::new(None) };
}

/// The test's clock: time moves only when the test says so.
#[derive(Clone, Debug, Default)]
pub struct TestClock;

/// A sleep of the test's clock.
pub struct TestSleep(Duration);

impl Future for TestSleep {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if now() >= self.0 {
            Poll::Ready(())
        } else {
            SLEEPERS.with(|s| s.borrow_mut().push((self.0, cx.waker().clone())));
            Poll::Pending
        }
    }
}

impl MonotonicClock for TestClock {
    type Instant = Duration;
    type Sleep = TestSleep;
    fn now(&self) -> Duration {
        now()
    }
    fn checked_add(&self, at: Duration, by: Duration) -> Option<Duration> {
        at.checked_add(by)
    }
    fn sleep_until(&self, at: Duration) -> TestSleep {
        TestSleep(at)
    }
    fn timer_granularity(&self) -> Duration {
        Duration::from_millis(1)
    }
}

/// A link of the tests: an identity and nothing else; its local end is `()`,
/// its peer is a [`TestPeer`], and a datagram's payload is a `BytesMut`.
///
/// Asked for a link beside it, it gives none unless [`beside::enable`] says
/// it does; then the test answers what it gives ([`beside`]).
///
/// What it does with a batch is what the test planned with
/// [`plan_sends`], and accepting all of it otherwise; what it accepted and
/// gave up is kept for [`take_sent`] and [`take_given_up`]. Its datagram size
/// limit is 1200 bytes unless [`set_link_ceilings`] or, for that link,
/// [`set_link_ceiling`] says otherwise, and it reports a change only when
/// [`report_link_ceiling_changed`] says so. It ends only when [`end_link`]
/// says so, and may mark ECN only when [`set_links_mark_ecn`] says so; the
/// marking of what it accepted is kept for [`take_sent_markings`].
#[derive(Clone, Debug)]
pub struct TestLink(pub TestLinkId);

/// What a test link does with the next batch handed to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    /// Accept the first datagrams, at most this many, and leave the rest.
    Accept(usize),
    /// Give the first datagram up.
    GiveUp,
    /// Keep the sender waiting until [`release_held_send`], then accept
    /// the first datagrams, at most this many.
    Hold(usize),
    /// Keep the sender waiting until [`release_held_send`], then give the
    /// first datagram up.
    HoldThenGiveUp,
}

/// How many sends a test link refuses under [`refuse_every_send`] before it
/// leaves the sender waiting, so that one that never stops trying returns.
const REFUSALS: usize = 1000;

/// Refuse every send at once from now on, whatever [`plan_sends`] planned.
pub fn refuse_every_send() {
    REFUSED.with(|r| r.set(Some(0)));
}

/// End the link in the next send it refuses, as a fatal error does.
pub fn end_link_on_next_refusal() {
    ENDS_ON_REFUSAL.with(|e| e.set(true));
}

/// How many sends were refused under [`refuse_every_send`] since the last
/// call.
pub fn take_refused() -> usize {
    REFUSED
        .with(|r| r.replace(Some(0)))
        .expect("the links refuse every send")
}

/// Take sends again after [`refuse_every_send`].
pub fn stop_refusing() {
    REFUSED.with(|r| r.set(None));
}

/// What the test links do with the next batches, in order; past these
/// they accept every datagram.
pub fn plan_sends(outcomes: impl IntoIterator<Item = SendOutcome>) {
    SEND_OUTCOMES.with(|o| o.borrow_mut().extend(outcomes));
}

/// The datagrams the test links accepted since the last call, with the
/// instant they accepted them, in order.
pub fn take_sent() -> Vec<(Duration, Bytes)> {
    SENT.with(|s| std::mem::take(&mut *s.borrow_mut()))
}

/// The link and the ECN marking of each datagram the test links accepted
/// since the last call, in order.
pub fn take_sent_markings() -> Vec<(TestLinkId, EcnMarking)> {
    SENT_MARKINGS.with(|s| std::mem::take(&mut *s.borrow_mut()))
}

/// Whether the test links may mark ECN; they may not unless a test says
/// so.
pub fn set_links_mark_ecn(marks: bool) {
    MARKS_ECN.with(|m| m.set(marks));
}

/// How many datagrams each batch handed to the test links since the last
/// call held, in order.
pub fn take_batch_sizes() -> Vec<usize> {
    BATCHES.with(|b| std::mem::take(&mut *b.borrow_mut()))
}

/// How often the test links were asked for their largest datagram since the
/// last call.
pub fn take_ceiling_reads() -> usize {
    CEILING_READS.take()
}

/// The datagrams the test links gave up since the last call, in order.
pub fn take_given_up() -> Vec<Bytes> {
    GIVEN_UP.with(|g| std::mem::take(&mut *g.borrow_mut()))
}

/// Copy the next held batch only on its first pending poll.
pub fn watch_next_held_batch() {
    WATCHED_BATCH.with(|slot| *slot.borrow_mut() = Some(Vec::new()));
}

/// Take the bytes observed before the link received permission to accept.
pub fn take_held_batch() -> Vec<Bytes> {
    WATCHED_BATCH.with(|slot| slot.borrow_mut().take().expect("observation was requested"))
}

/// Let the batch a test link keeps the sender waiting on be accepted.
pub fn release_held_send() {
    RELEASED.with(|r| r.set(true));
    if let Some(waker) = HELD.with(|h| h.borrow_mut().take()) {
        waker.wake();
    }
}

/// The largest datagram the test links take from now on, unless one is set
/// for the link: below 1200 bytes, a link path over them sends nothing.
pub fn set_link_ceilings(size: usize) {
    LINK_CEILING.with(|c| c.set(size));
}

/// Forget what the test links were told to do and what they did.
pub fn reset_links() {
    LINK_CEILING.with(|c| c.set(MIN_DATAGRAM_SIZE));
    CEILINGS.with(|ceilings| ceilings.borrow_mut().clear());
    ENDS.with(|ends| ends.borrow_mut().clear());
    REFUSED.with(|r| r.set(None));
    ENDS_ON_REFUSAL.with(|e| e.set(false));
    SEND_OUTCOMES.with(|o| o.borrow_mut().clear());
    SENT.with(|s| s.borrow_mut().clear());
    SENT_MARKINGS.with(|s| s.borrow_mut().clear());
    MARKS_ECN.with(|m| m.set(false));
    GIVEN_UP.with(|g| g.borrow_mut().clear());
    HELD.with(|h| h.borrow_mut().take());
    WATCHED_BATCH.with(|slot| *slot.borrow_mut() = None);
    RELEASED.with(|r| r.set(false));
    BATCHES.with(|b| b.borrow_mut().clear());
    NEW_TOKENS_ISSUED.with(|i| i.borrow_mut().clear());
    TOKENS_KEPT.with(|k| k.borrow_mut().clear());
    beside::reset();
}

/// The issuer of the NEW_TOKEN tokens of the tests' servers: the n-th
/// token it issues is `token-n`, counted from 1, whatever the peer, unless
/// [`set_new_token_issuing`] said it issues none.
#[derive(Debug, Default)]
pub struct TestNewTokenIssuer;

impl<P> sakuya_connection::v1::address_token::ConnectionNewTokenIssuer<P> for TestNewTokenIssuer {
    fn issue(&self, _: &P, _: sakuya_wire::version::Version) -> Option<Bytes> {
        if !ISSUES_NEW_TOKENS.with(Cell::get) {
            return None;
        }
        NEW_TOKENS_ISSUED.with(|issued| {
            let mut issued = issued.borrow_mut();
            let token = Bytes::from(format!("token-{}", issued.len() + 1));
            issued.push(token.clone());
            Some(token)
        })
    }
}

/// Whether the tests' issuer issues tokens from now on; it does until told
/// otherwise, and making the links afresh ([`reset_links`]) does not change
/// it.
pub fn set_new_token_issuing(issues: bool) {
    ISSUES_NEW_TOKENS.with(|i| i.set(issues));
}

/// The tokens the tests' issuer issued, in order.
pub fn new_tokens_issued() -> Vec<Bytes> {
    NEW_TOKENS_ISSUED.with(|i| i.borrow().clone())
}

/// Where the tests' clients put the tokens their servers give.
#[derive(Debug, Default)]
pub struct TestTokenSink;

impl sakuya_connection::v1::address_token::AddressTokenSink for TestTokenSink {
    fn keep(&self, token: Bytes, _: sakuya_wire::version::Version) {
        TOKENS_KEPT.with(|k| k.borrow_mut().push(token));
    }
}

/// The tokens the tests' clients kept, in order.
pub fn tokens_kept() -> Vec<Bytes> {
    TOKENS_KEPT.with(|k| k.borrow().clone())
}

/// One send of a test link: what it does is decided when it is first
/// polled.
pub struct TestSend<'a> {
    link: TestLinkId,
    batch: &'a [OutgoingDatagram<'a>],
    outcome: Option<SendOutcome>,
}

impl Future for TestSend<'_> {
    type Output = Result<SendAcceptance<Duration>, ()>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(refused) = REFUSED.with(Cell::get) {
            if refused == REFUSALS {
                return Poll::Pending;
            }
            REFUSED.with(|r| r.set(Some(refused + 1)));
            if ENDS_ON_REFUSAL.with(|e| e.replace(false)) {
                end_link(&self.link);
            }
            return Poll::Ready(Err(()));
        }
        let outcome = *self.outcome.get_or_insert_with(|| {
            SEND_OUTCOMES
                .with(|o| o.borrow_mut().pop_front())
                .unwrap_or(SendOutcome::Accept(usize::MAX))
        });
        let count = match outcome {
            SendOutcome::Accept(count) => count.min(self.batch.len()),
            SendOutcome::GiveUp => {
                GIVEN_UP.with(|g| {
                    g.borrow_mut()
                        .push(Bytes::copy_from_slice(self.batch[0].payload));
                });
                return Poll::Ready(Err(()));
            }
            SendOutcome::Hold(_) | SendOutcome::HoldThenGiveUp => {
                if !RELEASED.with(|r| r.replace(false)) {
                    WATCHED_BATCH.with(|slot| {
                        if let Some(bytes) = slot.borrow_mut().as_mut()
                            && bytes.is_empty()
                        {
                            bytes.extend(
                                self.batch.iter().map(|d| Bytes::copy_from_slice(d.payload)),
                            );
                        }
                    });
                    HELD.with(|h| *h.borrow_mut() = Some(cx.waker().clone()));
                    return Poll::Pending;
                }
                let SendOutcome::Hold(count) = outcome else {
                    self.outcome = Some(SendOutcome::GiveUp);
                    return self.poll(cx);
                };
                count.min(self.batch.len())
            }
        };
        let at = now() + ACCEPTED_AFTER.with(Cell::get);
        SENT_MARKINGS.with(|s| {
            s.borrow_mut().extend(
                self.batch[..count]
                    .iter()
                    .map(|datagram| (self.link.clone(), datagram.ecn)),
            )
        });
        SENT.with(|s| {
            s.borrow_mut().extend(
                self.batch[..count]
                    .iter()
                    .map(|datagram| (at, Bytes::copy_from_slice(datagram.payload))),
            )
        });
        let count = NonZeroUsize::new(count).expect("a test accepts at least one datagram");
        Poll::Ready(Ok(SendAcceptance { count, at }))
    }
}

/// The identity of a [`TestLink`].
pub type TestLinkId = LinkId<TestLocal, TestPeer>;

/// The local address of a [`TestLink`]: links have the same one unless a
/// test tells them apart.
pub type TestLocal = u8;

/// The peer of a [`TestLink`]: nothing in particular, or a socket address,
/// the one a preferred address of the server's can be one of.
pub type TestPeer = sakuya_wire::parts::Sum![NoAddress, std::net::SocketAddr];

/// The peer of a [`TestLink`] that is nothing in particular: it states no
/// network address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NoAddress;

impl sakuya_link::PeerAddress for NoAddress {
    type NetworkAddress = ();

    fn network_address(&self) -> Option<()> {
        None
    }
}

impl sakuya_link::PeerTransportAddress for NoAddress {
    type Address = Self;

    fn transport_address(&self) -> Self {
        *self
    }
}

/// The peer of the tests' links that are not a socket address.
pub fn no_address() -> TestPeer {
    sakuya_wire::parts::Sum2::V0(NoAddress)
}

/// The peer that is the socket address `address`.
pub fn address(address: std::net::SocketAddr) -> TestPeer {
    sakuya_wire::parts::Sum2::V1(address)
}

thread_local! {
    pub static ON_CAPABILITY: core::cell::Cell<Option<Box<dyn FnOnce()>>> = const {core::cell::Cell::new(None)};
}

impl Link for TestLink {
    fn allows_any_first_byte(&self) -> bool {
        if let Some(check) = ON_CAPABILITY.take() {
            check();
        }
        self.0.local == u8::MAX
    }

    type Local = TestLocal;
    type Peer = TestPeer;
    type LentPayload<'a> = Box<[u8]>;
    type Instant = Duration;
    type MaxDatagramSizeError = ();
    type SendError = ();
    type ConnectBesideError = &'static str;
    type ConnectBeside = beside::ConnectAttempt;
    type RecvError = ();
    type Recv<'a> =
        core::future::Pending<Result<sakuya_link::ReceivedDatagram<Box<[u8]>, Self>, ()>>;
    type Ended = TestLinkEnded;
    type Send<'a> = TestSend<'a>;
    type MaxDatagramSizeChanged = LinkCeilingChanged;
    fn id(&self) -> &TestLinkId {
        &self.0
    }
    fn may_mark_ecn(&self) -> bool {
        MARKS_ECN.with(Cell::get)
    }
    fn max_datagram_size(&self) -> Result<usize, ()> {
        CEILING_READS.set(CEILING_READS.get() + 1);
        let set = with_ceiling(&self.0, |ceiling| ceiling.size);
        Ok(set.unwrap_or_else(|| LINK_CEILING.with(Cell::get)))
    }
    fn recv(&self) -> Self::Recv<'_> {
        core::future::pending()
    }
    fn ended(&self) -> Self::Ended {
        TestLinkEnded(self.0.clone())
    }
    fn send<'a>(&self, batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        assert!(!batch.is_empty(), "a batch is not empty");
        BATCHES.with(|b| b.borrow_mut().push(batch.len()));
        TestSend {
            link: self.0.clone(),
            batch,
            outcome: None,
        }
    }
    fn connect_beside(&self, peer: TestPeer) -> Option<Self::ConnectBeside> {
        beside::connect(&self.0, peer)
    }
    fn max_datagram_size_changed(&self) -> Self::MaxDatagramSizeChanged {
        LinkCeilingChanged {
            link: self.0.clone(),
            since: with_ceiling(&self.0, |ceiling| ceiling.reports),
        }
    }
}

/// The datagram size limit of one of the tests' links, if set for it, how
/// many changes it has reported and who waits for the next.
struct LinkCeiling {
    size: Option<usize>,
    reports: u64,
    waiting: Vec<Waker>,
}

fn with_ceiling<R>(link: &TestLinkId, f: impl FnOnce(&mut LinkCeiling) -> R) -> R {
    CEILINGS.with(|ceilings| {
        let mut ceilings = ceilings.borrow_mut();
        let at = match ceilings.iter().position(|(id, _)| id == link) {
            Some(at) => at,
            None => {
                ceilings.push((
                    link.clone(),
                    LinkCeiling {
                        size: None,
                        reports: 0,
                        waiting: Vec::new(),
                    },
                ));
                ceilings.len() - 1
            }
        };
        f(&mut ceilings[at].1)
    })
}

/// Make the datagram size limit of the test link `link` `size`, without
/// reporting the change.
pub fn set_link_ceiling(link: &TestLinkId, size: usize) {
    with_ceiling(link, |ceiling| ceiling.size = Some(size));
}

/// Report a change of the datagram size limit of the test link `link`: the
/// futures made before are ready.
pub fn report_link_ceiling_changed(link: &TestLinkId) {
    let waiting = with_ceiling(link, |ceiling| {
        ceiling.reports += 1;
        std::mem::take(&mut ceiling.waiting)
    });
    for waker in waiting {
        waker.wake();
    }
}

/// Ready once the test link has reported a change of its limit since the
/// future was made.
pub struct LinkCeilingChanged {
    link: TestLinkId,
    since: u64,
}

impl Future for LinkCeilingChanged {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        with_ceiling(&self.link, |ceiling| {
            if ceiling.reports > self.since {
                Poll::Ready(())
            } else {
                ceiling.waiting.push(cx.waker().clone());
                Poll::Pending
            }
        })
    }
}

/// Whether one of the tests' links ended, and who waits for its end.
#[derive(Default)]
struct LinkEnd {
    ended: bool,
    waiting: Vec<Waker>,
}

fn with_end<R>(link: &TestLinkId, f: impl FnOnce(&mut LinkEnd) -> R) -> R {
    ENDS.with(|ends| {
        let mut ends = ends.borrow_mut();
        let at = match ends.iter().position(|(id, _)| id == link) {
            Some(at) => at,
            None => {
                ends.push((link.clone(), LinkEnd::default()));
                ends.len() - 1
            }
        };
        f(&mut ends[at].1)
    })
}

/// End the test link `link`: the futures of its end are ready, with `()`
/// as its reason.
pub fn end_link(link: &TestLinkId) {
    let waiting = with_end(link, |end| {
        end.ended = true;
        std::mem::take(&mut end.waiting)
    });
    for waker in waiting {
        waker.wake();
    }
}

/// Let the test's clock and links keep none of the wakers they were given, as
/// if each kept only the one of the last poll. What waits with them has to be
/// polled again.
pub fn drop_kept_wakers() {
    drop(SLEEPERS.take());
    let ceilings = CEILINGS.with_borrow_mut(|ceilings| {
        let kept = ceilings.iter_mut();
        kept.flat_map(|(_, ceiling)| std::mem::take(&mut ceiling.waiting))
            .collect::<Vec<_>>()
    });
    let ends = ENDS.with_borrow_mut(|ends| {
        let kept = ends.iter_mut();
        kept.flat_map(|(_, end)| std::mem::take(&mut end.waiting))
            .collect::<Vec<_>>()
    });
    drop((ceilings, ends));
}

/// Run `run` from now on, on this thread, as the last waker of each
/// [`RunsOnDrop`] is dropped, and return what ran before; nothing if `None`.
pub fn on_waker_drop(run: Option<Rc<dyn Fn()>>) -> Option<Rc<dyn Fn()>> {
    ON_WAKER_DROP.replace(run)
}

/// A task whose last waker runs what [`on_waker_drop`] was given.
pub struct RunsOnDrop;

impl RunsOnDrop {
    pub fn waker() -> Waker {
        Waker::from(Arc::new(Self))
    }
}

#[expect(
    clippy::manual_noop_waker,
    reason = "the no-op waker keeps nothing whose drop could be seen"
)]
impl Wake for RunsOnDrop {
    fn wake(self: Arc<Self>) {}
}

impl Drop for RunsOnDrop {
    fn drop(&mut self) {
        // What the thread itself keeps may hold the waker until it ends.
        let run = ON_WAKER_DROP.try_with(|run| run.borrow().clone());
        if let Ok(Some(run)) = run {
            run();
        }
    }
}

/// Ready once [`end_link`] ended the test link. Dropped, it runs what
/// [`on_link_wait_drop`] was given.
pub struct TestLinkEnded(TestLinkId);

/// Run `run` from now on as each wait for a test link's end is dropped, as
/// the future of a host's link may run code of the host; nothing if `None`.
pub fn on_link_wait_drop(run: Option<Rc<dyn Fn()>>) {
    ON_LINK_WAIT_DROP.set(run);
}

impl Drop for TestLinkEnded {
    fn drop(&mut self) {
        if let Some(run) = ON_LINK_WAIT_DROP.with_borrow(Clone::clone) {
            run();
        }
    }
}

impl Future for TestLinkEnded {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        with_end(&self.0, |end| {
            if end.ended {
                Poll::Ready(())
            } else {
                end.waiting.push(cx.waker().clone());
                Poll::Pending
            }
        })
    }
}

/// The types of a server's handshake that no test completes: it gives no
/// exporter, no alert and no target. There is no value of it.
pub enum UncompletedServerHandshake {}

impl ServerHandshakeTypes for UncompletedServerHandshake {
    type Exporter = ();
    type AlertError = !;
    type Target = ();
}

/// The types of a client's handshake that no test completes, as for
/// [`UncompletedServerHandshake`].
pub enum UncompletedClientHandshake {}

impl ClientHandshakeTypes for UncompletedClientHandshake {
    type Exporter = ();
    type AlertError = !;
}

/// The choices of the tests' compositions.
pub struct Mine;
impl ConnectionChoices for Mine {
    type Clock = TestClock;
    type Link = TestLink;
}
impl V1Choices for Mine {
    type Side = sakuya_connection::v1::Server<UncompletedServerHandshake, TestNewTokenIssuer>;
    type Host = Self;
}
impl StateMakerChoices for Mine {
    type Crypto = AwsLcBackend;
    type ResetTokenRegistry = TestResetTokenRegistry;
    type ConnectionIdIssuer = TestConnectionIdIssuer;
}
impl sakuya_connection::v1::MakerChoices for Mine {
    type Receiver = TestReceiver;
}
impl CommonHostChoices<Mine> for Mine {
    type ApplicationError = AppClose;
    type SendStrategy<I: sakuya_connection::send_strategy::SendStrategyTypes> =
        strategy::EventLoggingSendStrategy<I>;
    type ImmediateClosePolicy = TestImmediateClosePolicy;
    // every event is recorded, so each test also runs what records them
    type Events<L> = events::RecordingEvents;
}
impl StateHostChoices<Mine> for Mine {
    type ConnectionIdFactory = TestConnectionIdFactory;
    type MigrationPolicy = TestMigrationPolicy;
}

/// The close policy of the tests' compositions: it notes the level of each
/// close it adjusts, and gives the close the reason phrase
/// [`set_close_phrase`] set, if any.
#[derive(Debug, Clone, Copy, Default)]
pub struct TestImmediateClosePolicy;

impl<C> sakuya_connection::v1::close::ImmediateClosePolicy<C> for TestImmediateClosePolicy {
    fn adjust(
        &mut self,
        _: &C,
        level: sakuya_wire_v1::encryption_level::EncryptionLevel,
        mut close: sakuya_stream_v1::connection::ImmediateClose,
    ) -> sakuya_stream_v1::connection::ImmediateClose {
        use sakuya_stream_v1::connection::ImmediateClose;
        ADJUSTED.with(|adjusted| adjusted.borrow_mut().push(level));
        if let Some(phrase) = CLOSE_PHRASE.with(|phrase| phrase.borrow().clone()) {
            match &mut close {
                ImmediateClose::Transport(close) => close.reason_phrase = phrase,
                ImmediateClose::Application(close) => close.reason_phrase = phrase,
            }
        }
        close
    }
}

/// The reason phrase the tests' close policy gives every close from now
/// on; `None` leaves the one the error gives.
pub fn set_close_phrase(phrase: Option<Bytes>) {
    CLOSE_PHRASE.with(|p| *p.borrow_mut() = phrase);
}

/// The levels the tests' close policy adjusted a close for since the last
/// call, in order.
pub fn take_adjusted_levels() -> Vec<sakuya_wire_v1::encryption_level::EncryptionLevel> {
    ADJUSTED.with(|adjusted| std::mem::take(&mut *adjusted.borrow_mut()))
}

/// Forget what the tests' close policy was told and noted.
pub fn reset_close_policy() {
    set_close_phrase(None);
    take_adjusted_levels();
}

/// The destination connection ID strategy of the tests' compositions.
pub type TestDestinationConnectionIds =
    sakuya_connection::connection_id::sequence_map::SequenceMapDestinationConnectionIdStrategy<
        TestLinkId,
        TestResetTokenRegistrar,
    >;

/// What registers the reset tokens of the peer's connection IDs for each
/// link path of the tests' compositions.
pub type TestResetTokenRegistrar =
    sakuya_connection::connection_id::reset_token::PeerGroupedResetTokenRegistrar<
        TestResetTokenRegistry,
        TestPeer,
        std::sync::Arc<sakuya_connection::v1::stateless_reset::StatelessResetSignal>,
    >;

/// What issues the tests' connections' connection IDs after the first:
/// `[0xc0 + n; 8]` for the n-th, with the token `[0xd0 + n; 16]`. Nothing
/// routes them: a registration is nothing.
#[derive(Debug, Default)]
pub struct TestConnectionIdIssuer(u8);

impl TestConnectionIdIssuer {
    /// One that has no connection ID left to issue.
    #[allow(dead_code, reason = "not every test target has a use for it")]
    pub fn exhausted() -> Self {
        Self(u8::MAX)
    }
}

impl ConnectionIdIssuer for TestConnectionIdIssuer {
    type Registration = ();

    fn issue(&mut self) -> Result<IssuedConnectionId<()>, ConnectionIdGenerationError> {
        if self.0 == u8::MAX {
            return Err(ConnectionIdGenerationError::Exhausted);
        }
        self.0 += 1;
        let id = sakuya_wire_v1::connection_id::ConnectionId::new(&[0xc0 + self.0; 8])
            .expect("eight bytes");
        Ok(IssuedConnectionId {
            id: sakuya_wire_v1::connection_id::NonEmptyCid::new(id).expect("not empty"),
            token: sakuya_wire_v1::connection_id::StatelessResetToken::new([0xd0 + self.0; 16]),
            registration: (),
        })
    }
}

use sakuya_connection::connection_id::{
    factory::{
        ConnectionIdFactory, DestinationConnectionIdFactory, LocalConnectionIdFactory,
        LocalConnectionIdStart, SequenceMapConnectionIdFactory,
    },
    reset_token::ResetTokenRegistrar,
};

/// A custom local strategy with the sequence map for the peer's IDs.
pub struct TestConnectionIdFactory(SequenceMapConnectionIdFactory);

impl ConnectionIdFactory for TestConnectionIdFactory {
    type Config = <SequenceMapConnectionIdFactory as ConnectionIdFactory>::Config;
    fn new(config: &Self::Config) -> Self {
        Self(SequenceMapConnectionIdFactory::new(config))
    }
}

impl<Id: Clone + PartialEq + 'static, I, R: ResetTokenRegistrar + 'static>
    DestinationConnectionIdFactory<Id, I, R> for TestConnectionIdFactory
{
    type Destination =
        <SequenceMapConnectionIdFactory as DestinationConnectionIdFactory<Id, I, R>>::Destination;

    fn create_destination(
        &mut self,
        limit: sakuya_wire_v1::transport_parameters::integer::ActiveConnectionIdLimit,
    ) -> Self::Destination {
        DestinationConnectionIdFactory::<Id, I, R>::create_destination(&mut self.0, limit)
    }
}

impl<Id> LocalConnectionIdFactory<Id, Duration, ()> for TestConnectionIdFactory {
    type Local = TestLocalConnectionIds;
    fn create_local(&mut self, start: LocalConnectionIdStart<()>) -> Self::Local {
        TestLocalConnectionIds(LocalConnectionIdFactory::<Id, Duration, ()>::create_local(
            &mut self.0,
            start,
        ))
    }
}

/// The local connection ID strategy of the tests' compositions.
#[derive(Debug)]
pub struct TestLocalConnectionIds(
    sakuya_connection::connection_id::local::SequenceMapLocalConnectionIdStrategy<(), Duration>,
);

impl TestLocalConnectionIds {
    pub fn next_sequence_number(&self) -> Option<sakuya_var_int::VarInt> {
        self.0.next_sequence_number()
    }
}

/// sakuya's strategy, which notes each connection ID the peer switched to
/// for [`take_used_by_peer`].
impl<Id> sakuya_connection::connection_id::local::LocalConnectionIdStrategy<Id, Duration, ()>
    for TestLocalConnectionIds
{
    fn on_issuable<C>(&mut self, issuer: &mut C, peer_limit: u64) -> bool
    where
        C: sakuya_connection::connection_id::local::ConnectionIdIssuer<Registration = ()>,
    {
        sakuya_connection::connection_id::local::LocalConnectionIdStrategy::<Id, Duration, ()>::on_issuable(
            &mut self.0, issuer, peer_limit,
        )
    }
    fn on_handshake_confirmed<C>(&mut self, issuer: &mut C) -> bool
    where
        C: sakuya_connection::connection_id::local::ConnectionIdIssuer<Registration = ()>,
    {
        sakuya_connection::connection_id::local::LocalConnectionIdStrategy::<Id, Duration, ()>::on_handshake_confirmed(
            &mut self.0, issuer,
        )
    }
    fn on_zero_rtt_rejected<C>(&mut self, issuer: &mut C, peer_limit: u64) -> bool
    where
        C: sakuya_connection::connection_id::local::ConnectionIdIssuer<Registration = ()>,
    {
        sakuya_connection::connection_id::local::LocalConnectionIdStrategy::<Id, Duration, ()>::on_zero_rtt_rejected(
            &mut self.0, issuer, peer_limit,
        )
    }
    fn on_retired_by_peer<C>(
        &mut self,
        issuer: &mut C,
        sequence: u64,
        packet_destination: &sakuya_wire_v1::connection_id::ConnectionId,
        now: Duration,
        pto: Duration,
    ) -> Result<bool, sakuya_connection::connection_id::local::RetiredByPeerViolationError>
    where
        C: sakuya_connection::connection_id::local::ConnectionIdIssuer<Registration = ()>,
    {
        sakuya_connection::connection_id::local::LocalConnectionIdStrategy::<Id, Duration, ()>::on_retired_by_peer(
            &mut self.0, issuer, sequence, packet_destination, now, pto,
        )
    }
    fn on_used_by_peer<C>(
        &mut self,
        issuer: &mut C,
        id: &sakuya_wire_v1::connection_id::ConnectionId,
        link_path: &Id,
    ) -> bool
    where
        C: sakuya_connection::connection_id::local::ConnectionIdIssuer<Registration = ()>,
    {
        USED_BY_PEER.with(|used| used.borrow_mut().push(id.as_bytes().to_vec()));
        sakuya_connection::connection_id::local::LocalConnectionIdStrategy::<Id, Duration, ()>::on_used_by_peer(
            &mut self.0, issuer, id, link_path,
        )
    }
    fn next_deadline(&self) -> Option<Duration> {
        sakuya_connection::connection_id::local::LocalConnectionIdStrategy::<Id, Duration, ()>::next_deadline(
            &self.0,
        )
    }
    fn on_deadline<C>(&mut self, issuer: &mut C, now: Duration) -> bool
    where
        C: sakuya_connection::connection_id::local::ConnectionIdIssuer<Registration = ()>,
    {
        sakuya_connection::connection_id::local::LocalConnectionIdStrategy::<Id, Duration, ()>::on_deadline(
            &mut self.0, issuer, now,
        )
    }
    fn waiting_disclosures(
        &self,
    ) -> impl Iterator<Item = sakuya_connection::connection_id::local::NewConnectionIdIntent> + '_
    {
        sakuya_connection::connection_id::local::LocalConnectionIdStrategy::<Id, Duration, ()>::waiting_disclosures(
            &self.0,
        )
    }
}

impl sakuya_connection::frame_source::FrameSource for TestLocalConnectionIds {
    type Summary = sakuya_connection::connection_id::local::NewConnectionIdSummary;
    type Class = sakuya_wire_v1::frame::write::InFlightClass;
    type Item<'a> = u64;

    fn supply<W, P, Idx>(
        &mut self,
        item: u64,
        packet: sakuya_connection::write::OpenPacket<W, Self::Class, P>,
    ) -> sakuya_connection::write::Supplied<W, Self::Class, P>
    where
        W: sakuya_connection::write::PacketWriting,
        sakuya_connection::write::SummaryOf<W>:
            sakuya_connection::feedback::InjectSummary<Self::Summary, Idx>,
        P: sakuya_connection::write::PacketPosition,
    {
        self.0.supply::<W, P, Idx>(item, packet)
    }
    fn delivered(
        &mut self,
        space: sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
        summary: Self::Summary,
    ) {
        self.0.delivered(space, summary);
    }
    fn lost(
        &mut self,
        space: sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
        summary: &Self::Summary,
    ) {
        self.0.lost(space, summary);
    }
}

impl sakuya_connection::connection_id::local::PendingNewConnectionIds for TestLocalConnectionIds {
    fn peek_pending(
        &self,
        sequence: u64,
    ) -> Option<sakuya_connection::connection_id::local::PendingNewConnectionId> {
        self.0.peek_pending(sequence)
    }

    fn mark_written(&mut self, sequence: u64) -> bool {
        self.0.mark_written(sequence)
    }

    fn on_delivered(&mut self, sequence: u64) {
        self.0.on_delivered(sequence);
    }

    fn on_lost(&mut self, sequence: u64) {
        self.0.on_lost(sequence);
    }
}

impl TestLocalConnectionIds {
    /// sakuya's strategy, which this one notes the switches of.
    pub fn inner(
        &self,
    ) -> &sakuya_connection::connection_id::local::SequenceMapLocalConnectionIdStrategy<(), Duration>
    {
        &self.0
    }
}

/// The connection IDs the peer switched to that the tests' local
/// connection ID strategies were told of since the last call, in order.
pub fn take_used_by_peer() -> Vec<Vec<u8>> {
    USED_BY_PEER.with(|used| std::mem::take(&mut *used.borrow_mut()))
}

/// The issuer of a test connection whose first local connection ID is
/// `first`, with the registration of an issued one.
pub fn local_connection_id_issuer(
    first: &sakuya_connection::v1::connection_ids::FirstLocalConnectionId,
) -> sakuya_connection::v1::connection_ids::LocalConnectionIdIssuer<TestConnectionIdIssuer> {
    use sakuya_connection::v1::connection_ids::FirstLocalConnectionId;
    let registration = match first {
        FirstLocalConnectionId::Issued { .. } => Some(()),
        FirstLocalConnectionId::ZeroLength => None,
    };
    sakuya_connection::v1::connection_ids::LocalConnectionIdIssuer::new(
        TestConnectionIdIssuer::default(),
        registration,
    )
}

/// What the tests' connections register reset tokens in.
pub type TestResetTokenRegistry =
    sakuya_datagram_routing_v1::route::reset::HashMapStatelessResetTokens<
        TestPeer,
        std::sync::Arc<sakuya_connection::v1::stateless_reset::StatelessResetSignal>,
        std::hash::RandomState,
    >;

/// The datagram receiver of the tests' logical paths: a delivery queue that
/// a routing domain of the test posts to.
pub type TestReceiver = sakuya_datagram_routing_v1::claim::queue::RefCellDatagramDeliveryQueue<
    sakuya_link::ReceivedDatagram<bytes::BytesMut, TestLink>,
    TestLink,
    sakuya_datagram_routing_v1::claim::finish::ReleaseUnclaimed,
>;

/// The application's error type for closing, in the tests: an application
/// error code.
#[derive(Debug, PartialEq, Eq)]
pub struct AppClose(pub u32);
impl core::fmt::Display for AppClose {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "the application closed with {}", self.0)
    }
}
impl std::error::Error for AppClose {}
impl sakuya_connection::v1::close::ApplicationClose for AppClose {
    fn code(&self) -> sakuya_wire_v1::application_error::ApplicationErrorCode {
        sakuya_wire_v1::application_error::ApplicationErrorCode::new(
            sakuya_var_int::VarInt::from_u32(self.0),
        )
    }
}

pub fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

pub fn now() -> Duration {
    NOW.with(Cell::get)
}

/// Move the clock to `at` and wake the sleeps that ended.
pub fn advance_to(at: Duration) {
    NOW.with(|n| n.set(at));
    let due: Vec<Waker> = SLEEPERS.with(|s| {
        let mut sleepers = s.borrow_mut();
        let (due, waiting) = std::mem::take(&mut *sleepers)
            .into_iter()
            .partition(|(end, _)| *end <= at);
        *sleepers = waiting;
        due.into_iter().map(|(_, waker)| waker).collect()
    });
    for waker in due {
        waker.wake();
    }
}

pub fn log(line: impl Into<String>) {
    LOG.with(|l| l.borrow_mut().push(line.into()));
}

pub fn take_log() -> Vec<String> {
    LOG.with(|l| std::mem::take(&mut *l.borrow_mut()))
}

/// An outer waker that counts its wakes.
#[derive(Default)]
pub struct Counter(AtomicUsize);
impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

pub struct Outer {
    counter: Arc<Counter>,
    waker: Waker,
}

impl Default for Outer {
    fn default() -> Self {
        Self::new()
    }
}

impl Outer {
    pub fn new() -> Self {
        let counter = Arc::new(Counter::default());
        Self {
            waker: Waker::from(counter.clone()),
            counter,
        }
    }
    pub fn wakes(&self) -> usize {
        self.counter.0.load(Ordering::SeqCst)
    }
    pub fn waker(&self) -> &Waker {
        &self.waker
    }
    pub fn poll<F: Future + Unpin>(&self, future: &mut F) -> Poll<F::Output> {
        Pin::new(future).poll(&mut Context::from_waker(&self.waker))
    }
}

/// What the tests' migration policy answers for a packet from a new
/// logical link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestAdmission {
    /// Build the link path, ending nothing first.
    Accept,
    /// Build the link path, after ending every link path there is, which
    /// the fixed part keeps the active one and the fallback of.
    AcceptEndingAll,
    /// Drop the datagram's packets.
    Drop,
}

/// What the tests' migration policy answers from now on: `admission` for a
/// packet from a new logical link, `switch` for a peer that moved.
pub fn set_migration(
    admission: TestAdmission,
    switch: sakuya_connection::v1::migration::SwitchTiming,
) {
    ADMISSION.with(|a| a.set(admission));
    SWITCH.with(|s| s.set(switch));
}

/// The migration policy of the tests' compositions: it logs each question
/// it is asked, and answers as [`set_migration`] says, accepting and
/// switching at once unless told otherwise. A link path the peer moved to
/// gets a new recovery layer, unless [`set_recovery_kept`] says otherwise.
/// A PATH_CHALLENGE goes again after the link path's probe timeout, unless
/// [`set_challenge_resend`] says otherwise, and validation gives up after
/// three probe timeouts of a new path. A `Settling` link path keeps for
/// three probe timeouts.
#[derive(Debug, Default)]
pub struct TestMigrationPolicy;

impl<Lo: Clone + Eq, P: sakuya_link::PeerAddress + Clone + Eq, I: Copy + core::fmt::Debug>
    sakuya_connection::v1::migration::MigrationPolicy<Lo, P, I> for TestMigrationPolicy
{
    fn admit(
        &mut self,
        cx: &sakuya_connection::v1::migration::LinkPathAdmissionContext<'_, Lo, P, I>,
    ) -> sakuya_connection::v1::migration::LinkPathAdmission<Lo, P> {
        use sakuya_connection::v1::migration::LinkPathAdmission;
        let roles: Vec<_> = cx
            .link_paths
            .iter()
            .map(|facts| {
                format!(
                    "{:?}{}{}",
                    facts.role,
                    match facts.validation {
                        sakuya_connection::v1::amplification::AddressValidation::Validated => {
                            " validated"
                        }
                        sakuya_connection::v1::amplification::AddressValidation::NotValidated => "",
                    },
                    if facts.fallback { " fallback" } else { "" }
                )
            })
            .collect();
        log(format!(
            "admit at {:?}: {roles:?}, peer switched {}, migration disabled {}",
            cx.now, cx.peer_switched_local_id, cx.local_disabled_active_migration
        ));
        match ADMISSION.with(Cell::get) {
            TestAdmission::Accept => LinkPathAdmission::Accept { end: Vec::new() },
            TestAdmission::AcceptEndingAll => LinkPathAdmission::Accept {
                end: cx
                    .link_paths
                    .iter()
                    .map(|facts| facts.link.clone())
                    .collect(),
            },
            TestAdmission::Drop => LinkPathAdmission::Drop,
        }
    }

    fn on_peer_moved(
        &mut self,
        cx: &sakuya_connection::v1::migration::PeerMovedContext<'_, Lo, P, I>,
    ) -> sakuya_connection::v1::migration::MigrationDecision<Lo, P> {
        use sakuya_connection::v1::migration::{SameNetworkAddressChange, SwitchRecovery};
        let timing = SWITCH.with(Cell::get);
        log(format!(
            "peer moved at {:?}, peer switched {}: {timing:?}",
            cx.now, cx.peer_switched_local_id
        ));
        sakuya_connection::v1::migration::MigrationDecision {
            timing,
            recovery: KEEPS_RECOVERY
                .with(Cell::get)
                .then(|| SameNetworkAddressChange::check(cx.from, cx.to))
                .flatten()
                .map_or(SwitchRecovery::New, SwitchRecovery::Move),
        }
    }

    fn challenge_timing(
        &self,
        cx: &sakuya_connection::v1::migration::PathChallengeContext,
    ) -> sakuya_connection::v1::migration::PathChallengeTiming {
        sakuya_connection::v1::migration::PathChallengeTiming {
            resend_after: RESEND_AFTER
                .with(Cell::get)
                .unwrap_or_else(|| cx.path_pto.unwrap_or(cx.initial_pto)),
            abandon_after: match (cx.path_pto, NEW_PATH_ABANDON_AFTER.with(Cell::get)) {
                (None, Some(after)) => after,
                _ => cx.initial_pto.saturating_mul(3),
            },
        }
    }

    fn settling_for(&self, cx: &sakuya_connection::v1::migration::SettlingContext) -> Duration {
        log(format!("settling for 3 × {:?}", cx.pto));
        cx.pto.saturating_mul(3)
    }

    fn on_old_local_address(
        &mut self,
        cx: &sakuya_connection::v1::migration::OldLocalAddressContext,
    ) -> sakuya_connection::v1::migration::OldLocalAddressPacketHandling {
        let handling = <sakuya_connection::v1::migration::Rfc9000MigrationPolicy as sakuya_connection::v1::migration::MigrationPolicy<(), std::net::SocketAddr, Duration>>::on_old_local_address(
            &mut sakuya_connection::v1::migration::Rfc9000MigrationPolicy,
            cx,
        );
        log(format!(
            "old local address, newer {}: {handling:?}",
            cx.newer
        ));
        handling
    }
}

/// Whether, from now on, a peer whose address changed within its network
/// address keeps the recovery layer it had: not by default.
pub fn set_recovery_kept(kept: bool) {
    KEEPS_RECOVERY.with(|k| k.set(kept));
}

/// The time to the next PATH_CHALLENGE the tests' migration policy answers
/// from now on: `after`, or the link path's probe timeout when `None`.
pub fn set_challenge_resend(after: Option<Duration>) {
    RESEND_AFTER.with(|r| r.set(after));
}

/// The time the validation of a link path without a recovery layer of its
/// own gives up after, as the tests' migration policy answers from now on:
/// `after`, or three probe timeouts of a new path when `None`.
pub fn set_new_path_abandon(after: Option<Duration>) {
    NEW_PATH_ABANDON_AFTER.with(|a| a.set(after));
}

/// How long after the connection's instant the test links report that
/// they accepted a batch, from now on, as a link whose send completes later
/// in the driver's turn does: `after`, zero by default.
pub fn set_accepted_after(after: Duration) {
    ACCEPTED_AFTER.with(|a| a.set(after));
}

/// Forget what the tests' migration policy was told to answer.
pub fn reset_migration() {
    set_recovery_kept(false);
    set_challenge_resend(None);
    set_new_path_abandon(None);
    set_migration(
        TestAdmission::Accept,
        sakuya_connection::v1::migration::SwitchTiming::Now,
    );
}
