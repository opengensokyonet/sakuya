use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    task::Wake,
};

use futures_util::task::AtomicWaker;
use nitori_hetero::sum::Sum1;
use sakuya_link::{CopiedPayload, Link, LinkBinding, ReceivedDatagram};

use super::{
    BindingDriver, BindingShared, BindingStopReason,
    driving::{AcceptMode, Accepting, ConnectOnly, LoopEnd, RouteDatagram, StopSignal},
    stop_wait::StopWait,
};
use crate::link::EndpointLink;
use crate::memory_link::{DialingBinding, MemoryBinding, MemoryLink, MemoryPeer};
use crate::synchronization::RefCellEndpointSynchronization;

type Sum = nitori_hetero::Sum![MemoryLink];
/// The synchronization of the bindings under test, on one thread.
type Synchronization = RefCellEndpointSynchronization<std::hash::RandomState>;

/// A datagram the test keeps, copied out of the payload its link lent.
type EndpointDatagram<M> = ReceivedDatagram<CopiedPayload, EndpointLink<M, Synchronization>>;

/// Routing that keeps a copy of every datagram until the test takes them.
#[derive(Clone, Default)]
struct Kept(Arc<Mutex<Vec<EndpointDatagram<Sum>>>>);

impl Kept {
    fn take(&self) -> Vec<EndpointDatagram<Sum>> {
        core::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn len(&self) -> usize {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}

impl RouteDatagram<EndpointLink<Sum, Synchronization>> for Kept {
    fn route(&self, datagram: ReceivedDatagram<&[u8], EndpointLink<Sum, Synchronization>>) {
        let (payload, arrival) = datagram.into_parts();
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(ReceivedDatagram::new(CopiedPayload::from(payload), arrival));
    }
}

/// A stop signal the test raises.
#[derive(Clone, Default)]
struct Stop(Arc<(AtomicBool, AtomicWaker)>);

impl Stop {
    fn raise(&self) {
        self.0.0.store(true, Ordering::SeqCst);
        self.0.1.wake();
    }
}

impl StopSignal for Stop {
    fn poll_stop(&self, _: &StopWait, cx: &mut Context<'_>) -> Poll<()> {
        self.0.1.register(cx.waker());
        if self.0.0.load(Ordering::SeqCst) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

/// A waker that records that it was woken.
#[derive(Default)]
struct Flag(AtomicBool);

impl Wake for Flag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// A driver under test, with what it was composed with.
struct Harness<B: LinkBinding<Link = MemoryLink>, A: AcceptMode<B, Sum, Kept, Synchronization>> {
    shared: Arc<BindingShared<B, Sum, Synchronization>>,
    driver: BindingDriver<B, Sum, Kept, Stop, A, Synchronization>,
    routed: Kept,
    stop: Stop,
    woken: Arc<Flag>,
}

impl<B: LinkBinding<Link = MemoryLink>, A: AcceptMode<B, Sum, Kept, Synchronization>>
    Harness<B, A>
{
    fn new(binding: B) -> Self {
        let shared = Arc::new(BindingShared::new(binding));
        let routed = Kept::default();
        let stop = Stop::default();
        let driver = BindingDriver::new(Arc::clone(&shared), routed.clone(), stop.clone());
        Self {
            shared,
            driver,
            routed,
            stop,
            woken: Arc::default(),
        }
    }

    fn poll(&mut self) -> Poll<BindingStopReason<B::EndReason>> {
        self.woken.0.store(false, Ordering::SeqCst);
        let waker = Waker::from(Arc::clone(&self.woken));
        Pin::new(&mut self.driver).poll(&mut Context::from_waker(&waker))
    }

    /// Whether the driver was woken since it was last polled.
    fn woken(&self) -> bool {
        self.woken.0.load(Ordering::SeqCst)
    }

    /// The accept loop, when it runs, and the receive loops.
    fn loops(&self) -> usize {
        self.driver.loops.len()
    }
}

fn peer() -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 7], 50000))
}

/// A link of `binding` with a datagram waiting in it.
fn link_of(binding: &impl LinkBinding) -> (MemoryLink, MemoryPeer) {
    let (link, far) = MemoryLink::new(4433, peer(), binding.id());
    far.send(b"first");
    (link, far)
}

#[test]
fn an_accepted_link_is_received_on_and_its_datagram_arrives_on_the_endpoint_link() {
    let binding = MemoryBinding::new();
    let (link, far) = link_of(&binding);
    let member_id = link.id().clone();
    binding.offer(link);
    let mut harness = Harness::<_, Accepting>::new(binding.clone());

    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(harness.loops(), 2, "the accept loop and one receive loop");
    assert_eq!(harness.shared.dispatched_count(), 1);

    let routed = harness.routed.take();
    let [datagram] = routed.as_slice() else {
        panic!("one datagram is routed, not {}", routed.len());
    };
    assert_eq!(&datagram.payload()[..], b"first");
    let id = datagram.link().id();
    assert_eq!(*id, member_id.map(Sum1::V0, Sum1::V0));
    assert_eq!(id.local, Sum1::V0(4433));
    assert_eq!(id.peer, Sum1::V0(peer()));
    assert_eq!(&id.binding, binding.id());
    assert_eq!(
        datagram.link().uses(),
        1,
        "the datagram's: the receive loop's core and the dispatched one are not uses"
    );
    drop(far);
}

#[test]
fn accept_and_connect_giving_one_link_share_its_loop_and_count() {
    let binding = MemoryBinding::new();
    let (link, _far) = link_of(&binding);
    binding.offer(link.clone());
    let mut harness = Harness::<_, Accepting>::new(binding);
    assert_eq!(harness.poll(), Poll::Pending);
    let routed = harness.routed.take();

    // A connect on the handle gives the same link.
    let connected = harness.shared.admit_connected(link).unwrap();
    assert_eq!(connected.id(), routed[0].link().id());
    assert_eq!(connected.uses(), 2, "the datagram's and the connect's");
    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(harness.loops(), 2, "no second receive loop");
    assert_eq!(harness.shared.dispatched_count(), 1);

    drop(routed);
    assert_eq!(connected.uses(), 1);
    let found = harness
        .shared
        .dispatched_link(connected.id())
        .expect("the link is dispatched");
    assert_eq!(found.uses(), 2);
}

#[test]
fn an_unused_link_stops_and_leaves_the_dispatched_set() {
    let binding = MemoryBinding::new();
    let (link, far) = link_of(&binding);
    binding.offer(link);
    let mut harness = Harness::<_, Accepting>::new(binding);
    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(harness.routed.len(), 1);
    assert_eq!(far.link_clones(), 3);

    // Routing lets the datagram go: nobody holds the link any more.
    drop(harness.routed.take());
    assert!(harness.woken(), "the receive loop is woken");
    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(harness.loops(), 1, "only the accept loop is left");
    assert_eq!(harness.shared.dispatched_count(), 0);
    assert_eq!(far.link_clones(), 0, "the link is closed");
}

#[test]
fn a_link_used_meanwhile_keeps_its_loop() {
    let binding = DialingBinding::new();
    let (link, far) = link_of(&binding);
    let mut harness = Harness::<_, ConnectOnly>::new(binding);

    // A connect admits the link; the receive loop has seen it unused, and
    // before the driver takes it out, another connect takes a use.
    let connected = harness.shared.admit_connected(link).unwrap();
    let mut inbox = harness.shared.take_inbox();
    let looped = inbox.pop().expect("the link waits in the inbox").core;
    assert_eq!(looped.uses(), 1);
    harness.driver.loop_ended(LoopEnd::Unused(looped));
    assert_eq!(harness.loops(), 1, "the receive loop starts again");
    assert_eq!(harness.shared.dispatched_count(), 1);

    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(harness.routed.len(), 1);
    drop(harness.routed.take());
    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(harness.loops(), 1, "the connected use keeps the loop");

    drop(connected);
    assert!(harness.woken());
    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(harness.loops(), 0);
    assert_eq!(harness.shared.dispatched_count(), 0);
    assert_eq!(far.link_clones(), 0);
}

#[test]
fn a_link_seen_unused_and_still_unused_is_taken_out() {
    let binding = DialingBinding::new();
    let (link, far) = link_of(&binding);
    let mut harness = Harness::<_, ConnectOnly>::new(binding);

    drop(harness.shared.admit_connected(link).unwrap());
    let looped = harness
        .shared
        .take_inbox()
        .pop()
        .expect("the link waits")
        .core;
    assert_eq!(looped.uses(), 0);
    harness.driver.loop_ended(LoopEnd::Unused(looped));
    assert_eq!(harness.loops(), 0);
    assert_eq!(harness.shared.dispatched_count(), 0);
    assert_eq!(far.link_clones(), 0);
}

#[test]
fn an_ended_link_leaves_the_dispatched_set_though_it_is_used() {
    let binding = MemoryBinding::new();
    let (link, far) = link_of(&binding);
    binding.offer(link);
    let mut harness = Harness::<_, Accepting>::new(binding);
    assert_eq!(harness.poll(), Poll::Pending);
    let routed = harness.routed.take();

    far.end();
    assert!(harness.woken());
    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(harness.loops(), 1, "only the accept loop is left");
    assert_eq!(harness.shared.dispatched_count(), 0);
    assert_eq!(routed[0].link().uses(), 1, "only the datagram's is left");
}

#[test]
fn an_accepted_link_is_kept_until_its_first_datagram() {
    let binding = MemoryBinding::new();
    let (link, far) = MemoryLink::new(4433, peer(), binding.id());
    binding.offer(link);
    let mut harness = Harness::<_, Accepting>::new(binding);

    // Nobody uses the link, and nothing has arrived on it yet.
    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(harness.loops(), 2, "the accept loop and the receive loop");
    assert_eq!(harness.shared.dispatched_count(), 1);
    assert_eq!(harness.routed.len(), 0);

    far.send(b"late");
    assert!(harness.woken());
    assert_eq!(harness.poll(), Poll::Pending);
    let routed = harness.routed.take();
    assert_eq!(routed.len(), 1);
    assert_eq!(harness.shared.dispatched_count(), 1);

    // Once the datagram is let go, the link is unused like any other.
    drop(routed);
    assert!(harness.woken());
    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(harness.loops(), 1, "only the accept loop is left");
    assert_eq!(harness.shared.dispatched_count(), 0);
    assert_eq!(far.link_clones(), 0, "the link is closed");
}

#[test]
fn an_accepted_link_that_ends_before_its_first_datagram_leaves() {
    let binding = MemoryBinding::new();
    let (link, far) = MemoryLink::new(4433, peer(), binding.id());
    binding.offer(link);
    let mut harness = Harness::<_, Accepting>::new(binding);
    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(harness.shared.dispatched_count(), 1);

    far.end();
    assert!(harness.woken());
    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(harness.loops(), 1, "only the accept loop is left");
    assert_eq!(harness.shared.dispatched_count(), 0);
    assert_eq!(far.link_clones(), 0);
}

#[test]
fn a_connected_link_nobody_uses_leaves_without_a_datagram() {
    let binding = DialingBinding::new();
    let (link, far) = MemoryLink::new(4433, peer(), binding.id());
    let mut harness = Harness::<_, ConnectOnly>::new(binding);
    let connected = harness.shared.admit_connected(link).unwrap();
    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(harness.loops(), 1);

    // The outgoing connection that held it is dropped before anything
    // arrived.
    drop(connected);
    assert!(harness.woken());
    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(harness.loops(), 0);
    assert_eq!(harness.shared.dispatched_count(), 0);
    assert_eq!(far.link_clones(), 0);
}

#[test]
fn receive_loops_go_on_after_accept_fails() {
    let binding = MemoryBinding::new();
    let (link, far) = link_of(&binding);
    binding.offer(link);
    binding.fail();
    let mut harness = Harness::<_, Accepting>::new(binding.clone());
    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(binding.accepts(), 2, "one gave the link, one failed");
    assert_eq!(harness.loops(), 1, "only the receive loop is left");
    let mut kept = harness.routed.take();

    far.send(b"later");
    assert!(harness.woken());
    assert_eq!(harness.poll(), Poll::Pending);
    kept.extend(harness.routed.take());
    let payloads: Vec<&[u8]> = kept.iter().map(|d| &d.payload()[..]).collect();
    assert_eq!(payloads, [b"first".as_slice(), b"later"]);
    assert_eq!(binding.accepts(), 2, "no accept after the failure");
}

#[test]
fn a_connect_only_driver_receives_on_admitted_links() {
    let binding = DialingBinding::new();
    let (link, _far) = link_of(&binding);
    let mut harness = Harness::<_, ConnectOnly>::new(binding);
    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(harness.loops(), 0, "no accept loop");

    let connected = harness.shared.admit_connected(link).unwrap();
    assert!(harness.woken(), "admitting wakes the driver");
    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(harness.loops(), 1);
    let routed = harness.routed.take();
    assert_eq!(routed.len(), 1);
    assert_eq!(routed[0].link().id(), connected.id());
}

#[test]
fn the_driver_ends_when_stopped_and_lets_its_links_go() {
    let binding = MemoryBinding::new();
    let (link, far) = link_of(&binding);
    binding.offer(link);
    let mut harness = Harness::<_, Accepting>::new(binding);
    assert_eq!(harness.poll(), Poll::Pending);
    let connected = harness
        .shared
        .dispatched_link(harness.routed.take()[0].link().id())
        .expect("the link is dispatched");
    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(harness.loops(), 2, "the connected use keeps the loop");

    harness.stop.raise();
    assert!(harness.woken());
    assert_eq!(
        harness.poll(),
        Poll::Ready(BindingStopReason::EndpointStopped)
    );
    assert_eq!(harness.loops(), 0);
    assert_eq!(harness.shared.dispatched_count(), 0);
    assert_eq!(connected.uses(), 1);
    drop(connected);
    assert_eq!(far.link_clones(), 0);
}

#[test]
fn dropping_the_driver_lets_its_links_go() {
    let binding = MemoryBinding::new();
    let (link, far) = link_of(&binding);
    binding.offer(link);
    let mut harness = Harness::<_, Accepting>::new(binding);
    assert_eq!(harness.poll(), Poll::Pending);
    drop(harness.routed.take());
    let Harness { shared, driver, .. } = harness;
    drop(driver);
    assert_eq!(shared.dispatched_count(), 0);
    assert_eq!(far.link_clones(), 0);
}

#[test]
fn a_link_connected_after_the_driver_ended_is_let_go() {
    let binding = DialingBinding::new();
    let (link, far) = link_of(&binding);
    let mut harness = Harness::<_, ConnectOnly>::new(binding);
    assert_eq!(harness.poll(), Poll::Pending);
    harness.stop.raise();
    assert_eq!(
        harness.poll(),
        Poll::Ready(BindingStopReason::EndpointStopped)
    );

    // The binding connected while the driver ended: nobody would receive on
    // the link, so it is not admitted.
    assert!(harness.shared.admit_connected(link).is_err());
    assert_eq!(harness.shared.dispatched_count(), 0);
    assert!(harness.shared.inbox_is_empty());
    assert_eq!(far.link_clones(), 0);
}

#[test]
fn a_link_that_always_has_a_datagram_lets_the_driver_yield() {
    let binding = MemoryBinding::new();
    let (link, far) = link_of(&binding);
    for _ in 0..4 * super::DATAGRAMS_PER_TURN {
        far.send(b"more");
    }
    binding.offer(link);
    let mut harness = Harness::<_, Accepting>::new(binding.clone());

    assert_eq!(harness.poll(), Poll::Pending);
    let first_poll = harness.routed.len();
    assert!(
        first_poll < 1 + 4 * super::DATAGRAMS_PER_TURN,
        "one poll routed all {first_poll} datagrams"
    );
    assert!(harness.woken(), "the driver is woken to route the rest");
    while harness.routed.len() < 1 + 4 * super::DATAGRAMS_PER_TURN {
        assert!(harness.woken(), "the driver is woken while datagrams wait");
        assert_eq!(harness.poll(), Poll::Pending);
    }
    drop(far);
}

#[test]
fn an_always_ready_accept_binding_yields_after_quota_and_wakes_itself() {
    use crate::memory_link::{BindingEnded, BindingEndedError};
    use core::future::ready;
    use sakuya_link::{AcceptingLinkBinding, BindingId};
    use std::sync::atomic::AtomicUsize;

    /// A binding whose accept is always ready, giving a link until it ends.
    struct AlwaysReadyBinding {
        id: BindingId,
        ending: DialingBinding,
        accepts: Arc<AtomicUsize>,
        peers: Arc<Mutex<Vec<crate::memory_link::MemoryPeer>>>,
    }

    impl AlwaysReadyBinding {
        fn new() -> Self {
            let ending = DialingBinding::new();
            Self {
                id: ending.id().clone(),
                ending,
                accepts: Arc::new(AtomicUsize::new(0)),
                peers: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl LinkBinding for AlwaysReadyBinding {
        type Link = MemoryLink;
        type EndReason = BindingEndedError;
        type Ended = BindingEnded;

        fn id(&self) -> &BindingId {
            &self.id
        }

        fn ended(&self) -> BindingEnded {
            self.ending.ended()
        }

        fn end(&self) {
            self.ending.end();
        }
    }

    impl AcceptingLinkBinding for AlwaysReadyBinding {
        type AcceptError = BindingEndedError;
        type Accept<'a> = impl Future<Output = Result<MemoryLink, Self::AcceptError>> + 'a;

        fn accept(&self) -> Self::Accept<'_> {
            if let Some(end) = futures_util::FutureExt::now_or_never(self.ended()) {
                return ready(Err(end));
            }
            let n = self.accepts.fetch_add(1, Ordering::SeqCst);
            let port = u16::try_from(10000 + n).expect("test port fits in u16");
            let peer_addr = SocketAddr::from(([192, 0, 2, 7], port));
            let (link, far) = MemoryLink::new(4433, peer_addr, &self.id);
            self.ending.admit(&link);
            self.peers
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(far);
            ready(Ok(link))
        }
    }

    let binding = AlwaysReadyBinding::new();
    let accepts = Arc::clone(&binding.accepts);
    let peers = Arc::clone(&binding.peers);
    let mut harness = Harness::<_, Accepting>::new(binding);

    assert_eq!(harness.poll(), Poll::Pending);
    let first_poll = accepts.load(Ordering::SeqCst);
    assert!(first_poll >= super::ACCEPTS_PER_TURN);
    assert!(
        first_poll <= 4 * super::ACCEPTS_PER_TURN,
        "one poll admitted {first_poll} links without yielding"
    );
    assert!(harness.woken(), "the driver wakes itself to keep accepting");

    // Send a datagram on the first accepted link to verify receive loops still
    // make progress while accept stays continuously ready.
    peers.lock().unwrap_or_else(PoisonError::into_inner)[0].send(b"hello");

    assert_eq!(harness.poll(), Poll::Pending);
    let second_poll = accepts.load(Ordering::SeqCst);
    assert!(second_poll > first_poll);
    assert!(
        second_poll - first_poll <= 4 * super::ACCEPTS_PER_TURN,
        "second poll admitted too many links: {first_poll} -> {second_poll}"
    );
    assert!(harness.woken(), "the driver keeps waking itself");

    assert_eq!(harness.poll(), Poll::Pending);
    let third_poll = accepts.load(Ordering::SeqCst);
    assert!(third_poll > second_poll);
    assert!(
        third_poll - second_poll <= 4 * super::ACCEPTS_PER_TURN,
        "third poll admitted too many links: {second_poll} -> {third_poll}"
    );
    assert!(harness.woken(), "the driver keeps waking itself");
    assert_eq!(harness.routed.len(), 1);
}

/// The address of the peer a link is got beside the others' to.
fn other_peer() -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 8], 50001))
}

/// The endpoint link of the first datagram `harness` routed, whose link
/// came from accepting and has `peer()` as its peer.
fn first_link(harness: &Harness<MemoryBinding, Accepting>) -> EndpointLink<Sum, Synchronization> {
    let routed = harness.routed.take();
    routed[0].link().clone()
}

#[test]
fn a_driver_stopped_by_the_endpoint_says_so() {
    let binding = MemoryBinding::new();
    let mut harness = Harness::<_, Accepting>::new(binding);
    assert_eq!(harness.poll(), Poll::Pending);
    harness.stop.raise();
    assert_eq!(
        harness.poll(),
        Poll::Ready(BindingStopReason::EndpointStopped)
    );
}

#[test]
fn a_binding_that_ends_stops_its_driver_with_its_reason_and_lets_its_links_go() {
    let binding = MemoryBinding::new();
    let (link, far) = link_of(&binding);
    binding.offer(link);
    let mut harness = Harness::<_, Accepting>::new(binding.clone());
    assert_eq!(harness.poll(), Poll::Pending);
    drop(harness.routed.take());
    assert_eq!(harness.shared.dispatched_count(), 1);

    binding.end();
    assert!(harness.woken(), "the end of the binding wakes the driver");
    assert_eq!(
        harness.poll(),
        Poll::Ready(BindingStopReason::BindingEnded(
            crate::memory_link::BindingEndedError::Requested
        ))
    );
    assert_eq!(harness.loops(), 0);
    assert_eq!(harness.shared.dispatched_count(), 0);
    assert!(harness.shared.inbox_is_empty());
    assert_eq!(far.link_clones(), 0, "the link is let go");

    // The registration is withdrawn: no link is admitted any more.
    let (late, _late_far) = link_of(&binding);
    assert!(harness.shared.admit_connected(late).is_err());
    assert_eq!(harness.shared.dispatched_count(), 0);
    assert!(harness.shared.driver_ended());
}

#[test]
fn a_binding_that_ended_before_the_driver_first_ran_stops_it_at_once() {
    let binding = DialingBinding::new();
    binding.end();
    let mut harness = Harness::<_, ConnectOnly>::new(binding);
    assert_eq!(
        harness.poll(),
        Poll::Ready(BindingStopReason::BindingEnded(
            crate::memory_link::BindingEndedError::Requested
        ))
    );
}

/// What `now_or_never` gives of a future of getting a link beside one.
fn got<T, E: core::fmt::Debug>(connect: impl Future<Output = Result<T, E>>) -> T {
    futures_util::FutureExt::now_or_never(connect)
        .expect("the memory link gives at once")
        .expect("the link is given")
}

#[test]
fn a_link_beside_an_endpoint_link_is_admitted_and_received_on() {
    let binding = MemoryBinding::new();
    let (link, _far) = link_of(&binding);
    binding.offer(link);
    let mut harness = Harness::<_, Accepting>::new(binding.clone());
    assert_eq!(harness.poll(), Poll::Pending);
    let link = first_link(&harness);
    assert_eq!(harness.loops(), 2);

    let beside = got(link
        .connect_beside(Sum1::V0(other_peer()))
        .expect("a live link gives one"));
    assert_eq!(beside.id().local, link.id().local);
    assert_eq!(beside.id().peer, Sum1::V0(other_peer()));
    assert_eq!(&beside.id().binding, binding.id());
    assert_eq!(harness.shared.dispatched_count(), 2);
    assert!(harness.woken(), "the driver is woken to receive on it");

    // The driver starts its receive loop, and what the peer sends on the
    // new link is routed on it.
    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(harness.loops(), 3, "the accept loop and two receive loops");
    binding
        .peer_of(4433, other_peer())
        .expect("the link beside is live")
        .send(b"beside");
    assert_eq!(harness.poll(), Poll::Pending);
    let routed = harness.routed.take();
    let [datagram] = routed.as_slice() else {
        panic!("one datagram is routed, not {}", routed.len());
    };
    assert_eq!(&datagram.payload()[..], b"beside");
    assert_eq!(datagram.link().id(), beside.id());
}

#[test]
fn the_same_two_ends_give_the_same_link_beside() {
    let binding = MemoryBinding::new();
    let (link, _far) = link_of(&binding);
    binding.offer(link);
    let mut harness = Harness::<_, Accepting>::new(binding);
    assert_eq!(harness.poll(), Poll::Pending);
    let link = first_link(&harness);

    let beside = got(link.connect_beside(Sum1::V0(other_peer())).unwrap());
    let again = got(link.connect_beside(Sum1::V0(other_peer())).unwrap());
    let from_beside = got(beside.connect_beside(Sum1::V0(other_peer())).unwrap());
    assert_eq!(again.id(), beside.id());
    assert_eq!(from_beside.id(), beside.id());
    assert_eq!(beside.uses(), 3, "each use of the one link counts");
    assert_eq!(harness.shared.dispatched_count(), 2, "one link was made");
    assert_eq!(harness.poll(), Poll::Pending);
    assert_eq!(harness.loops(), 3, "with one receive loop");

    // The link of the first peer is the one a link beside the other gives
    // back from there.
    let back = got(beside.connect_beside(Sum1::V0(peer())).unwrap());
    assert_eq!(back.id(), link.id());
    assert_eq!(harness.shared.dispatched_count(), 2);
}

#[test]
fn a_link_whose_member_gives_none_gives_none() {
    let binding = MemoryBinding::new();
    let (link, far) = link_of(&binding);
    binding.offer(link);
    let mut harness = Harness::<_, Accepting>::new(binding);
    assert_eq!(harness.poll(), Poll::Pending);
    let link = first_link(&harness);

    far.end();
    assert!(
        link.connect_beside(Sum1::V0(other_peer())).is_none(),
        "an ended link has none beside it"
    );
}

#[test]
fn no_link_beside_once_the_driver_stopped() {
    let binding = MemoryBinding::new();
    let (link, _far) = link_of(&binding);
    binding.offer(link);
    let mut harness = Harness::<_, Accepting>::new(binding);
    assert_eq!(harness.poll(), Poll::Pending);
    let link = first_link(&harness);

    harness.stop.raise();
    assert_eq!(
        harness.poll(),
        Poll::Ready(BindingStopReason::EndpointStopped)
    );
    let connect = link.connect_beside(Sum1::V0(other_peer())).unwrap();
    assert!(matches!(
        futures_util::FutureExt::now_or_never(connect),
        Some(Err(
            crate::link::EndpointLinkConnectBesideError::BindingStopped
        ))
    ));
    assert_eq!(harness.shared.dispatched_count(), 0);
}

#[test]
fn no_link_beside_once_the_driver_is_dropped() {
    let binding = MemoryBinding::new();
    let (link, _far) = link_of(&binding);
    binding.offer(link);
    let mut harness = Harness::<_, Accepting>::new(binding);
    assert_eq!(harness.poll(), Poll::Pending);
    let link = first_link(&harness);

    let Harness { shared, driver, .. } = harness;
    drop(driver);
    let connect = link.connect_beside(Sum1::V0(other_peer())).unwrap();
    assert!(matches!(
        futures_util::FutureExt::now_or_never(connect),
        Some(Err(
            crate::link::EndpointLinkConnectBesideError::BindingStopped
        ))
    ));
    assert_eq!(shared.dispatched_count(), 0);
}

#[test]
fn a_driver_that_stopped_before_the_first_poll_refuses_the_link() {
    let binding = MemoryBinding::new();
    let (link, _far) = link_of(&binding);
    binding.offer(link);
    let mut harness = Harness::<_, Accepting>::new(binding.clone());
    assert_eq!(harness.poll(), Poll::Pending);
    let link = first_link(&harness);

    // The future is made while the driver runs and first polled after it
    // stopped: it admits nothing.
    let connect = link.connect_beside(Sum1::V0(other_peer())).unwrap();
    harness.stop.raise();
    assert_eq!(
        harness.poll(),
        Poll::Ready(BindingStopReason::EndpointStopped)
    );
    assert!(matches!(
        futures_util::FutureExt::now_or_never(connect),
        Some(Err(
            crate::link::EndpointLinkConnectBesideError::BindingStopped
        ))
    ));
    assert_eq!(harness.shared.dispatched_count(), 0);
}

#[test]
fn a_driver_that_stops_while_waiting_for_the_member_releases_the_new_link() {
    let binding = MemoryBinding::new();
    let (link, far) = link_of(&binding);
    binding.offer(link);
    let mut harness = Harness::<_, Accepting>::new(binding.clone());
    assert_eq!(harness.poll(), Poll::Pending);
    let link = first_link(&harness);

    let resume = far.hold_next_beside();
    let mut connect = core::pin::pin!(link.connect_beside(Sum1::V0(other_peer())).unwrap());
    let flag = Arc::<Flag>::default();
    let waker = Waker::from(Arc::clone(&flag));
    let mut cx = Context::from_waker(&waker);
    assert!(connect.as_mut().poll(&mut cx).is_pending());
    let other = binding.peer_of(4433, other_peer()).unwrap();
    assert_eq!(other.link_clones(), 1);

    harness.stop.raise();
    assert_eq!(
        harness.poll(),
        Poll::Ready(BindingStopReason::EndpointStopped)
    );
    resume.send(()).unwrap();
    assert!(flag.0.load(Ordering::SeqCst));
    assert!(matches!(
        connect.as_mut().poll(&mut cx),
        Poll::Ready(Err(
            crate::link::EndpointLinkConnectBesideError::BindingStopped
        ))
    ));
    assert_eq!(other.link_clones(), 0);
    assert_eq!(harness.shared.dispatched_count(), 0);
}
