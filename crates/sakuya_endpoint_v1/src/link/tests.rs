use core::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::Wake,
};

use futures_util::FutureExt as _;
use nitori_hetero::sum::{Alternative, Sum, Sum2};
use sakuya_link::{BindingId, Link, LinkBinding as _, LinkId};
use sakuya_wire::parts::PartsError;

use super::{EndpointLink, LinkCore};
use crate::memory_link::{LinkEndedError, MemoryLink};
use crate::synchronization::RefCellEndpointSynchronization;

struct First;
struct Second;

type Two = Sum![MemoryLink<First>, MemoryLink<Second>];
/// The synchronization of the links under test, on one thread.
type Synchronization = RefCellEndpointSynchronization<std::hash::RandomState>;

/// The identity of a link of `Two`: both members have the same ends.
type TwoId = LinkId<Sum![u16, u16], Sum![SocketAddr, SocketAddr]>;

fn peer() -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 7], 50000))
}

fn endpoint_link<L, I>(member: L) -> EndpointLink<Two, Synchronization>
where
    Two: Alternative<L, I>,
{
    LinkCore::<Two, Synchronization>::from_member(Two::inject(member)).endpoint_link()
}

#[derive(Default)]
struct Flag(AtomicBool);

impl Wake for Flag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl Flag {
    fn take(&self) -> bool {
        self.0.swap(false, Ordering::SeqCst)
    }
}

fn poll_once<F: Future>(future: core::pin::Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

#[test]
fn the_identity_is_the_members_with_its_ends_injected() {
    let binding = BindingId::new();
    let (member, _peer) = MemoryLink::<Second>::new(4433, peer(), &binding);
    let expected = member.id().clone();
    let link = endpoint_link(member);

    let id: &TwoId = link.id();
    let expected = expected.map(Sum2::V1, Sum2::V1);
    assert_eq!(*id, expected);
    assert_eq!(id.local, Sum2::V1(4433));
    assert_eq!(id.peer, Sum2::V1(peer()));
    assert_eq!(id.binding, binding);
    assert_eq!(*link.clone().id(), *id);
}

#[test]
fn two_links_with_the_same_ends_differ() {
    let binding = BindingId::new();
    let (first, _a) = MemoryLink::<First>::new(4433, peer(), &binding);
    let (second, _b) = MemoryLink::<First>::new(4433, peer(), &binding);
    assert_ne!(endpoint_link(first).id(), endpoint_link(second).id());
}

#[test]
fn a_datagram_arrives_on_a_clone_of_the_endpoint_link() {
    let (member, far) = MemoryLink::<Second>::new(4433, peer(), &BindingId::new());
    let link = endpoint_link(member);
    far.send(b"hello");

    let received = poll_once(pin!(link.recv()));
    let Poll::Ready(Ok(datagram)) = received else {
        panic!("a datagram is ready");
    };
    assert_eq!(&datagram.payload()[..], b"hello");
    assert_eq!(datagram.link().id(), link.id());
    assert_eq!(link.uses(), 2, "the link and the datagram's");
    drop(datagram);
    assert_eq!(link.uses(), 1);
}

#[test]
fn the_end_of_a_member_is_injected() {
    let (member, far) = MemoryLink::<Second>::new(4433, peer(), &BindingId::new());
    let link = endpoint_link(member);
    far.end();

    let received = poll_once(pin!(link.recv()));
    assert!(matches!(
        received,
        Poll::Ready(Err(PartsError(Sum2::V1(LinkEndedError::PeerEnded))))
    ));
}

#[test]
fn the_facts_of_the_member_are_its_own() {
    let (member, _far) = MemoryLink::<First>::new(4433, peer(), &BindingId::new());
    let link = endpoint_link(member.clone());
    assert_eq!(link.max_datagram_size(), Ok(1452));
    assert!(!link.may_mark_ecn());
    link.record_datagram_size_confirmed(1400);
    assert_eq!(link.datagram_size_conclusion(), 1400);
    assert_eq!(member.datagram_size_conclusion(), 1400);
}

#[test]
fn endpoint_links_are_the_uses_and_none_left_is_unused() {
    let (member, far) = MemoryLink::<First>::new(4433, peer(), &BindingId::new());
    let core = LinkCore::<Two, Synchronization>::from_member(Two::inject(member));
    assert_eq!(core.uses(), 0, "the core is not a use");
    let link = core.endpoint_link();
    let user = link.clone();
    assert_eq!(core.uses(), 2);
    assert_eq!(far.link_clones(), 3);

    let flag = Arc::new(Flag::default());
    let waker = Waker::from(Arc::clone(&flag));
    let mut cx = Context::from_waker(&waker);
    {
        let mut unused = pin!(core.unused());
        assert_eq!(unused.as_mut().poll(&mut cx), Poll::Pending);

        drop(link);
        assert!(!flag.take(), "a use is left");
        drop(user);
        assert!(flag.take(), "the last use woke the receive loop");
        assert_eq!(unused.as_mut().poll(&mut cx), Poll::Ready(()));
    }

    drop(core);
    assert_eq!(far.link_clones(), 0, "every clone of the member is gone");
}

/// A sum of a link that a binding can adopt and one that it cannot.
type Mixed = Sum![MemoryLink, MemoryLink<Second>];

#[test]
fn a_peer_of_another_member_of_the_sum_gives_no_link_beside() {
    use crate::{
        link::EndpointLinkConnectBesideError,
        memory_link::{BindingEndedError, DialingBinding},
    };

    let binding = DialingBinding::new();
    let (member, _far) = MemoryLink::new(4433, peer(), &BindingId::new());
    binding.admit(&member);
    let link =
        LinkCore::<Mixed, Synchronization>::from_member(Mixed::inject(member)).endpoint_link();
    let other = SocketAddr::from(([192, 0, 2, 8], 50001));

    assert!(
        link.connect_beside(Sum2::V1(other)).is_none(),
        "the peer is of the second member and the link of the first"
    );
    // The peer of its own member: the member gives the link, and the core
    // of no binding's driver admits nothing.
    let connect = link
        .connect_beside(Sum2::V0(other))
        .expect("the member gives one");
    assert!(matches!(
        connect.now_or_never(),
        Some(Err(EndpointLinkConnectBesideError::BindingStopped))
    ));

    // The binding ended: the member gives none at all.
    binding.end();
    assert_eq!(
        binding.ended().now_or_never(),
        Some(BindingEndedError::Requested)
    );
    assert!(link.connect_beside(Sum2::V0(other)).is_none());
}

#[test]
fn member_clone_panic_leaves_uses_and_last_wake_intact() {
    let (member, _peer) = MemoryLink::<First>::new(4433, peer(), &BindingId::new());
    let core = LinkCore::<Two, Synchronization>::from_member(Two::inject(member));
    let link = core.endpoint_link();
    let flag = Arc::new(Flag::default());
    let wake = Waker::from(flag.clone());
    let mut unused = pin!(core.unused());
    assert!(
        unused
            .as_mut()
            .poll(&mut Context::from_waker(&wake))
            .is_pending()
    );
    crate::memory_link::PANIC_ON_CLONE.set(true);
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| link.clone())).is_err());
    assert_eq!(core.uses(), 1);
    drop(link.clone());
    assert!(!flag.take());
    drop(link);
    assert_eq!(core.uses(), 0);
    assert!(flag.take());
    assert!(poll_once(unused).is_ready());
}
