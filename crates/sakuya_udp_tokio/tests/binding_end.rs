//! The end of a binding and the links beside a link, over the loopback
//! interface.

#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use core::{
    future::Future,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
    time::Duration,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::Wake,
};

use nitori_clock_tokio::TokioClock;
use sakuya_link::{
    AcceptingLinkBinding, ConnectingLinkBinding, EcnMarking, Link, LinkBinding, OutgoingDatagram,
};
use sakuya_udp_tokio::{
    BindingEndedError, ConnectError, LinkEndedError, SendDatagramError, UdpBinding,
    UdpBindingConfig, UdpBindingRequest, UdpLink, UdpLinkDriver,
};

type Binding = UdpBinding<TokioClock>;

fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds")
        .block_on(test);
}

fn bind() -> Binding {
    UdpLinkDriver::new(TokioClock)
        .expect("the interfaces are read")
        .bind(
            &UdpBindingRequest::address(Ipv4Addr::LOCALHOST.into(), 0),
            UdpBindingConfig::server(),
        )
        .expect("a loopback socket binds")
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("finishes in time")
}

/// The end of a link whose binding ended because its holder said so.
fn requested() -> LinkEndedError {
    LinkEndedError::BindingEnded {
        source: BindingEndedError::Requested,
    }
}

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

#[derive(Default)]
struct WakeFlag(AtomicBool);

impl Wake for WakeFlag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn pending<F: Future>(future: Pin<&mut F>) -> Arc<WakeFlag> {
    let flag = Arc::new(WakeFlag::default());
    let waker = Waker::from(Arc::clone(&flag));
    assert!(future.poll(&mut Context::from_waker(&waker)).is_pending());
    assert!(!flag.0.load(Ordering::Relaxed));
    flag
}

async fn send(link: &UdpLink<TokioClock>, payload: &'static [u8]) -> Result<(), SendDatagramError> {
    let batch = [OutgoingDatagram {
        payload,
        ecn: EcnMarking::NotEct,
    }];
    within(link.send(&batch)).await.map(|_| ())
}

/// A link of `client` to `server`, and the link `server` accepts from it.
async fn linked(client: &Binding, server: &Binding) -> (UdpLink<TokioClock>, UdpLink<TokioClock>) {
    let to_server = within(client.connect(server.local_address()))
        .await
        .unwrap();
    send(&to_server, b"first").await.unwrap();
    let accepted = within(server.accept()).await.unwrap();
    (to_server, accepted)
}

#[test]
fn a_binding_that_is_ended_is_ready_with_the_same_reason_every_time() {
    run(async {
        let binding = bind();
        // The future borrows nothing: it is kept while the binding is used.
        let mut ended = pin!(binding.ended());
        let wake = pending(ended.as_mut());

        binding.end();
        assert!(wake.0.load(Ordering::Relaxed));
        assert_eq!(within(ended).await, BindingEndedError::Requested);
        assert_eq!(within(binding.ended()).await, BindingEndedError::Requested);
        // Ending again changes nothing.
        binding.end();
        assert_eq!(within(binding.ended()).await, BindingEndedError::Requested);
    });
}

#[test]
fn the_links_a_binding_gave_end_with_it_and_say_the_binding_ended() {
    run(async {
        let client = bind();
        let server = bind();
        let (connected, accepted) = linked(&client, &server).await;
        let mut waiting = pin!(connected.ended());
        let wake = pending(waiting.as_mut());

        client.end();

        assert!(wake.0.load(Ordering::Relaxed));

        assert_eq!(within(waiting).await, requested());
        assert_eq!(within(connected.ended()).await, requested());
        assert_eq!(
            within(connected.clone().recv()).await.err(),
            Some(requested())
        );
        assert!(matches!(
            send(&connected, b"late").await,
            Err(SendDatagramError::Ended { source }) if source == requested()
        ));
        assert_eq!(connected.max_datagram_size(), Err(requested()));
        // The other binding is not touched.
        assert!(poll_once(pin!(accepted.ended())).is_pending());
        assert!(poll_once(pin!(server.ended())).is_pending());
        assert!(accepted.max_datagram_size().is_ok());
    });
}

#[test]
fn the_limit_changes_to_an_error_once_for_each_wait_made_before_the_end() {
    run(async {
        let client = bind();
        let server = bind();
        let link = client.connect(server.local_address()).await.unwrap();
        let other = link.clone();
        let mut first = pin!(link.max_datagram_size_changed());
        let mut second = pin!(other.max_datagram_size_changed());
        let unpolled = link.max_datagram_size_changed();
        let first_wake = pending(first.as_mut());
        let second_wake = pending(second.as_mut());
        assert!(link.max_datagram_size().is_ok());

        client.end();

        assert!(first_wake.0.load(Ordering::Relaxed));
        assert!(second_wake.0.load(Ordering::Relaxed));
        assert_eq!(poll_once(first), Poll::Ready(()));
        assert_eq!(poll_once(second), Poll::Ready(()));
        assert_eq!(link.max_datagram_size(), Err(requested()));
        let mut after = pin!(link.max_datagram_size_changed());
        let late_wake = pending(after.as_mut());
        client.end();
        assert!(!late_wake.0.load(Ordering::Relaxed));
        assert!(poll_once(after).is_pending());

        drop(other);
        drop(link);
        drop(client);
        assert_eq!(poll_once(pin!(unpolled)), Poll::Ready(()));
    });
}

#[test]
fn the_reader_and_the_receive_waiting_for_its_turn_both_wake_at_end() {
    run(async {
        let client = bind();
        let server = bind();
        let link = client.connect(server.local_address()).await.unwrap();
        let mut reader = pin!(link.recv());
        let mut waiter = pin!(link.recv());
        let reader_wake = pending(reader.as_mut());
        let waiter_wake = pending(waiter.as_mut());

        client.end();

        assert!(reader_wake.0.load(Ordering::Relaxed));
        assert!(waiter_wake.0.load(Ordering::Relaxed));
        assert_eq!(within(reader).await.err(), Some(requested()));
        assert_eq!(within(waiter).await.err(), Some(requested()));
    });
}

#[test]
fn a_send_waiting_for_writability_wakes_at_end() {
    run(async {
        let client = bind();
        let server = bind();
        // Connect is ready immediately. On this single thread the IO driver
        // has not yet had a turn to report the new socket writable.
        let link = client.connect(server.local_address()).await.unwrap();
        let batch = [OutgoingDatagram {
            payload: b"pending",
            ecn: EcnMarking::NotEct,
        }];
        let mut sending = pin!(link.send(&batch));
        let wake = pending(sending.as_mut());

        client.end();

        assert!(wake.0.load(Ordering::Relaxed));
        assert!(matches!(
            within(sending).await,
            Err(SendDatagramError::Ended { source }) if source == requested()
        ));
    });
}

#[test]
fn an_ended_binding_neither_accepts_nor_connects() {
    run(async {
        let client = bind();
        let server = bind();
        client.end();

        assert_eq!(
            within(client.accept()).await.err(),
            Some(BindingEndedError::Requested)
        );
        assert!(matches!(
            within(client.connect(server.local_address())).await,
            Err(ConnectError::Ended {
                source: BindingEndedError::Requested
            })
        ));
    });
}

#[test]
fn a_pending_accept_gets_the_end() {
    run(async {
        let binding = bind();
        let mut accept = pin!(binding.accept());
        let wake = pending(accept.as_mut());
        binding.end();
        assert!(wake.0.load(Ordering::Relaxed));
        assert_eq!(
            within(accept).await.err(),
            Some(BindingEndedError::Requested)
        );
    });
}

#[test]
fn dropping_a_binding_does_not_end_the_links_it_gave() {
    run(async {
        let client = bind();
        let server = bind();
        let (connected, accepted) = linked(&client, &server).await;
        let mut ended = pin!(connected.ended());
        drop(client);

        assert!(poll_once(ended.as_mut()).is_pending());
        send(&connected, b"still").await.unwrap();
        assert_eq!(
            &*within(accepted.recv()).await.unwrap().into_parts().0,
            b"first"
        );
        assert_eq!(
            &*within(accepted.recv()).await.unwrap().into_parts().0,
            b"still"
        );
    });
}

#[test]
fn a_link_beside_has_the_same_local_end_and_the_peer_given() {
    run(async {
        let client = bind();
        let first = bind();
        let second = bind();
        let (original, _) = linked(&client, &first).await;

        let beside = within(
            original
                .connect_beside(second.local_address())
                .expect("a live link gives one beside it"),
        )
        .await
        .unwrap();
        assert_eq!(beside.id().local, original.id().local);
        assert_eq!(beside.id().peer, second.local_address());
        assert_eq!(&beside.id().binding, client.id());
        assert_ne!(beside.id(), original.id());

        // What it sends leaves from the local address and port of the
        // first, and what the other peer sends comes back on it.
        send(&beside, b"over").await.unwrap();
        let accepted = within(second.accept()).await.unwrap();
        assert_eq!(accepted.id().peer, original.id().local);
        assert_eq!(
            &*within(accepted.recv()).await.unwrap().into_parts().0,
            b"over"
        );
        send(&accepted, b"back").await.unwrap();
        assert_eq!(
            &*within(beside.recv()).await.unwrap().into_parts().0,
            b"back"
        );
    });
}

#[test]
fn for_the_same_two_ends_a_link_beside_is_a_clone_of_the_live_link() {
    run(async {
        let client = bind();
        let first = bind();
        let second = bind();
        let (original, _) = linked(&client, &first).await;

        let beside = within(original.connect_beside(second.local_address()).unwrap())
            .await
            .unwrap();
        let again = within(original.connect_beside(second.local_address()).unwrap())
            .await
            .unwrap();
        assert_eq!(again.id(), beside.id());
        // From the other end of the pair, and by connect, the same link.
        let from_beside = within(beside.connect_beside(second.local_address()).unwrap())
            .await
            .unwrap();
        assert_eq!(from_beside.id(), beside.id());
        let connected = within(client.connect(second.local_address()))
            .await
            .unwrap();
        assert_eq!(connected.id(), beside.id());
        // Beside the link's own peer is the link itself.
        let itself = within(original.connect_beside(first.local_address()).unwrap())
            .await
            .unwrap();
        assert_eq!(itself.id(), original.id());
    });
}

#[test]
fn a_link_beside_a_link_that_was_accepted_leaves_from_its_local_end() {
    run(async {
        let client = bind();
        let server = bind();
        let other = bind();
        let (_, accepted) = linked(&client, &server).await;

        let beside = within(accepted.connect_beside(other.local_address()).unwrap())
            .await
            .unwrap();
        assert_eq!(beside.id().local, server.local_address());
        assert_eq!(&beside.id().binding, server.id());
    });
}

#[test]
fn no_link_can_be_got_beside_a_link_whose_binding_ended() {
    run(async {
        let client = bind();
        let server = bind();
        let other = bind();
        let (original, _) = linked(&client, &server).await;
        let beside = within(original.connect_beside(other.local_address()).unwrap())
            .await
            .unwrap();

        client.end();

        assert!(original.connect_beside(other.local_address()).is_none());
        assert!(beside.connect_beside(server.local_address()).is_none());
    });
}

#[test]
fn no_link_is_got_beside_for_a_peer_of_the_other_ip_version_than_the_local_end() {
    run(async {
        let client = bind();
        let server = bind();
        let (original, _) = linked(&client, &server).await;
        let peer = SocketAddr::from((Ipv6Addr::LOCALHOST, 4433));

        assert!(original.connect_beside(peer).is_none());
    });
}
