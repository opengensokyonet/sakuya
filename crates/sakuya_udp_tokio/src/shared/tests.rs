//! The reader's blocks, as links that were accepted use them.

use core::{
    future::{Future, poll_fn},
    net::{Ipv4Addr, SocketAddr},
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
    time::Duration,
};
use std::{
    error::Error,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    task::Wake,
};

use nitori_clock::MonotonicClock;
use nitori_clock_tokio::TokioClock;
use sakuya_link::{
    AcceptingLinkBinding, ConnectingLinkBinding, EcnCodepoint, EcnMarking, Link, LinkBinding,
    OutgoingDatagram,
};

use super::{Charge, QueuedPayload, Resting, Shared, lock};
use crate::{
    BindingEndedError, ConnectError, InterfaceSelector, IpVersions, LinkEndedError,
    SocketFailedError, UdpBinding, UdpBindingConfig, UdpBindingRequest, UdpLink, UdpLinkDriver,
    link::SystemError,
    network::{
        Loss,
        fixture::{comes, connected, leaves},
    },
    receive_pool::BLOCK_SIZE,
    request::InterfaceIndex,
    sys,
};

/// The bytes of a large datagram. The send buffer of macOS takes none above
/// 9216.
const LARGE: usize = if cfg!(target_os = "macos") {
    9_000
} else {
    60_000
};

/// The number of an interface that this host does not have.
const OTHER_INTERFACE: u32 = 4_000_000;

/// How many large datagrams a block takes: with the start of the block, they
/// leave less than a receive's room in it.
const LARGE_PER_BLOCK: usize = (BLOCK_SIZE - sys::RECEIVE_SIZE).div_ceil(LARGE);

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds")
}

fn run(test: impl Future<Output = ()>) {
    runtime().block_on(test);
}

fn bind() -> UdpBinding<TokioClock> {
    bind_with(UdpBindingConfig::server())
}

fn bind_with(config: UdpBindingConfig) -> UdpBinding<TokioClock> {
    UdpLinkDriver::new(TokioClock)
        .expect("the interfaces are read")
        .bind(
            &UdpBindingRequest::address(Ipv4Addr::LOCALHOST.into(), 0),
            config,
        )
        .expect("a loopback socket binds")
}

/// A binding of the loopback interface.
fn bind_interface() -> UdpBinding<TokioClock> {
    let interface = bind().interface().expect("it covers one address").index;
    let interface = InterfaceSelector::Index(interface);
    UdpLinkDriver::new(TokioClock)
        .expect("the interfaces are read")
        .bind(
            &UdpBindingRequest::interface(interface, IpVersions::V4, 0),
            UdpBindingConfig::server(),
        )
        .expect("the loopback interface has a socket")
}

/// The link of `binding` to `peer`.
fn link_to(binding: &UdpBinding<TokioClock>, peer: SocketAddr) -> UdpLink<TokioClock> {
    let shared = binding.shared();
    let interface = binding.interface().expect("it covers one address").index;
    shared
        .connect_from(shared.sockets.bound.ip(), interface, peer)
        .unwrap()
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("finishes in time")
}

async fn send(link: &UdpLink<TokioClock>, payload: &[u8]) {
    let batch = [OutgoingDatagram {
        payload,
        ecn: EcnMarking::NotEct,
    }];
    within(link.send(&batch))
        .await
        .expect("the datagram is sent");
}

/// The server's end of a link the client made, accepted after its first
/// datagram, which was copied while the link waited.
async fn accepted(
    server: &UdpBinding<TokioClock>,
    to_server: &UdpLink<TokioClock>,
) -> UdpLink<TokioClock> {
    send(to_server, b"first").await;
    let to_client = within(server.accept()).await.expect("a link is accepted");
    let first = within(to_client.recv())
        .await
        .expect("the link has not ended");
    assert_eq!(&first.payload()[..], b"first");
    to_client
}

#[test]
fn the_blocks_of_an_accepted_link_are_reused_once_its_datagrams_are_dropped() {
    run(async {
        let server = bind();
        let client = bind();
        let to_server = within(client.connect(server.local_address()))
            .await
            .unwrap();
        let to_client = accepted(&server, &to_server).await;
        let large = vec![7; LARGE];

        for _ in 0..3 * LARGE_PER_BLOCK {
            send(&to_server, &large).await;
            let datagram = within(to_client.recv()).await.unwrap();
            assert_eq!(datagram.payload().len(), LARGE);
        }
        // The third block is the first again.
        assert_eq!(server.shared().pool_counts(), (2, 1));
    });
}

#[test]
fn a_datagram_kept_keeps_its_block_from_being_reused() {
    run(async {
        let server = bind();
        let client = bind();
        let to_server = within(client.connect(server.local_address()))
            .await
            .unwrap();
        let to_client = accepted(&server, &to_server).await;
        let large = vec![7; LARGE];

        send(&to_server, &large).await;
        let kept = within(to_client.recv()).await.unwrap();
        for _ in 1..3 * LARGE_PER_BLOCK {
            send(&to_server, &large).await;
            drop(within(to_client.recv()).await.unwrap());
        }
        assert_eq!(server.shared().pool_counts(), (3, 0));
        assert_eq!(kept.payload().len(), LARGE);
    });
}

#[test]
fn a_binding_with_zero_max_queued_datagrams_makes_no_unaccepted_link() {
    run(async {
        let config = UdpBindingConfig {
            max_queued_datagrams: 0,
            ..UdpBindingConfig::server()
        };
        let server = bind_with(config);

        let stranger = bind();
        let known = bind();
        let from_stranger = within(stranger.connect(server.local_address()))
            .await
            .unwrap();
        let from_known = within(known.connect(server.local_address())).await.unwrap();
        let to_known = within(server.connect(known.local_address())).await.unwrap();

        // Drive the reader via `accept` for a short window; `accept` must
        // remain pending and `demux` must remain free of unaccepted entries.
        send(&from_stranger, b"stranger").await;
        send(&from_known, b"known").await;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), server.accept())
                .await
                .is_err()
        );
        let _ = to_known;

        let demux = server.shared().demux();
        assert!(demux.unaccepted.is_empty());
        assert_eq!(demux.links.len(), 1);
    });
}

#[test]
fn an_end_wait_keeps_neither_the_socket_nor_its_queues_after_the_last_owner_drops() {
    run(async {
        let client = bind();
        let shared = Arc::downgrade(client.shared());
        let mut ended = pin!(client.ended());
        let flag = pending(ended.as_mut());

        drop(client);
        assert!(shared.upgrade().is_none());
        assert!(!flag.0.load(Ordering::Relaxed));
        // Dropping a binding is not a reason for it to end.
        assert!(
            ended
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    });
}

#[test]
fn late_observers_read_the_end_even_after_the_last_link_releases_the_socket() {
    run(async {
        let client = bind();
        let server = bind();
        let link = within(client.connect(server.local_address()))
            .await
            .unwrap();
        let shared = Arc::downgrade(client.shared());
        let binding_ended = client.ended();
        let link_ended = link.ended();
        let limit_changed = link.max_datagram_size_changed();
        client.end();
        drop(client);
        assert!(shared.upgrade().is_some());
        drop(link);
        assert!(shared.upgrade().is_none());
        assert_eq!(within(binding_ended).await, BindingEndedError::Requested);
        assert_eq!(
            within(link_ended).await,
            LinkEndedError::BindingEnded {
                source: BindingEndedError::Requested,
            }
        );
        within(limit_changed).await;
    });
}

#[test]
fn a_socket_that_failed_ends_the_binding_and_its_links_with_the_failure() {
    run(async {
        let server = bind();
        let client = bind();
        let link = within(client.connect(server.local_address()))
            .await
            .unwrap();
        let error = io::Error::from_raw_os_error(sys::BAD_SOCKET);
        let failure = BindingEndedError::SocketFailed {
            source: SocketFailedError {
                source: SystemError::of_socket(&error),
            },
        };

        client.shared().fail(&error);

        assert_eq!(within(client.ended()).await, failure);
        let link_end = LinkEndedError::BindingEnded {
            source: failure.clone(),
        };
        assert_eq!(within(link.ended()).await, link_end);
        assert_eq!(within(link.recv()).await.err(), Some(link_end));
        // The first reason is kept.
        client.end();
        assert_eq!(within(client.ended()).await, failure);
    });
}

#[test]
fn a_socket_failure_keeps_the_error_of_the_system() {
    let of = |error: &io::Error| SocketFailedError {
        source: SystemError::of_socket(error),
    };
    let in_use = io::Error::from_raw_os_error(sys::ADDRESS_IN_USE);
    let bad_socket = io::Error::from_raw_os_error(sys::BAD_SOCKET);
    assert_ne!(of(&in_use), of(&bad_socket));
    let failure = of(&in_use);
    let source = failure.source().expect("it has a source");
    assert_eq!(source.to_string(), in_use.to_string());
    // What the runtime gives once it is shut down.
    assert_eq!(of(&io::Error::other("shut down")), of(&bad_socket));
}

/// Why a binding ends whose sockets are on a runtime that is shut down.
fn bad_socket() -> BindingEndedError {
    let error = io::Error::from_raw_os_error(sys::BAD_SOCKET);
    BindingEndedError::SocketFailed {
        source: SocketFailedError {
            source: SystemError::of_socket(&error),
        },
    }
}

#[test]
fn a_binding_ends_when_its_reader_cannot_wait_for_more() {
    let own = runtime();
    let server = own.block_on(async { bind() });
    drop(own);
    run(async {
        assert_eq!(within(server.accept()).await.err(), Some(bad_socket()));
        assert_eq!(within(server.ended()).await, bad_socket());
    });
}

#[test]
fn a_binding_ends_when_a_send_cannot_wait_for_room() {
    let own = runtime();
    // The runtime has not looked at the socket yet, so it does not know of any
    // room to send.
    let (client, link) = own.block_on(async {
        let client = bind();
        let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
        let link = client.connect(peer).await.unwrap();
        (client, link)
    });
    drop(own);
    // On a thread of its own: a send that did not give up would try again
    // without end, and never let a timeout run.
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        run(async {
            let batch = [OutgoingDatagram {
                payload: b"never sent",
                ecn: EcnMarking::NotEct,
            }];
            assert!(link.send(&batch).await.is_err());
            assert_eq!(within(client.ended()).await, bad_socket());
        });
        done.send(()).unwrap();
    });
    finished
        .recv_timeout(Duration::from_secs(5))
        .expect("the send gives up and the binding ends");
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

/// A woken task may immediately take the locks used to receive or end a
/// binding. Probe them without blocking the test on a reentrant lock.
struct CheckReceiveLocks {
    shared: std::sync::Weak<Shared<TokioClock>>,
    observed: AtomicBool,
}

impl Wake for CheckReceiveLocks {
    fn wake(self: Arc<Self>) {
        let shared = self.shared.upgrade().unwrap();
        let available = shared.buffers.try_lock().is_ok()
            && shared.demux.try_lock().is_ok_and(|demux| {
                demux
                    .links
                    .values()
                    .all(|entry| entry.queue.try_lock().is_ok() && entry.charge.try_lock().is_ok())
            });
        self.observed.store(available, Ordering::Relaxed);
    }
}

#[test]
fn receiving_notifies_acceptors_and_receivers_after_releasing_locks() {
    run(async {
        let server = bind();
        let shared = Arc::clone(server.shared());
        let check = Arc::new(CheckReceiveLocks {
            shared: Arc::downgrade(&shared),
            observed: AtomicBool::new(false),
        });
        let waker = Waker::from(Arc::clone(&check));
        let client = bind();
        let to_server = client.connect(shared.sockets.bound).await.unwrap();
        let _permit = shared.reader.acquire().await.unwrap();
        let mut incoming = pin!(shared.new_link.notified());
        assert!(
            incoming
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        send(&to_server, b"first").await;
        within(shared.read(None)).await;
        assert!(check.observed.swap(false, Ordering::Relaxed));

        let received = shared.take_unaccepted().unwrap();
        assert_eq!(
            &within(received.recv()).await.unwrap().payload()[..],
            b"first"
        );
        let known = bind();
        let link = link_to(&server, known.local_address());
        let from_known = known.connect(shared.sockets.bound).await.unwrap();
        let mut arrived = pin!(link.entry().arrived.notified());
        assert!(
            arrived
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        send(&from_known, b"second").await;
        within(shared.read(Some(link.entry()))).await;
        assert!(check.observed.load(Ordering::Relaxed));
        assert_eq!(&within(link.recv()).await.unwrap().payload()[..], b"second");
    });
}

/// The network is looked at in the middle of a receive for a datagram of a new
/// peer, which can wake those who wait for a change of it.
#[test]
fn a_receive_that_finds_the_network_changed_tells_after_releasing_locks() {
    run(async {
        let server = bind();
        let shared = server.shared();
        let interface = server.interface().expect("it covers one address").index;
        let beside = link_to(&server, SocketAddr::from((Ipv4Addr::LOCALHOST, 9)));
        let client = bind();
        let to_server = client.connect(shared.sockets.bound).await.unwrap();
        let _permit = shared.reader.acquire().await.unwrap();
        send(&to_server, b"first").await;

        let check = Arc::new(CheckReceiveLocks {
            shared: Arc::downgrade(shared),
            observed: AtomicBool::new(false),
        });
        let waker = Waker::from(Arc::clone(&check));
        let mut changed = pin!(beside.max_datagram_size_changed());
        let polled = changed.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(polled.is_pending());
        // An address that this host does not have, so that a read finds it gone.
        let gone = comes(interface.get(), "192.0.2.5/32");
        shared.network.interfaces().apply(gone);
        shared.network.lose_reports();

        loop {
            within(shared.sockets.ready.readable()).await;
            let socket = shared.sockets.ready.take_ready().unwrap();
            // A new socket is looked at before anything has arrived.
            match shared.receive_once(&socket.io) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    socket.wait_for_more().unwrap();
                }
                received => break received.unwrap(),
            }
        }
        assert!(check.observed.load(Ordering::Relaxed));
        within(changed).await;
        // The datagram was still there after that.
        let received = shared.take_unaccepted().unwrap();
        assert_eq!(
            &within(received.recv()).await.unwrap().payload()[..],
            b"first"
        );
    });
}

mod carrier;

/// The source of a link is looked up before the link is made, and its address
/// can move to another interface in between.
#[test]
fn a_binding_of_an_interface_makes_no_link_from_an_address_of_another() {
    run(async {
        let binding = bind_interface();
        let interface = binding.interface().expect("it covers one interface").index;
        let shared = binding.shared();
        {
            let mut interfaces = shared.network.interfaces();
            interfaces.apply(connected(OTHER_INTERFACE));
            interfaces.apply(comes(OTHER_INTERFACE, "192.0.2.5/24"));
        }
        let peer = SocketAddr::from(([192, 0, 2, 77], 9));
        let link = shared.connect_link([192, 0, 2, 5].into(), interface, peer);
        assert!(matches!(link, Err(ConnectError::NoRoute { .. })));
        assert!(shared.demux().links.is_empty());
    });
}

/// The host uses an address of the loopback interface on another one too, and a
/// link from there can leave through that one.
#[test]
fn a_link_of_a_binding_of_an_interface_goes_by_the_address_there() {
    run(async {
        let binding = bind_interface();
        let interface = binding.interface().expect("it covers one interface").index;
        let shared = binding.shared();
        {
            let mut interfaces = shared.network.interfaces();
            interfaces.apply(connected(OTHER_INTERFACE));
            interfaces.apply(comes(OTHER_INTERFACE, "192.0.2.5/24"));
            interfaces.apply(comes(interface.get(), "192.0.2.5/24"));
        }
        let other = InterfaceIndex::new(OTHER_INTERFACE).unwrap();
        let peer = SocketAddr::from(([192, 0, 2, 77], 9));
        let link = shared
            .connect_link([192, 0, 2, 5].into(), other, peer)
            .unwrap();

        let mut interfaces = shared.network.interfaces();
        let attachment = &link.entry().attachment;
        assert_eq!(interfaces.lost(attachment), None);
        interfaces.apply(leaves(interface.get(), "192.0.2.5/24"));
        assert_eq!(interfaces.lost(attachment), Some(Loss::Address));
        drop(interfaces);
    });
}

/// A receive that finds a datagram queued sets up no wait, and leaves the
/// permit of its arrival behind. The receives that wait after it are still
/// woken once for each datagram.
#[test]
fn each_receive_that_waits_after_queued_datagrams_were_taken_is_woken() {
    run(async {
        let (server, client) = (bind(), bind());
        let link = link_to(&server, client.local_address());
        let shared = server.shared();
        let to_server = client.connect(shared.sockets.bound).await.unwrap();
        // The receives below only wait for what is read here.
        let _permit = shared.reader.acquire().await.unwrap();
        for payload in [b"one", b"two"] {
            send(&to_server, payload).await;
            within(shared.read(Some(link.entry()))).await;
            assert_eq!(&within(link.recv()).await.unwrap().payload()[..], payload);
        }

        let mut first = pin!(link.recv());
        let mut second = pin!(link.recv());
        let first_wake = pending(first.as_mut());
        let second_wake = pending(second.as_mut());
        send(&to_server, b"three").await;
        send(&to_server, b"four").await;
        let mut read = pin!(shared.read(None));
        within(poll_fn(|cx| {
            assert!(read.as_mut().poll(cx).is_pending());
            if lock(&link.entry().queue).len() == 2 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }))
        .await;

        assert!(first_wake.0.load(Ordering::Relaxed));
        assert!(second_wake.0.load(Ordering::Relaxed));
        assert_eq!(&within(first).await.unwrap().payload()[..], b"three");
        assert_eq!(&within(second).await.unwrap().payload()[..], b"four");
    });
}

#[test]
fn ending_interrupts_the_reader_while_a_socket_rests_and_wakes_each_wait_queue() {
    run(async {
        let server = bind();
        let client = bind();
        let link = server.connect(client.local_address()).await.unwrap();
        let shared = server.shared();
        let _permit = shared.reader.acquire().await.unwrap();
        lock(&shared.resting).push(Resting {
            until: shared.clock.now() + Duration::from_secs(60),
            socket: std::sync::Weak::new(),
        });
        let mut read = pin!(shared.read(None));
        let mut arrived = pin!(link.entry().arrived.notified());
        let mut turn = pin!(shared.reader.acquire());
        let sleep_wake = pending(read.as_mut());
        let arrival_wake = pending(arrived.as_mut());
        let turn_wake = pending(turn.as_mut());

        server.end();

        assert!(sleep_wake.0.load(Ordering::Relaxed));
        assert!(arrival_wake.0.load(Ordering::Relaxed));
        assert!(turn_wake.0.load(Ordering::Relaxed));
        within(read).await;
        within(arrived).await;
        assert!(within(turn).await.is_err());
    });
}

#[cfg(not(target_os = "linux"))]
#[test]
fn a_send_on_a_link_that_ended_opens_no_socket() {
    run(async {
        let (server, client) = (bind(), bind());
        let link = client.connect(server.local_address()).await.unwrap();
        let entry = link.entry();
        let address = entry.id.local.ip();
        assert!(entry.end.set(LinkEndedError::AddressGone { address }));
        // A change taken in by the send would have the socket opened.
        client.shared().network.catch_up();
        let sockets = &client.shared().sockets;
        sockets.keep(&crate::network::Interfaces::default());

        let batch = [OutgoingDatagram {
            payload: b"late",
            ecn: EcnMarking::NotEct,
        }];
        let sent = within(link.send(&batch)).await;
        assert!(matches!(
            sent,
            Err(crate::SendDatagramError::Ended {
                source: LinkEndedError::AddressGone { .. }
            })
        ));
        assert!(!sockets.is_open(&entry.attachment.local_address().unwrap()));
    });
}

#[cfg(not(target_os = "linux"))]
#[test]
fn a_socket_that_comes_or_goes_tells_that_the_size_limit_may_have_changed() {
    run(async {
        let (server, client) = (bind(), bind());
        let link = client.connect(server.local_address()).await.unwrap();
        let shared = client.shared();
        let sockets = &shared.sockets;
        // Held, so that no other program takes the port meanwhile.
        let held = sockets.only();
        let lose_it = || sockets.keep(&crate::network::Interfaces::default());

        let told = sockets.limits_changed();
        shared.end_what_was_lost();
        within(told).await;

        // Made first: it takes in the changes there are, which can open it.
        let link_told = link.max_datagram_size_changed();
        lose_it();
        let told = sockets.limits_changed();
        send(&link, b"one").await;
        assert!(Arc::ptr_eq(&sockets.only(), &held));
        within(told).await;
        within(link_told).await;

        lose_it();
        let told = sockets.limits_changed();
        shared.open_missing();
        assert!(Arc::ptr_eq(&sockets.only(), &held));
        within(told).await;
    });
}

#[test]
fn a_socket_whose_receive_failed_is_read_again_after_a_rest() {
    run(async {
        let (server, client) = (bind(), bind());
        let to_server = client.connect(server.local_address()).await.unwrap();
        send(&to_server, b"one").await;
        let shared = server.shared();
        within(shared.sockets.ready.readable()).await;
        let socket = shared.sockets.ready.take_ready().unwrap();
        shared.rest(&socket);
        assert!(shared.sockets.ready.take_ready().is_none());

        let link = within(server.accept()).await.unwrap();
        assert_eq!(&within(link.recv()).await.unwrap().payload()[..], b"one");
        assert!(lock(&shared.resting).is_empty());
    });
}

#[test]
fn a_socket_rests_twice_as_long_after_each_failure_until_a_receive_works() {
    run(async {
        let (server, client) = (bind(), bind());
        let shared = server.shared();
        let socket = shared.sockets.only();
        let rests_anew = || {
            let rests: Vec<_> = (0..9).map(|_| socket.rest_after_failure()).collect();
            let expected = [1, 2, 4, 8, 16, 32, 64, 100, 100].map(Duration::from_millis);
            assert_eq!(rests, expected);
        };
        rests_anew();

        // It is read and has nothing.
        socket.put_back();
        let _ = pending(pin!(shared.read(None)));
        rests_anew();

        let to_server = client.connect(server.local_address()).await.unwrap();
        send(&to_server, b"one").await;
        drop(within(server.accept()).await.unwrap());
        rests_anew();
    });
}

#[test]
fn a_link_that_no_longer_marks_sends_what_is_to_be_marked_without_it() {
    run(async {
        let (server, client) = (bind(), bind());
        let to_server = client.connect(server.local_address()).await.unwrap();
        let batch = [OutgoingDatagram {
            payload: b"one",
            ecn: EcnMarking::Ect0,
        }];
        within(to_server.send(&batch)).await.unwrap();
        let link = within(server.accept()).await.unwrap();
        let ecn = within(link.recv()).await.unwrap().arrival().ecn();
        assert_eq!(ecn, Some(EcnCodepoint::Ect0));

        to_server
            .entry()
            .may_mark_ecn
            .store(false, Ordering::Relaxed);
        within(to_server.send(&batch)).await.unwrap();
        let ecn = within(link.recv()).await.unwrap().arrival().ecn();
        assert_eq!(ecn, Some(EcnCodepoint::NotEct));
    });
}

#[test]
fn dropping_the_binding_releases_only_the_backlog() {
    run(async {
        let server = bind();
        let shared = Arc::clone(server.shared());
        let known = bind_with(UdpBindingConfig::client());
        let stranger = bind_with(UdpBindingConfig::client());
        let link = link_to(&server, known.local_address());
        let from_known = known.connect(server.local_address()).await.unwrap();
        let from_stranger = stranger.connect(server.local_address()).await.unwrap();
        {
            let _permit = shared.reader.acquire().await.unwrap();
            send(&from_stranger, b"queued").await;
            within(shared.read(None)).await;
            assert_eq!(shared.demux().unaccepted_datagrams, 1);
        }

        drop(server);
        {
            let demux = shared.demux();
            assert!(!demux.accepting);
            assert!(demux.unaccepted.is_empty());
            assert_eq!(demux.unaccepted_datagrams, 0);
            assert_eq!(demux.unaccepted_bytes, 0);
        }
        send(&from_stranger, b"late-stranger").await;
        send(&from_known, b"live").await;
        assert_eq!(&within(link.recv()).await.unwrap().payload()[..], b"live");
        {
            let demux = shared.demux();
            assert!(demux.unaccepted.is_empty());
            assert_eq!(demux.unaccepted_datagrams, 0);
        }
    });
}

#[test]
fn ending_discards_pooled_and_unaccepted_datagrams_even_with_live_links() {
    run(async {
        let server = bind();
        let shared = Arc::clone(server.shared());
        let known = bind();
        let stranger = bind();
        let link = link_to(&server, known.local_address());
        let from_known = known.connect(shared.sockets.bound).await.unwrap();
        let from_stranger = stranger.connect(shared.sockets.bound).await.unwrap();
        let _permit = shared.reader.acquire().await.unwrap();

        send(&from_known, b"known").await;
        within(shared.read(Some(link.entry()))).await;
        assert!(matches!(
            lock(&link.entry().queue).front().map(|d| &d.payload),
            Some(QueuedPayload::Pooled(_))
        ));
        send(&from_stranger, b"new").await;
        within(shared.read(None)).await;
        let queued = {
            let demux = shared.demux();
            assert_eq!(demux.unaccepted_datagrams, 1);
            assert_eq!(demux.unaccepted_bytes, 3);
            Arc::clone(demux.unaccepted.front().unwrap().entry())
        };
        assert!(queued.has_queued());

        shared.end_with(BindingEndedError::Requested);

        assert!(!link.entry().has_queued());
        assert!(!queued.has_queued());
        assert_eq!(queued.clones.load(Ordering::Relaxed), 0);
        assert!(matches!(*lock(&queued.charge), Charge::Taken));
        assert!(shared.take_unaccepted().is_none());
        // A reader or a connect that passed its first end check cannot
        // recreate a link after the queues have been drained.
        send(&from_stranger, b"late").await;
        let socket = shared.sockets.only();
        // The runtime may still take the socket for readable from before.
        within(async {
            loop {
                poll_fn(|cx| socket.io.poll_recv_ready(cx)).await.unwrap();
                match shared.receive_once(&socket.io) {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    received => return received.unwrap(),
                }
            }
        })
        .await;
        assert!(matches!(
            within(server.connect(known.local_address())).await,
            Err(ConnectError::Ended {
                source: BindingEndedError::Requested
            })
        ));
        let demux = shared.demux();
        assert!(demux.links.is_empty());
        assert!(demux.unaccepted.is_empty());
        assert_eq!(demux.unaccepted_datagrams, 0);
        assert_eq!(demux.unaccepted_bytes, 0);
    });
}

#[test]
fn a_link_taken_beside_another_leaves_the_backlog_with_its_first_datagram() {
    run(async {
        let server = bind();
        let known = bind();
        let stranger = bind();
        let from_known = known.connect(server.local_address()).await.unwrap();
        let from_stranger = stranger.connect(server.local_address()).await.unwrap();
        let to_known = server.connect(known.local_address()).await.unwrap();

        send(&from_stranger, b"first").await;
        send(&from_known, b"drive").await;
        assert_eq!(
            &within(to_known.recv()).await.unwrap().payload()[..],
            b"drive"
        );
        let queued = {
            let demux = server.shared().demux();
            assert_eq!(demux.unaccepted_datagrams, 1);
            assert_eq!(demux.unaccepted_bytes, 5);
            Arc::clone(demux.unaccepted.front().unwrap().entry())
        };

        let link = to_known
            .connect_beside(stranger.local_address())
            .unwrap()
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&queued, link.entry()));
        assert_eq!(queued.clones.load(Ordering::Relaxed), 1);
        assert_eq!(&within(link.recv()).await.unwrap().payload()[..], b"first");
        assert!(!queued.has_queued());
        {
            let demux = server.shared().demux();
            assert!(demux.unaccepted.is_empty());
            assert_eq!(demux.unaccepted_datagrams, 0);
            assert_eq!(demux.unaccepted_bytes, 0);
        }
        drop(link);
        assert_eq!(queued.clones.load(Ordering::Relaxed), 0);

        send(&from_stranger, b"next").await;
        let fresh = within(server.accept()).await.unwrap();
        assert_ne!(fresh.id(), &queued.id);
        assert_eq!(&within(fresh.recv()).await.unwrap().payload()[..], b"next");
    });
}

#[test]
fn a_socket_that_is_to_be_tried_sooner_does_not_wait_for_the_time_set_before() {
    run(async {
        let binding = bind();
        let shared = binding.shared();
        let mut accept = pin!(binding.accept());
        let now = shared.clock.now();
        *lock(&shared.reopen_at) = Some(now + Duration::from_secs(3600));
        let first = poll_fn(|cx| Poll::Ready(accept.as_mut().poll(cx).is_ready())).await;
        assert!(!first);

        *lock(&shared.reopen_at) = Some(now);
        shared.sockets.ready.wake_reader();
        within(poll_fn(|cx| {
            assert!(accept.as_mut().poll(cx).is_pending());
            // It was tried, and nothing is missing.
            if lock(&shared.reopen_at).is_none() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }))
        .await;
    });
}

#[test]
fn a_binding_that_has_ended_tries_no_socket_again() {
    run(async {
        let binding = bind();
        let shared = binding.shared();
        *lock(&shared.reopen_at) = Some(shared.clock.now());
        binding.end();
        shared.open_missing();
        assert!(lock(&shared.reopen_at).is_none());
    });
}
