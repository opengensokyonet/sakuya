//! A binding driver over UDP sockets on the loopback interface.
//!
//! The driver's constructors belong to the crate, so this runs among the
//! unit tests rather than under `tests/`.
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the binding under test is on one thread, as the driver keeps its state in an `Arc`"
)]

use core::{
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    task::{Context, Poll},
    time::Duration,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use futures_util::task::AtomicWaker;
use nitori_clock_tokio::TokioClock;
use nitori_hetero::sum::{Sum1, get};
use sakuya_link::{
    ConnectingLinkBinding, CopiedPayload, EcnMarking, Link, LinkBinding, OutgoingDatagram,
    ReceivedDatagram,
};
use sakuya_udp_tokio::{UdpBinding, UdpBindingConfig, UdpBindingRequest, UdpLink, UdpLinkDriver};
use tokio::sync::mpsc;

use super::{
    BindingDriver, BindingShared, BindingStopReason,
    driving::{Accepting, RouteDatagram, StopSignal},
    stop_wait::StopWait,
};
use crate::link::EndpointLink;

type Sum = nitori_hetero::Sum![UdpLink<TokioClock>];
/// The synchronization of the binding under test, on one thread.
type Synchronization =
    crate::synchronization::RefCellEndpointSynchronization<std::hash::RandomState>;

/// How long any step may take.
const DEADLINE: Duration = Duration::from_secs(5);

/// A datagram handed to the test, copied out of the payload its link lent.
type EndpointDatagram<M> = ReceivedDatagram<CopiedPayload, EndpointLink<M, Synchronization>>;

/// Routing that hands a copy of every datagram to the test.
#[derive(Clone)]
struct ToTest(mpsc::UnboundedSender<EndpointDatagram<Sum>>);

impl RouteDatagram<EndpointLink<Sum, Synchronization>> for ToTest {
    fn route(&self, datagram: ReceivedDatagram<&[u8], EndpointLink<Sum, Synchronization>>) {
        let (payload, arrival) = datagram.into_parts();
        // The test may have stopped listening; then the datagram is dropped.
        let _ = self
            .0
            .send(ReceivedDatagram::new(CopiedPayload::from(payload), arrival));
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

fn run(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime builds");
    tokio::task::LocalSet::new().block_on(&runtime, test);
}

fn bind() -> UdpBinding<TokioClock> {
    UdpLinkDriver::new(TokioClock)
        .expect("the interfaces are read")
        .bind(
            &UdpBindingRequest::address(Ipv4Addr::LOCALHOST.into(), 0),
            UdpBindingConfig::default(),
        )
        .expect("a loopback socket binds")
}

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .unwrap_or_else(|_| panic!("{what} within {DEADLINE:?}"))
}

async fn send(link: &UdpLink<TokioClock>, payload: &'static [u8]) {
    let batch = [OutgoingDatagram {
        payload,
        ecn: EcnMarking::NotEct,
    }];
    within("the datagram is sent", link.send(&batch))
        .await
        .expect("the datagram is sent");
}

#[test]
fn a_driver_accepts_routes_and_lets_unused_links_go() {
    run(async {
        let server = bind();
        let server_address = server.local_address();
        let server_id = server.id().clone();
        let client = bind();
        let client_address = client.local_address();
        let to_server = within("the client connects", client.connect(server_address))
            .await
            .expect("the client connects");

        let shared = Arc::new(BindingShared::<_, Sum, Synchronization>::new(server));
        let (routed, mut arrivals) = mpsc::unbounded_channel();
        let stop = Stop::default();
        let driver = BindingDriver::<_, Sum, _, _, Accepting, Synchronization>::new(
            Arc::clone(&shared),
            ToTest(routed),
            stop.clone(),
        );
        let driver = tokio::task::spawn_local(driver);

        send(&to_server, b"hello").await;
        let datagram = within("the datagram is routed", arrivals.recv())
            .await
            .expect("the driver routes");
        assert_eq!(datagram.payload().as_ref(), b"hello");
        let first = datagram.link().id().clone();
        assert_eq!(get::<SocketAddr, _, _>(&first.peer), Some(&client_address));
        assert_eq!(first.binding, server_id);
        assert_eq!(
            datagram.link().uses(),
            1,
            "the datagram is the link's only use"
        );

        // Routing lets the datagram go; the driver lets the link go. That
        // is the completion under test, so it is observed until a deadline.
        drop(datagram);
        let start = tokio::time::Instant::now();
        while shared.dispatched_count() != 0 {
            assert!(
                start.elapsed() < DEADLINE,
                "the unused link is still dispatched after {DEADLINE:?}: {} dispatched",
                shared.dispatched_count()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // The link was closed: the next datagram from the client makes a
        // new one.
        send(&to_server, b"again").await;
        let datagram = within("the second datagram is routed", arrivals.recv())
            .await
            .expect("the driver routes");
        assert_eq!(datagram.payload().as_ref(), b"again");
        assert_ne!(*datagram.link().id(), first);
        assert_eq!(
            get::<SocketAddr, _, _>(&datagram.link().id().peer),
            Some(&client_address)
        );
        let link = datagram.link().clone();
        drop(datagram);

        // A link can outlive its binding driver. A request for a link
        // beside it made before the driver stopped but first polled
        // afterwards must not connect on that socket.
        let connect = link
            .connect_beside(Sum1::V0(client_address))
            .expect("a live UDP link gives one");
        stop.raise();
        within("the driver ends", driver)
            .await
            .expect("the driver does not panic");
        assert!(matches!(
            within("a stopped binding cannot give a new link", connect).await,
            Err(crate::link::EndpointLinkConnectBesideError::BindingStopped)
        ));
    });
}

#[test]
fn a_link_beside_an_accepted_link_is_received_on_over_udp() {
    run(async {
        let server = bind();
        let server_address = server.local_address();
        let client = bind();
        let to_server = within("the client connects", client.connect(server_address))
            .await
            .expect("the client connects");

        let shared = Arc::new(BindingShared::<_, Sum, Synchronization>::new(server));
        let (routed, mut arrivals) = mpsc::unbounded_channel();
        let stop = Stop::default();
        let driver = BindingDriver::<_, Sum, _, _, Accepting, Synchronization>::new(
            Arc::clone(&shared),
            ToTest(routed),
            stop.clone(),
        );
        let driver = tokio::task::spawn_local(driver);

        send(&to_server, b"hello").await;
        let datagram = within("the datagram is routed", arrivals.recv())
            .await
            .expect("the driver routes");
        let link = datagram.link().clone();
        drop(datagram);

        // A link to a third socket from the server's own local end.
        let third = bind();
        let third_address = third.local_address();
        let beside = within(
            "the link beside is got",
            link.connect_beside(Sum1::V0(third_address))
                .expect("a live UDP link gives one"),
        )
        .await
        .expect("the link beside is got");
        assert_eq!(beside.id().local, link.id().local);
        assert_eq!(
            get::<SocketAddr, _, _>(&beside.id().peer),
            Some(&third_address)
        );
        assert_ne!(beside.id(), link.id());
        let again = within(
            "the same link beside is got again",
            link.connect_beside(Sum1::V0(third_address)).unwrap(),
        )
        .await
        .expect("the link beside is got");
        assert_eq!(again.id(), beside.id());

        // What the third socket sends arrives on the link beside.
        let from_third = within("the third socket connects", third.connect(server_address))
            .await
            .expect("the third socket connects");
        send(&from_third, b"from the third").await;
        let datagram = within("the datagram of the third is routed", arrivals.recv())
            .await
            .expect("the driver routes");
        assert_eq!(datagram.payload().as_ref(), b"from the third");
        assert_eq!(datagram.link().id(), beside.id());
        drop(datagram);

        stop.raise();
        let reason = within("the driver ends", driver)
            .await
            .expect("the driver does not panic");
        assert!(matches!(reason, BindingStopReason::EndpointStopped));
    });
}

#[test]
fn an_udp_binding_that_ends_stops_its_driver_with_its_reason() {
    run(async {
        let server = bind();
        let server_address = server.local_address();
        let client = bind();
        let to_server = within("the client connects", client.connect(server_address))
            .await
            .expect("the client connects");

        let shared = Arc::new(BindingShared::<_, Sum, Synchronization>::new(server));
        let (routed, mut arrivals) = mpsc::unbounded_channel();
        let driver = BindingDriver::<_, Sum, _, _, Accepting, Synchronization>::new(
            Arc::clone(&shared),
            ToTest(routed),
            Stop::default(),
        );
        let driver = tokio::task::spawn_local(driver);
        send(&to_server, b"hello").await;
        let datagram = within("the datagram is routed", arrivals.recv())
            .await
            .expect("the driver routes");
        let link = datagram.link().clone();
        drop(datagram);

        shared.binding().end();

        let reason = within("the driver ends", driver)
            .await
            .expect("the driver does not panic");
        let expected = shared.binding().ended().await;
        assert!(
            matches!(&reason, BindingStopReason::BindingEnded(given) if *given == expected),
            "the binding's own reason is the output: {reason:?}"
        );
        assert!(shared.driver_ended());
        assert_eq!(shared.dispatched_count(), 0);
        assert!(
            link.connect_beside(Sum1::V0(client.local_address()))
                .is_none(),
            "a link of an ended binding has none beside it"
        );
    });
}
