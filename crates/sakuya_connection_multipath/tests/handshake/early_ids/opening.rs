//! The client's host opens a path through its connection handle: at once,
//! or waiting until the connection has one to open.

use super::*;
use core::{
    pin::pin,
    task::{Context, Poll, Waker},
};
use sakuya_connection::{
    kind::{LinkPath, Recovery},
    send_strategy::LinkPathRoleKind,
};
use sakuya_connection_multipath::{
    application::{AbandonPaths, OpenPathWaitError, OpenPaths, PathValidated, TryOpenPathError},
    paths::claim::{OpenPathBlocked, OpenPathBlockedError},
};
use std::sync::Arc;

type Handle = ConnectionHandle<Rc<RefCell<Transport<client::ClientDriver>>>>;

// The client of a connected pair, shared with its handle, and the server
// that seals the packets delivered to it on path zero.
struct Opening {
    client: Rc<RefCell<Transport<client::ClientDriver>>>,
    client_driver: DriverTask<client::ClientDriver>,
    server: Direct<ServerDriver>,
    routing: Routing,
    path_zero: TestLinkId,
    outer: Outer,
    woken: Arc<Woken>,
    waker: Waker,
}

impl Opening {
    fn new(pair: Connected) -> Self {
        let Connected {
            client,
            server,
            client_routing,
            client_link,
            client_outer,
            ..
        } = pair;
        let woken = Arc::new(Woken::default());
        let SharedStart { connection, driver } = client.into_shared();
        Self {
            client: connection,
            client_driver: RefCell::new(driver),
            server,
            routing: client_routing,
            path_zero: client_link,
            outer: client_outer,
            waker: Waker::from(Arc::clone(&woken)),
            woken,
        }
    }

    fn handle(&self) -> Handle {
        ConnectionHandle::new(Rc::clone(&self.client)).unwrap()
    }

    fn poll(&self) {
        assert!(
            self.outer
                .poll(&mut *self.client_driver.borrow_mut())
                .is_pending()
        );
    }

    // Deliver one server packet on path zero.
    fn deliver(&mut self, number: u32, payload: &[u8]) {
        let packet = server_packet(&mut self.server, number, payload);
        self.routing.deliver(packet, &self.path_zero);
        self.poll();
    }

    fn poll_open<F: Future>(&self, open: core::pin::Pin<&mut F>) -> Poll<F::Output> {
        open.poll(&mut Context::from_waker(&self.waker))
    }

    fn state(&self, path: PathId) -> Option<State> {
        self.client
            .borrow_mut()
            .operate(
                &sakuya_connection::kind::Open::<ClientChoices, Parts>::at(),
                |view| {
                    ViewField::<PathTableOf<ClientChoices>>::into_field(view)
                        .paths()
                        .expect("multipath is negotiated")
                        .state(path)
                },
            )
            .unwrap()
            .unwrap()
    }
}

// The kinds of path hints in the client's 1-RTT packets from its `from`th
// sent packet on: PATHS_BLOCKED and PATH_CIDS_BLOCKED, in that order.
fn hints_from(from: usize) -> (usize, usize) {
    let hints = hint_packets(from);
    (hints.0.len(), hints.1.len())
}

fn hint_packets(from: usize) -> (Vec<u64>, Vec<u64>) {
    use core::marker::PhantomData;
    use nitori_driver::nitori_hetero::sum::Sum2;
    use sakuya_wire_multipath::frame::Frame;
    use sakuya_wire_v1::{encryption_level::EncryptionLevel, frame::set::Frames};

    let mut hints = (Vec::new(), Vec::new());
    for (level, number, _, payload) in common::events::sent_details(Role::Client)
        .into_iter()
        .skip(from)
    {
        if level != EncryptionLevel::OneRtt {
            continue;
        }
        for frame in Frames::new(&payload[..], PhantomData::<Parts>) {
            match frame.unwrap() {
                Sum2::V1(Frame::PathsBlocked(_)) => hints.0.push(number),
                Sum2::V1(Frame::PathCidsBlocked(_)) => hints.1.push(number),
                _ => {}
            }
        }
    }
    hints
}

fn grant_path_one(payload: &mut Vec<u8>) {
    write_max_path_id_frame(payload, MaxPathIdFrame::new(target()));
}

#[test]
fn a_prepared_path_opens_at_once_with_an_active_link_path_and_its_recovery() {
    let links = TwoLinks::prepared();
    let handle = ConnectionHandle::new(Rc::clone(&links.client)).unwrap();
    let opened = handle
        .try_open_path(TestLink(links.extra.clone()))
        .expect("path one is prepared");
    assert_eq!(opened.id(), ADDITIONAL_PATH);
    let again = opened.clone();
    drop(opened);
    assert_eq!(again.id(), ADDITIONAL_PATH);
    links.poll();

    let mut client = links.client.borrow_mut();
    let role = link_role!(client, ClientChoices, ADDITIONAL_PATH, &links.extra)
        .expect("the open asked for the link path");
    assert_eq!(role, LinkPathRoleKind::Active);
    let recovery = Path::below(
        ADDITIONAL_PATH,
        KeyAddress::below::<LinkPath<ClientChoices, Parts>, _, _>(
            links.extra.clone(),
            KeyAddress::child::<Recovery<ClientChoices, Parts>, _>(()),
        ),
    );
    assert!(client.operate(&recovery, |_| ()).unwrap().is_some());
    // Dropping the handles abandoned nothing.
    drop(again);
    assert!(
        client
            .operate(&Side::at(ADDITIONAL_PATH), |_| ())
            .unwrap()
            .is_some()
    );
}

#[test]
fn a_second_open_finds_the_path_taken_and_says_why() {
    let links = TwoLinks::prepared();
    let handle = ConnectionHandle::new(Rc::clone(&links.client)).unwrap();
    let first = handle.try_open_path(TestLink(links.extra.clone())).unwrap();
    assert_eq!(first.id(), ADDITIONAL_PATH);
    // The same borrow of the table sees the claim: the peer's limit of
    // one is used.
    assert!(matches!(
        handle.try_open_path(TestLink(link())),
        Err(TryOpenPathError::Blocked {
            source: OpenPathBlockedError {
                reason: OpenPathBlocked::PeerPathLimit
            }
        })
    ));
}

#[test]
fn a_prepared_path_the_host_abandons_does_not_open() {
    use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;

    let links = TwoLinks::prepared();
    let handle = ConnectionHandle::new(Rc::clone(&links.client)).unwrap();
    // The abandonment is not sent before the open is asked for.
    handle.abandon_path(ADDITIONAL_PATH, APPLICATION_ABANDON_PATH);
    let opened = handle.try_open_path(TestLink(links.extra.clone()));
    assert!(
        matches!(
            opened,
            Err(TryOpenPathError::Blocked {
                source: OpenPathBlockedError {
                    reason: OpenPathBlocked::PeerPathLimit
                }
            })
        ),
        "{:?}",
        opened.map(|path| path.id())
    );
}

#[test]
fn an_unconfirmed_handshake_blocks_an_open() {
    common::events::reset();
    common::reset_links();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client = client::start(
        multipath_args(Some(ADDITIONAL_PATH)),
        TestLink(link()),
        receiver,
        &routing,
    );
    let shared = driving::share(
        client,
        crate::fixtures::client_configuration(&tls_clock(), 1),
        |driver| Rc::new(RefCell::new(driver)),
    );
    let handle = ConnectionHandle::new(shared.connection).unwrap();
    assert!(
        Task::new()
            .poll(pin!(handle.path_validated(PathId::ZERO)))
            .is_pending()
    );
    assert!(matches!(
        handle.try_open_path(TestLink(link())),
        Err(TryOpenPathError::Blocked {
            source: OpenPathBlockedError {
                reason: OpenPathBlocked::HandshakeUnconfirmed
            }
        })
    ));
}

#[test]
fn without_multipath_no_path_opens_and_none_is_waited_for() {
    let pair = connect(multipath_args(Some(ADDITIONAL_PATH)), multipath_args(None));
    let opening = Opening::new(pair);
    let handle = opening.handle();
    assert!(matches!(
        handle.try_open_path(TestLink(link())),
        Err(TryOpenPathError::NotNegotiated { .. })
    ));
    let open = pin!(handle.open_path(TestLink(link())));
    assert!(matches!(
        opening.poll_open(open),
        Poll::Ready(Err(OpenPathWaitError::NotNegotiated { .. }))
    ));
    handle.abandon_path(
        PathId::ZERO,
        sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH,
    );
    assert!(
        opening
            .client
            .borrow_mut()
            .operate(&Answer::at(PathId::ZERO), |_| ())
            .unwrap()
            .is_none()
    );
    let task = Task::new();
    assert!(
        task.poll(pin!(handle.path_sending_stopped(PathId::ZERO)))
            .is_pending()
    );
    assert!(
        task.poll(pin!(handle.path_sending_stopped(ADDITIONAL_PATH)))
            .is_ready()
    );
}

#[test]
fn a_waiting_open_asks_for_a_path_and_opens_once_the_path_has_the_peers_id() {
    let mut opening = Opening::new(pair());
    let handle = opening.handle();
    let mut open = pin!(handle.open_path(TestLink(link())));
    // The server's limit is zero: the open waits, and has the sender write
    // a PATHS_BLOCKED at once.
    let from = sent_count();
    assert!(opening.poll_open(open.as_mut()).is_pending());
    assert_eq!(opening.woken.take(), 0);
    opening.poll();
    assert_eq!(hints_from(from), (1, 0));

    // The server grants path one: the client prepares it, which wakes the
    // open, but the server gave no ID for it yet.
    let mut payload = Vec::new();
    grant_path_one(&mut payload);
    opening.deliver(1000, &payload);
    assert_eq!(opening.state(ADDITIONAL_PATH), Some(State::Prepared));
    assert!(opening.woken.take() > 0);
    let from = sent_count();
    assert!(opening.poll_open(open.as_mut()).is_pending());
    opening.poll();
    assert_eq!(hints_from(from), (0, 1));

    // Its first ID wakes the open, which opens path one.
    let mut payload = Vec::new();
    disclose(&mut payload, 0, 0x51);
    opening.deliver(1001, &payload);
    assert!(opening.woken.take() > 0);
    let Poll::Ready(opened) = opening.poll_open(open.as_mut()) else {
        panic!("path one opens")
    };
    assert_eq!(opened.unwrap().id(), ADDITIONAL_PATH);
    assert!(matches!(
        opening.state(ADDITIONAL_PATH),
        Some(State::Claimed | State::Open)
    ));
}

#[test]
fn an_open_dropped_while_it_waits_claims_nothing() {
    let mut opening = Opening::new(with_reservation());
    let handle = opening.handle();
    {
        let open = pin!(handle.open_path(TestLink(link())));
        assert!(opening.poll_open(open).is_pending());
    }
    let mut payload = Vec::new();
    grant_path_one(&mut payload);
    opening.deliver(1001, &payload);
    assert_eq!(opening.woken.take(), 0, "the dropped open was unregistered");
    assert_eq!(opening.state(ADDITIONAL_PATH), Some(State::Prepared));
    assert_eq!(
        handle.try_open_path(TestLink(link())).unwrap().id(),
        ADDITIONAL_PATH
    );
}

#[test]
fn a_waiting_open_ends_as_the_connection_closes() {
    use sakuya_connection::v1::application_handles::capabilities::CloseConnection;

    let opening = Opening::new(with_reservation());
    let handle = opening.handle();
    let mut open = pin!(handle.open_path(TestLink(link())));
    assert!(opening.poll_open(open.as_mut()).is_pending());
    handle.close(common::AppClose(7));
    opening.poll();
    assert_eq!(
        opening.client.borrow_mut().operate(
            &sakuya_connection::kind::Open::<ClientChoices, Parts>::at(),
            |_| (),
        ),
        Ok(None)
    );
    assert!(opening.woken.take() > 0);
    let Poll::Ready(Err(OpenPathWaitError::ConnectionClosed { source })) =
        opening.poll_open(open.as_mut())
    else {
        panic!("the open ends with the connection")
    };
    assert!(
        matches!(source.reason(), CloseReason::Local(_)),
        "{:?}",
        source.reason()
    );
    assert!(matches!(
        handle.try_open_path(TestLink(link())),
        Err(TryOpenPathError::ConnectionClosed { .. })
    ));
}

#[test]
fn cancelling_one_open_leaves_other_opens_registered() {
    let mut opening = Opening::new(with_reservation());
    let handle = opening.handle();
    let original = Task::new();
    let current = Task::new();
    let mut retained = pin!(handle.open_path(TestLink(link())));
    assert!(original.poll(retained.as_mut()).is_pending());
    assert!(current.poll(retained.as_mut()).is_pending());
    {
        let cancelled = pin!(handle.open_path(TestLink(link())));
        assert!(current.poll(cancelled).is_pending());
    }
    let mut payload = Vec::new();
    grant_path_one(&mut payload);
    opening.deliver(1001, &payload);
    assert_eq!(original.woken(), 0);
    assert_eq!(current.woken(), 1);
    let Poll::Ready(Ok(path)) = current.poll(retained.as_mut()) else {
        panic!("the surviving wait opens path one")
    };
    assert_eq!(path.id(), ADDITIONAL_PATH);
}

#[test]
fn a_limit_crossing_only_an_abandoned_id_wakes_a_live_open_once() {
    for cancelled in [false, true] {
        let mut opening = Opening::new(connect(
            multipath_args(Some(PathId::new(2))),
            initially_limited(),
        ));
        let handle = opening.handle();
        let mut payload = Vec::new();
        abandon(&mut payload);
        opening.deliver(1000, &payload);
        let mut open = Some(Box::pin(handle.open_path(TestLink(link()))));
        let from = sent_count();
        assert!(
            opening
                .poll_open(open.as_mut().unwrap().as_mut())
                .is_pending()
        );
        opening.poll();
        assert_eq!(hints_from(from), (1, 0));
        if cancelled {
            drop(open.take());
        }
        let from = sent_count();
        payload.clear();
        grant_path_one(&mut payload);
        opening.deliver(1001, &payload);
        assert_eq!(opening.state(ADDITIONAL_PATH), None);
        assert_eq!(opening.woken.take(), usize::from(!cancelled));
        if let Some(mut open) = open {
            assert!(opening.poll_open(open.as_mut()).is_pending());
            opening.poll();
            assert_eq!(hints_from(from), (1, 0));
            opening.deliver(1002, &payload);
            assert_eq!(opening.woken.take(), 0);
            assert_eq!(hints_from(from), (1, 0));
        } else {
            assert_eq!(hints_from(from), (0, 0));
        }
    }
}

#[test]
fn a_lost_hint_wakes_the_waiting_open_to_request_it_again() {
    let mut opening = Opening::new(pair());
    let handle = opening.handle();
    let mut open = pin!(handle.open_path(TestLink(link())));
    for (number, expected) in [(1000, (1, 0)), (1010, (0, 1))] {
        let from = sent_count();
        assert!(opening.poll_open(open.as_mut()).is_pending());
        opening.poll();
        assert_eq!(hints_from(from), expected);
        let (limits, ids) = hint_packets(from);
        let lost = limits.into_iter().chain(ids).next().unwrap();

        // Acknowledge a later packet but omit the hint carrier.
        advance_to(common::now() + ms(5));
        opening.deliver(number, &[1]);
        opening.deliver(number + 1, &[1]);
        let ack = cross_path::ack_path_zero_except(&mut opening.client.borrow_mut(), &[lost]);
        assert_eq!(opening.woken.take(), 0);
        let retry = sent_count();
        opening.deliver(number + 2, &ack);
        assert_eq!(opening.woken.take(), 1);
        assert_eq!(hints_from(retry), (0, 0));
        assert!(opening.poll_open(open.as_mut()).is_pending());
        opening.poll();
        assert_eq!(hints_from(retry), expected);

        let mut payload = Vec::new();
        if expected == (1, 0) {
            grant_path_one(&mut payload);
        } else {
            disclose(&mut payload, 0, 0x51);
        }
        opening.deliver(number + 3, &payload);
        assert!(opening.woken.take() > 0);
    }
    let Poll::Ready(Ok(path)) = opening.poll_open(open.as_mut()) else {
        panic!("path one opens after both hints");
    };
    assert_eq!(path.id(), ADDITIONAL_PATH);
}
