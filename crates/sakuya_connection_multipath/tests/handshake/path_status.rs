//! Setting a path's status through the connection handle and through
//! `SetPathStatusCap`: the PATH_STATUS_AVAILABLE and PATH_STATUS_BACKUP
//! frames the connection sends for it, and what the peer makes of them
//! (RFC 10069 §3.3, §4.3).

use core::{marker::PhantomData, pin::pin, task::Poll};
use std::{cell::RefCell, rc::Rc};

use bytes::Bytes;
use nitori_driver::{need::Cap, nitori_hetero::sum::Sum3};
use sakuya_connection::{
    connection_driver::Connection as Transport,
    prelude::CloseConnection as _,
    v1::{
        CloseCauseOf,
        amplification::AddressValidation,
        application_handles::{
            atomic_caps::CandidateLinkOptions, connection::ConnectionHandle, entry::ConnectionLoan,
        },
    },
};
use sakuya_connection_multipath::{
    application::{
        AbandonPaths, OpenPaths, PathValidated, ReadPathStatuses, ReadPathStatusesError,
        SetPathStatuses,
    },
    paths::{ClaimPathCap, PathStatus, PathStatuses, SetPathStatusCap, SetPathStatusError},
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_multipath::{error::APPLICATION_ABANDON_PATH, frame::Frame, path_id::PathId};
use sakuya_wire_v1::{encryption_level::EncryptionLevel, frame::set::Frames, role::Role};

use super::{
    ADDITIONAL_PATH, TestLink, TestLinkId, advance_to,
    claim_cap::fixture::{
        ExtClientChoices, ExtClientComp, ExtConnected, ExtParts, ExtServerChoices, ExtServerComp,
        connect_with_ext, mock_ext, start_configured,
    },
    common, link, ms, multipath_args,
};

pub(super) type Handle<C> = ConnectionHandle<Rc<RefCell<Transport<C>>>>;

// A status frame in a packet an endpoint sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StatusFrame {
    path: PathId,
    status: PathStatus,
    sequence: u64,
}

fn frame(path: PathId, status: PathStatus, sequence: u64) -> StatusFrame {
    StatusFrame {
        path,
        status,
        sequence,
    }
}

// How many packets the endpoint sent so far.
fn sent_count(role: Role) -> usize {
    common::events::sent_details(role).len()
}

// The status frames in the packets the endpoint sent from its `from`th
// packet on, in the order it sent them.
fn status_frames(role: Role, from: usize) -> Vec<StatusFrame> {
    let mut frames = Vec::new();
    for (level, _, _, payload) in common::events::sent_details(role).into_iter().skip(from) {
        if level != EncryptionLevel::OneRtt {
            continue;
        }
        for decoded in Frames::new(&payload[..], PhantomData::<ExtParts>) {
            match decoded.unwrap() {
                Sum3::V1(Frame::PathStatusAvailable(sent)) => frames.push(frame(
                    sent.path_id().get(),
                    PathStatus::Available,
                    u64::from(sent.path_status_sequence_number().get()),
                )),
                Sum3::V1(Frame::PathStatusBackup(sent)) => frames.push(frame(
                    sent.path_id().get(),
                    PathStatus::Backup,
                    u64::from(sent.path_status_sequence_number().get()),
                )),
                _ => {}
            }
        }
    }
    frames
}

// What the endpoints expressed, as the two sides read it.
fn statuses(local: Option<PathStatus>, peer: Option<PathStatus>) -> PathStatuses {
    PathStatuses { local, peer }
}

// A datagram an endpoint sent, and where the network takes it.
pub(super) struct Sent {
    pub(super) datagram: Bytes,
    pub(super) target: TestLinkId,
    pub(super) on_path_one: bool,
}

// What the network loses.
#[derive(Clone, Copy, Default)]
pub(super) struct Cuts {
    // Everything the client sends.
    client_to_server: bool,
    // Everything over path one's links, both ways.
    path_one: bool,
}

pub(super) struct Net {
    pub(super) pair: ExtConnected,
    pub(super) client: Handle<ExtClientComp>,
    pub(super) server: Handle<ExtServerComp>,
    // Path one's links at the client and at the server, once they exist.
    pub(super) one: Option<(TestLinkId, TestLinkId)>,
}

impl Net {
    // The connection with path one prepared at both ends.
    pub(super) fn prepared() -> Self {
        let pair = connect_with_ext(
            multipath_args(Some(ADDITIONAL_PATH)),
            multipath_args(Some(ADDITIONAL_PATH)),
        );
        let net = Self::new(pair);
        for _ in 0..200 {
            if net.client.path_statuses(ADDITIONAL_PATH).is_ok()
                && net.server.path_statuses(ADDITIONAL_PATH).is_ok()
            {
                return net;
            }
            net.step(Cuts::default());
        }
        panic!("both ends did not prepare path one");
    }

    fn new(pair: ExtConnected) -> Self {
        Self {
            client: ConnectionHandle::new(Rc::clone(&pair.client)).unwrap(),
            server: ConnectionHandle::new(Rc::clone(&pair.server)).unwrap(),
            pair,
            one: None,
        }
    }

    // The connection with path one open, validated over links of its own.
    pub(super) fn open() -> Self {
        let mut net = Self::prepared();
        // The ends disclose their connection IDs for path one.
        net.run(30, Cuts::default());
        let (client_link, server_link) = (link(), link());
        let claimed = net
            .client
            .lend_connection::<Cap<ClaimPathCap<ExtClientChoices, ExtParts>>, (), _>(|loan| {
                match loan {
                    ConnectionLoan::Live(guard) => guard.claim_next_and_add::<mock_ext::Part>(
                        mock_ext::MockAuth,
                        TestLink(client_link.clone()),
                        CandidateLinkOptions {
                            amplification_prepayment: 2400,
                            validation: Some(AddressValidation::NotValidated),
                            peer_address_may_change: true,
                            peer_switched_local_id: false,
                            activate_on_validation: true,
                        },
                    ),
                    ConnectionLoan::Ended(_) => panic!("the client is live"),
                }
            });
        assert!(matches!(claimed, Ok(ADDITIONAL_PATH)));
        let claimed = net
            .server
            .lend_connection::<Cap<ClaimPathCap<ExtServerChoices, ExtParts>>, (), _>(|loan| {
                match loan {
                    ConnectionLoan::Live(guard) => guard.claim_and_add::<mock_ext::Part>(
                        mock_ext::MockAuth,
                        ADDITIONAL_PATH,
                        TestLink(server_link.clone()),
                        CandidateLinkOptions {
                            amplification_prepayment: 2400,
                            validation: Some(AddressValidation::NotValidated),
                            peer_address_may_change: false,
                            peer_switched_local_id: false,
                            activate_on_validation: true,
                        },
                    ),
                    ConnectionLoan::Ended(_) => panic!("the server is live"),
                }
            });
        assert!(matches!(claimed, Ok(())));
        net.one = Some((client_link, server_link));

        let validated = net.until_validated();
        assert!(validated, "path one was not validated at both ends");
        net.run(20, Cuts::default());
        net
    }

    // Run until both ends have validated path one; false if it takes more
    // than 200 milliseconds.
    fn until_validated(&self) -> bool {
        let probe = common::Outer::new();
        let mut at_client = pin!(self.client.path_validated(ADDITIONAL_PATH));
        let mut at_server = pin!(self.server.path_validated(ADDITIONAL_PATH));
        for _ in 0..200 {
            self.step(Cuts::default());
            let client_done = probe.poll(&mut at_client);
            let server_done = probe.poll(&mut at_server);
            if matches!(client_done, Poll::Ready(Ok(())))
                && matches!(server_done, Poll::Ready(Ok(())))
            {
                return true;
            }
        }
        false
    }

    pub(super) fn poll_client(&self) -> Vec<Sent> {
        self.pair.poll_client();
        collect(|link| match &self.one {
            Some((client, server)) if link == *client => (server.clone(), true),
            _ => (self.pair.server_link.clone(), false),
        })
    }

    pub(super) fn poll_server(&self) -> Vec<Sent> {
        self.pair.poll_server();
        collect(|link| match &self.one {
            Some((client, server)) if link == *server => (client.clone(), true),
            _ => (self.pair.client_link.clone(), false),
        })
    }

    // One millisecond: each end handles what it received and sends what it
    // has, and the network delivers what the cuts spare.
    fn step(&self, cuts: Cuts) {
        advance_to(common::now() + ms(1));
        for sent in self.poll_client() {
            if !(cuts.client_to_server || cuts.path_one && sent.on_path_one) {
                self.pair
                    .server_routing
                    .deliver(sent.datagram, &sent.target);
            }
        }
        for sent in self.poll_server() {
            if !(cuts.path_one && sent.on_path_one) {
                self.pair
                    .client_routing
                    .deliver(sent.datagram, &sent.target);
            }
        }
    }

    pub(super) fn run(&self, milliseconds: u32, cuts: Cuts) {
        for _ in 0..milliseconds {
            self.step(cuts);
        }
    }

    // Set the client's status through `SetPathStatusCap`.
    fn client_sets(&self, path: PathId, status: PathStatus) -> Result<(), ClientSetError> {
        self.client
            .lend_connection::<Cap<SetPathStatusCap<ExtClientChoices, ExtParts>>, (), _>(|loan| {
                match loan {
                    ConnectionLoan::Live(guard) => {
                        guard.set::<mock_ext::Part>(mock_ext::MockAuth, path, status)
                    }
                    ConnectionLoan::Ended(_) => panic!("the client is live"),
                }
            })
    }

    // Set the server's status through `SetPathStatusCap`.
    fn server_sets(&self, path: PathId, status: PathStatus) -> Result<(), ServerSetError> {
        self.server
            .lend_connection::<Cap<SetPathStatusCap<ExtServerChoices, ExtParts>>, (), _>(|loan| {
                match loan {
                    ConnectionLoan::Live(guard) => {
                        guard.set::<mock_ext::Part>(mock_ext::MockAuth, path, status)
                    }
                    ConnectionLoan::Ended(_) => panic!("the server is live"),
                }
            })
    }
}

type ClientSetError = SetPathStatusError<CloseCauseOf<ExtClientChoices, ExtParts>>;
type ServerSetError = SetPathStatusError<CloseCauseOf<ExtServerChoices, ExtParts>>;

// The datagrams the last poll sent, each with where `route` says it goes:
// the link of the peer, and whether it went over one of path one's links.
fn collect(route: impl Fn(TestLinkId) -> (TestLinkId, bool)) -> Vec<Sent> {
    let sent = common::take_sent();
    let markings = common::take_sent_markings();
    sent.into_iter()
        .zip(markings)
        .map(|((_, datagram), (link, _))| {
            let (target, on_path_one) = route(link);
            Sent {
                datagram,
                target,
                on_path_one,
            }
        })
        .collect()
}

const CUT_CLIENT: Cuts = Cuts {
    client_to_server: true,
    path_one: false,
};

const CUT_PATH_ONE: Cuts = Cuts {
    client_to_server: false,
    path_one: true,
};

// Both ends express a status for a prepared path: each frame is sent with
// sequence number zero, and each end reads its own status at once and the
// peer's once the frame arrives.
#[test]
fn a_status_set_through_the_connection_handle_reaches_the_peer() {
    let net = Net::prepared();
    let (client_from, server_from) = (sent_count(Role::Client), sent_count(Role::Server));
    assert_eq!(
        net.client.path_statuses(ADDITIONAL_PATH).unwrap(),
        statuses(None, None)
    );

    net.client
        .set_path_status(ADDITIONAL_PATH, PathStatus::Backup)
        .unwrap();
    net.server
        .set_path_status(ADDITIONAL_PATH, PathStatus::Available)
        .unwrap();
    assert_eq!(
        net.client.path_statuses(ADDITIONAL_PATH).unwrap(),
        statuses(Some(PathStatus::Backup), None)
    );
    net.run(20, Cuts::default());

    assert_eq!(
        status_frames(Role::Client, client_from),
        [frame(ADDITIONAL_PATH, PathStatus::Backup, 0)]
    );
    assert_eq!(
        status_frames(Role::Server, server_from),
        [frame(ADDITIONAL_PATH, PathStatus::Available, 0)]
    );
    assert_eq!(
        net.client.path_statuses(ADDITIONAL_PATH).unwrap(),
        statuses(Some(PathStatus::Backup), Some(PathStatus::Available))
    );
    assert_eq!(
        net.server.path_statuses(ADDITIONAL_PATH).unwrap(),
        statuses(Some(PathStatus::Available), Some(PathStatus::Backup))
    );
}

// The handle of an opened path forwards to the connection handle. The
// connection writes the frame on the new path's own active link, which
// nobody answers; so the test sees the frame sent, and the arrival is that
// of the other tests.
#[test]
fn the_handle_of_an_opened_path_sets_and_reads_its_status() {
    let mut net = Net::prepared();
    let from = sent_count(Role::Client);
    let opened = link();
    let handle = net.client.try_open_path(TestLink(opened.clone())).unwrap();
    assert_eq!(handle.id(), ADDITIONAL_PATH);
    // Nobody answers on the new link, so its traffic is lost.
    net.one = Some((opened, link()));
    assert_eq!(handle.statuses().unwrap(), statuses(None, None));

    handle.set_status(PathStatus::Backup).unwrap();
    assert_eq!(
        handle.statuses().unwrap(),
        statuses(Some(PathStatus::Backup), None)
    );
    net.run(20, CUT_PATH_ONE);

    assert_eq!(
        status_frames(Role::Client, from),
        [frame(ADDITIONAL_PATH, PathStatus::Backup, 0)]
    );
    assert_eq!(
        handle.statuses().unwrap(),
        statuses(Some(PathStatus::Backup), None)
    );
    // Another status through the handle takes the next sequence number.
    handle.set_status(PathStatus::Available).unwrap();
    net.run(20, CUT_PATH_ONE);
    assert_eq!(
        handle.statuses().unwrap(),
        statuses(Some(PathStatus::Available), None)
    );
    assert_eq!(
        status_frames(Role::Client, from),
        [
            frame(ADDITIONAL_PATH, PathStatus::Backup, 0),
            frame(ADDITIONAL_PATH, PathStatus::Available, 1),
        ]
    );
}

// The capability sets the status in one borrow and has the senders write
// it; the status the path already has sends nothing.
#[test]
fn a_status_set_through_the_capability_reaches_the_peer_and_the_same_status_sends_nothing() {
    let net = Net::prepared();
    let from = sent_count(Role::Client);
    let woken = net.pair.client_outer.wakes();

    net.client_sets(ADDITIONAL_PATH, PathStatus::Available)
        .unwrap();
    assert!(
        net.pair.client_outer.wakes() > woken,
        "the senders were not woken"
    );
    net.run(20, Cuts::default());
    assert_eq!(
        net.server.path_statuses(ADDITIONAL_PATH).unwrap(),
        statuses(None, Some(PathStatus::Available))
    );

    let woken = net.pair.client_outer.wakes();
    net.client_sets(ADDITIONAL_PATH, PathStatus::Available)
        .unwrap();
    assert_eq!(
        net.pair.client_outer.wakes(),
        woken,
        "an unchanged status woke the senders"
    );
    net.run(200, Cuts::default());
    assert_eq!(
        status_frames(Role::Client, from),
        [frame(ADDITIONAL_PATH, PathStatus::Available, 0)]
    );

    // Another status takes the next sequence number.
    net.client_sets(ADDITIONAL_PATH, PathStatus::Backup)
        .unwrap();
    net.run(20, Cuts::default());
    assert_eq!(
        status_frames(Role::Client, from),
        [
            frame(ADDITIONAL_PATH, PathStatus::Available, 0),
            frame(ADDITIONAL_PATH, PathStatus::Backup, 1),
        ]
    );
    assert_eq!(
        net.server.path_statuses(ADDITIONAL_PATH).unwrap(),
        statuses(None, Some(PathStatus::Backup))
    );
}

// A prepared path ID takes a status before the path opens; an ID nobody
// prepared does not.
#[test]
fn a_prepared_path_takes_a_status_before_it_opens_and_an_unprepared_one_does_not() {
    let net = Net::prepared();
    let unprepared = PathId::new(2);

    assert!(
        net.client
            .set_path_status(ADDITIONAL_PATH, PathStatus::Backup)
            .is_ok()
    );
    assert!(matches!(
        net.client.set_path_status(unprepared, PathStatus::Backup),
        Err(SetPathStatusError::PathNotHeld { source }) if source.path == unprepared
    ));
    assert!(matches!(
        net.client_sets(unprepared, PathStatus::Backup),
        Err(SetPathStatusError::PathNotHeld { source }) if source.path == unprepared
    ));
    assert!(matches!(
        net.client.path_statuses(unprepared),
        Err(ReadPathStatusesError::PathNotHeld { source }) if source.path == unprepared
    ));
    assert!(matches!(
        net.server_sets(unprepared, PathStatus::Available),
        Err(SetPathStatusError::PathNotHeld { .. })
    ));
}

// The status of an open path, and one the client abandons: the lost frame
// of the abandoned path's status is not sent again, and the path takes no
// further status. The status of path zero, which the client does not
// abandon, is lost in the same way and is sent again: that is how the test
// knows the losses were found within the time it waits, so that the
// abandoned path's frame was left alone and not merely never found lost.
#[test]
fn an_abandoned_path_reads_no_status_takes_none_and_does_not_resend_its_lost_one() {
    let net = Net::open();
    let from = sent_count(Role::Client);
    assert_eq!(
        net.client.path_statuses(ADDITIONAL_PATH).unwrap(),
        statuses(None, None)
    );

    net.client
        .set_path_status(ADDITIONAL_PATH, PathStatus::Backup)
        .unwrap();
    net.client
        .set_path_status(PathId::ZERO, PathStatus::Available)
        .unwrap();
    net.run(5, CUT_CLIENT);
    let abandoned = frame(ADDITIONAL_PATH, PathStatus::Backup, 0);
    let control = frame(PathId::ZERO, PathStatus::Available, 0);
    let sent = status_frames(Role::Client, from);
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert!(
        sent.contains(&abandoned) && sent.contains(&control),
        "{sent:?}"
    );

    net.client
        .abandon_path(ADDITIONAL_PATH, APPLICATION_ABANDON_PATH);
    net.run(5, CUT_CLIENT);
    assert!(matches!(
        net.client.path_statuses(ADDITIONAL_PATH),
        Err(ReadPathStatusesError::PathNotHeld { source }) if source.path == ADDITIONAL_PATH
    ));
    assert!(matches!(
        net.client.set_path_status(ADDITIONAL_PATH, PathStatus::Available),
        Err(SetPathStatusError::PathNotHeld { source }) if source.path == ADDITIONAL_PATH
    ));
    assert!(matches!(
        net.client_sets(ADDITIONAL_PATH, PathStatus::Available),
        Err(SetPathStatusError::PathNotHeld { .. })
    ));

    // The network recovers, and the losses are found.
    net.run(2000, Cuts::default());
    let sent = status_frames(Role::Client, from);
    let controls = sent.iter().filter(|sent| sent.path == PathId::ZERO);
    assert!(
        controls.clone().count() >= 2 && controls.clone().all(|sent| *sent == control),
        "the lost status of the path that is still held was not sent again: {sent:?}"
    );
    let abandoned_ones: Vec<_> = sent
        .iter()
        .filter(|sent| sent.path == ADDITIONAL_PATH)
        .collect();
    assert_eq!(
        abandoned_ones,
        [&abandoned],
        "the abandoned path's status was sent again"
    );
}

#[test]
fn a_closed_connection_refuses_a_status_and_tells_a_read_why_it_closed() {
    let net = Net::prepared();
    net.client.close(common::AppClose(5));
    assert!(matches!(
        net.client
            .set_path_status(ADDITIONAL_PATH, PathStatus::Backup),
        Err(SetPathStatusError::ConnectionClosed { .. })
    ));
    assert!(matches!(
        net.client_sets(ADDITIONAL_PATH, PathStatus::Backup),
        Err(SetPathStatusError::ConnectionClosed { .. })
    ));
    let told = || {
        matches!(
            net.client.path_statuses(ADDITIONAL_PATH),
            Err(ReadPathStatusesError::ConnectionClosed { source })
                if matches!(source.reason(), CloseReason::Local(_))
        )
    };
    assert!(told(), "while the connection closes");
    let mut ended = false;
    for _ in 0..5000 {
        advance_to(common::now() + ms(1));
        if net
            .pair
            .client_outer
            .poll(&mut *net.pair.client_driver.borrow_mut())
            .is_ready()
        {
            ended = true;
            break;
        }
    }
    assert!(ended, "the connection did not end");
    assert!(told(), "once the connection is gone");
}

#[test]
fn a_connection_without_multipath_refuses_to_set_and_to_read_statuses() {
    let net = Net::new(connect_with_ext(
        multipath_args(None),
        multipath_args(Some(ADDITIONAL_PATH)),
    ));
    for end in [PathId::ZERO, ADDITIONAL_PATH] {
        assert!(matches!(
            net.client.set_path_status(end, PathStatus::Backup),
            Err(SetPathStatusError::NotNegotiated { .. })
        ));
        assert!(matches!(
            net.client_sets(end, PathStatus::Backup),
            Err(SetPathStatusError::NotNegotiated { .. })
        ));
        assert!(matches!(
            net.server.set_path_status(end, PathStatus::Backup),
            Err(SetPathStatusError::NotNegotiated { .. })
        ));
        assert!(matches!(
            net.client.path_statuses(end),
            Err(ReadPathStatusesError::NotNegotiated { .. })
        ));
        assert!(matches!(
            net.server.path_statuses(end),
            Err(ReadPathStatusesError::NotNegotiated { .. })
        ));
    }
}

// Nothing tells the client whether the server supports multipath before the
// server answers. The server learns the client's parameters with its first
// flight, but takes them only once it read it.
#[test]
fn a_status_waits_for_the_handshake_to_settle_whether_multipath_is_negotiated() {
    let net = Net::new(start_configured(
        multipath_args(Some(ADDITIONAL_PATH)),
        multipath_args(Some(ADDITIONAL_PATH)),
        Vec::new(),
        |_| {},
        link(),
        |_| {},
    ));
    assert!(matches!(
        net.client.set_path_status(PathId::ZERO, PathStatus::Backup),
        Err(SetPathStatusError::NegotiationPending { .. })
    ));
    assert!(matches!(
        net.client_sets(PathId::ZERO, PathStatus::Backup),
        Err(SetPathStatusError::NegotiationPending { .. })
    ));
    assert!(matches!(
        net.client.path_statuses(PathId::ZERO),
        Err(ReadPathStatusesError::NegotiationPending { .. })
    ));
    assert!(matches!(
        net.server.set_path_status(PathId::ZERO, PathStatus::Backup),
        Err(SetPathStatusError::NegotiationPending { .. })
    ));
    assert!(matches!(
        net.server.path_statuses(PathId::ZERO),
        Err(ReadPathStatusesError::NegotiationPending { .. })
    ));

    // The server negotiated multipath, and the handshake is not complete.
    let answer = net.poll_server();
    assert!(!answer.is_empty(), "the server answers the first flight");
    net.server
        .set_path_status(PathId::ZERO, PathStatus::Backup)
        .unwrap();
    assert_eq!(
        net.server.path_statuses(PathId::ZERO).unwrap(),
        statuses(Some(PathStatus::Backup), None)
    );
    for sent in answer {
        net.pair.client_routing.deliver(sent.datagram, &sent.target);
    }
    net.run(30, Cuts::default());
    net.client
        .set_path_status(PathId::ZERO, PathStatus::Backup)
        .unwrap();
}

// Whatever the server answers, a client that does not offer multipath gets none.
#[test]
fn an_endpoint_that_does_not_offer_multipath_refuses_statuses_before_the_handshake_settles() {
    let net = Net::new(start_configured(
        multipath_args(None),
        multipath_args(Some(ADDITIONAL_PATH)),
        Vec::new(),
        |_| {},
        link(),
        |_| {},
    ));
    assert!(matches!(
        net.client.set_path_status(PathId::ZERO, PathStatus::Backup),
        Err(SetPathStatusError::NotNegotiated { .. })
    ));
    assert!(matches!(
        net.client.path_statuses(PathId::ZERO),
        Err(ReadPathStatusesError::NotNegotiated { .. })
    ));
}

// The first status frame is lost, and so is the second, which replaces
// it: the connection finds both lost, and sends only the second again.
#[test]
fn only_the_latest_status_is_sent_again_after_a_loss() {
    let net = Net::prepared();
    let from = sent_count(Role::Client);

    net.client
        .set_path_status(ADDITIONAL_PATH, PathStatus::Backup)
        .unwrap();
    net.run(5, CUT_CLIENT);
    net.client
        .set_path_status(ADDITIONAL_PATH, PathStatus::Available)
        .unwrap();
    net.run(5, CUT_CLIENT);
    assert_eq!(
        net.server.path_statuses(ADDITIONAL_PATH).unwrap(),
        statuses(None, None)
    );

    let mut arrived = false;
    for _ in 0..2000 {
        net.step(Cuts::default());
        if net.server.path_statuses(ADDITIONAL_PATH).unwrap()
            == statuses(None, Some(PathStatus::Available))
        {
            arrived = true;
            break;
        }
    }
    assert!(arrived, "the latest status never arrived");
    net.run(500, Cuts::default());

    let sent = status_frames(Role::Client, from);
    let first = sent.iter().filter(|sent| sent.sequence == 0).count();
    let second = sent.iter().filter(|sent| sent.sequence == 1).count();
    assert_eq!(first, 1, "{sent:?}");
    assert!(second >= 2, "{sent:?}");
    assert!(
        sent.iter()
            .all(|sent| sent.path == ADDITIONAL_PATH && sent.sequence <= 1),
        "{sent:?}"
    );
    assert_eq!(
        net.server.path_statuses(ADDITIONAL_PATH).unwrap(),
        statuses(None, Some(PathStatus::Available))
    );
}

// The peer receives the newer status first, and the older one after it:
// the older one changes nothing (§4.3).
#[test]
fn a_status_frame_arriving_after_a_newer_one_is_ignored() {
    let net = Net::prepared();
    let from = sent_count(Role::Client);

    net.client
        .set_path_status(ADDITIONAL_PATH, PathStatus::Backup)
        .unwrap();
    let older = net.poll_client();
    advance_to(common::now() + ms(1));
    net.client
        .set_path_status(ADDITIONAL_PATH, PathStatus::Available)
        .unwrap();
    let newer = net.poll_client();
    assert_eq!(
        status_frames(Role::Client, from),
        [
            frame(ADDITIONAL_PATH, PathStatus::Backup, 0),
            frame(ADDITIONAL_PATH, PathStatus::Available, 1),
        ]
    );
    assert!(!older.is_empty() && !newer.is_empty());

    for sent in newer {
        net.pair.server_routing.deliver(sent.datagram, &sent.target);
    }
    net.poll_server();
    assert_eq!(
        net.server.path_statuses(ADDITIONAL_PATH).unwrap(),
        statuses(None, Some(PathStatus::Available))
    );
    for sent in older {
        net.pair.server_routing.deliver(sent.datagram, &sent.target);
    }
    net.poll_server();
    assert_eq!(
        net.server.path_statuses(ADDITIONAL_PATH).unwrap(),
        statuses(None, Some(PathStatus::Available))
    );
}

// Any path may carry the frame: path one's links are lost, and the frame
// for path one reaches the peer over path zero.
#[test]
fn the_status_of_a_path_can_travel_on_another_path() {
    let net = Net::open();
    net.client
        .set_path_status(ADDITIONAL_PATH, PathStatus::Backup)
        .unwrap();
    net.server
        .set_path_status(ADDITIONAL_PATH, PathStatus::Available)
        .unwrap();
    net.run(100, CUT_PATH_ONE);
    assert_eq!(
        net.server.path_statuses(ADDITIONAL_PATH).unwrap(),
        statuses(Some(PathStatus::Available), Some(PathStatus::Backup))
    );
    assert_eq!(
        net.client.path_statuses(ADDITIONAL_PATH).unwrap(),
        statuses(Some(PathStatus::Backup), Some(PathStatus::Available))
    );
}
