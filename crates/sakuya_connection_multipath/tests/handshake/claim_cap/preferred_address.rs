//! From the local address of the initial path, only that path's migration
//! leads to the server's preferred address (RFC 10069 §2.2). From another
//! one, a path to it only probes until it is validated (RFC 9000 §21.5.3).

use super::*;
use nitori_driver::nitori_hetero::sum::Sum3;
use sakuya_connection::v1::{
    amplification::AddressValidation::Validated, application_handles::atomic_caps::ProbeLinkPathCap,
};
use sakuya_connection_multipath::application::{
    AbandonPaths, OpenPathWaitError, OpenPaths, PathValidationError, TryOpenPathError,
};
use sakuya_link::BindingId;
use sakuya_wire_multipath::{
    error::{APPLICATION_ABANDON_PATH, PATH_UNSTABLE_OR_POOR},
    frame::Frame,
};
use sakuya_wire_v1::{
    connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken},
    frame::set::FrameKind as _,
    transport_error::TransportErrorCode,
    transport_parameters::preferred_address::{PreferredAddress, PreferredAddressFamilies},
};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

const PREFERRED: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 2), 443);
const PATH_TWO: PathId = PathId::new(2);

/// A new link from the local address `local`; the initial path's is 0.
fn link_from(local: common::TestLocal, peer: SocketAddr) -> TestLinkId {
    TestLinkId::new::<()>(local, common::address(peer), &BindingId::new())
}

fn to_preferred() -> TestLink {
    TestLink(link_from(0, PREFERRED.into()))
}

fn prepared_with(max_path: PathId) -> (fixture::ExtConnected, ConnectionId) {
    let pair = fixture::start_configured(
        multipath_args(Some(max_path)),
        multipath_args(Some(max_path)),
        Vec::new(),
        |_| {},
        link_from(0, ([192, 0, 2, 1], 443).into()),
        |parameters| {
            // The server gives the connection ID and its token itself.
            parameters.set(PreferredAddress {
                addresses: PreferredAddressFamilies::Ipv4(PREFERRED),
                connection_id: NonEmptyCid::new(ConnectionId::new(&[0xaa; 8]).unwrap()).unwrap(),
                stateless_reset_token: StatelessResetToken::new([0xbb; 16]),
            });
        },
    );
    may_await::prepare_path_on(fixture::confirm(pair))
}

fn prepared() -> (fixture::ExtConnected, ConnectionId) {
    prepared_with(ADDITIONAL_PATH)
}

/// Let both endpoints run for 1 ms. A server that `answers` receives what
/// goes to `target` over its link `answers`; otherwise that is lost.
fn step(pair: &fixture::ExtConnected, target: &TestLinkId, answers: Option<&TestLinkId>) {
    advance_to(common::now() + ms(1));
    pair.poll_client();
    let markings = common::take_sent_markings();
    for ((_, datagram), (over, _)) in common::take_sent().into_iter().zip(markings) {
        if over != *target {
            pair.server_routing.deliver(datagram, &pair.server_link);
        } else if let Some(server_link) = answers {
            pair.server_routing.deliver(datagram, server_link);
        }
    }
    pair.poll_server();
    let markings = common::take_sent_markings();
    for ((_, datagram), (over, _)) in common::take_sent().into_iter().zip(markings) {
        let link = if Some(&over) == answers {
            target
        } else {
            &pair.client_link
        };
        pair.client_routing.deliver(datagram, link);
    }
}

fn claim_next(
    pair: &fixture::ExtConnected,
    link: TestLink,
) -> Result<
    PathId,
    ClaimNextAndAddError<sakuya_connection::v1::CloseCauseOf<ClientChoices, ExtParts>>,
> {
    ConnectionHandle::new(Rc::clone(&pair.client))
        .unwrap()
        .lend_connection::<Cap<ClaimPathCap<ClientChoices, ExtParts>>, (), _>(|loan| match loan {
            ConnectionLoan::Live(guard) => guard.claim_next_and_add::<mock_ext::Part>(
                mock_ext::MockAuth,
                link,
                CandidateLinkOptions::auto_activate(),
            ),
            ConnectionLoan::Ended(_) => panic!("client must be live"),
        })
}

/// The error codes of the client's PATH_ABANDON frames for `path`.
fn abandons(path: PathId) -> Vec<TransportErrorCode> {
    let mut codes = Vec::new();
    for (level, _, _, payload) in common::events::sent_details(Role::Client) {
        if level != EncryptionLevel::OneRtt {
            continue;
        }
        for frame in Frames::new(&payload[..], PhantomData::<ExtParts>) {
            if let Sum3::V1(Frame::PathAbandon(frame)) = frame.unwrap()
                && frame.path_id().get() == path
            {
                codes.push(frame.error_code().get());
            }
        }
    }
    codes
}

#[test]
fn try_open_leaves_the_preferred_address_to_the_initial_paths_migration() {
    let (pair, _) = prepared();
    let handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    assert!(matches!(
        handle.try_open_path(to_preferred()),
        Err(TryOpenPathError::PreferredAddressRequiresMigration { .. })
    ));
    let other_port = TestLink(link_from(0, (*PREFERRED.ip(), 8443).into()));
    assert_eq!(
        handle.try_open_path(other_port.clone()).unwrap().id(),
        ADDITIONAL_PATH
    );
    pair.poll_client();
    assert_eq!(
        may_await::active_link_of_additional_path(&pair),
        Some(other_port.0)
    );
}

#[test]
fn waiting_open_leaves_the_preferred_address_to_the_initial_paths_migration() {
    let (pair, _) = prepared();
    let handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let task = common::Outer::new();
    assert!(matches!(
        task.poll(&mut pin!(handle.open_path(to_preferred()))),
        Poll::Ready(Err(
            OpenPathWaitError::PreferredAddressRequiresMigration { .. }
        ))
    ));
    let other = TestLink(link_from(0, ([192, 0, 2, 3], 443).into()));
    let Poll::Ready(Ok(path)) = task.poll(&mut pin!(handle.open_path(other))) else {
        panic!("the prepared path should still be available")
    };
    assert_eq!(path.id(), ADDITIONAL_PATH);
}

#[test]
fn claim_next_leaves_the_preferred_address_to_the_initial_paths_migration() {
    let (pair, _) = prepared();
    assert!(matches!(
        claim_next(&pair, to_preferred()),
        Err(ClaimNextAndAddError::PreferredAddressRequiresMigration { .. })
    ));
    let other_local = TestLink(link_from(1, PREFERRED.into()));
    assert!(matches!(
        claim_next(&pair, other_local),
        Ok(ADDITIONAL_PATH)
    ));
}

#[test]
fn claim_by_id_leaves_the_preferred_address_to_the_initial_paths_migration() {
    let (pair, _) = prepared();
    let handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let claim = |link| {
        handle.lend_connection::<Cap<ClaimPathCap<ClientChoices, ExtParts>>, (), _>(|loan| {
            match loan {
                ConnectionLoan::Live(guard) => guard.claim_and_add::<mock_ext::Part>(
                    mock_ext::MockAuth,
                    ADDITIONAL_PATH,
                    link,
                    CandidateLinkOptions::probe_only(),
                ),
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            }
        })
    };
    assert!(matches!(
        claim(to_preferred()),
        Err(ClaimAndAddError::PreferredAddressRequiresMigration { .. })
    ));
    assert!(claim(TestLink(link_from(1, PREFERRED.into()))).is_ok());
}

#[test]
fn a_path_from_another_local_address_only_probes_until_the_address_is_validated() {
    let (mut pair, client_cid) = prepared();
    let handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let target = link_from(1, PREFERRED.into());
    let sent_before = common::events::sent_details(Role::Client).len();
    let path = handle.try_open_path(TestLink(target.clone())).unwrap();
    assert_eq!(path.id(), ADDITIONAL_PATH);
    let task = common::Outer::new();
    let mut validated = pin!(path.validated());
    assert!(task.poll(&mut validated).is_pending());

    pair.poll_client();
    let challenge = may_await::take_challenge_on_link(&pair, &target, &mut None)
        .expect("the client probes the preferred address");
    let sent = common::events::sent_details(Role::Client);
    for (_, _, _, payload) in &sent[sent_before..] {
        for frame in Frames::new(&payload[..], PhantomData::<ExtParts>) {
            if let Sum3::V0(frame) = frame.unwrap() {
                assert!(frame.frame_type().is_probing(), "{:?}", frame.frame_type());
            } else {
                panic!("a multipath frame before the validation");
            }
        }
    }
    assert_eq!(may_await::active_link_of_additional_path(&pair), None);

    may_await::deliver_path_response(&mut pair, client_cid, 1000, &target, challenge);
    assert_eq!(may_await::link_validation(&pair, &target), Some(Validated));
    assert_eq!(
        may_await::active_link_of_additional_path(&pair),
        Some(target)
    );
    assert!(matches!(task.poll(&mut validated), Poll::Ready(Ok(()))));
    assert_eq!(abandons(ADDITIONAL_PATH), []);
}

#[test]
fn losing_the_preferred_address_candidate_abandons_the_opened_path() {
    let (pair, _) = prepared();
    let handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let target = link_from(1, PREFERRED.into());
    let path = handle.try_open_path(TestLink(target.clone())).unwrap();
    let task = common::Outer::new();
    let mut validated = pin!(path.validated());
    pair.poll_client();
    assert_eq!(may_await::active_link_of_additional_path(&pair), None);
    assert!(task.poll(&mut validated).is_pending());
    common::end_link(&target);
    pair.poll_client();
    assert!(matches!(
        task.poll(&mut validated),
        Poll::Ready(Err(PathValidationError::PathAbandoned))
    ));
    assert_eq!(abandons(ADDITIONAL_PATH), [PATH_UNSTABLE_OR_POOR]);
}

#[test]
fn an_opened_path_is_abandoned_when_the_preferred_address_does_not_answer() {
    let (pair, _) = prepared();
    let handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let target = link_from(1, PREFERRED.into());
    let path = handle.try_open_path(TestLink(target.clone())).unwrap();
    let task = common::Outer::new();
    let mut validated = pin!(path.validated());
    let mut failed = false;
    for _ in 0..10_000 {
        step(&pair, &target, None);
        assert_eq!(may_await::active_link_of_additional_path(&pair), None);
        if let Poll::Ready(result) = task.poll(&mut validated) {
            assert!(matches!(
                result,
                Err(PathValidationError::AddressNotValidated)
            ));
            failed = true;
            break;
        }
    }
    assert!(failed, "the validation did not give up within 10 s");
    step(&pair, &target, None);
    assert_eq!(abandons(ADDITIONAL_PATH), [PATH_UNSTABLE_OR_POOR]);
    assert!(
        task.poll(&mut pin!(handle.path_sending_stopped(ADDITIONAL_PATH)))
            .is_ready()
    );
}

#[test]
fn a_part_that_claims_a_path_decides_what_a_failed_validation_does_to_it() {
    let (pair, _) = prepared();
    let handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let target = link_from(1, PREFERRED.into());
    assert!(matches!(
        claim_next(&pair, TestLink(target.clone())),
        Ok(ADDITIONAL_PATH)
    ));
    let task = common::Outer::new();
    let mut validated = pin!(handle.path_validated(ADDITIONAL_PATH));
    let failed = (0..10_000).any(|_| {
        step(&pair, &target, None);
        task.poll(&mut validated).is_ready()
    });
    assert!(failed, "the validation did not give up within 10 s");
    step(&pair, &target, None);
    assert_eq!(abandons(ADDITIONAL_PATH), []);
}

#[test]
fn a_path_opens_to_the_preferred_address_once_the_initial_path_migrated_there() {
    let (pair, _) = prepared();
    let handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let migrated = link_from(0, PREFERRED.into());
    let server_link = link();
    assert_eq!(
        handle.lend_connection::<Cap<ProbeLinkPathCap<ClientChoices, ExtParts>>, (), _>(|loan| {
            match loan {
                ConnectionLoan::Live(guard) => {
                    guard.probe_and_switch(PathId::ZERO, TestLink(migrated.clone()))
                }
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            }
        }),
        Ok(())
    );
    // Until the migration is done, the address is still its own.
    assert!(matches!(
        handle.try_open_path(to_preferred()),
        Err(TryOpenPathError::PreferredAddressRequiresMigration { .. })
    ));
    let is_migrated = (0..1_000).any(|_| {
        step(&pair, &migrated, Some(&server_link));
        pair.client
            .borrow_mut()
            .operate(
                &sakuya_connection::kind::SendSide::<ClientChoices, ExtParts>::at(PathId::ZERO),
                |view| ViewField::<ActiveLinkPath<TestLinkId>>::field(&view).is_active(&migrated),
            )
            .unwrap()
            .unwrap()
    });
    assert!(is_migrated, "the initial path did not migrate within 1 s");

    let opened = to_preferred();
    let path = handle.try_open_path(opened.clone()).unwrap();
    assert_eq!(path.id(), ADDITIONAL_PATH);
    pair.poll_client();
    assert_eq!(
        may_await::active_link_of_additional_path(&pair),
        Some(opened.0)
    );
}

#[test]
fn a_path_to_the_preferred_address_probes_first_once_the_initial_path_is_abandoned() {
    let (pair, _) = prepared_with(PATH_TWO);
    let handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let first = link_from(0, ([192, 0, 2, 3], 443).into());
    let server_link = link();
    handle.try_open_path(TestLink(first.clone())).unwrap();
    for _ in 0..200 {
        step(&pair, &first, Some(&server_link));
    }
    assert!(matches!(
        handle.try_open_path(to_preferred()),
        Err(TryOpenPathError::PreferredAddressRequiresMigration { .. })
    ));

    handle.abandon_path(PathId::ZERO, APPLICATION_ABANDON_PATH);
    pair.poll_client();
    common::take_sent();
    common::take_sent_markings();
    let opened = to_preferred();
    let path = handle.try_open_path(opened.clone()).unwrap();
    assert_eq!(path.id(), PATH_TWO);
    pair.poll_client();
    let active = pair
        .client
        .borrow_mut()
        .operate(
            &sakuya_connection::kind::SendSide::<ClientChoices, ExtParts>::at(PATH_TWO),
            |view| {
                ViewField::<ActiveLinkPath<TestLinkId>>::field(&view)
                    .link()
                    .cloned()
            },
        )
        .unwrap()
        .expect("path two is prepared");
    assert_eq!(active, None);
    let markings = common::take_sent_markings();
    assert!(markings.iter().any(|(over, _)| *over == opened.0));
}
