//! RFC 10069 §2.2 forbids new paths to a peer's handshake address when it disables migration.

use super::*;
use crate::fixtures::link_to;
use sakuya_connection::v1::application_handles::atomic_caps::{
    ProbeLinkPathCap, ProbeLinkPathError,
};
use sakuya_connection_multipath::application::{
    AbandonPaths, OpenPathWaitError, OpenPaths, TryOpenPathError,
};
use sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH;
use sakuya_wire_v1::transport_parameters::disable_active_migration::DisableActiveMigration;
use std::net::SocketAddr;

fn start_pair(disable_active_migration: bool) -> fixture::ExtConnected {
    fixture::start_configured(
        multipath_args(Some(ADDITIONAL_PATH)),
        multipath_args(Some(ADDITIONAL_PATH)),
        Vec::new(),
        |_| {},
        link_to(handshake_address()),
        |parameters| {
            if disable_active_migration {
                parameters.set(DisableActiveMigration);
            }
        },
    )
}

fn prepared_pair(disable_active_migration: bool) -> fixture::ExtConnected {
    may_await::prepare_path_on(fixture::confirm(start_pair(disable_active_migration))).0
}

fn handshake_address() -> SocketAddr {
    ([192, 0, 2, 1], 443).into()
}

fn other_link() -> TestLink {
    TestLink(link_to(([192, 0, 2, 2], 443).into()))
}

#[test]
fn try_open_allows_the_handshake_address_when_migration_is_enabled() {
    let pair = prepared_pair(false);
    let handle = ConnectionHandle::new(Rc::clone(&pair.client));
    let opened = handle
        .try_open_path(TestLink(link_to(handshake_address())))
        .unwrap();
    assert_eq!(opened.id(), ADDITIONAL_PATH);
}

#[test]
fn try_open_rejects_the_handshake_address_without_claiming() {
    let pair = prepared_pair(true);
    let handle = ConnectionHandle::new(Rc::clone(&pair.client));
    assert!(matches!(
        handle.try_open_path(TestLink(link_to(handshake_address()))),
        Err(TryOpenPathError::HandshakeAddressForbidden { .. })
    ));
    let other_port = TestLink(link_to(([192, 0, 2, 1], 8443).into()));
    assert_eq!(
        handle.try_open_path(other_port).unwrap().id(),
        ADDITIONAL_PATH
    );
}

#[test]
fn waiting_open_rejects_the_handshake_address_without_claiming() {
    let pair = prepared_pair(true);
    let handle = ConnectionHandle::new(Rc::clone(&pair.client));
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    let blocked = pin!(handle.open_path(TestLink(link_to(handshake_address()))));
    assert!(matches!(
        blocked.poll(&mut cx),
        Poll::Ready(Err(OpenPathWaitError::HandshakeAddressForbidden { .. }))
    ));
    let allowed = pin!(handle.open_path(other_link()));
    let Poll::Ready(Ok(path)) = allowed.poll(&mut cx) else {
        panic!("the prepared path should still be available")
    };
    assert_eq!(path.id(), ADDITIONAL_PATH);
}

#[test]
fn claim_next_rejects_the_handshake_address_without_claiming() {
    let pair = prepared_pair(true);
    let handle = ConnectionHandle::new(Rc::clone(&pair.client));
    let claim = |link| {
        handle.lend_connection::<Cap<ClaimPathCap<ClientChoices, ExtParts>>, (), _>(|loan| {
            match loan {
                ConnectionLoan::Live(guard) => guard.claim_next_and_add::<mock_ext::Part>(
                    mock_ext::MockAuth,
                    link,
                    CandidateLinkOptions::auto_activate(),
                ),
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            }
        })
    };
    assert!(matches!(
        claim(TestLink(link_to(handshake_address()))),
        Err(ClaimNextAndAddError::HandshakeAddressForbidden { .. })
    ));
    assert!(matches!(claim(other_link()), Ok(ADDITIONAL_PATH)));
}

#[test]
fn claim_by_id_rejects_the_handshake_address_without_claiming() {
    let pair = prepared_pair(true);
    let handle = ConnectionHandle::new(Rc::clone(&pair.client));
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
        claim(TestLink(link_to(handshake_address()))),
        Err(ClaimAndAddError::HandshakeAddressForbidden { .. })
    ));
    assert!(claim(other_link()).is_ok());
}

#[test]
fn the_peers_restriction_wakes_an_open_before_handshake_confirmation() {
    use sakuya_connection::{kind::Connection, v1::confirmation::HandshakeConfirmation};

    let pair = start_pair(true);
    let handle = ConnectionHandle::new(Rc::clone(&pair.client));
    let task = common::Outer::new();
    let mut open = pin!(handle.open_path(TestLink(link_to(handshake_address()))));
    assert!(task.poll(&mut open).is_pending());
    let before = task.wakes();
    // Stop at negotiation, before the server can process the client's
    // Finished and send HANDSHAKE_DONE. A flight can take several polls.
    let negotiated = (0..3000).any(|tick| {
        advance_to(ms(tick));
        native_link::poll_and_deliver(
            &pair.server_outer,
            &mut *pair.server_driver.borrow_mut(),
            &pair.client_routing,
            &pair.client_link,
        );
        native_link::poll_and_deliver(
            &pair.client_outer,
            &mut *pair.client_driver.borrow_mut(),
            &pair.server_routing,
            &pair.server_link,
        );
        pair.client
            .borrow_mut()
            .operate(
                &sakuya_connection::kind::Open::<ClientChoices, ExtParts>::at(),
                |view| {
                    ViewField::<multipath::paths::PathTableOf<ClientChoices>>::field(&view)
                        .is_negotiated()
                },
            )
            .unwrap()
            .unwrap()
    });
    assert!(negotiated, "no multipath negotiation within 3000 ms");
    let confirmed = pair
        .client
        .borrow_mut()
        .lend::<Connection<ClientChoices, ExtParts>, Cap<HandshakeConfirmation>, _>(
            &KeyAddress::here(),
            |confirmation| confirmation,
        )
        .unwrap();
    assert_eq!(confirmed, Some(HandshakeConfirmation::NotConfirmed));
    assert!(task.wakes() > before);
    assert!(matches!(
        task.poll(&mut open),
        Poll::Ready(Err(OpenPathWaitError::HandshakeAddressForbidden { .. }))
    ));
}

fn link_from(local: common::TestLocal, peer: SocketAddr) -> TestLink {
    let mut link = link_to(peer);
    link.local = local;
    TestLink(link)
}

fn switch(
    pair: &fixture::ExtConnected,
    path: PathId,
    link: TestLink,
) -> Result<(), ProbeLinkPathError> {
    ConnectionHandle::new(Rc::clone(&pair.client))
        .lend_connection::<Cap<ProbeLinkPathCap<ClientChoices, ExtParts>>, (), _>(|loan| match loan
        {
            ConnectionLoan::Live(guard) => guard.probe_and_switch(path, link),
            ConnectionLoan::Ended(_) => panic!("client must be live"),
        })
}

/// The local end of the handshake's link, and another one.
const LOCALS: [common::TestLocal; 2] = [0, 1];

/// The handshake address, also as the IPv4-mapped IPv6 address.
fn handshake_address_forms() -> [SocketAddr; 2] {
    [
        handshake_address(),
        "[::ffff:192.0.2.1]:443".parse().unwrap(),
    ]
}

fn elsewhere() -> SocketAddr {
    ([192, 0, 2, 3], 443).into()
}

#[test]
fn the_restriction_leaves_the_initial_path_its_handshake_local_end() {
    let pair = prepared_pair(true);
    let [handshake_local, other_local] = LOCALS;
    for peer in handshake_address_forms() {
        assert_eq!(
            switch(&pair, PathId::ZERO, link_from(other_local, peer)),
            Err(ProbeLinkPathError::ActiveMigrationDisabled),
            "{peer}"
        );
        assert_eq!(
            switch(&pair, PathId::ZERO, link_from(handshake_local, peer)),
            Ok(()),
            "{peer}"
        );
    }
    assert_eq!(
        switch(&pair, PathId::ZERO, link_from(other_local, elsewhere())),
        Ok(())
    );
}

/// An open additional path of a client whose peer disabled migration.
fn open_additional_path() -> (fixture::ExtConnected, PathId) {
    let pair = prepared_pair(true);
    let handle = ConnectionHandle::new(Rc::clone(&pair.client));
    let additional = handle.try_open_path(other_link()).unwrap().id();
    assert!(
        pair.client_outer
            .poll(&mut *pair.client_driver.borrow_mut())
            .is_pending()
    );
    (pair, additional)
}

#[track_caller]
fn assert_only_the_handshake_address_is_barred(pair: &fixture::ExtConnected, path: PathId) {
    for local in LOCALS {
        for peer in handshake_address_forms() {
            assert_eq!(
                switch(pair, path, link_from(local, peer)),
                Err(ProbeLinkPathError::ActiveMigrationDisabled),
                "{local} {peer}"
            );
        }
        assert_eq!(
            switch(pair, path, link_from(local, elsewhere())),
            Ok(()),
            "{local}"
        );
    }
}

#[test]
fn the_restriction_bars_an_additional_path_from_the_handshake_address_alone() {
    let (pair, additional) = open_additional_path();
    assert_only_the_handshake_address_is_barred(&pair, additional);
}

#[test]
fn the_restriction_outlives_the_initial_path() {
    let (pair, additional) = open_additional_path();
    ConnectionHandle::new(Rc::clone(&pair.client))
        .abandon_path(PathId::ZERO, APPLICATION_ABANDON_PATH);
    assert!(
        pair.client_outer
            .poll(&mut *pair.client_driver.borrow_mut())
            .is_pending()
    );
    assert_eq!(
        switch(&pair, PathId::ZERO, other_link()),
        Err(ProbeLinkPathError::SendSideEnded)
    );
    assert_only_the_handshake_address_is_barred(&pair, additional);
}

fn probe_for_part(pair: &fixture::ExtConnected, link: TestLink) -> Result<(), ProbeLinkPathError> {
    ConnectionHandle::new(Rc::clone(&pair.client))
        .lend_connection::<Cap<ProbeLinkPathCap<ClientChoices, ExtParts>>, (), _>(|loan| match loan
        {
            ConnectionLoan::Live(guard) => guard.probe_for_part::<mock_ext::Part>(
                mock_ext::MockAuth,
                PathId::ZERO,
                link,
                CandidateLinkOptions::probe_only(),
            ),
            ConnectionLoan::Ended(_) => panic!("client must be live"),
        })
}

/// The part that queues a candidate keeps to RFC 9000 §9 itself, for its
/// probes too.
#[test]
fn a_parts_probe_is_not_held_to_the_peers_restriction() {
    let pair = prepared_pair(true);
    let link = link_from(LOCALS[1], handshake_address());
    assert_eq!(probe_for_part(&pair, link), Ok(()));
}

#[test]
fn a_parts_candidate_does_not_make_its_local_end_the_handshakes() {
    let pair = prepared_pair(true);
    let other_local = LOCALS[1];
    assert_eq!(
        probe_for_part(&pair, link_from(other_local, elsewhere())),
        Ok(())
    );
    assert!(
        pair.client_outer
            .poll(&mut *pair.client_driver.borrow_mut())
            .is_pending()
    );
    assert_eq!(
        switch(
            &pair,
            PathId::ZERO,
            link_from(other_local, handshake_address())
        ),
        Err(ProbeLinkPathError::ActiveMigrationDisabled)
    );
}
