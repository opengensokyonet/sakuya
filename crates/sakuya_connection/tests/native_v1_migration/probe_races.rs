//! Regression tests for H1 (duplicate `ProbeLinkPathCap` in one borrow)
//! and M1 (back-to-back `AutoActivate` `probe_and_switch` supersession).

use std::rc::Rc;

use nitori_driver::need::{Cap, SequentialNeeds};
use nitori_hetero::List;
use sakuya_connection::{
    share::SoleLogicalPath,
    v1::application_handles::{
        atomic_caps::ProbeLinkPathCap, connection::ConnectionHandle, entry::ConnectionLoan,
    },
};
use sakuya_wire_v1::{frame::Frame, packet_number::PacketNumber};

use super::connection::{ObservedLinkPathRole, Parts};
use super::probe::{
    OTHER_LOCAL, WaitClientChoices, WaitPair, client_active_link, client_link_role,
    decrypt_client_1rtt_frames, decrypt_server_1rtt_frames, link_from,
    setup_wait_client_and_server, switch_to,
};
use crate::{
    common::{self, TestLink, TestLinkId, advance_to, ms},
    fixtures::link,
};

fn drive_probe_exchange(
    pair: &WaitPair,
    client_probe_link: &TestLinkId,
    server_probe_link: &TestLinkId,
    server_largest: &mut Option<PacketNumber>,
    client_largest: &mut Option<PacketNumber>,
) -> (bool, bool) {
    let mut saw_challenge = false;
    let mut saw_response = false;
    {
        assert!(
            pair.client_outer
                .poll(&mut *pair.client_driver.borrow_mut())
                .is_pending()
        );
        let sent = common::take_sent();
        let markings = common::take_sent_markings();
        let mut s = pair.server.borrow_mut();
        for ((_, datagram), (tx_link, _)) in sent.into_iter().zip(markings) {
            if &tx_link == client_probe_link {
                let frames = decrypt_server_1rtt_frames(&mut s, &datagram, server_largest);
                if frames.iter().any(|f| matches!(f, Frame::PathChallenge(_))) {
                    saw_challenge = true;
                }
                pair.server_routing.deliver(datagram, server_probe_link);
            }
        }
    }
    {
        assert!(
            pair.server_outer
                .poll(&mut *pair.server_driver.borrow_mut())
                .is_pending()
        );
        let sent = common::take_sent();
        let markings = common::take_sent_markings();
        let mut c = pair.client.borrow_mut();
        for ((_, datagram), (tx_link, _)) in sent.into_iter().zip(markings) {
            if &tx_link == server_probe_link {
                let frames = decrypt_client_1rtt_frames(&mut c, &datagram, client_largest);
                if frames.iter().any(|f| matches!(f, Frame::PathResponse(_))) {
                    saw_response = true;
                }
                pair.client_routing.deliver(datagram, client_probe_link);
            }
        }
    }
    (saw_challenge, saw_response)
}

#[test]
fn sequential_needs_duplicate_probe_and_switch_does_not_panic() {
    let pair = setup_wait_client_and_server(false);
    pair.drive_until_confirmed_with_spares();
    let client_handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let target_link = link();

    let result = client_handle.lend_connection::<SequentialNeeds<
        List![
            Cap<ProbeLinkPathCap<WaitClientChoices, Parts>>,
            Cap<ProbeLinkPathCap<WaitClientChoices, Parts>>,
        ],
    >, (), _>(|loan| match loan {
        ConnectionLoan::Live(steps) => {
            let (first, next) = steps.next(|guard| {
                guard.probe_and_switch(SoleLogicalPath, TestLink(target_link.clone()))
            });
            let (second, _) = next.next(|guard| {
                guard.probe_and_switch(SoleLogicalPath, TestLink(target_link.clone()))
            });
            (first, second)
        }
        ConnectionLoan::Ended(_) => panic!("client must be live"),
    });
    assert_eq!(result, (Ok(()), Ok(())));

    let server_probe_link = link();
    let mut server_largest = None;
    let mut client_largest = None;
    let mut switched = false;
    for _ in 0..30 {
        advance_to(common::now() + ms(1));
        drive_probe_exchange(
            &pair,
            &target_link,
            &server_probe_link,
            &mut server_largest,
            &mut client_largest,
        );
        let mut c = pair.client.borrow_mut();
        if client_active_link(&mut c) == Some(target_link.clone()) {
            switched = true;
            break;
        }
    }
    assert!(
        switched,
        "client driver stayed live and switched to target_link without panicking"
    );
}

#[test]
fn back_to_back_probe_and_switch_does_not_revert_to_earlier_link() {
    let pair = setup_wait_client_and_server(false);
    pair.drive_until_confirmed_with_spares();
    let client_handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let link1 = link();
    let link2 = link();

    let r1 = client_handle
        .lend_connection::<Cap<ProbeLinkPathCap<WaitClientChoices, Parts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.probe_and_switch(SoleLogicalPath, TestLink(link1.clone()))
                }
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            },
        );
    assert_eq!(r1, Ok(()));
    assert!(
        pair.client_outer
            .poll(&mut *pair.client_driver.borrow_mut())
            .is_pending()
    );

    // Queue link1's challenge datagrams on server without delivering response back yet.
    let s_link1 = link();
    let mut server_largest = None;
    for ((_, datagram), (tx_link, _)) in common::take_sent()
        .into_iter()
        .zip(common::take_sent_markings())
    {
        if tx_link == link1 {
            let _ = decrypt_server_1rtt_frames(
                &mut pair.server.borrow_mut(),
                &datagram,
                &mut server_largest,
            );
            pair.server_routing.deliver(datagram, &s_link1);
        }
    }
    assert!(
        pair.server_outer
            .poll(&mut *pair.server_driver.borrow_mut())
            .is_pending()
    );
    let delayed_responses: Vec<_> = common::take_sent()
        .into_iter()
        .zip(common::take_sent_markings())
        .filter_map(|((_, datagram), (tx_link, _))| (tx_link == s_link1).then_some(datagram))
        .collect();
    assert!(
        !delayed_responses.is_empty(),
        "server prepared PATH_RESPONSE for link1"
    );

    // Before link1 validates, start a second probe_and_switch on link2.
    advance_to(common::now() + ms(1));
    let r2 = client_handle
        .lend_connection::<Cap<ProbeLinkPathCap<WaitClientChoices, Parts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.probe_and_switch(SoleLogicalPath, TestLink(link2.clone()))
                }
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            },
        );
    assert_eq!(r2, Ok(()));

    let s_link2 = link();
    let mut client_largest = None;
    let mut link2_active = false;
    for _ in 0..30 {
        advance_to(common::now() + ms(1));
        drive_probe_exchange(
            &pair,
            &link2,
            &s_link2,
            &mut server_largest,
            &mut client_largest,
        );
        let mut c = pair.client.borrow_mut();
        if client_active_link(&mut c) == Some(link2.clone()) {
            link2_active = true;
            break;
        }
    }
    assert!(link2_active, "link2 validated and became active");

    // Now deliver link1's delayed PATH_RESPONSE: active link MUST remain link2.
    advance_to(common::now() + ms(1));
    for datagram in delayed_responses {
        pair.client_routing.deliver(datagram, &link1);
    }
    assert!(
        pair.client_outer
            .poll(&mut *pair.client_driver.borrow_mut())
            .is_pending()
    );
    let mut c = pair.client.borrow_mut();
    assert_eq!(
        client_active_link(&mut c),
        Some(link2.clone()),
        "late PATH_RESPONSE on superseded link1 must not revert active link"
    );
    assert_eq!(
        client_link_role(&mut c, &link2),
        Some(ObservedLinkPathRole::Active)
    );
}

#[test]
fn preferred_address_switches_only_after_the_peer_answers_its_challenge() {
    use sakuya_connection::v1::preferred_address::{
        ClientMigration, probe::PreferredAddressOutcome,
    };
    use sakuya_wire_v1::transport_parameters::preferred_address::PreferredAddressFamilies;

    let address = "192.0.2.1:4433".parse().unwrap();
    // disable_active_migration cannot prevent the server's own offer.
    let pair = super::probe::setup_wait_pair(true, Some(address));
    let mut client = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let mut observer = client.clone();
    pair.drive_until_confirmed_with_spares();
    assert_eq!(
        client.peer_preferred_address().unwrap(),
        Some(PreferredAddressFamilies::Ipv4(address))
    );
    let target = TestLinkId::new::<()>(
        0,
        common::address(address.into()),
        &pair.client_link.binding,
    );
    let probe = client
        .probe_preferred_address(TestLink(target.clone()))
        .unwrap()
        .unwrap();
    let other = observer.pending_preferred_address_probe().unwrap().unwrap();
    assert!(other.same_attempt(&probe));
    assert_eq!(
        client_active_link(&mut pair.client.borrow_mut()),
        Some(pair.client_link.clone())
    );
    let server_link = link();
    let mut server_largest = None;
    let mut client_largest = None;
    let mut challenged = false;
    let mut answered = false;
    for _ in 0..100 {
        advance_to(common::now() + ms(1));
        let (challenge, response) = drive_probe_exchange(
            &pair,
            &target,
            &server_link,
            &mut server_largest,
            &mut client_largest,
        );
        challenged |= challenge;
        if !answered {
            assert!(probe.outcome().is_none());
            assert_eq!(
                client_active_link(&mut pair.client.borrow_mut()),
                Some(pair.client_link.clone())
            );
        }
        answered |= response;
        if other.outcome().is_some() {
            break;
        }
    }
    assert!(challenged && answered);
    assert_eq!(
        client_active_link(&mut pair.client.borrow_mut()),
        Some(target.clone())
    );
    let result = probe
        .outcome()
        .expect("the response validated the candidate");
    assert!(matches!(&*result, PreferredAddressOutcome::Switched {
        address_validated_at, switched_at, minimum_validated_at
    } if address_validated_at <= switched_at && address_validated_at <= minimum_validated_at));
    assert!(std::sync::Arc::ptr_eq(&result, &other.outcome().unwrap()));
    assert!(client.pending_preferred_address_probe().unwrap().is_none());
    let duplicate = TestLinkId::new::<()>(0, target.peer, &target.binding);
    assert!(
        client
            .probe_preferred_address(TestLink(duplicate))
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_disabled_peer_allows_another_local_end_to_the_preferred_address_after_the_move() {
    use sakuya_connection::v1::{
        application_handles::atomic_caps::ProbeLinkPathError, preferred_address::ClientMigration,
    };

    let address = "192.0.2.1:4433".parse().unwrap();
    let pair = super::probe::setup_wait_pair(true, Some(address));
    pair.drive_until_confirmed_with_spares();
    let target = TestLinkId::new::<()>(
        0,
        common::address(address.into()),
        &pair.client_link.binding,
    );
    let probe = ConnectionHandle::new(Rc::clone(&pair.client))
        .unwrap()
        .probe_preferred_address(TestLink(target.clone()))
        .unwrap()
        .unwrap();
    let server_link = link();
    let mut server_largest = None;
    let mut client_largest = None;
    for _ in 0..100 {
        advance_to(common::now() + ms(1));
        drive_probe_exchange(
            &pair,
            &target,
            &server_link,
            &mut server_largest,
            &mut client_largest,
        );
        if probe.outcome().is_some() {
            break;
        }
    }
    assert_eq!(
        client_active_link(&mut pair.client.borrow_mut()),
        Some(target.clone())
    );
    assert_eq!(
        switch_to(&pair, &link_from(OTHER_LOCAL, target.peer)),
        Ok(())
    );
    // The entry keeps the handshake address barred after the move too.
    assert_eq!(
        switch_to(&pair, &link_from(OTHER_LOCAL, pair.client_link.peer)),
        Err(ProbeLinkPathError::ActiveMigrationDisabled)
    );
}

#[test]
fn a_competing_migration_supersedes_the_pending_preferred_address_probe() {
    use sakuya_connection::v1::preferred_address::{
        ClientMigration, probe::PreferredAddressOutcome,
    };
    let address = "192.0.2.1:4433".parse().unwrap();
    let pair = super::probe::setup_wait_pair(false, Some(address));
    pair.drive_until_confirmed_with_spares();
    let mut client = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let target = TestLinkId::new::<()>(
        0,
        common::address(address.into()),
        &pair.client_link.binding,
    );
    let probe = client
        .probe_preferred_address(TestLink(target))
        .unwrap()
        .unwrap();
    assert!(probe.outcome().is_none());
    let at = common::now() + ms(1);
    advance_to(at);
    client.lend_connection::<Cap<ProbeLinkPathCap<WaitClientChoices, Parts>>, (), _>(|loan| {
        match loan {
            ConnectionLoan::Live(guard) => guard
                .probe_and_switch(SoleLogicalPath, TestLink(link()))
                .unwrap(),
            ConnectionLoan::Ended(_) => panic!("client must be live"),
        }
    });
    let result = probe
        .outcome()
        .expect("the newer probe superseded this one");
    assert!(matches!(&*result, PreferredAddressOutcome::Superseded { at: time } if *time == at));
    assert!(client.pending_preferred_address_probe().unwrap().is_none());
}

#[test]
fn superseded_preferred_address_candidate_ends_when_validation_succeeds() {
    use sakuya_connection::v1::preferred_address::{
        ClientMigration, probe::PreferredAddressOutcome,
    };

    let address = "192.0.2.1:4433".parse().unwrap();
    let pair = super::probe::setup_wait_pair(false, Some(address));
    pair.drive_until_confirmed_with_spares();
    let mut client = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let target = TestLinkId::new::<()>(
        0,
        common::address(address.into()),
        &pair.client_link.binding,
    );
    let probe = client
        .probe_preferred_address(TestLink(target.clone()))
        .unwrap()
        .unwrap();
    assert!(probe.outcome().is_none());
    assert!(
        pair.client_outer
            .poll(&mut *pair.client_driver.borrow_mut())
            .is_pending()
    );

    // Hold target's PATH_CHALLENGE in flight before starting a competing migration.
    let mut delayed_challenges = Vec::new();
    for ((_, datagram), (tx_link, _)) in common::take_sent()
        .into_iter()
        .zip(common::take_sent_markings())
    {
        if tx_link == target {
            delayed_challenges.push(datagram);
        }
    }
    assert!(
        !delayed_challenges.is_empty(),
        "client sent PATH_CHALLENGE on target"
    );

    // Start a competing probe_and_switch on link2, superseding the preferred-address probe.
    let superseded_at = common::now() + ms(1);
    advance_to(superseded_at);
    let link2 = link();
    let r2 =
        client.lend_connection::<Cap<ProbeLinkPathCap<WaitClientChoices, Parts>>, (), _>(|loan| {
            match loan {
                ConnectionLoan::Live(guard) => {
                    guard.probe_and_switch(SoleLogicalPath, TestLink(link2.clone()))
                }
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            }
        });
    assert_eq!(r2, Ok(()));
    let outcome = probe
        .outcome()
        .expect("competing migration must supersede the preferred-address probe");
    assert!(matches!(
        &*outcome,
        PreferredAddressOutcome::Superseded { at } if *at == superseded_at
    ));

    // Validate link2 and switch to it.
    let s_link2 = link();
    let mut server_largest = None;
    let mut client_largest = None;
    let mut link2_active = false;
    for _ in 0..30 {
        advance_to(common::now() + ms(1));
        drive_probe_exchange(
            &pair,
            &link2,
            &s_link2,
            &mut server_largest,
            &mut client_largest,
        );
        let mut c = pair.client.borrow_mut();
        if client_active_link(&mut c) == Some(link2.clone()) {
            link2_active = true;
            break;
        }
    }
    assert!(link2_active, "link2 validated and became active");
    assert!(
        !client.can_probe_preferred_address(&link2).unwrap(),
        "while superseded target is still retiring, a new preferred-address probe is blocked"
    );

    // Now deliver target's delayed PATH_CHALLENGE to the server and return the
    // server's PATH_RESPONSE so validation succeeds on the superseded candidate.
    advance_to(common::now() + ms(1));
    let s_target = link();
    let mut saw_target_challenge = false;
    for datagram in delayed_challenges {
        let frames = decrypt_server_1rtt_frames(
            &mut pair.server.borrow_mut(),
            &datagram,
            &mut server_largest,
        );
        if frames.iter().any(|f| matches!(f, Frame::PathChallenge(_))) {
            saw_target_challenge = true;
        }
        pair.server_routing.deliver(datagram, &s_target);
    }
    assert!(saw_target_challenge, "held datagram carried PATH_CHALLENGE");
    assert!(
        pair.server_outer
            .poll(&mut *pair.server_driver.borrow_mut())
            .is_pending()
    );
    let mut saw_target_response = false;
    let target_responses: Vec<_> = common::take_sent()
        .into_iter()
        .zip(common::take_sent_markings())
        .filter_map(|((_, datagram), (tx_link, _))| {
            if tx_link == s_target {
                let frames = decrypt_client_1rtt_frames(
                    &mut pair.client.borrow_mut(),
                    &datagram,
                    &mut client_largest,
                );
                if frames.iter().any(|f| matches!(f, Frame::PathResponse(_))) {
                    saw_target_response = true;
                }
                Some(datagram)
            } else {
                None
            }
        })
        .collect();
    assert!(
        saw_target_response && !target_responses.is_empty(),
        "server answered target's delayed PATH_CHALLENGE with PATH_RESPONSE"
    );

    advance_to(common::now() + ms(1));
    for datagram in target_responses {
        pair.client_routing.deliver(datagram, &target);
    }
    for _ in 0..3 {
        assert!(
            pair.client_outer
                .poll(&mut *pair.client_driver.borrow_mut())
                .is_pending()
        );
    }

    {
        let mut c = pair.client.borrow_mut();
        assert_eq!(
            client_active_link(&mut c),
            Some(link2.clone()),
            "superseded preferred-address candidate must not revert active link"
        );
        assert_eq!(
            client_link_role(&mut c, &target),
            None,
            "superseded preferred-address candidate must end once its validation concludes"
        );
    }
    assert!(
        client.can_probe_preferred_address(&link2).unwrap(),
        "ending the superseded candidate must allow probing the preferred address again"
    );
}
