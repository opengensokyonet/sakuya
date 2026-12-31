//! Integration tests for `ClaimPathCap` through `ConnectionHandle::lend_connection`.

use core::{marker::PhantomData, pin::pin, task::Poll};
use std::{rc::Rc, time::Duration};

use nitori_driver::{driver::ViewField, need::Cap, structure::KeyAddress};
use sakuya_connection::{
    kind::LinkEntry,
    prelude::*,
    role::ActiveLinkPath,
    v1::{
        amplification::{AddressValidation, AntiAmplification},
        application_handles::{
            atomic_caps::CandidateLinkOptions, connection::ConnectionHandle, entry::ConnectionLoan,
        },
        link::LinkFacts,
    },
};
use sakuya_connection_multipath::{
    self as multipath,
    application::PathValidated,
    paths::{
        ClaimPathCap, PathIdStatus,
        claim::{
            ClaimAndAddError, ClaimNextAndAddError, ClaimPathError, OpenPathBlocked,
            OpenPathBlockedError, OpenPathError,
        },
    },
};
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::{encryption_level::EncryptionLevel, frame::set::Frames, role::Role};

use super::{
    ADDITIONAL_PATH, TestLink, TestLinkId, advance_to, common, link, ms, multipath_args,
    native_link,
};

#[path = "claim_cap/before_active.rs"]
mod before_active;
#[path = "claim_cap/fixture.rs"]
pub(super) mod fixture;
#[path = "claim_cap/handshake_address.rs"]
mod handshake_address;
#[path = "claim_cap/late_validation.rs"]
mod late_validation;
#[path = "claim_cap/may_await.rs"]
mod may_await;
#[path = "claim_cap/may_await_edge.rs"]
mod may_await_edge;
#[path = "claim_cap/prechecks.rs"]
mod prechecks;
#[path = "claim_cap/preferred_address.rs"]
mod preferred_address;
#[path = "claim_cap/receive_capacity.rs"]
mod receive_capacity;
#[path = "claim_cap/two_fallbacks.rs"]
mod two_fallbacks;
pub use fixture::mock_ext;
use fixture::{
    ExtClientChoices as ClientChoices, ExtParts, ExtServerChoices as ServerChoices,
    connect_with_ext,
};

#[test]
fn claim_next_and_add_blocked_triggers_paths_blocked_via_path_control_pending() {
    let pair = connect_with_ext(
        multipath_args(Some(ADDITIONAL_PATH)),
        multipath_args(Some(PathId::ZERO)),
    );
    let client_handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    // A wake left over from the handshake could mask a missing wake here.
    let quiet = (0..50).any(|_| {
        let before = pair.client_outer.wakes();
        pair.poll_client();
        pair.client_outer.wakes() == before
    });
    let wakes = pair.client_outer.wakes();
    assert!(quiet, "the client did not settle after {wakes} wakes");
    let sent_before = common::events::sent_details(Role::Client).len();

    let blocked = client_handle
        .lend_connection::<Cap<ClaimPathCap<ClientChoices, ExtParts>>, (), _>(|loan| match loan {
            ConnectionLoan::Live(guard) => guard.claim_next_and_add::<mock_ext::Part>(
                mock_ext::MockAuth,
                TestLink(link()),
                CandidateLinkOptions::auto_activate(),
            ),
            ConnectionLoan::Ended(_) => panic!("client must be live"),
        });
    assert!(matches!(
        blocked,
        Err(ClaimNextAndAddError::Claim {
            source: OpenPathError::Blocked {
                source: OpenPathBlockedError {
                    reason: OpenPathBlocked::PeerPathLimit
                }
            }
        })
    ));

    assert!(
        pair.client_outer.wakes() > wakes,
        "the hint wakes the client"
    );
    // Woken via PathControlPending -> sender writes PATHS_BLOCKED(0).
    advance_to(common::now() + ms(1));
    pair.poll_client();
    let saw_paths_blocked = common::events::sent_details(Role::Client)
        .into_iter()
        .skip(sent_before)
        .filter(|(level, _, _, _)| *level == EncryptionLevel::OneRtt)
        .any(|(_, _, _, payload)| {
            Frames::new(&payload[..], PhantomData::<ExtParts>).any(|frame| {
                matches!(
                    frame.unwrap(),
                    nitori_driver::nitori_hetero::sum::Sum3::V1(
                        sakuya_wire_multipath::frame::Frame::PathsBlocked(f)
                    ) if f.maximum_path_id().get() == PathId::ZERO
                )
            })
        });
    assert!(
        saw_paths_blocked,
        "client did not emit PATHS_BLOCKED after claim_next_and_add woke PathControlPending"
    );
}

#[test]
fn claim_next_and_add_and_claim_and_add_validate_and_activate_new_path() {
    let pair = connect_with_ext(
        multipath_args(Some(ADDITIONAL_PATH)),
        multipath_args(Some(ADDITIONAL_PATH)),
    );
    let client_handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let server_handle = ConnectionHandle::new(Rc::clone(&pair.server)).unwrap();

    // Wait until both sides have prepared path 1 and exchanged its PATH_NEW_CONNECTION_IDs.
    let mut ready_to_claim = false;
    for _tick in 1..=200 {
        advance_to(common::now() + ms(1));
        {
            let mut s = pair.server_driver.borrow_mut();
            native_link::poll_and_deliver(
                &pair.server_outer,
                &mut *s,
                &pair.client_routing,
                &pair.client_link,
            );
        }
        {
            let mut c = pair.client_driver.borrow_mut();
            native_link::poll_and_deliver(
                &pair.client_outer,
                &mut *c,
                &pair.server_routing,
                &pair.server_link,
            );
        }
        let c_has_peer_cid = pair
            .client
            .borrow_mut()
            .operate(
                &sakuya_connection::kind::SendSide::<ClientChoices, ExtParts>::at(ADDITIONAL_PATH),
                |view| {
                    let ids = ViewField::<
                        sakuya_connection::v1::connection_ids::PathDestinationConnectionIdsOf<
                            ClientChoices,
                        >,
                    >::field(&view);
                    <common::TestDestinationConnectionIds as sakuya_connection::connection_id::DestinationConnectionIdStrategy<
                        TestLinkId,
                        Duration,
                        common::TestResetTokenRegistrar,
                    >>::offer(ids.destination(), &pair.client_link)
                        .next()
                        .is_some()
                },
            )
            .unwrap()
            .unwrap_or(false);
        let s_has_peer_cid = pair
            .server
            .borrow_mut()
            .operate(
                &sakuya_connection::kind::SendSide::<ServerChoices, ExtParts>::at(ADDITIONAL_PATH),
                |view| {
                    let ids = ViewField::<
                        sakuya_connection::v1::connection_ids::PathDestinationConnectionIdsOf<
                            ServerChoices,
                        >,
                    >::field(&view);
                    <common::TestDestinationConnectionIds as sakuya_connection::connection_id::DestinationConnectionIdStrategy<
                        TestLinkId,
                        Duration,
                        common::TestResetTokenRegistrar,
                    >>::offer(ids.destination(), &pair.server_link)
                        .next()
                        .is_some()
                },
            )
            .unwrap()
            .unwrap_or(false);
        if c_has_peer_cid && s_has_peer_cid {
            ready_to_claim = true;
            break;
        }
    }
    assert!(
        ready_to_claim,
        "both sides prepared path 1 and exchanged CIDs"
    );
    common::take_sent();
    common::take_sent_markings();

    // Server claim_and_add error checks: Taken (PathId::ZERO) and NotPrepared (PathId::new(2)).
    let taken = server_handle.lend_connection::<Cap<ClaimPathCap<ServerChoices, ExtParts>>, (), _>(
        |loan| match loan {
            ConnectionLoan::Live(guard) => guard.claim_and_add::<mock_ext::Part>(
                mock_ext::MockAuth,
                PathId::ZERO,
                TestLink(link()),
                CandidateLinkOptions::probe_only(),
            ),
            ConnectionLoan::Ended(_) => panic!("server must be live"),
        },
    );
    assert!(matches!(
        taken,
        Err(ClaimAndAddError::Claim {
            source: ClaimPathError::Taken
        })
    ));

    let not_prepared = server_handle
        .lend_connection::<Cap<ClaimPathCap<ServerChoices, ExtParts>>, (), _>(|loan| match loan {
            ConnectionLoan::Live(guard) => guard.claim_and_add::<mock_ext::Part>(
                mock_ext::MockAuth,
                PathId::new(2),
                TestLink(link()),
                CandidateLinkOptions::probe_only(),
            ),
            ConnectionLoan::Ended(_) => panic!("server must be live"),
        });
    assert!(matches!(
        not_prepared,
        Err(ClaimAndAddError::Claim {
            source: ClaimPathError::NotPrepared
        })
    ));

    // Client claims path 1 and adds candidate with prepayment + peer_address_may_change + activate_on_validation.
    let new_client_link = link();
    let new_server_link = link();
    let claimed = client_handle
        .lend_connection::<Cap<ClaimPathCap<ClientChoices, ExtParts>>, (), _>(|loan| match loan {
            ConnectionLoan::Live(guard) => guard.claim_next_and_add::<mock_ext::Part>(
                mock_ext::MockAuth,
                TestLink(new_client_link.clone()),
                CandidateLinkOptions {
                    amplification_prepayment: 2400,
                    validation: Some(AddressValidation::NotValidated),
                    peer_address_may_change: true,
                    peer_switched_local_id: false,
                    activate_on_validation: true,
                },
            ),
            ConnectionLoan::Ended(_) => panic!("client must be live"),
        });
    assert!(matches!(claimed, Ok(ADDITIONAL_PATH)));

    // Read-only PathTable::paths() now reports Claimed.
    let c_status = pair
        .client
        .borrow_mut()
        .operate(
            &sakuya_connection::kind::Open::<ClientChoices, ExtParts>::at(),
            |view| {
                ViewField::<multipath::paths::PathTableOf<ClientChoices>>::field(&view)
                    .paths()
                    .unwrap()
                    .target(ADDITIONAL_PATH)
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        c_status,
        PathIdStatus::Live(multipath::paths::State::Claimed)
    );

    // Server answers by claiming path 1 and adding hole-punch candidate with prepayment + NotValidated + activate_on_validation.
    let server_claimed = server_handle
        .lend_connection::<Cap<ClaimPathCap<ServerChoices, ExtParts>>, (), _>(|loan| match loan {
            ConnectionLoan::Live(guard) => guard.claim_and_add::<mock_ext::Part>(
                mock_ext::MockAuth,
                ADDITIONAL_PATH,
                TestLink(new_server_link.clone()),
                CandidateLinkOptions {
                    amplification_prepayment: 2400,
                    validation: Some(AddressValidation::NotValidated),
                    peer_address_may_change: false,
                    peer_switched_local_id: false,
                    activate_on_validation: true,
                },
            ),
            ConnectionLoan::Ended(_) => panic!("server must be live"),
        });
    assert!(matches!(server_claimed, Ok(())));

    let entry_addr =
        KeyAddress::<sakuya_connection::kind::Connection<ClientChoices, ExtParts>, _>::child::<
            LinkEntry<ClientChoices, ExtParts>,
            _,
        >(new_client_link.clone());
    let (validation_before, credit_before) = pair
        .client
        .borrow_mut()
        .operate(&entry_addr, |view| {
            let validation = ViewField::<LinkFacts>::field(&view).validation;
            let credit = ViewField::<AntiAmplification>::field(&view).credit(validation);
            (validation, credit)
        })
        .unwrap()
        .unwrap();
    assert_eq!(validation_before, AddressValidation::NotValidated);
    assert_eq!(credit_before, Some(2400));

    // Drive bidirectional PATH_CHALLENGE / PATH_RESPONSE on the new link pair.
    let mut validated_fut = pin!(client_handle.path_validated(ADDITIONAL_PATH));
    let mut both_open = false;
    for _tick in 1..=100 {
        advance_to(common::now() + ms(1));
        {
            pair.poll_client();
            let sent = common::take_sent();
            let markings = common::take_sent_markings();
            for ((_, datagram), (tx_link, _)) in sent.into_iter().zip(markings) {
                let target_link = if tx_link == new_client_link {
                    &new_server_link
                } else {
                    &pair.server_link
                };
                pair.server_routing.deliver(datagram, target_link);
            }
        }
        {
            pair.poll_server();
            let sent = common::take_sent();
            let markings = common::take_sent_markings();
            for ((_, datagram), (tx_link, _)) in sent.into_iter().zip(markings) {
                let target_link = if tx_link == new_server_link {
                    &new_client_link
                } else {
                    &pair.client_link
                };
                pair.client_routing.deliver(datagram, target_link);
            }
        }
        let c_active = pair
            .client
            .borrow_mut()
            .operate(
                &sakuya_connection::kind::SendSide::<ClientChoices, ExtParts>::at(ADDITIONAL_PATH),
                |view| {
                    ViewField::<ActiveLinkPath<TestLinkId>>::field(&view)
                        .is_active(&new_client_link)
                },
            )
            .unwrap()
            .unwrap_or(false);
        let s_active = pair
            .server
            .borrow_mut()
            .operate(
                &sakuya_connection::kind::SendSide::<ServerChoices, ExtParts>::at(ADDITIONAL_PATH),
                |view| {
                    ViewField::<ActiveLinkPath<TestLinkId>>::field(&view)
                        .is_active(&new_server_link)
                },
            )
            .unwrap()
            .unwrap_or(false);
        if c_active && s_active {
            both_open = true;
            break;
        }
    }
    assert!(
        both_open,
        "both client and server candidates on path 1 activated automatically"
    );

    // Confirm path_validated future completes with Ok(()), and LinkEntry recorded NotValidated initially (now Validated).
    let val_res = pair.client_outer.poll(&mut validated_fut);
    assert!(matches!(val_res, Poll::Ready(Ok(()))));
    let entry_addr =
        KeyAddress::<sakuya_connection::kind::Connection<ClientChoices, ExtParts>, _>::child::<
            LinkEntry<ClientChoices, ExtParts>,
            _,
        >(new_client_link);
    let (validation, credit) = pair
        .client
        .borrow_mut()
        .operate(&entry_addr, |view| {
            let validation = ViewField::<LinkFacts>::field(&view).validation;
            let credit = ViewField::<AntiAmplification>::field(&view).credit(validation);
            (validation, credit)
        })
        .unwrap()
        .unwrap();
    assert_eq!(validation, AddressValidation::Validated);
    assert_eq!(credit, None);

    // Closing check: after close(), both claim_next_and_add and claim_and_add return ConnectionClosed.
    client_handle.close(common::AppClose(5));
    let c_closed = client_handle
        .lend_connection::<Cap<ClaimPathCap<ClientChoices, ExtParts>>, (), _>(|loan| match loan {
            ConnectionLoan::Live(guard) => guard.claim_next_and_add::<mock_ext::Part>(
                mock_ext::MockAuth,
                TestLink(link()),
                CandidateLinkOptions::auto_activate(),
            ),
            ConnectionLoan::Ended(_) => panic!("client remains live before poll"),
        });
    assert!(matches!(
        c_closed,
        Err(ClaimNextAndAddError::ConnectionClosed { .. })
    ));

    server_handle.close(common::AppClose(6));
    let s_closed = server_handle
        .lend_connection::<Cap<ClaimPathCap<ServerChoices, ExtParts>>, (), _>(|loan| match loan {
            ConnectionLoan::Live(guard) => guard.claim_and_add::<mock_ext::Part>(
                mock_ext::MockAuth,
                ADDITIONAL_PATH,
                TestLink(link()),
                CandidateLinkOptions::probe_only(),
            ),
            ConnectionLoan::Ended(_) => panic!("server remains live before poll"),
        });
    assert!(matches!(
        s_closed,
        Err(ClaimAndAddError::ConnectionClosed { .. })
    ));
}

#[test]
fn unprivileged_probe_and_switch_rejects_prepared_path_without_claiming_it() {
    use sakuya_connection::v1::application_handles::atomic_caps::{
        ProbeLinkPathCap, ProbeLinkPathError,
    };

    let pair = connect_with_ext(
        multipath_args(Some(ADDITIONAL_PATH)),
        multipath_args(Some(ADDITIONAL_PATH)),
    );
    // Drive until path 1 is Prepared on client.
    for _ in 1..=200 {
        advance_to(common::now() + ms(1));
        {
            let mut s = pair.server_driver.borrow_mut();
            native_link::poll_and_deliver(
                &pair.server_outer,
                &mut *s,
                &pair.client_routing,
                &pair.client_link,
            );
        }
        {
            let mut c = pair.client_driver.borrow_mut();
            native_link::poll_and_deliver(
                &pair.client_outer,
                &mut *c,
                &pair.server_routing,
                &pair.server_link,
            );
        }
        let prepared = pair
            .client
            .borrow_mut()
            .operate(
                &sakuya_connection::kind::Open::<ClientChoices, ExtParts>::at(),
                |view| {
                    ViewField::<multipath::paths::PathTableOf<ClientChoices>>::field(&view)
                        .paths()
                        .and_then(|paths| paths.state(ADDITIONAL_PATH))
                        == Some(multipath::paths::State::Prepared)
                },
            )
            .unwrap()
            .unwrap_or(false);
        if prepared {
            break;
        }
    }

    let client_handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let unprivileged = client_handle
        .lend_connection::<Cap<ProbeLinkPathCap<ClientChoices, ExtParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.probe_and_switch(ADDITIONAL_PATH, TestLink(link()))
                }
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            },
        );
    assert_eq!(unprivileged, Err(ProbeLinkPathError::PathNotOpened));

    let state_after = pair
        .client
        .borrow_mut()
        .operate(
            &sakuya_connection::kind::Open::<ClientChoices, ExtParts>::at(),
            |view| {
                ViewField::<multipath::paths::PathTableOf<ClientChoices>>::field(&view)
                    .paths()
                    .unwrap()
                    .state(ADDITIONAL_PATH)
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        state_after,
        Some(multipath::paths::State::Prepared),
        "rejected probe_and_switch must leave Prepared path unclaimed"
    );
}

#[test]
fn claiming_by_id_wakes_an_open_waiting_for_the_first_paths_peer_id() {
    use super::{CLIENT_CID, cid};
    use multipath::application::OpenPaths;
    use sakuya_var_int::{VarInt, VarIntField};
    use sakuya_wire_multipath::frame::{
        path_connection_id::{PathNewConnectionIdFrame, codec::write_path_new_connection_id_frame},
        path_limits::{MaxPathIdFrame, codec::write_max_path_id_frame},
    };
    use sakuya_wire_v1::connection_id::{NonEmptyCid, StatelessResetToken};

    let two = PathId::new(2);
    let pair = connect_with_ext(
        multipath_args(Some(two)),
        multipath_args(Some(PathId::ZERO)),
    );
    let mut payload = Vec::new();
    write_path_new_connection_id_frame(
        &mut payload,
        PathNewConnectionIdFrame::new(
            VarIntField::shortest(two),
            VarIntField::shortest(VarInt::ZERO),
            VarIntField::shortest(VarInt::ZERO),
            NonEmptyCid::new(cid(&[0x61; 8])).unwrap(),
            StatelessResetToken::new([0x61; 16]),
        )
        .unwrap(),
    );
    write_max_path_id_frame(
        &mut payload,
        MaxPathIdFrame::new(VarIntField::shortest(two)),
    );
    let packet =
        may_await::seal_server_packet_on(&pair, PathId::ZERO, cid(&CLIENT_CID), 1000, &payload);
    pair.client_routing.deliver(packet, &pair.client_link);
    pair.poll_client();
    for path in [ADDITIONAL_PATH, two] {
        pair.client
            .borrow_mut()
            .operate(
                &sakuya_connection::kind::LogicalPath::<ClientChoices, ExtParts>::at(path),
                |_| (),
            )
            .unwrap()
            .expect("both paths are prepared");
    }

    let handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let opener = common::Outer::new();
    let extension = common::Outer::new();
    let mut open = pin!(handle.open_path(TestLink(link())));
    assert!(opener.poll(&mut open).is_pending());
    let claim = |path| {
        handle.lend_connection::<Cap<ClaimPathCap<ClientChoices, ExtParts>>, (), _>(|loan| {
            match loan {
                ConnectionLoan::Live(guard) => guard.claim_and_add::<mock_ext::Part>(
                    mock_ext::MockAuth,
                    path,
                    TestLink(link()),
                    CandidateLinkOptions::probe_only(),
                ),
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            }
        })
    };
    let mut claiming = pin!(async {
        assert!(claim(PathId::ZERO).is_err());
        assert_eq!(opener.wakes(), 0);
        claim(ADDITIONAL_PATH).unwrap();
    });
    assert!(extension.poll(&mut claiming).is_ready());
    assert_eq!(opener.wakes(), 1);
    let Poll::Ready(Ok(path)) = opener.poll(&mut open) else {
        panic!("the next prepared path already has its peer ID")
    };
    assert_eq!(path.id(), two);
}
