//! Pre-check failure and `probe_only` regression tests for `ClaimPathCap`.

use std::time::Duration;

use sakuya_connection::{
    kind::ConnectionRequest, v1::application_handles::atomic_caps::AddCandidateLinkError,
};

use super::*;

#[test]
fn claim_cap_precheck_failures_never_leak_claimed_state_and_support_probe_only() {
    // 1) Single-path (NotNegotiated) on both claim_next_and_add and claim_and_add.
    let single_pair = connect_with_ext(multipath_args(None), multipath_args(Some(ADDITIONAL_PATH)));
    let s_client_handle = ConnectionHandle::new(Rc::clone(&single_pair.client)).unwrap();
    let s_server_handle = ConnectionHandle::new(Rc::clone(&single_pair.server)).unwrap();
    let single_c = s_client_handle
        .lend_connection::<Cap<ClaimPathCap<ClientChoices, ExtParts>>, (), _>(|loan| match loan {
            ConnectionLoan::Live(guard) => guard.claim_next_and_add::<mock_ext::Part>(
                mock_ext::MockAuth,
                TestLink(link()),
                CandidateLinkOptions::probe_only(),
            ),
            ConnectionLoan::Ended(_) => panic!("client must be live"),
        });
    assert!(matches!(
        single_c,
        Err(ClaimNextAndAddError::Claim {
            source: OpenPathError::NotNegotiated { .. },
        })
    ));
    let single_s = s_server_handle
        .lend_connection::<Cap<ClaimPathCap<ServerChoices, ExtParts>>, (), _>(|loan| match loan {
            ConnectionLoan::Live(guard) => guard.claim_and_add::<mock_ext::Part>(
                mock_ext::MockAuth,
                ADDITIONAL_PATH,
                TestLink(link()),
                CandidateLinkOptions::probe_only(),
            ),
            ConnectionLoan::Ended(_) => panic!("server must be live"),
        });
    assert!(matches!(
        single_s,
        Err(ClaimAndAddError::Claim {
            source: ClaimPathError::NotNegotiated { .. },
        })
    ));

    // 2) Pre-check failures leave PathTable unmutated (no orphaned State::Claimed).
    let pair = connect_with_ext(
        multipath_args(Some(ADDITIONAL_PATH)),
        multipath_args(Some(ADDITIONAL_PATH)),
    );
    let client_handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let server_handle = ConnectionHandle::new(Rc::clone(&pair.server)).unwrap();
    let mut ready_to_claim = false;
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
        let has_peer_cid = pair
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
        let s_prepared = pair
            .server
            .borrow_mut()
            .operate(
                &sakuya_connection::kind::Open::<ServerChoices, ExtParts>::at(),
                |view| {
                    ViewField::<multipath::paths::PathTableOf<ServerChoices>>::field(&view)
                        .paths()
                        .and_then(|paths| paths.state(ADDITIONAL_PATH))
                        == Some(multipath::paths::State::Prepared)
                },
            )
            .unwrap()
            .unwrap_or(false);
        if has_peer_cid && s_prepared {
            ready_to_claim = true;
            break;
        }
    }
    assert!(ready_to_claim);

    // End client's SendSide(ADDITIONAL_PATH) while PathTable is still Prepared.
    let root =
        KeyAddress::<sakuya_connection::kind::Connection<ClientChoices, ExtParts>, _>::here();
    pair.client
        .borrow_mut()
        .test_lend::<_, nitori_driver::need::Requests<
            nitori_driver::request::NodeRequest<
                sakuya_connection::kind::Connection<ClientChoices, ExtParts>,
                sakuya_connection::kind::Connection<ClientChoices, ExtParts>,
            >,
        >, _>(&root, |root_reqs| {
            root_reqs.push(nitori_driver::request::NodeRequest::new(
                root.clone(),
                ConnectionRequest::EndSendSide(ADDITIONAL_PATH),
            ));
        })
        .unwrap()
        .unwrap();
    let send_ended = client_handle
        .lend_connection::<Cap<ClaimPathCap<ClientChoices, ExtParts>>, (), _>(|loan| match loan {
            ConnectionLoan::Live(guard) => guard.claim_next_and_add::<mock_ext::Part>(
                mock_ext::MockAuth,
                TestLink(link()),
                CandidateLinkOptions::auto_activate(),
            ),
            ConnectionLoan::Ended(_) => panic!("client must be live"),
        });
    assert!(matches!(
        send_ended,
        Err(ClaimNextAndAddError::AddLink {
            source: AddCandidateLinkError::SendSideEnded,
        })
    ));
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
        PathIdStatus::Live(multipath::paths::State::Prepared),
        "failed claim_next_and_add must not leave orphaned State::Claimed"
    );

    // End server's LogicalPath(ADDITIONAL_PATH) -> PathSlot releases the slot so claim_and_add
    // returns Taken and leaves PathIdStatus::Ended.
    let s_root =
        KeyAddress::<sakuya_connection::kind::Connection<ServerChoices, ExtParts>, _>::here();
    pair.server
        .borrow_mut()
        .test_lend::<_, nitori_driver::need::Requests<
            nitori_driver::request::NodeRequest<
                sakuya_connection::kind::Connection<ServerChoices, ExtParts>,
                sakuya_connection::kind::Connection<ServerChoices, ExtParts>,
            >,
        >, _>(&s_root, |root_reqs| {
            root_reqs.push(nitori_driver::request::NodeRequest::new(
                s_root.clone(),
                ConnectionRequest::EndLogicalPath(ADDITIONAL_PATH),
            ));
        })
        .unwrap()
        .unwrap();
    let ended_claim = server_handle
        .lend_connection::<Cap<ClaimPathCap<ServerChoices, ExtParts>>, (), _>(|loan| match loan {
            ConnectionLoan::Live(guard) => guard.claim_and_add::<mock_ext::Part>(
                mock_ext::MockAuth,
                ADDITIONAL_PATH,
                TestLink(link()),
                CandidateLinkOptions::probe_only(),
            ),
            ConnectionLoan::Ended(_) => panic!("server must be live"),
        });
    assert!(matches!(
        ended_claim,
        Err(ClaimAndAddError::Claim {
            source: ClaimPathError::Taken,
        })
    ));
    let s_status = pair
        .server
        .borrow_mut()
        .operate(
            &sakuya_connection::kind::Open::<ServerChoices, ExtParts>::at(),
            |view| {
                ViewField::<multipath::paths::PathTableOf<ServerChoices>>::field(&view)
                    .paths()
                    .unwrap()
                    .target(ADDITIONAL_PATH)
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        s_status,
        PathIdStatus::Ended,
        "ending LogicalPath releases the PathSlot without orphaned Claimed state"
    );

    // 3) Probe-only options on a fresh pair claim the path without activating it immediately.
    let pair2 = connect_with_ext(
        multipath_args(Some(ADDITIONAL_PATH)),
        multipath_args(Some(ADDITIONAL_PATH)),
    );
    let c2 = ConnectionHandle::new(Rc::clone(&pair2.client)).unwrap();
    for _ in 1..=200 {
        advance_to(common::now() + ms(1));
        {
            let mut s = pair2.server_driver.borrow_mut();
            native_link::poll_and_deliver(
                &pair2.server_outer,
                &mut *s,
                &pair2.client_routing,
                &pair2.client_link,
            );
        }
        {
            let mut c = pair2.client_driver.borrow_mut();
            native_link::poll_and_deliver(
                &pair2.client_outer,
                &mut *c,
                &pair2.server_routing,
                &pair2.server_link,
            );
        }
        let has_peer_cid = pair2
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
                    >>::offer(ids.destination(), &pair2.client_link)
                        .next()
                        .is_some()
                },
            )
            .unwrap()
            .unwrap_or(false);
        if has_peer_cid {
            break;
        }
    }
    let probe_only_link = link();
    let res =
        c2.lend_connection::<Cap<ClaimPathCap<ClientChoices, ExtParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => guard.claim_next_and_add::<mock_ext::Part>(
                    mock_ext::MockAuth,
                    TestLink(probe_only_link.clone()),
                    CandidateLinkOptions::probe_only(),
                ),
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            },
        );
    assert!(matches!(res, Ok(ADDITIONAL_PATH)));
    pair2.poll_client();
    let active = pair2
        .client
        .borrow_mut()
        .operate(
            &sakuya_connection::kind::SendSide::<ClientChoices, ExtParts>::at(ADDITIONAL_PATH),
            |view| {
                ViewField::<ActiveLinkPath<TestLinkId>>::field(&view)
                    .link()
                    .cloned()
            },
        )
        .unwrap()
        .flatten();
    assert_eq!(active, None, "probe_only candidate does not auto-activate");
}
