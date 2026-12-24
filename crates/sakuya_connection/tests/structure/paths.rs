use super::*;

#[test]
fn atomic_path_capabilities_cover_all_precheck_errors_without_panicking() {
    let (server, outer, initial_link) = connected_kept_server();
    let handle = KeptHandle::new(Rc::clone(&server));

    let missing_path = list![99];
    let add_missing = handle
        .lend_connection::<nitori_driver::need::Cap<AddLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.add(test_kept::TestAuth, missing_path, TestLink(link()), None)
                }
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(add_missing, Err(AddLinkPathError::PathMissing));

    let abandon_missing = handle
        .lend_connection::<nitori_driver::need::Cap<AbandonPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.abandon(test_kept::TestAuth, missing_path, TransportErrorCode::NO_ERROR)
                }
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(abandon_missing, Err(AbandonPathError::PathMissing));

    let occupied = handle
        .lend_connection::<nitori_driver::need::Cap<AddLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => guard.add(
                    test_kept::TestAuth,
                    list![0],
                    TestLink(initial_link.clone()),
                    None,
                ),
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(occupied, Err(AddLinkPathError::LinkPathOccupied));

    let active_exists = handle
        .lend_connection::<nitori_driver::need::Cap<AddLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.add(test_kept::TestAuth, list![0], TestLink(link()), None)
                }
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(active_exists, Err(AddLinkPathError::ActiveLinkPathExists));

    // Close before polling: CloseReasonRecord is set while Open is still live -> Closing.
    handle.close(common::AppClose(7));
    let add_closing = handle
        .lend_connection::<nitori_driver::need::Cap<AddLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.add(test_kept::TestAuth, list![0], TestLink(link()), None)
                }
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(add_closing, Err(AddLinkPathError::Closing));

    let abandon_closing = handle
        .lend_connection::<nitori_driver::need::Cap<AbandonPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.abandon(test_kept::TestAuth, list![0], TransportErrorCode::NO_ERROR)
                }
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(abandon_closing, Err(AbandonPathError::Closing));

    // Poll once so Open ends while Connection remains live (closing) -> NotOpen.
    assert!(server.with(|driver| outer.poll(driver)).is_pending());
    let add_not_open = handle
        .lend_connection::<nitori_driver::need::Cap<AddLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.add(test_kept::TestAuth, list![0], TestLink(link()), None)
                }
                ConnectionLoan::Ended(_) => panic!("connection root is still live during closing"),
            },
        );
    assert_eq!(add_not_open, Err(AddLinkPathError::NotOpen));

    let abandon_not_open = handle
        .lend_connection::<nitori_driver::need::Cap<AbandonPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.abandon(test_kept::TestAuth, list![0], TransportErrorCode::NO_ERROR)
                }
                ConnectionLoan::Ended(_) => panic!("connection root is still live during closing"),
            },
        );
    assert_eq!(abandon_not_open, Err(AbandonPathError::NotOpen));
}

#[test]
fn probe_for_part_covers_errors_and_prepayment_with_not_validated() {
    use nitori_driver::driver::ViewField;
    use sakuya_connection::{
        kind::LinkEntry,
        v1::{
            amplification::AntiAmplification,
            application_handles::atomic_caps::{
                CandidateLinkOptions, ProbeLinkPathCap, ProbeLinkPathError,
            },
            confirmation::HandshakeConfirmation,
            link::LinkFacts,
        },
    };

    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let clock = tls_clock();
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);

    let (client_start, client_args) = args::<ClientChoices, Parts>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        client_receiver,
        &client_routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    let mut client = sakuya_test_support::driving::Direct::new(
        ConnectionDriver::<ClientDriver>::start(
            TestClock,
            list![client_start],
            list![client_args, (), ()],
            SoleLogicalPath,
            TestLink(client_link.clone()),
        ),
        client_configuration(&clock, 1),
    );
    let client_outer = Outer::new();
    assert!(client_outer.poll(&mut client).is_pending());
    let first_flight: Vec<_> = common::take_sent()
        .into_iter()
        .map(|(_, datagram)| arrived(datagram, &server_link))
        .collect();

    let server_args = args::<ServerChoices, KeptParts>(
        v1::new_token::ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(first_flight),
        server_receiver,
        &server_routing,
        first_local(&SERVER_CID, 0x5e),
    );
    let server = <KeptServerComp as ConnectionComposition>::connection(
        TestClock,
        list![server_args, ()],
        list![0],
        TestLink(server_link.clone()),
    );
    // The caller takes over the original driver after authentication.
    // Dropping a temporary SharedConnectionDriver here would end its tree.
    let handshake = HandshakeIo::new(server.handshake);
    let server = Rc::new(RefCell::new(server.driver));
    let tls_handle = sakuya_connection::v1::application_handles::connection::ConnectionHandle::new(
        server.clone(),
    );
    let mut tls = Some(
        server_configuration(&clock).run_shared(SharedHandshakeIo::new(handshake, tls_handle)),
    );
    let outer = Outer::new();
    let probe_target = link();
    let side = sakuya_connection::kind::SendSide::<ServerChoices, KeptParts>::at(list![0]);
    let mut confirmed = false;
    for tick in 0..=100 {
        advance_to(ms(tick));
        assert!(client_outer.poll(&mut client).is_pending());
        for (_, datagram) in common::take_sent() {
            server_routing.deliver(datagram, &server_link);
        }
        assert!(server.with(|d| outer.poll(d)).is_pending());
        if let Some(function) = &mut tls {
            if outer.poll(function).is_ready() {
                tls = None;
            }
            assert!(server.with(|d| outer.poll(d)).is_pending());
        }
        for (_, datagram) in common::take_sent() {
            client_routing.deliver(datagram, &client_link);
        }
        let s_conf = server
            .borrow_mut()
            .lend::<Connection<ServerChoices, KeptParts>, nitori_driver::need::Cap<HandshakeConfirmation>, _>(
                &KeyAddress::here(),
                |c| c,
            )
            .unwrap()
            .unwrap();
        if s_conf != HandshakeConfirmation::Confirmed {
            continue;
        }
        let has_spare = server
            .borrow_mut()
            .operate(&side, |view| {
                let ids = ViewField::<
                    sakuya_connection::v1::connection_ids::PathDestinationConnectionIdsOf<
                        ServerChoices,
                    >,
                >::field(&view);
                <common::TestDestinationConnectionIds as sakuya_connection::connection_id::DestinationConnectionIdStrategy<
                    TestLinkId,
                    core::time::Duration,
                    common::TestResetTokenRegistrar,
                >>::offer(ids.destination(), &probe_target)
                    .any(|id| id.sequence != 0)
            })
            .unwrap()
            .unwrap_or(false);
        if has_spare {
            confirmed = true;
            break;
        }
    }
    assert!(confirmed, "server handshake must confirm");
    common::take_sent();
    common::take_sent_markings();

    let handle = KeptHandle::new(Rc::clone(&server));

    // PathMissing
    let missing_path = list![99];
    let probe_missing = handle
        .lend_connection::<nitori_driver::need::Cap<ProbeLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => guard.probe_for_part::<test_kept::Part>(
                    test_kept::TestAuth,
                    missing_path,
                    TestLink(link()),
                    CandidateLinkOptions::probe_only(),
                ),
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(probe_missing, Err(ProbeLinkPathError::PathMissing));

    // LinkPathOccupied
    let probe_occupied = handle
        .lend_connection::<nitori_driver::need::Cap<ProbeLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => guard.probe_for_part::<test_kept::Part>(
                    test_kept::TestAuth,
                    list![0],
                    TestLink(server_link),
                    CandidateLinkOptions::probe_only(),
                ),
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(probe_occupied, Err(ProbeLinkPathError::LinkPathOccupied));

    // Success on server role with amplification_prepayment + NotValidated.
    let prepaid_link = link();
    let probe_ok = handle
        .lend_connection::<nitori_driver::need::Cap<ProbeLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => guard.probe_for_part::<test_kept::Part>(
                    test_kept::TestAuth,
                    list![0],
                    TestLink(prepaid_link.clone()),
                    CandidateLinkOptions {
                        amplification_prepayment: 2400,
                        validation: Some(AddressValidation::NotValidated),
                        peer_address_may_change: false,
                        peer_switched_local_id: false,
                        activate_on_validation: false,
                    },
                ),
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(probe_ok, Ok(()));

    common::take_sent();
    common::take_sent_markings();
    assert!(server.with(|driver| outer.poll(driver)).is_pending());
    let sent_on_prepaid: usize = common::take_sent()
        .into_iter()
        .zip(common::take_sent_markings())
        .filter_map(|((_, datagram), (tx_link, _))| {
            (tx_link == prepaid_link).then_some(datagram.len())
        })
        .sum();
    assert!(
        sent_on_prepaid > 0,
        "prepaid candidate link sent PATH_CHALLENGE without prior incoming datagram"
    );

    let entry_addr = KeyAddress::<Connection<ServerChoices, KeptParts>, _>::child::<
        LinkEntry<ServerChoices, KeptParts>,
        _,
    >(prepaid_link);
    let (validation, credit) = server
        .borrow_mut()
        .operate(&entry_addr, |view| {
            let validation = ViewField::<LinkFacts>::field(&view).validation;
            let credit = ViewField::<AntiAmplification>::field(&view).credit(validation);
            (validation, credit)
        })
        .unwrap()
        .expect("prepaid link entry exists");
    assert_eq!(validation, AddressValidation::NotValidated);
    assert_eq!(credit, Some(2400 - sent_on_prepaid as u64));

    // Closing -> Closing, after Open ends -> NotOpen.
    handle.close(common::AppClose(11));
    let probe_closing = handle
        .lend_connection::<nitori_driver::need::Cap<ProbeLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => guard.probe_for_part::<test_kept::Part>(
                    test_kept::TestAuth,
                    list![0],
                    TestLink(link()),
                    CandidateLinkOptions::probe_only(),
                ),
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(probe_closing, Err(ProbeLinkPathError::Closing));

    assert!(server.with(|driver| outer.poll(driver)).is_pending());
    let probe_not_open = handle
        .lend_connection::<nitori_driver::need::Cap<ProbeLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => guard.probe_for_part::<test_kept::Part>(
                    test_kept::TestAuth,
                    list![0],
                    TestLink(link()),
                    CandidateLinkOptions::probe_only(),
                ),
                ConnectionLoan::Ended(_) => panic!("connection root remains live during closing"),
            },
        );
    assert_eq!(probe_not_open, Err(ProbeLinkPathError::NotOpen));
}

#[test]
fn add_candidate_and_probe_reject_ended_send_side_and_duplicate_loan_is_idempotent() {
    use nitori_driver::need::{Cap, SequentialNeeds};
    use nitori_hetero::List;
    use sakuya_connection::{
        kind::ConnectionRequest,
        v1::application_handles::atomic_caps::{
            AddCandidateLinkError, CandidateLinkOptions, ProbeLinkPathCap, ProbeLinkPathError,
        },
    };

    let (server, outer, initial_link) = connected_kept_server();
    let handle = KeptHandle::new(Rc::clone(&server));

    // H1: duplicate ProbeLinkPathCap::probe_for_part in one SequentialNeeds loan does not panic.
    let dup_link = link();
    let dup_res = handle.lend_connection::<SequentialNeeds<
        List![
            Cap<ProbeLinkPathCap<ServerChoices, KeptParts>>,
            Cap<ProbeLinkPathCap<ServerChoices, KeptParts>>,
        ],
    >, (), _>(|loan| match loan {
        ConnectionLoan::Live(steps) => {
            let (first, next) = steps.next(|guard| {
                guard.probe_for_part::<test_kept::Part>(
                    test_kept::TestAuth,
                    list![0],
                    TestLink(dup_link.clone()),
                    CandidateLinkOptions::probe_only(),
                )
            });
            let (second, _) = next.next(|guard| {
                guard.probe_for_part::<test_kept::Part>(
                    test_kept::TestAuth,
                    list![0],
                    TestLink(dup_link.clone()),
                    CandidateLinkOptions::probe_only(),
                )
            });
            (first, second)
        }
        ConnectionLoan::Ended(_) => panic!("connection must be live"),
    });
    assert_eq!(dup_res, (Ok(()), Ok(())));
    assert!(server.with(|driver| outer.poll(driver)).is_pending());

    // AddCandidateLinkError::LinkPathOccupied on add_candidate.
    let cand_occ =
        handle.lend_connection::<Cap<AddLinkPathCap<ServerChoices, KeptParts>>, (), _>(|loan| {
            match loan {
                ConnectionLoan::Live(guard) => guard.add_candidate(
                    test_kept::TestAuth,
                    list![0],
                    TestLink(initial_link),
                    CandidateLinkOptions::probe_only(),
                ),
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            }
        });
    assert_eq!(cand_occ, Err(AddCandidateLinkError::LinkPathOccupied));

    // EndSendSide while LogicalPath stays alive -> SendSideEnded on add, add_candidate, and probe.
    let kept_root = KeyAddress::<kind::Connection<ServerChoices, KeptParts>, _>::here();
    server
        .borrow_mut()
        .lend::<_, nitori_driver::need::Requests<
            NodeRequest<
                kind::Connection<ServerChoices, KeptParts>,
                kind::Connection<ServerChoices, KeptParts>,
            >,
        >, _>(&kept_root, |root_requests| {
            root_requests.push(NodeRequest::new(
                kept_root.clone(),
                ConnectionRequest::EndSendSide(list![0]),
            ));
        })
        .unwrap()
        .unwrap();

    let add_ended =
        handle.lend_connection::<Cap<AddLinkPathCap<ServerChoices, KeptParts>>, (), _>(|loan| {
            match loan {
                ConnectionLoan::Live(guard) => {
                    guard.add(test_kept::TestAuth, list![0], TestLink(link()), None)
                }
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            }
        });
    assert_eq!(add_ended, Err(AddLinkPathError::SendSideEnded));

    let cand_ended = handle
        .lend_connection::<Cap<AddLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => guard.add_candidate(
                    test_kept::TestAuth,
                    list![0],
                    TestLink(link()),
                    CandidateLinkOptions::probe_only(),
                ),
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(cand_ended, Err(AddCandidateLinkError::SendSideEnded));

    let probe_ended = handle
        .lend_connection::<Cap<ProbeLinkPathCap<ServerChoices, KeptParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => guard.probe_for_part::<test_kept::Part>(
                    test_kept::TestAuth,
                    list![0],
                    TestLink(link()),
                    CandidateLinkOptions::probe_only(),
                ),
                ConnectionLoan::Ended(_) => panic!("connection must be live"),
            },
        );
    assert_eq!(probe_ended, Err(ProbeLinkPathError::SendSideEnded));
}

fn assert_sequential_duplicate_add_active_link_path(recovery: Option<kind::RecoveryStart>) {
    use nitori_driver::{
        driver::ViewField,
        need::{Cap, SequentialNeeds},
    };
    use nitori_hetero::List;
    use sakuya_connection::{
        kind::{ConnectionRequest, LinkEntry, LinkPath, LogicalPath, Recovery, SendSide},
        role::ActiveLinkPath,
    };

    let (server, outer, _initial_link) = connected_kept_server();
    let handle = KeptHandle::new(Rc::clone(&server));

    let kept_root = KeyAddress::<kind::Connection<ServerChoices, KeptParts>, _>::here();
    server
        .borrow_mut()
        .lend::<_, nitori_driver::need::Requests<
            NodeRequest<
                kind::Connection<ServerChoices, KeptParts>,
                kind::Connection<ServerChoices, KeptParts>,
            >,
        >, _>(&kept_root, |root_requests| {
            root_requests.push(NodeRequest::new(
                kept_root.clone(),
                ConnectionRequest::AddLogicalPath(list![1]),
            ));
        })
        .unwrap()
        .unwrap();

    let first_link = link();
    let second_link = link();
    let expect_recovery = recovery.is_some();
    let results = handle.lend_connection::<SequentialNeeds<
        List![
            Cap<AddLinkPathCap<ServerChoices, KeptParts>>,
            Cap<AddLinkPathCap<ServerChoices, KeptParts>>,
        ],
    >, (), _>(|loan| match loan {
        ConnectionLoan::Live(steps) => {
            let (first, next) = steps.next(|guard| {
                guard.add(
                    test_kept::TestAuth,
                    list![1],
                    TestLink(first_link.clone()),
                    recovery.clone(),
                )
            });
            let (second, _) = next.next(|guard| {
                guard.add(
                    test_kept::TestAuth,
                    list![1],
                    TestLink(second_link.clone()),
                    recovery,
                )
            });
            (first, second)
        }
        ConnectionLoan::Ended(_) => panic!("connection must be live"),
    });
    assert_eq!(results, (Ok(()), Ok(())));

    let active = server
        .borrow_mut()
        .operate(
            &SendSide::<ServerChoices, KeptParts>::at(list![1]),
            |view| {
                ViewField::<ActiveLinkPath<TestLinkId>>::field(&view)
                    .link()
                    .cloned()
            },
        )
        .unwrap()
        .flatten();
    assert_eq!(active, Some(first_link.clone()));

    let first_link_exists = server
        .borrow_mut()
        .operate(
            &LogicalPath::<ServerChoices, KeptParts>::below(
                list![1],
                KeyAddress::child::<LinkPath<ServerChoices, KeptParts>, _>(first_link.clone()),
            ),
            |_| (),
        )
        .unwrap()
        .is_some();
    assert!(first_link_exists);

    let first_recovery_exists = server
        .borrow_mut()
        .operate(
            &LogicalPath::<ServerChoices, KeptParts>::below(
                list![1],
                KeyAddress::below::<LinkPath<ServerChoices, KeptParts>, _, _>(
                    first_link,
                    KeyAddress::<
                        LinkPath<ServerChoices, KeptParts>,
                        LinkPath<ServerChoices, KeptParts>,
                    >::child::<Recovery<ServerChoices, KeptParts>, _>(()),
                ),
            ),
            |_| (),
        )
        .unwrap()
        .is_some();
    assert_eq!(first_recovery_exists, expect_recovery);

    let second_link_exists = server
        .borrow_mut()
        .operate(
            &LogicalPath::<ServerChoices, KeptParts>::below(
                list![1],
                KeyAddress::child::<LinkPath<ServerChoices, KeptParts>, _>(second_link.clone()),
            ),
            |_| (),
        )
        .unwrap()
        .is_some();
    assert!(!second_link_exists);

    let second_entry_exists = server
        .borrow_mut()
        .operate(
            &KeyAddress::<Connection<ServerChoices, KeptParts>, _>::child::<
                LinkEntry<ServerChoices, KeptParts>,
                _,
            >(second_link),
            |_| (),
        )
        .unwrap()
        .is_some();
    assert!(!second_entry_exists);

    assert!(server.with(|driver| outer.poll(driver)).is_pending());
}

#[test]
fn sequential_needs_duplicate_add_active_link_path_does_not_overwrite_or_panic() {
    assert_sequential_duplicate_add_active_link_path(None);
}

#[test]
fn sequential_needs_duplicate_add_active_link_path_with_recovery_does_not_panic() {
    assert_sequential_duplicate_add_active_link_path(Some(kind::RecoveryStart::default()));
}
