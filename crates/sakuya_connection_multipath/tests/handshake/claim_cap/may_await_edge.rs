//! Edge-case regression tests for `active_path_validated` across `Progress::Address`
//! switches (`F-M1`) and `assign_auto_activate_epoch` when no validated active link
//! exists (`F-M2`).

use core::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};

use nitori_driver::{need::Requests, request::NodeRequest};
use sakuya_connection::{
    kind::{Connection, ConnectionRequest, LinkPath, LinkPathStart, LogicalPath, PathValidation},
    protocol::{OneRttKeyOf, VersionOf},
    role::{ActiveLinkPath, LinkPathInitialRole},
    v1::{
        application_handles::atomic_caps::{CandidateLinkOptions, ProbeLinkPathCap},
        connection_ids::PathDestinationConnectionIdsOf,
        driver_declarations::PathValidationOf,
        keys::{OneRttKeys, OneRttProtection},
    },
};
use sakuya_connection_multipath::application::{
    AbandonPaths, AwaitPathValidation, PathValidationError,
};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    frame::{
        path_challenge::{PathChallengeFrame, codec::write_path_challenge_frame},
        ping::{PingFrame, codec::write_ping_frame},
    },
    header::{ShortPacketHeader, codec::write_short_packet_header},
    packet_number::{PacketNumber, PacketNumberLength},
};

use super::may_await::{
    active_link_of_additional_path, awaits_validation, deliver_path_response, link_validation,
    open_following_additional_path, prepare_additional_path, seal_server_packet,
    take_challenge_on_link,
};
use super::*;

type ExtKeys = OneRttKeys<
    nitori_crypto_aws_lc::AwsLcBackend,
    std::time::Duration,
    VersionOf<ExtParts>,
    OneRttKeyOf<nitori_crypto_aws_lc::AwsLcBackend, ExtParts>,
>;

pub(super) fn seal_client_packet(
    pair: &mut fixture::ExtConnected,
    destination: ConnectionId,
    number: u32,
    payload: &[u8],
) -> bytes::Bytes {
    pair.client
        .borrow_mut()
        .operate(
            &KeyAddress::<Connection<ClientChoices, ExtParts>, _>::here(),
            |view| {
                let keys = ViewField::<ExtKeys>::field(&view).send().unwrap();
                let mut packet = Vec::new();
                write_short_packet_header(
                    &mut packet,
                    ShortPacketHeader::new(
                        false,
                        keys.key_phase(),
                        PacketNumberLength::Four,
                        destination,
                    ),
                );
                let offset = packet.len();
                packet.extend_from_slice(&number.to_be_bytes());
                let header_len = packet.len();
                packet.extend_from_slice(payload);
                packet.resize(packet.len() + 16, 0);
                keys.packet()
                    .seal(
                        &ADDITIONAL_PATH,
                        PacketNumber::new(u64::from(number)).unwrap(),
                        &mut packet,
                        header_len,
                    )
                    .unwrap();
                keys.header().apply(&mut packet, offset).unwrap();
                bytes::Bytes::from(packet)
            },
        )
        .unwrap()
        .unwrap()
}

pub(super) fn server_path_validation_abandon_at(
    pair: &fixture::ExtConnected,
    link_id: &TestLinkId,
) -> Option<std::time::Duration> {
    let at = LogicalPath::<ServerChoices, ExtParts>::below(
        ADDITIONAL_PATH,
        KeyAddress::below::<LinkPath<ServerChoices, ExtParts>, _, _>(
            link_id.clone(),
            KeyAddress::child::<PathValidation<ServerChoices, ExtParts>, _>(()),
        ),
    );
    pair.server
        .borrow_mut()
        .operate(&at, |view| {
            ViewField::<PathValidationOf<ServerChoices>>::field(&view).abandon_at()
        })
        .ok()
        .flatten()
        .flatten()
}

pub(super) fn server_active_link_of_additional_path(
    pair: &fixture::ExtConnected,
) -> Option<TestLinkId> {
    pair.server
        .borrow_mut()
        .operate(
            &sakuya_connection::kind::SendSide::<ServerChoices, ExtParts>::at(ADDITIONAL_PATH),
            |view| {
                ViewField::<ActiveLinkPath<TestLinkId>>::field(&view)
                    .link()
                    .cloned()
            },
        )
        .unwrap()
        .flatten()
}

fn path_validation_is_validating(
    pair: &fixture::ExtConnected,
    link_id: &TestLinkId,
) -> Option<bool> {
    let at = LogicalPath::<ClientChoices, ExtParts>::below(
        ADDITIONAL_PATH,
        KeyAddress::below::<LinkPath<ClientChoices, ExtParts>, _, _>(
            link_id.clone(),
            KeyAddress::child::<PathValidation<ClientChoices, ExtParts>, _>(()),
        ),
    );
    pair.client
        .borrow_mut()
        .operate(&at, |view| {
            ViewField::<PathValidationOf<ClientChoices>>::field(&view).is_validating()
        })
        .ok()
        .flatten()
}

#[test]
fn switch_during_progress_address_keeps_active_path_validated_after_minimum_supported() {
    let (mut pair, initial_client_link, client_path1_cid) = open_following_additional_path();
    assert_eq!(
        link_validation(&pair, &initial_client_link),
        Some(AddressValidation::Validated)
    );

    // 1) Receive a short pure probing packet (< 400B so 3x anti-amplification < 1200B)
    //    to build candidate B with an unexpanded PATH_CHALLENGE.
    let b_link = link();
    let mut probe_payload = Vec::new();
    write_path_challenge_frame(&mut probe_payload, PathChallengeFrame::new(*b"b_probe_"));
    let pkt1 = seal_server_packet(&mut pair, client_path1_cid, 1000, &probe_payload);
    assert!(
        pkt1.len() * 3 < 1200,
        "inbound probe must stay under 1200B budget"
    );
    pair.client_routing.deliver(pkt1, &b_link);
    advance_to(common::now() + ms(1));
    pair.poll_client();

    let mut c_largest = None;
    let b_addr_challenge = take_challenge_on_link(&pair, &b_link, &mut c_largest)
        .expect("client sent unexpanded PATH_CHALLENGE on b_link");

    // 2) Answer the unexpanded PATH_CHALLENGE: B enters `Progress::Address` and
    //    `LinkFacts.validation == Validated`, while 1200B validation continues.
    deliver_path_response(&mut pair, client_path1_cid, 1001, &b_link, b_addr_challenge);
    assert_eq!(
        link_validation(&pair, &b_link),
        Some(AddressValidation::Validated)
    );
    assert_eq!(path_validation_is_validating(&pair, &b_link), Some(true));
    let b_min_challenge = take_challenge_on_link(&pair, &b_link, &mut c_largest)
        .expect("client sent 1200B PATH_CHALLENGE on b_link");

    // 3) Before 1200B validation completes, deliver a non-probing packet on B
    //    to trigger `MigrationStep::Switch` to B.
    let mut ping_payload = Vec::new();
    write_ping_frame(&mut ping_payload, PingFrame);
    let pkt_switch = seal_server_packet(&mut pair, client_path1_cid, 1002, &ping_payload);
    pair.client_routing.deliver(pkt_switch, &b_link);
    advance_to(common::now() + ms(1));
    pair.poll_client();
    assert_eq!(active_link_of_additional_path(&pair), Some(b_link.clone()));
    assert_eq!(path_validation_is_validating(&pair, &b_link), Some(true));

    // 3b) While B is still in `Progress::Address`, a pure probing packet from
    //     an unknown address Y must NOT auto-activate Y upon validation.
    let y_link = link();
    let pkt_y = seal_server_packet(&mut pair, client_path1_cid, 1003, &probe_payload);
    pair.client_routing.deliver(pkt_y, &y_link);
    advance_to(common::now() + ms(1));
    pair.poll_client();
    let y_challenge = take_challenge_on_link(&pair, &y_link, &mut c_largest)
        .expect("client challenged unknown y_link during Progress::Address");
    assert_eq!(
        awaits_validation(&pair, &y_link),
        Some(false),
        "pure probe during Progress::Address must have activate_on_validation = false"
    );
    deliver_path_response(&mut pair, client_path1_cid, 1004, &y_link, y_challenge);
    assert_eq!(
        link_validation(&pair, &y_link),
        Some(AddressValidation::Validated)
    );
    assert_eq!(
        active_link_of_additional_path(&pair),
        Some(b_link.clone()),
        "pure probe Y during Progress::Address must not hijack active link B"
    );

    // 4) Complete B's 1200B validation (`MinimumSupported`).
    deliver_path_response(&mut pair, client_path1_cid, 1005, &b_link, b_min_challenge);
    assert_eq!(active_link_of_additional_path(&pair), Some(b_link.clone()));
    assert_eq!(
        link_validation(&pair, &b_link),
        Some(AddressValidation::Validated)
    );

    // 5) Receive a pure probing packet from an unknown address X: X must NOT
    //    receive `activate_on_validation = true`, and completing X's validation
    //    must not hijack active link B.
    let x_link = link();
    let pkt_x = seal_server_packet(&mut pair, client_path1_cid, 1006, &probe_payload);
    pair.client_routing.deliver(pkt_x, &x_link);
    advance_to(common::now() + ms(1));
    pair.poll_client();

    let x_challenge = take_challenge_on_link(&pair, &x_link, &mut c_largest)
        .expect("client challenged unknown x_link");
    assert_eq!(
        awaits_validation(&pair, &x_link),
        Some(false),
        "pure probe after Progress::Address switch must have activate_on_validation = false"
    );

    deliver_path_response(&mut pair, client_path1_cid, 1007, &x_link, x_challenge);
    assert_eq!(
        link_validation(&pair, &x_link),
        Some(AddressValidation::Validated)
    );
    assert_eq!(
        active_link_of_additional_path(&pair),
        Some(b_link),
        "pure probe X must not hijack active link B"
    );
}

#[test]
fn inbound_auto_activate_without_validated_active_does_not_supersede_probe_and_switch() {
    let (mut pair, client_path1_cid) = prepare_additional_path();
    let client_handle = ConnectionHandle::new(Rc::clone(&pair.client));

    // Open ADDITIONAL_PATH with `follows_peer() == true` and an unvalidated Active link
    // so the path is opened (`!opening`) while `has_validated_active == false`.
    let initial_client_link = link();
    let root = KeyAddress::<Connection<ClientChoices, ExtParts>, _>::here();
    pair.client
        .borrow_mut()
        .lend::<_, Requests<
            NodeRequest<Connection<ClientChoices, ExtParts>, Connection<ClientChoices, ExtParts>>,
        >, _>(&root, |root_reqs| {
            root_reqs.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLinkPath {
                    path: ADDITIONAL_PATH,
                    link: initial_client_link.clone(),
                    start: LinkPathStart {
                        link: TestLink(initial_client_link.clone()),
                        role: LinkPathInitialRole::Active,
                        peer_switched_local_id: false,
                        amplification_prepayment: 2400,
                        validation: Some(AddressValidation::NotValidated),
                        peer_address_may_change: true,
                    },
                },
            ));
        })
        .unwrap()
        .unwrap();
    advance_to(common::now() + ms(1));
    pair.poll_client();
    assert_eq!(
        active_link_of_additional_path(&pair),
        Some(initial_client_link.clone())
    );
    assert_eq!(
        link_validation(&pair, &initial_client_link),
        Some(AddressValidation::NotValidated)
    );
    common::take_sent();
    common::take_sent_markings();

    // 1) Host starts `probe_and_switch(link1)` while no validated active link exists.
    let link1 = link();
    assert_eq!(
        client_handle.lend_connection::<Cap<ProbeLinkPathCap<ClientChoices, ExtParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.probe_and_switch(ADDITIONAL_PATH, TestLink(link1.clone()))
                }
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            },
        ),
        Ok(())
    );
    advance_to(common::now() + ms(1));
    pair.poll_client();
    let mut c_largest = None;
    let challenge1 = take_challenge_on_link(&pair, &link1, &mut c_largest)
        .expect("client sent PATH_CHALLENGE on link1");
    assert_eq!(awaits_validation(&pair, &link1), Some(true));

    // 2) An inbound packet from unknown X arrives and triggers `activate_on_validation = true`.
    let x_link = link();
    let mut probe_payload = Vec::new();
    write_path_challenge_frame(&mut probe_payload, PathChallengeFrame::new(*b"x_probe_"));
    let pkt_x = seal_server_packet(&mut pair, client_path1_cid, 1000, &probe_payload);
    pair.client_routing.deliver(pkt_x, &x_link);
    advance_to(common::now() + ms(1));
    pair.poll_client();
    let x_challenge = take_challenge_on_link(&pair, &x_link, &mut c_largest)
        .expect("client challenged inbound x_link");
    assert_eq!(awaits_validation(&pair, &x_link), Some(true));

    // 3) Validate link1 first: X must NOT have superseded link1's epoch, so link1
    //    becomes the sole active link.
    deliver_path_response(&mut pair, client_path1_cid, 1001, &link1, challenge1);
    assert_eq!(
        link_validation(&pair, &link1),
        Some(AddressValidation::Validated)
    );
    assert_eq!(
        active_link_of_additional_path(&pair),
        Some(link1.clone()),
        "link1 must not be superseded by inbound X when active link was not yet validated"
    );

    // 4) Completing X's validation later must not hijack link1.
    deliver_path_response(&mut pair, client_path1_cid, 1002, &x_link, x_challenge);
    assert_eq!(
        active_link_of_additional_path(&pair),
        Some(link1),
        "X must not hijack link1 after link1 activated"
    );
}

#[test]
fn expired_auto_activate_candidate_does_not_strand_failed_active_on_validation_failure() {
    let (mut pair, _client_path1_cid) = prepare_additional_path();
    let server_handle = ConnectionHandle::new(Rc::clone(&pair.server));
    let server_path1_cid = pair
        .client
        .borrow_mut()
        .operate(
            &sakuya_connection::kind::SendSide::<ClientChoices, ExtParts>::at(ADDITIONAL_PATH),
            |view| {
                let ids = ViewField::<PathDestinationConnectionIdsOf<ClientChoices>>::field(&view);
                <common::TestDestinationConnectionIds as sakuya_connection::connection_id::DestinationConnectionIdStrategy<
                    TestLinkId,
                    std::time::Duration,
                    common::TestResetTokenRegistrar,
                >>::offer(ids.destination(), &pair.client_link)
                    .next()
                    .map(|offer| offer.id)
                    .unwrap()
            },
        )
        .unwrap()
        .unwrap();

    // Open ADDITIONAL_PATH on the server with an unvalidated Active link (`follows_peer() == false`
    // and immediate switch policy) so a peer packet on a probe-only candidate can switch
    // immediately without fallback.
    let initial_server_link = link();
    let root = KeyAddress::<Connection<ServerChoices, ExtParts>, _>::here();
    pair.server
        .borrow_mut()
        .lend::<_, Requests<
            NodeRequest<Connection<ServerChoices, ExtParts>, Connection<ServerChoices, ExtParts>>,
        >, _>(&root, |root_reqs| {
            root_reqs.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLinkPath {
                    path: ADDITIONAL_PATH,
                    link: initial_server_link.clone(),
                    start: LinkPathStart {
                        link: TestLink(initial_server_link.clone()),
                        role: LinkPathInitialRole::Active,
                        peer_switched_local_id: false,
                        amplification_prepayment: 2400,
                        validation: Some(AddressValidation::NotValidated),
                        peer_address_may_change: false,
                    },
                },
            ));
        })
        .unwrap()
        .unwrap();
    advance_to(common::now() + ms(1));
    pair.poll_server();
    common::take_sent();
    common::take_sent_markings();

    // 1) Add probe-only candidate `c_link` first so its validation deadline precedes `stale_link`.
    let c_link = link();
    assert_eq!(
        server_handle.lend_connection::<Cap<ProbeLinkPathCap<ServerChoices, ExtParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => guard.probe_for_part::<mock_ext::Part>(
                    mock_ext::MockAuth,
                    ADDITIONAL_PATH,
                    TestLink(c_link.clone()),
                    CandidateLinkOptions {
                        amplification_prepayment: 2400,
                        validation: Some(AddressValidation::NotValidated),
                        ..CandidateLinkOptions::probe_only()
                    },
                ),
                ConnectionLoan::Ended(_) => panic!("server must be live"),
            },
        ),
        Ok(())
    );
    advance_to(common::now() + ms(1));
    pair.poll_server();
    let c_deadline = server_path_validation_abandon_at(&pair, &c_link)
        .expect("c_link started PATH_CHALLENGE with abandon deadline");

    // 2) Add an AutoActivate candidate `stale_link` later so its epoch joins 0 while
    //    `active_path_validated == false`, and its deadline is later than `c_link`.
    advance_to(common::now() + ms(10));
    let stale_link = link();
    assert_eq!(
        server_handle.lend_connection::<Cap<ProbeLinkPathCap<ServerChoices, ExtParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => guard.probe_for_part::<mock_ext::Part>(
                    mock_ext::MockAuth,
                    ADDITIONAL_PATH,
                    TestLink(stale_link.clone()),
                    CandidateLinkOptions {
                        amplification_prepayment: 2400,
                        validation: Some(AddressValidation::NotValidated),
                        activate_on_validation: true,
                        ..CandidateLinkOptions::probe_only()
                    },
                ),
                ConnectionLoan::Ended(_) => panic!("server must be live"),
            },
        ),
        Ok(())
    );
    advance_to(common::now() + ms(1));
    pair.poll_server();
    let stale_deadline = server_path_validation_abandon_at(&pair, &stale_link)
        .expect("stale_link started PATH_CHALLENGE with abandon deadline");
    assert!(
        stale_deadline > c_deadline,
        "c_link must time out before stale_link"
    );

    // 3) Deliver a non-probing packet on `c_link`: server switches immediately to `c_link`
    //    (NotValidated, fallback = None) and advances `min_auto_activate_epoch`, expiring `stale_link`.
    let mut ping_payload = Vec::new();
    write_ping_frame(&mut ping_payload, PingFrame);
    let pkt_switch = seal_client_packet(&mut pair, server_path1_cid, 1000, &ping_payload);
    pair.server_routing.deliver(pkt_switch, &c_link);
    advance_to(common::now() + ms(1));
    pair.poll_server();
    assert_eq!(
        server_active_link_of_additional_path(&pair),
        Some(c_link.clone())
    );

    // 4) Advance to `c_link`'s deadline while expired `stale_link` is still pending:
    //    `others_await` must be `false`, so `c_link` fails cleanly without stranding `failed_active`
    //    and abandons ADDITIONAL_PATH instead of leaving it alive.
    let mut cx = Context::from_waker(Waker::noop());
    let mut validated = pin!(server_handle.path_validated(ADDITIONAL_PATH));
    assert!(validated.as_mut().poll(&mut cx).is_pending());

    advance_to(c_deadline);
    pair.poll_server();
    assert!(matches!(
        validated.as_mut().poll(&mut cx),
        Poll::Ready(Err(PathValidationError::AddressNotValidated))
    ));
    assert!(
        pin!(server_handle.path_sending_stopped(ADDITIONAL_PATH))
            .poll(&mut cx)
            .is_ready(),
        "ADDITIONAL_PATH must abandon and stop sending when only an expired AutoActivate candidate remains"
    );
    assert_eq!(server_active_link_of_additional_path(&pair), None);
}

#[test]
fn expired_auto_activate_candidate_converts_to_peer_packet_on_non_probing_packet_and_switches() {
    let (mut pair, _initial_client_link, client_path1_cid) = open_following_additional_path();
    let client_handle = ConnectionHandle::new(Rc::clone(&pair.client));

    let stale_link = link();
    let link2 = link();
    let mut c_largest = None;

    // 1) Start a `NotValidated` `AutoActivate` candidate `stale_link` and supersede its epoch
    //    via `probe_and_switch(link2)`.
    assert_eq!(
        client_handle.lend_connection::<Cap<ProbeLinkPathCap<ClientChoices, ExtParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => guard.probe_for_part::<mock_ext::Part>(
                    mock_ext::MockAuth,
                    ADDITIONAL_PATH,
                    TestLink(stale_link.clone()),
                    CandidateLinkOptions {
                        amplification_prepayment: 2400,
                        validation: Some(AddressValidation::NotValidated),
                        activate_on_validation: true,
                        ..CandidateLinkOptions::probe_only()
                    },
                ),
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            },
        ),
        Ok(())
    );
    pair.poll_client();
    let stale_challenge = take_challenge_on_link(&pair, &stale_link, &mut c_largest)
        .expect("client sent PATH_CHALLENGE on stale_link");

    assert_eq!(
        client_handle.lend_connection::<Cap<ProbeLinkPathCap<ClientChoices, ExtParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.probe_and_switch(ADDITIONAL_PATH, TestLink(link2.clone()))
                }
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            },
        ),
        Ok(())
    );
    pair.poll_client();
    let _challenge2 = take_challenge_on_link(&pair, &link2, &mut c_largest)
        .expect("client sent PATH_CHALLENGE on link2");
    assert_eq!(
        link_validation(&pair, &stale_link),
        Some(AddressValidation::NotValidated)
    );
    assert_eq!(awaits_validation(&pair, &stale_link), Some(true));

    // 2) Deliver a highest-PN non-probing packet on `stale_link` while it still holds an expired
    //    `AutoActivate`: it must NOT be swallowed by `awaits == true` and must convert to `PeerPacket`.
    let mut ping_payload = Vec::new();
    write_ping_frame(&mut ping_payload, PingFrame);
    let pkt_move = seal_server_packet(&mut pair, client_path1_cid, 1000, &ping_payload);
    pair.client_routing.deliver(pkt_move, &stale_link);
    advance_to(common::now() + ms(1));
    pair.poll_client();
    assert_eq!(awaits_validation(&pair, &stale_link), Some(true));

    // 3) Validate `stale_link`: because its wait converted to `PeerPacket`, it must switch to `stale_link`.
    deliver_path_response(
        &mut pair,
        client_path1_cid,
        1001,
        &stale_link,
        stale_challenge,
    );
    assert_eq!(
        link_validation(&pair, &stale_link),
        Some(AddressValidation::Validated)
    );
    assert_eq!(
        active_link_of_additional_path(&pair),
        Some(stale_link),
        "expired AutoActivate candidate must convert to PeerPacket and switch upon validation"
    );
}
