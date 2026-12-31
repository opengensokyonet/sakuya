//! Verify `may_await` clears only `PeerPacket` waits without clearing
//! `probe_and_switch`'s `AutoActivate` intent.

use std::time::Duration;

use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{need::Requests, nitori_hetero::sum::Sum3, request::NodeRequest};
use sakuya_connection::{
    kind::{Connection, ConnectionRequest, LinkPath, LinkPathStart, LogicalPath, SendSide},
    protocol::{OneRttKeyOf, VersionOf},
    role::LinkPathInitialRole,
    v1::{
        application_handles::atomic_caps::{CandidateLinkOptions, ProbeLinkPathCap},
        connection_ids::PathDestinationConnectionIdsOf,
        driver_declarations::LinkPathMigrationOf,
        keys::{OneRttKeys, OneRttProtection},
    },
};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    frame::{
        FrameRun,
        path_challenge::{PathChallengeFrame, codec::write_path_challenge_frame},
        path_response::{PathResponseFrame, codec::write_path_response_frame},
        ping::{PingFrame, codec::write_ping_frame},
        set::Frames,
    },
    header::{ShortPacketHeader, codec::write_short_packet_header},
    packet_number::{PacketNumber, PacketNumberLength},
};

use super::*;

type ExtKeys =
    OneRttKeys<AwsLcBackend, Duration, VersionOf<ExtParts>, OneRttKeyOf<AwsLcBackend, ExtParts>>;

pub(super) fn seal_server_packet(
    pair: &mut fixture::ExtConnected,
    destination: ConnectionId,
    number: u32,
    payload: &[u8],
) -> Bytes {
    seal_server_packet_on(pair, ADDITIONAL_PATH, destination, number, payload)
}

pub(super) fn seal_server_packet_on(
    pair: &fixture::ExtConnected,
    path: PathId,
    destination: ConnectionId,
    number: u32,
    payload: &[u8],
) -> Bytes {
    pair.server
        .borrow_mut()
        .operate(
            &KeyAddress::<Connection<ServerChoices, ExtParts>, _>::here(),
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
                        &path,
                        PacketNumber::new(u64::from(number)).unwrap(),
                        &mut packet,
                        header_len,
                    )
                    .unwrap();
                keys.header().apply(&mut packet, offset).unwrap();
                Bytes::from(packet)
            },
        )
        .unwrap()
        .unwrap()
}

pub(super) fn take_challenge_on_link(
    pair: &fixture::ExtConnected,
    target_link: &TestLinkId,
    largest: &mut Option<PacketNumber>,
) -> Option<[u8; 8]> {
    let mut challenges = take_challenges(pair, core::slice::from_ref(target_link), largest);
    challenges.pop().map(|(_, data)| data)
}

/// The challenges sent over `$links`, as they were sent, opened by `$opener` of
/// `$pair`: the link of each and its data.
macro_rules! take_challenges {
    ($pair:ident.$opener:ident: $choices:ty, $links:ident, $largest:ident) => {{
        let sent = common::take_sent();
        let markings = common::take_sent_markings();
        let mut challenges = Vec::new();
        for ((_, datagram), (over, _)) in sent.into_iter().zip(markings) {
            if !$links.contains(&over) || datagram[0] & 0x80 != 0 {
                continue;
            }
            $pair
                .$opener
                .borrow_mut()
                .operate(
                    &KeyAddress::<Connection<$choices, ExtParts>, _>::here(),
                    |view| {
                        let keys = ViewField::<ExtKeys>::field(&view).receive().unwrap();
                        let offset = 1 + 8;
                        let mut wire = datagram.to_vec();
                        let truncated = keys.header().remove(&mut wire, offset).unwrap();
                        let number = truncated.decode(*$largest);
                        *$largest = Some($largest.map_or(number, |last| last.max(number)));
                        let payload = keys
                            .current()
                            .packet()
                            .open(
                                &ADDITIONAL_PATH,
                                number,
                                &mut wire,
                                offset + truncated.encoded_len().get(),
                            )
                            .unwrap();
                        for frame in Frames::new(&*payload, PhantomData::<ExtParts>) {
                            if let Sum3::V0(FrameRun::PathChallenge(challenge)) = frame.unwrap() {
                                challenges.push((over.clone(), challenge.data()));
                            }
                        }
                    },
                )
                .unwrap()
                .unwrap();
        }
        challenges
    }};
}

/// The challenges the client sent over `links`, as they were sent: the link
/// of each and its data.
pub(super) fn take_challenges(
    pair: &fixture::ExtConnected,
    links: &[TestLinkId],
    largest: &mut Option<PacketNumber>,
) -> Vec<(TestLinkId, [u8; 8])> {
    take_challenges!(pair.server: ServerChoices, links, largest)
}

/// As [`take_challenges`], those the server sent.
pub(super) fn take_server_challenges(
    pair: &fixture::ExtConnected,
    links: &[TestLinkId],
    largest: &mut Option<PacketNumber>,
) -> Vec<(TestLinkId, [u8; 8])> {
    take_challenges!(pair.client: ClientChoices, links, largest)
}

pub(super) fn awaits_validation(
    pair: &fixture::ExtConnected,
    link_id: &TestLinkId,
) -> Option<bool> {
    let at = LogicalPath::<ClientChoices, ExtParts>::below(
        ADDITIONAL_PATH,
        KeyAddress::child::<LinkPath<ClientChoices, ExtParts>, _>(link_id.clone()),
    );
    pair.client
        .borrow_mut()
        .operate(&at, |view| {
            ViewField::<LinkPathMigrationOf<ClientChoices>>::field(&view).awaits_validation()
        })
        .unwrap()
}

pub(super) fn active_link_of_additional_path(pair: &fixture::ExtConnected) -> Option<TestLinkId> {
    pair.client
        .borrow_mut()
        .operate(
            &SendSide::<ClientChoices, ExtParts>::at(ADDITIONAL_PATH),
            |view| {
                ViewField::<ActiveLinkPath<TestLinkId>>::field(&view)
                    .link()
                    .cloned()
            },
        )
        .unwrap()
        .flatten()
}

pub(super) fn link_validation(
    pair: &fixture::ExtConnected,
    link_id: &TestLinkId,
) -> Option<AddressValidation> {
    pair.client
        .borrow_mut()
        .operate(
            &KeyAddress::<Connection<ClientChoices, ExtParts>, _>::child::<
                LinkEntry<ClientChoices, ExtParts>,
                _,
            >(link_id.clone()),
            |view| ViewField::<LinkFacts>::field(&view).validation,
        )
        .unwrap()
}

pub(super) fn deliver_path_response(
    pair: &mut fixture::ExtConnected,
    cid: ConnectionId,
    pn: u32,
    link_id: &TestLinkId,
    challenge: [u8; 8],
) {
    let mut response_payload = Vec::new();
    write_path_response_frame(&mut response_payload, PathResponseFrame::new(challenge));
    let pkt = seal_server_packet(pair, cid, pn, &response_payload);
    pair.client_routing.deliver(pkt, link_id);
    advance_to(common::now() + ms(1));
    pair.poll_client();
}

pub(super) fn prepare_additional_path() -> (fixture::ExtConnected, ConnectionId) {
    let pair = connect_with_ext(
        multipath_args(Some(ADDITIONAL_PATH)),
        multipath_args(Some(ADDITIONAL_PATH)),
    );

    prepare_path_on(pair)
}

pub(super) fn prepare_path_on(
    pair: fixture::ExtConnected,
) -> (fixture::ExtConnected, ConnectionId) {
    // Wait until both sides have prepared path 1 and exchanged CIDs.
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
        let c_has_peer_cid = pair
            .client
            .borrow_mut()
            .operate(
                &SendSide::<ClientChoices, ExtParts>::at(ADDITIONAL_PATH),
                |view| {
                    let ids = ViewField::<PathDestinationConnectionIdsOf<ClientChoices>>::field(&view);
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
                &SendSide::<ServerChoices, ExtParts>::at(ADDITIONAL_PATH),
                |view| {
                    let ids = ViewField::<PathDestinationConnectionIdsOf<ServerChoices>>::field(&view);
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

    let client_path1_cid = pair
        .server
        .borrow_mut()
        .operate(
            &SendSide::<ServerChoices, ExtParts>::at(ADDITIONAL_PATH),
            |view| {
                let ids = ViewField::<PathDestinationConnectionIdsOf<ServerChoices>>::field(&view);
                <common::TestDestinationConnectionIds as sakuya_connection::connection_id::DestinationConnectionIdStrategy<
                    TestLinkId,
                    Duration,
                    common::TestResetTokenRegistrar,
                >>::offer(ids.destination(), &pair.server_link)
                    .next()
                    .map(|offer| offer.id)
                    .unwrap()
            },
        )
        .unwrap()
        .unwrap();

    (pair, client_path1_cid)
}

pub(super) fn open_following_additional_path() -> (fixture::ExtConnected, TestLinkId, ConnectionId)
{
    let (pair, client_path1_cid) = prepare_additional_path();
    let client_handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();
    let server_handle = ConnectionHandle::new(Rc::clone(&pair.server)).unwrap();

    // Open ADDITIONAL_PATH with `peer_address_may_change: true` so client `follows_peer()` is true.
    let initial_client_link = link();
    let initial_server_link = link();
    assert!(matches!(
        client_handle.lend_connection::<Cap<ClaimPathCap<ClientChoices, ExtParts>>, (), _>(
            |loan| {
                match loan {
                    ConnectionLoan::Live(guard) => guard.claim_next_and_add::<mock_ext::Part>(
                        mock_ext::MockAuth,
                        TestLink(initial_client_link.clone()),
                        CandidateLinkOptions {
                            amplification_prepayment: 2400,
                            validation: Some(AddressValidation::NotValidated),
                            peer_address_may_change: true,
                            peer_switched_local_id: false,
                            activate_on_validation: true,
                        },
                    ),
                    ConnectionLoan::Ended(_) => panic!("client must be live"),
                }
            }
        ),
        Ok(ADDITIONAL_PATH)
    ));
    assert!(matches!(
        server_handle.lend_connection::<Cap<ClaimPathCap<ServerChoices, ExtParts>>, (), _>(
            |loan| {
                match loan {
                    ConnectionLoan::Live(guard) => guard.claim_and_add::<mock_ext::Part>(
                        mock_ext::MockAuth,
                        ADDITIONAL_PATH,
                        TestLink(initial_server_link.clone()),
                        CandidateLinkOptions {
                            amplification_prepayment: 2400,
                            validation: Some(AddressValidation::NotValidated),
                            peer_address_may_change: false,
                            peer_switched_local_id: false,
                            activate_on_validation: true,
                        },
                    ),
                    ConnectionLoan::Ended(_) => panic!("server must be live"),
                }
            }
        ),
        Ok(())
    ));

    let mut both_open = false;
    for _ in 1..=100 {
        advance_to(common::now() + ms(1));
        {
            pair.poll_client();
            let sent = common::take_sent();
            let markings = common::take_sent_markings();
            for ((_, datagram), (tx_link, _)) in sent.into_iter().zip(markings) {
                let target_link = if tx_link == initial_client_link {
                    &initial_server_link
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
                let target_link = if tx_link == initial_server_link {
                    &initial_client_link
                } else {
                    &pair.client_link
                };
                pair.client_routing.deliver(datagram, target_link);
            }
        }
        let c_active = active_link_of_additional_path(&pair).as_ref() == Some(&initial_client_link);
        let s_active = pair
            .server
            .borrow_mut()
            .operate(
                &SendSide::<ServerChoices, ExtParts>::at(ADDITIONAL_PATH),
                |view| {
                    ViewField::<ActiveLinkPath<TestLinkId>>::field(&view)
                        .is_active(&initial_server_link)
                },
            )
            .unwrap()
            .unwrap_or(false);
        if c_active && s_active {
            both_open = true;
            break;
        }
    }
    assert!(both_open, "ADDITIONAL_PATH must open on initial links");
    common::take_sent();
    common::take_sent_markings();

    (pair, initial_client_link, client_path1_cid)
}

/// How a candidate over `link` with `options` starts.
pub(super) fn candidate(
    link: &TestLinkId,
    options: CandidateLinkOptions,
) -> LinkPathStart<TestLink> {
    LinkPathStart {
        link: TestLink(link.clone()),
        role: LinkPathInitialRole::Candidate {
            activate_on_validation: options.activate_on_validation,
        },
        peer_switched_local_id: options.peer_switched_local_id,
        amplification_prepayment: options.amplification_prepayment,
        validation: options.validation,
        peer_address_may_change: options.peer_address_may_change,
    }
}

/// The client gets a candidate over `link` on `path`.
pub(super) fn add_client_candidate(
    pair: &fixture::ExtConnected,
    path: PathId,
    link: &TestLinkId,
    options: CandidateLinkOptions,
) {
    let root = KeyAddress::<Connection<ClientChoices, ExtParts>, _>::here();
    pair.client
        .borrow_mut()
        .test_lend::<_, Requests<
            NodeRequest<Connection<ClientChoices, ExtParts>, Connection<ClientChoices, ExtParts>>,
        >, _>(&root, |requests| {
            requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLinkPath {
                    path,
                    link: link.clone(),
                    start: candidate(link, options),
                },
            ));
        })
        .unwrap()
        .unwrap();
}

#[test]
fn may_await_clears_peer_packet_wait_without_clearing_probe_and_switch_auto_activate() {
    let (mut pair, initial_client_link, client_path1_cid) = open_following_additional_path();
    let client_handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();

    // Add a probe_only candidate (NotValidated so a PeerPacket triggers Await rather than
    // immediate switch) and an explicit probe_and_switch(auto_link) candidate.
    let probe_only_link = link();
    let auto_link = link();
    add_client_candidate(
        &pair,
        ADDITIONAL_PATH,
        &probe_only_link,
        CandidateLinkOptions {
            validation: Some(AddressValidation::NotValidated),
            ..CandidateLinkOptions::probe_only()
        },
    );
    assert_eq!(
        client_handle.lend_connection::<Cap<ProbeLinkPathCap<ClientChoices, ExtParts>>, (), _>(
            |loan| match loan {
                ConnectionLoan::Live(guard) => {
                    guard.probe_and_switch(ADDITIONAL_PATH, TestLink(auto_link.clone()))
                }
                ConnectionLoan::Ended(_) => panic!("client must be live"),
            },
        ),
        Ok(())
    );
    pair.poll_client();
    let mut c_largest = None;
    let challenge = take_challenge_on_link(&pair, &auto_link, &mut c_largest)
        .expect("client sent PATH_CHALLENGE on auto_link");
    assert_eq!(awaits_validation(&pair, &probe_only_link), Some(false));
    assert_eq!(awaits_validation(&pair, &auto_link), Some(true));

    // 1) Deliver a non-probing packet on `probe_only_link` -> triggers `PeerPacket` wait + `may_await = true`.
    let mut ping_payload = Vec::new();
    write_ping_frame(&mut ping_payload, PingFrame);
    let pkt1 = seal_server_packet(&mut pair, client_path1_cid, 1000, &ping_payload);
    pair.client_routing.deliver(pkt1, &probe_only_link);
    advance_to(common::now() + ms(1));
    pair.poll_client();
    assert_eq!(
        awaits_validation(&pair, &probe_only_link),
        Some(true),
        "non-probing packet on probe_only candidate enters PeerPacket awaiting"
    );
    assert_eq!(awaits_validation(&pair, &auto_link), Some(true));

    // 2) Deliver a higher-PN non-probing packet on the active link -> triggers `may_await` cleanup.
    //    `probe_only` must be cleared (`false`), while `auto_link` keeps `AutoActivate` (`true`).
    let pkt2 = seal_server_packet(&mut pair, client_path1_cid, 1001, &ping_payload);
    pair.client_routing.deliver(pkt2, &initial_client_link);
    advance_to(common::now() + ms(1));
    pair.poll_client();
    assert_eq!(
        awaits_validation(&pair, &probe_only_link),
        Some(false),
        "may_await must clear PeerPacket wait on probe_only candidate"
    );
    assert_eq!(
        awaits_validation(&pair, &auto_link),
        Some(true),
        "may_await must preserve AutoActivate on probe_and_switch candidate"
    );

    // 3) Answer `auto_link`'s PATH_CHALLENGE and confirm `auto_link` activates as ActiveLinkPath.
    deliver_path_response(&mut pair, client_path1_cid, 1002, &auto_link, challenge);
    assert_eq!(
        active_link_of_additional_path(&pair),
        Some(auto_link),
        "auto_link must retain AutoActivate and activate upon validation"
    );
    assert_eq!(
        awaits_validation(&pair, &probe_only_link),
        Some(false),
        "probe_only candidate remains without awaiting"
    );
}

#[test]
fn consecutive_probe_and_switch_on_open_following_path_supersedes_earlier_probe() {
    let (mut pair, initial_client_link, client_path1_cid) = open_following_additional_path();
    let client_handle = ConnectionHandle::new(Rc::clone(&pair.client)).unwrap();

    let link1 = link();
    let link2 = link();
    let mut c_largest = None;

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
    pair.poll_client();
    let challenge1 = take_challenge_on_link(&pair, &link1, &mut c_largest)
        .expect("client sent PATH_CHALLENGE on link1");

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
    let challenge2 = take_challenge_on_link(&pair, &link2, &mut c_largest)
        .expect("client sent PATH_CHALLENGE on link2");

    // Answer link1 first: its epoch was superseded by link2, so it must NOT
    // activate. It was probed only to switch to it, so it ends instead.
    deliver_path_response(&mut pair, client_path1_cid, 1000, &link1, challenge1);
    assert_eq!(link_validation(&pair, &link1), None);
    assert_eq!(awaits_validation(&pair, &link1), None);
    assert_eq!(
        active_link_of_additional_path(&pair),
        Some(initial_client_link),
        "superseded link1 must not activate on PATH_RESPONSE"
    );

    // Answer link2 next: link2 becomes the sole active link.
    deliver_path_response(&mut pair, client_path1_cid, 1001, &link2, challenge2);
    assert_eq!(
        link_validation(&pair, &link2),
        Some(AddressValidation::Validated)
    );
    assert_eq!(
        active_link_of_additional_path(&pair),
        Some(link2),
        "newer probe_and_switch link2 must become the sole active link"
    );
}

#[test]
fn inbound_probe_on_open_validated_following_path_does_not_auto_activate() {
    let (mut pair, initial_client_link, client_path1_cid) = open_following_additional_path();
    assert_eq!(
        link_validation(&pair, &initial_client_link),
        Some(AddressValidation::Validated),
        "active link on open ADDITIONAL_PATH is already validated"
    );

    // Receive a pure probing packet (PATH_CHALLENGE only) from an unknown peer link.
    let unknown_link = link();
    let mut probe_payload = Vec::new();
    write_path_challenge_frame(&mut probe_payload, PathChallengeFrame::new(*b"pureprbe"));
    let pkt = seal_server_packet(&mut pair, client_path1_cid, 1000, &probe_payload);
    pair.client_routing.deliver(pkt, &unknown_link);
    advance_to(common::now() + ms(1));
    pair.poll_client();

    let mut c_largest = None;
    let challenge = take_challenge_on_link(&pair, &unknown_link, &mut c_largest)
        .expect("client challenged inbound unknown_link");
    assert_eq!(
        awaits_validation(&pair, &unknown_link),
        Some(false),
        "pure probe on open validated path must have activate_on_validation = false"
    );

    // Completing validation on unknown_link must not hijack the validated active link.
    deliver_path_response(&mut pair, client_path1_cid, 1001, &unknown_link, challenge);
    assert_eq!(
        link_validation(&pair, &unknown_link),
        Some(AddressValidation::Validated)
    );
    assert_eq!(
        active_link_of_additional_path(&pair),
        Some(initial_client_link),
        "pure probe candidate must not auto-activate upon validation"
    );
    assert_eq!(awaits_validation(&pair, &unknown_link), Some(false));
}
