//! Symmetric NAT migration on an additional path: an inbound probe from a new
//! peer address starts a validating candidate that protects the path when the
//! original candidate times out and activates upon validation.

use super::{
    validating::{closed, gives_up_at},
    *,
};
use core::{marker::PhantomData, pin::pin, task::Poll};
use nitori_driver::{
    need::EmptyPos,
    nitori_hetero::{list_pat, sum::Sum2},
    react::Reaction,
    request::NodeRequest,
};
use sakuya_connection::{
    kind::{
        ConnectionRequest, LinkPath, LinkPathRequest, LinkPathStart, Recovery, RecoveryStart,
        StartInitialPath,
    },
    role::{ActiveLinkPath, LinkPathInitialRole},
    send_strategy::LinkPathRoleKind,
    v1::{
        component_events::PathValidationConcluded,
        input::driver::{PathInput, WakeValidation},
    },
};
use sakuya_connection_multipath::application::PathValidated;
use sakuya_wire_v1::{
    frame::{
        FrameRun,
        path_challenge::{PathChallengeFrame, codec::write_path_challenge_frame},
        path_response::{PathResponseFrame, codec::write_path_response_frame},
        set::Frames,
    },
    packet_number::PacketNumber,
};

type Handle = ConnectionHandle<Rc<RefCell<ConnectionDriver<client::ClientDriver>>>>;

fn deliver_on_c_prime(
    links: &mut TwoLinks,
    routing: &Routing,
    c_prime: &TestLinkId,
    path1_cid: ConnectionId,
    pn: u32,
    payload: &[u8],
) {
    let packet = links
        .server
        .operate(
            &KeyAddress::<Connection<ServerChoices, Parts>, _>::here(),
            |view| {
                seal_packet(
                    ViewField::<Keys>::field(&view),
                    ADDITIONAL_PATH,
                    path1_cid,
                    pn,
                    payload,
                )
            },
        )
        .unwrap()
        .unwrap();
    routing.deliver(packet, c_prime);
    links.poll();
}

/// Collects any `PATH_CHALLENGE` (with datagram length) and whether `server_challenge` was echoed
/// in `PATH_RESPONSE` across 1-RTT datagrams sent over `c_prime`.
fn take_c_prime_probe(
    links: &mut TwoLinks,
    c_prime: &TestLinkId,
    server_challenge: [u8; 8],
    largest: &mut Option<PacketNumber>,
) -> (Option<(usize, [u8; 8])>, bool) {
    let sent = common::take_sent();
    let markings = common::take_sent_markings();
    assert_eq!(sent.len(), markings.len());
    let mut found_challenge = None;
    let mut found_echo = false;
    for ((_, datagram), (over, _)) in sent.into_iter().zip(markings) {
        if over != *c_prime || datagram[0] & 0x80 != 0 {
            continue;
        }
        let datagram_len = datagram.len();
        links
            .server
            .operate(
                &KeyAddress::<Connection<ServerChoices, Parts>, _>::here(),
                |view| {
                    let keys = ViewField::<Keys>::field(&view).receive().unwrap();
                    let offset = 1 + 8;
                    let mut wire = datagram.to_vec();
                    let truncated = keys.header().remove(&mut wire, offset).unwrap();
                    let number = truncated.decode(*largest);
                    *largest = Some(largest.map_or(number, |last| last.max(number)));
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
                    for frame in Frames::new(&*payload, PhantomData::<Parts>) {
                        match frame.unwrap() {
                            Sum2::V0(FrameRun::PathChallenge(challenge)) => {
                                found_challenge = Some((datagram_len, challenge.data()));
                            }
                            Sum2::V0(FrameRun::PathResponse(response))
                                if response.data() == server_challenge =>
                            {
                                found_echo = true;
                            }
                            _ => {}
                        }
                    }
                },
            )
            .unwrap()
            .unwrap();
    }
    (found_challenge, found_echo)
}

#[test]
fn symmetric_nat_candidate_protects_path_until_timeout_and_activates_on_validation() {
    let mut links = TwoLinks::prepared();
    let path1_cid = cid(&[0x71; 8]);
    let (path1_routing, path1_receiver) = Routing::new(&[path1_cid]);
    links
        .client
        .borrow_mut()
        .operate(&Path::at(ADDITIONAL_PATH), |view| {
            type Input = PathInput<ClientChoices, Parts>;
            let input = ViewField::<Input>::into_field(view);
            let replacement = Input::new(Some(path1_receiver), input.limits());
            let mut old = std::mem::replace(input, replacement);
            <WakeValidation<ClientChoices, Parts> as Reaction<PathValidationConcluded>>::run::<
                EmptyPos,
            >(&mut old, ());
        })
        .unwrap()
        .unwrap();
    links.poll();
    common::take_sent();
    common::take_sent_markings();

    let handle: Handle = ConnectionHandle::new(Rc::clone(&links.client));
    let task = Task::new();
    let mut validated = pin!(handle.path_validated(ADDITIONAL_PATH));
    assert!(task.poll(validated.as_mut()).is_pending());

    let c_link = links.extra.clone();
    let c_prime = link();
    {
        let root = KeyAddress::<Root, Root>::here();
        let mut client = links.client.borrow_mut();
        client
            .lend::<_, StartInitialPath<ClientChoices, Parts>, _>(
                &root,
                |list_pat![requests, link_requests]| {
                    requests.push(NodeRequest::new(
                        root.clone(),
                        ConnectionRequest::AddLinkPath {
                            path: ADDITIONAL_PATH,
                            link: c_link.clone(),
                            start: LinkPathStart {
                                link: TestLink(c_link.clone()),
                                role: LinkPathInitialRole::Active,
                                peer_switched_local_id: false,
                                amplification_prepayment: 0,
                                validation: None,
                                peer_address_may_change: true,
                            },
                        },
                    ));
                    link_requests.push(NodeRequest::new(
                        Path::below(
                            ADDITIONAL_PATH,
                            KeyAddress::child::<LinkPath<ClientChoices, Parts>, _>(c_link.clone()),
                        ),
                        LinkPathRequest::AddRecovery(RecoveryStart::default()),
                    ));
                },
            )
            .unwrap()
            .unwrap();
    }
    links.poll();
    let c_abandon =
        gives_up_at(&links, ADDITIONAL_PATH, &c_link).expect("candidate path C started validation");
    common::take_sent();
    common::take_sent_markings();

    // While probing C with `peer_address_may_change = true`, receive a probe
    // from a new peer address C' (symmetric NAT).
    advance_to(common::now() + ms(10));
    let server_challenge = *b"nat-c-pr";
    let mut probe = Vec::new();
    write_path_challenge_frame(&mut probe, PathChallengeFrame::new(server_challenge));
    deliver_on_c_prime(
        &mut links,
        &path1_routing,
        &c_prime,
        path1_cid,
        1000,
        &probe,
    );

    let mut largest: Option<PacketNumber> = None;
    let (challenge, echoed) =
        take_c_prime_probe(&mut links, &c_prime, server_challenge, &mut largest);
    assert!(echoed, "client answered C' probe");
    let (_, c_prime_challenge) = challenge.expect("client challenged C'");
    {
        let mut client = links.client.borrow_mut();
        assert_eq!(
            link_role!(client, ClientChoices, ADDITIONAL_PATH, &c_prime),
            Some(LinkPathRoleKind::Candidate)
        );
    }
    let c_prime_abandon =
        gives_up_at(&links, ADDITIONAL_PATH, &c_prime).expect("C' is a validating candidate");
    assert!(c_prime_abandon > c_abandon);

    // When C times out, C' is counted as a waiting candidate so the path is
    // not abandoned prematurely.
    advance_to(c_abandon);
    links.poll();
    assert!(task.poll(validated.as_mut()).is_pending());
    assert!(!closed(&links));
    assert!(
        links
            .client
            .borrow_mut()
            .operate(&Side::at(ADDITIONAL_PATH), |_| ())
            .unwrap()
            .is_some()
    );
    assert!(
        gives_up_at(&links, ADDITIONAL_PATH, &c_link).is_none(),
        "timed-out C validation must end while C' still awaits"
    );
    {
        let mut client = links.client.borrow_mut();
        assert_eq!(
            link_role!(client, ClientChoices, ADDITIONAL_PATH, &c_prime),
            Some(LinkPathRoleKind::Candidate)
        );
    }

    // Validating C' automatically activates it as Active, then sends the
    // follow-up 1200-byte minimum challenge because the initial probe on C'
    // was held below 1200 bytes by anti-amplification.
    let deliver_response = |links: &mut TwoLinks, pn: u32, challenge_data: [u8; 8]| {
        let mut answer = Vec::new();
        write_path_response_frame(&mut answer, PathResponseFrame::new(challenge_data));
        deliver_on_c_prime(links, &path1_routing, &c_prime, path1_cid, pn, &answer);
    };

    advance_to(common::now() + ms(1));
    deliver_response(&mut links, 1001, c_prime_challenge);
    let (Some((len, minimum_challenge)), _) =
        take_c_prime_probe(&mut links, &c_prime, server_challenge, &mut largest)
    else {
        panic!("client did not send follow-up 1200B challenge after validating C'");
    };
    assert_eq!(len, sakuya_link::MIN_DATAGRAM_SIZE);
    advance_to(common::now() + ms(1));
    deliver_response(&mut links, 1002, minimum_challenge);

    {
        let mut client = links.client.borrow_mut();
        assert_eq!(
            link_role!(client, ClientChoices, ADDITIONAL_PATH, &c_prime),
            Some(LinkPathRoleKind::Active)
        );
        let active = client
            .operate(&Side::at(ADDITIONAL_PATH), |view| {
                ViewField::<ActiveLinkPath<TestLinkId>>::field(&view)
                    .link()
                    .cloned()
            })
            .unwrap()
            .flatten();
        assert_eq!(active, Some(c_prime.clone()));
        assert_ne!(
            link_role!(client, ClientChoices, ADDITIONAL_PATH, &c_link),
            Some(LinkPathRoleKind::Active),
            "C gave up its active role when C' activated"
        );
        let recovery = Path::below(
            ADDITIONAL_PATH,
            KeyAddress::below::<LinkPath<ClientChoices, Parts>, _, _>(
                c_prime,
                KeyAddress::<LinkPath<ClientChoices, Parts>, LinkPath<ClientChoices, Parts>>::child::<
                    Recovery<ClientChoices, Parts>,
                    _,
                >(()),
            ),
        );
        assert!(client.operate(&recovery, |_| ()).unwrap().is_some());
    }
    assert!(matches!(task.poll(validated), Poll::Ready(Ok(()))));
}

#[test]
fn symmetric_nat_loser_late_response_does_not_hijack_active_link() {
    let mut links = TwoLinks::prepared();
    let path1_cid = cid(&[0x72; 8]);
    let (path1_routing, path1_receiver) = Routing::new(&[path1_cid]);
    links
        .client
        .borrow_mut()
        .operate(&Path::at(ADDITIONAL_PATH), |view| {
            type Input = PathInput<ClientChoices, Parts>;
            let input = ViewField::<Input>::into_field(view);
            let replacement = Input::new(Some(path1_receiver), input.limits());
            let mut old = std::mem::replace(input, replacement);
            <WakeValidation<ClientChoices, Parts> as Reaction<PathValidationConcluded>>::run::<
                EmptyPos,
            >(&mut old, ());
        })
        .unwrap()
        .unwrap();
    links.poll();
    common::take_sent();
    common::take_sent_markings();

    let c_link = links.extra.clone();
    let c_prime = link();
    {
        let root = KeyAddress::<Root, Root>::here();
        let mut client = links.client.borrow_mut();
        client
            .lend::<_, StartInitialPath<ClientChoices, Parts>, _>(
                &root,
                |list_pat![requests, _]| {
                    requests.push(NodeRequest::new(
                        root.clone(),
                        ConnectionRequest::AddLinkPath {
                            path: ADDITIONAL_PATH,
                            link: c_link.clone(),
                            start: LinkPathStart {
                                link: TestLink(c_link.clone()),
                                role: LinkPathInitialRole::Candidate {
                                    activate_on_validation: true,
                                },
                                peer_switched_local_id: false,
                                amplification_prepayment: 2400,
                                validation: Some(AddressValidation::NotValidated),
                                peer_address_may_change: true,
                            },
                        },
                    ));
                },
            )
            .unwrap()
            .unwrap();
    }
    links.poll();
    let mut c_largest = None;
    let (c_probe, _) = take_c_prime_probe(&mut links, &c_link, [0; 8], &mut c_largest);
    let (_, c_challenge) = c_probe.expect("client challenged C");

    // Inbound probe from C' starts another activate_on_validation candidate.
    advance_to(common::now() + ms(5));
    let mut probe = Vec::new();
    write_path_challenge_frame(&mut probe, PathChallengeFrame::new(*b"nat-race"));
    deliver_on_c_prime(
        &mut links,
        &path1_routing,
        &c_prime,
        path1_cid,
        1000,
        &probe,
    );
    let mut c_prime_largest = None;
    let (cp_probe, _) =
        take_c_prime_probe(&mut links, &c_prime, *b"nat-race", &mut c_prime_largest);
    let (_, c_prime_challenge) = cp_probe.expect("client challenged C'");

    // C wins the race and activates first.
    advance_to(common::now() + ms(1));
    let mut c_answer = Vec::new();
    write_path_response_frame(&mut c_answer, PathResponseFrame::new(c_challenge));
    deliver_on_c_prime(
        &mut links,
        &path1_routing,
        &c_link,
        path1_cid,
        1001,
        &c_answer,
    );
    {
        let mut client = links.client.borrow_mut();
        assert_eq!(
            link_role!(client, ClientChoices, ADDITIONAL_PATH, &c_link),
            Some(LinkPathRoleKind::Active)
        );
        assert_eq!(
            link_role!(client, ClientChoices, ADDITIONAL_PATH, &c_prime),
            Some(LinkPathRoleKind::Candidate)
        );
    }

    // Late PATH_RESPONSE on losing C' must NOT hijack the already active C.
    advance_to(common::now() + ms(1));
    let mut cp_answer = Vec::new();
    write_path_response_frame(&mut cp_answer, PathResponseFrame::new(c_prime_challenge));
    deliver_on_c_prime(
        &mut links,
        &path1_routing,
        &c_prime,
        path1_cid,
        1002,
        &cp_answer,
    );
    {
        let mut client = links.client.borrow_mut();
        let active = client
            .operate(&Side::at(ADDITIONAL_PATH), |view| {
                ViewField::<ActiveLinkPath<TestLinkId>>::field(&view)
                    .link()
                    .cloned()
            })
            .unwrap()
            .flatten();
        assert_eq!(
            active,
            Some(c_link),
            "late response on C' must not hijack active link C"
        );
        assert_ne!(
            link_role!(client, ClientChoices, ADDITIONAL_PATH, &c_prime),
            Some(LinkPathRoleKind::Active)
        );
    }
}

#[test]
fn peer_address_may_change_false_does_not_activate_on_symmetric_nat_probe() {
    let mut links = TwoLinks::prepared();
    let path1_cid = cid(&[0x73; 8]);
    let (path1_routing, path1_receiver) = Routing::new(&[path1_cid]);
    links
        .client
        .borrow_mut()
        .operate(&Path::at(ADDITIONAL_PATH), |view| {
            type Input = PathInput<ClientChoices, Parts>;
            let input = ViewField::<Input>::into_field(view);
            let replacement = Input::new(Some(path1_receiver), input.limits());
            let mut old = std::mem::replace(input, replacement);
            <WakeValidation<ClientChoices, Parts> as Reaction<PathValidationConcluded>>::run::<
                EmptyPos,
            >(&mut old, ());
        })
        .unwrap()
        .unwrap();
    links.poll();
    common::take_sent();
    common::take_sent_markings();

    let c_link = links.extra.clone();
    let c_prime = link();
    {
        let root = KeyAddress::<Root, Root>::here();
        let mut client = links.client.borrow_mut();
        client
            .lend::<_, StartInitialPath<ClientChoices, Parts>, _>(
                &root,
                |list_pat![requests, link_requests]| {
                    requests.push(NodeRequest::new(
                        root.clone(),
                        ConnectionRequest::AddLinkPath {
                            path: ADDITIONAL_PATH,
                            link: c_link.clone(),
                            start: LinkPathStart {
                                link: TestLink(c_link.clone()),
                                role: LinkPathInitialRole::Active,
                                peer_switched_local_id: false,
                                amplification_prepayment: 0,
                                validation: None,
                                peer_address_may_change: false,
                            },
                        },
                    ));
                    link_requests.push(NodeRequest::new(
                        Path::below(
                            ADDITIONAL_PATH,
                            KeyAddress::child::<LinkPath<ClientChoices, Parts>, _>(c_link.clone()),
                        ),
                        LinkPathRequest::AddRecovery(RecoveryStart::default()),
                    ));
                },
            )
            .unwrap()
            .unwrap();
    }
    links.poll();
    let c_abandon =
        gives_up_at(&links, ADDITIONAL_PATH, &c_link).expect("active C started validation");
    common::take_sent();
    common::take_sent_markings();

    // Receive an inbound probe on C' when `peer_address_may_change = false`:
    // the client drops packets from an unknown peer address without admitting C'.
    advance_to(common::now() + ms(10));
    let mut probe = Vec::new();
    write_path_challenge_frame(&mut probe, PathChallengeFrame::new(*b"nofollow"));
    deliver_on_c_prime(
        &mut links,
        &path1_routing,
        &c_prime,
        path1_cid,
        1000,
        &probe,
    );
    let mut largest = None;
    let (cp_probe, echoed) = take_c_prime_probe(&mut links, &c_prime, *b"nofollow", &mut largest);
    assert!(
        cp_probe.is_none(),
        "client must not challenge C' when peer_address_may_change is false"
    );
    assert!(
        !echoed,
        "client must not answer C' probe when peer_address_may_change is false"
    );
    {
        let mut client = links.client.borrow_mut();
        assert_eq!(
            link_role!(client, ClientChoices, ADDITIONAL_PATH, &c_prime),
            None,
            "C' must not be admitted when peer_address_may_change is false"
        );
    }

    // When C times out, C' does not protect it; the path fails/abandons.
    advance_to(c_abandon);
    links.poll();
    let _ = closed(&links);
    assert!(
        links
            .client
            .borrow_mut()
            .operate(&Side::at(ADDITIONAL_PATH), |_| ())
            .unwrap()
            .is_none(),
        "path 1 send side ends when C times out without a protecting candidate"
    );
}
