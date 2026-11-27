//! Read the current datagram limits from a link path and its own link entry.

use nitori_driver::need::Ref;
use sakuya_connection::{
    dispatch::{DispatchFacts, ReceivedProtection},
    kind::LinkEntry,
    v1::{
        amplification::{AntiAmplification, AntiAmplificationFactor},
        dispatch::path_driver::{
            ReceivePathChallenge, ReceivePathResponse, receive_path_challenge,
            receive_path_response,
        },
        link::LinkFacts,
        path_response::PendingPathResponse,
        sending::conditions_driver::{EvaluateDatagramNeeds, evaluate_datagram},
    },
};

use super::*;

#[test]
fn datagram_conditions_use_the_current_links_credit_and_recovery() {
    common::reset_links();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let (start, args) = args::<RecordingChoices, ProtocolParts>(
        HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&SERVER_CID, 0x5e),
    )
    .into_driver_inputs();
    let mut driver = Driver::<DriverChoices>::new(
        TestClock,
        hlist![start],
        hlist![args, ()],
        ConnectionPriority::Normal,
    );

    let root = KeyAddress::<Root, Root>::here();
    let active = link();
    let candidate = link();
    let address = |link: &TestLinkId| {
        KeyAddress::<Root, Root>::below::<Path, _, _>(
            SoleLogicalPath,
            KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
        )
    };
    common::set_link_ceiling(&active, 1350);
    common::set_link_ceiling(&candidate, 1450);
    type Add = HList![
        Requests<NodeRequest<Root, Root>>,
        Requests<NodeRequest<Root, LinkNode>>
    ];
    driver
        .operate::<Root, Add, _, _, _>(&root, |hlist_pat![root_requests, link_requests]| {
            root_requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLogicalPath(SoleLogicalPath),
            ));
            for (link, role) in [
                (&active, LinkPathRole::Active),
                (&candidate, LinkPathRole::Candidate),
            ] {
                root_requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddLinkPath {
                        path: SoleLogicalPath,
                        link: link.clone(),
                        start: LinkPathStart {
                            link: Some(TestLink(link.clone())),
                            role,
                            peer_switched_local_id: false,
                        },
                    },
                ));
            }
            link_requests.push(NodeRequest::new(
                address(&active),
                LinkPathRequest::AddRecovery(RecoveryStart {
                    initial_rtt: Some(ms(10)),
                }),
            ));
        })
        .unwrap()
        .unwrap();

    type Entry = LinkEntry<RecordingChoices, ProtocolParts>;
    for (link, received) in [(&active, 400), (&candidate, 800)] {
        let entry = KeyAddress::<Root, Root>::child::<Entry, _>(link.clone());
        driver
            .operate::<Entry, Mut<AntiAmplification>, _, _, _>(&entry, |credit| {
                credit.received(received);
            })
            .unwrap()
            .unwrap();
    }

    let mut conditions = |link: &TestLinkId| {
        driver
            .operate::<LinkNode, EvaluateDatagramNeeds<RecordingChoices, ProtocolParts>, _, _, _>(
                &address(link),
                |needs| evaluate_datagram::<RecordingChoices, ProtocolParts, _>(needs, ms(0)),
            )
            .unwrap()
            .expect("the link path exists")
            .expect("the link entry exists")
    };

    let factor = u64::from(AntiAmplificationFactor::default().get());
    let active_limits = conditions(&active);
    assert_eq!(active_limits.link.id(), &active);
    assert_eq!(active_limits.limits.link_ceiling, Some(1350));
    assert_eq!(
        active_limits.limits.anti_amplification_credit,
        Some(400 * factor)
    );
    assert!((1..usize::MAX).contains(&active_limits.limits.congestion_window_left));
    assert!(active_limits.limits.pacing_allowance < usize::MAX);

    let candidate_limits = conditions(&candidate);
    assert_eq!(candidate_limits.link.id(), &candidate);
    assert_eq!(candidate_limits.limits.link_ceiling, Some(1450));
    assert_eq!(
        candidate_limits.limits.anti_amplification_credit,
        Some(800 * factor)
    );
    assert_eq!(candidate_limits.limits.congestion_window_left, usize::MAX);
    assert_eq!(candidate_limits.limits.pacing_allowance, usize::MAX);
    assert_eq!(candidate_limits.limits.pmtu_conclusion, 1200);

    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let packet = DispatchFacts::new(
        ReceivedProtection::OneRtt { key_generation: 0 },
        cid(&SERVER_CID),
        ms(1),
        candidate.clone(),
    );
    for challenge in [*b"older___", *b"latest__"] {
        driver
            .operate::<Path, ReceivePathChallenge<RecordingChoices, ProtocolParts>, _, _, _>(
                &path,
                |needs| {
                    receive_path_challenge::<RecordingChoices, ProtocolParts, _>(
                        needs, challenge, &packet,
                    );
                },
            )
            .unwrap()
            .unwrap();
    }
    let mut pending = |link| {
        driver
            .operate::<LinkNode, Ref<PendingPathResponse>, _, _, _>(
                &address(link),
                PendingPathResponse::data,
            )
            .unwrap()
            .unwrap()
    };
    assert_eq!(pending(&active), None);
    assert_eq!(pending(&candidate), Some(*b"latest__"));

    driver
        .operate::<Path, ReceivePathResponse<RecordingChoices, ProtocolParts>, _, _, _>(
            &path,
            |needs| {
                receive_path_response::<RecordingChoices, ProtocolParts, _>(
                    needs,
                    *b"latest__",
                    &packet,
                );
            },
        )
        .unwrap()
        .unwrap();
    for link in [active, candidate] {
        let entry = KeyAddress::<Root, Root>::child::<Entry, _>(link);
        assert_eq!(
            driver
                .operate::<Entry, Ref<LinkFacts>, _, _, _>(&entry, |facts| facts.validation)
                .unwrap(),
            Some(AddressValidation::NotValidated)
        );
    }
}
