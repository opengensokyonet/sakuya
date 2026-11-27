//! Record only the prefix of a sealed batch accepted by the link.

use std::num::NonZeroUsize;

use bytes::Bytes;
use nitori_driver::need::Ref;
use sakuya_connection::{
    feedback::{FeedbackSummaryOf, InjectSummary},
    v1::{
        amplification::{AntiAmplification, AntiAmplificationFactor},
        datagram_batch::UnchargedCongestion,
        feedback::ProbePingSummary,
        keys::InitialKeys,
        recovery::LinkPathCongestionState,
        sending::{
            DatagramAcceptance, DatagramBatchOf,
            accepted_driver::{AcceptDatagrams, accept_datagrams},
        },
        spaces::{PathSendJournals, SendJournalsOf},
    },
};
use sakuya_link::SendAcceptance;
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind::Initial,
    send_journals::{SendJournals, SentPacketState},
};
use sakuya_wire_v1::{
    frame::{ping::PingFrame, write::InFlightClass},
    packet_number::PacketNumber,
    role::Role,
};

use super::*;

#[test]
fn a_partial_send_receipt_records_only_the_accepted_initial_datagram() {
    common::reset_links();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let (start, args) = args::<RecordingChoices, ProtocolParts>(
        HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::Validated,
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
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let link = link();
    let link_path = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
    );
    driver
        .operate::<Root, HList![Requests<NodeRequest<Root, Root>>], _, _, _>(
            &root,
            |hlist_pat![requests]| {
                requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                ));
                requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddLinkPath {
                        path: SoleLogicalPath,
                        link: link.clone(),
                        start: LinkPathStart {
                            link: Some(TestLink(link.clone())),
                            role: LinkPathRole::Candidate,
                            peer_switched_local_id: false,
                        },
                    },
                ));
            },
        )
        .unwrap()
        .unwrap();

    type Batch = DatagramBatchOf<RecordingChoices, ProtocolParts, ()>;
    type Summary = FeedbackSummaryOf<RecordingChoices, ProtocolParts>;
    type Journals = PathSendJournals<SendJournalsOf<RecordingChoices, ProtocolParts>>;
    const MTU: usize = 1200;
    let mut batch = Batch::new(NonZeroUsize::new(2).unwrap());
    driver
        .operate::<Path, HList![Mut<Journals>, Ref<InitialKeys<RingBackend>>], _, _, _>(
            &path,
            |hlist_pat![journals, keys]| {
                let mut controller = UnchargedCongestion::new();
                let mut congestion = LinkPathCongestionState::new();
                let mut amplification = AntiAmplification::new(AntiAmplificationFactor::MAX);
                amplification.received(MTU);
                let journals = journals.journals_mut().get_mut(Initial).unwrap();
                let scid = cid(&SERVER_CID);
                for _ in 0..2 {
                    let mut datagram = batch.start_uncharged_datagram(
                        ms(0),
                        cid(&CLIENT_DCID),
                        Role::Server,
                        scid.length(),
                        MTU,
                        &mut congestion,
                        &mut controller,
                        &mut amplification,
                        (),
                    );
                    {
                        let mut packet = datagram
                            .start_initial_packet(
                                journals.start_attempt(link.clone()),
                                keys.send().unwrap(),
                                None,
                                scid,
                                Bytes::new(),
                            )
                            .unwrap()
                            .open::<InFlightClass>();
                        packet
                            .write_frame(PingFrame, Summary::inject_summary(ProbePingSummary))
                            .unwrap();
                        // Dropping the packet writer seals the last packet.
                    }
                    assert!(datagram.finish().is_some());
                }
            },
        )
        .unwrap()
        .unwrap();

    let accepted = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate::<Root, Ref<DatagramAcceptance>, _, _, _>(&root, |accepted| *accepted)
            .unwrap()
            .unwrap()
    };
    let take_sent = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate::<Path, Mut<Journals>, _, _, _>(&path, |journals| {
                let journals = journals.journals_mut().get_mut(Initial).unwrap();
                journals
                    .take_acknowledged(&(PacketNumber::ZERO..=PacketNumber::new(1).unwrap()))
                    .map(|record| {
                        let SentPacketState::Sent(at) = record.state else {
                            panic!("the accepted packet has a send time");
                        };
                        assert_eq!(record.link_path, link);
                        (record.number, at)
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap()
            .unwrap()
    };
    let accept = |driver: &mut Driver<DriverChoices>, batch: &mut Batch, at| {
        advance_to(at);
        driver
            .operate::<LinkNode, AcceptDatagrams<RecordingChoices, ProtocolParts>, _, _, _>(
                &link_path,
                |needs| {
                    accept_datagrams::<RecordingChoices, ProtocolParts, (), (), _>(
                        needs,
                        batch,
                        SendAcceptance {
                            count: NonZeroUsize::MIN,
                            at,
                        },
                        at,
                        Some(MTU),
                    )
                },
            )
            .unwrap()
            .unwrap();
    };

    assert_eq!(batch.len(), 2);
    assert_eq!(accepted(&mut driver), DatagramAcceptance::NoneAccepted);
    assert!(take_sent(&mut driver).is_empty());
    accept(&mut driver, &mut batch, ms(10));
    assert_eq!(batch.len(), 1);
    assert_eq!(accepted(&mut driver), DatagramAcceptance::Accepted);
    assert_eq!(take_sent(&mut driver), [(PacketNumber::ZERO, ms(10))]);

    accept(&mut driver, &mut batch, ms(11));
    assert!(batch.is_empty());
    assert_eq!(
        take_sent(&mut driver),
        [(PacketNumber::new(1).unwrap(), ms(11))]
    );
}
