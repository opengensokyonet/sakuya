use std::{fmt::Debug, time::Duration};

use bytes::Bytes;
use kasen_handshake::crypto_stream::CryptoLevel;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, structure::KeyAddress};
use nitori_hetero::{List, list, list_pat};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionComposition,
    feedback::InjectSummary,
    kind::{Connection, LinkPath, LogicalPath, Recovery},
    share::SoleLogicalPath,
    v1::{
        self, MakerChoices,
        amplification::{AddressValidation, AntiAmplificationFactor},
        common_choices::{CommonHostChoices, V1Choices},
        crypto::send::CryptoSender,
        driver_declarations::PathSendJournalsOf,
        events::LossTrigger,
        feedback::CryptoSummary,
        first_flight::FirstFlight,
        keys::DirectionKeys,
        loss_detection::RecoveryLossDetection,
        new_token::ServerOnlyStart,
        recovery::LinkPathCongestionState,
        state_choices::{StateHostChoices, StateMakerChoices},
    },
};
use sakuya_link::{EcnMarking, MIN_DATAGRAM_SIZE};
use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};
use sakuya_recovery_v1::{
    loss_detection::InFlightCharge,
    packet_number_space::PacketNumberSpaceKind::Initial as InitialSpace,
    send_journals::{PacketSendAttempt, SendJournals},
};
use sakuya_test_support::connection_driver::ServerChoices;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    frame::ack::{AckFrame, EcnCounts, codec::write_ack_frame},
    packet_number::PacketNumber,
    role::Role,
};

use crate::{
    common::{self, Outer, TestClock, TestLink, TestLinkId, TestReceiver, advance_to, events, ms},
    fixtures::*,
    spy::{self, Feedback, RecordingCrypto, SpyFactory},
    wire::protected_long,
};

pub struct RecordingChoices;
impl ConnectionChoices for RecordingChoices {
    type Clock = TestClock;
    type Link = TestLink;
}
impl V1Choices for RecordingChoices {
    type Side = <ServerChoices as V1Choices>::Side;
    type Host = Self;
}
impl StateMakerChoices for RecordingChoices {
    type Crypto = AwsLcBackend;
    type ResetTokenRegistry = common::TestResetTokenRegistry;
    type ConnectionIdIssuer = common::TestConnectionIdIssuer;
}
impl MakerChoices for RecordingChoices {
    type Receiver = TestReceiver;
}
impl CommonHostChoices<RecordingChoices> for RecordingChoices {
    type ApplicationError = common::AppClose;
    type Streams = sakuya_connection::v1::streams::owned::OwnedStreamSetFamily;
    type ImmediateClosePolicy = common::TestImmediateClosePolicy;
    type Events<P> = common::events::RecordingEvents;
}
impl StateHostChoices<RecordingChoices> for RecordingChoices {
    type Recovery<V: Clone + Eq + Debug + 'static> = SpyFactory<V>;
    type CryptoSendBuffer = RecordingCrypto;
    type ConnectionIdFactory = common::TestConnectionIdFactory;
    type MigrationPolicy = common::TestMigrationPolicy;
}

type Parts = sakuya_wire::parts::List![v1::Part];
type Root = Connection<RecordingChoices, Parts>;
type Path = LogicalPath<RecordingChoices, Parts>;
type LinkNode = LinkPath<RecordingChoices, Parts>;
type RecoveryNode = Recovery<RecordingChoices, Parts>;
struct Host;

sakuya_connection::composition!(impl for Host: RecordingChoices => sakuya_v1_test_server);
type Composition = Host;

struct Server {
    driver: sakuya_connection::connection_driver::ExclusiveDriver<Composition>,
    _handshake: sakuya_connection::v1::handshake::Handshake<Composition>,
    routing: Routing,
    link: TestLinkId,
    outer: Outer,
}

fn initial(number: u32, payload: &[u8]) -> Bytes {
    let secrets = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
    let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client);
    protected_long(
        0xc3,
        &CLIENT_DCID,
        &CLIENT_CID,
        &keys,
        number,
        payload,
        MIN_DATAGRAM_SIZE,
    )
}

fn number(number: u64) -> PacketNumber {
    PacketNumber::new(number).unwrap()
}

impl Server {
    fn new(payload: &[u8], flight: Bytes, validation: AddressValidation) -> Self {
        common::reset_links();
        events::reset();
        spy::take();
        advance_to(ms(5));
        let link = link();
        let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        let mut inputs = args::<RecordingChoices, Parts>(
            ServerOnlyStart::new(common::TestNewTokenIssuer),
            validation,
            server_capacities(),
            FirstFlight::Datagrams(vec![arrived(initial(0, payload), &link)]),
            receiver,
            &routing,
            first_local(&SERVER_CID, 0x5e),
        );
        inputs.common.anti_amplification = AntiAmplificationFactor::new(2).unwrap();
        let sakuya_connection::v1::handshake::Started {
            connection,
            handshake,
        } = <Host as ConnectionComposition>::connection(
            TestClock,
            list![inputs],
            SoleLogicalPath,
            TestLink(link.clone()),
        );
        let mut driver =
            sakuya_connection::connection_driver::ConnectionDriver::exclusive(connection).unwrap();
        if !flight.is_empty() {
            driver
                .operate(
                    &sakuya_connection::kind::Open::<RecordingChoices, Parts>::at(),
                    |view| {
                        let _ = ViewField::<CryptoSender<RecordingCrypto>>::into_field(view)
                            .write(flight)
                            .unwrap();
                    },
                )
                .unwrap()
                .unwrap();
        }
        let mut server = Self {
            driver,
            _handshake: handshake,
            routing,
            link,
            outer: Outer::new(),
        };
        server.pending_at(ms(5));
        server
    }

    fn at_path() -> KeyAddress<Root, Path> {
        Path::at(SoleLogicalPath)
    }

    fn recovery(&self) -> KeyAddress<Root, RecoveryNode> {
        Path::below(
            SoleLogicalPath,
            KeyAddress::below::<LinkNode, _, _>(
                self.link.clone(),
                KeyAddress::child::<RecoveryNode, _>(()),
            ),
        )
    }

    fn pending_at(&mut self, at: Duration) {
        advance_to(at);
        assert!(self.outer.poll(&mut self.driver).is_pending());
    }

    fn record(&mut self, count: u64) {
        let sent_at = ms(10);
        advance_to(sent_at);
        for expected in 0..count {
            self.driver
                .operate(&Self::at_path(), |view| {
                    let journal =
                        ViewField::<PathSendJournalsOf<RecordingChoices, Parts>>::into_field(view)
                            .journals_mut()
                            .get_mut(InitialSpace)
                            .unwrap();
                    let mut packet = journal.start_attempt(self.link.clone());
                    assert_eq!(packet.packet_number(), number(expected));
                    packet.record_frame(
                        InjectSummary::inject_summary(CryptoSummary {
                            level: CryptoLevel::Initial,
                            offset: VarInt::try_from(expected).unwrap(),
                            len: 1,
                        }),
                        true,
                        true,
                    );
                    let sealed = packet
                        .seal(MIN_DATAGRAM_SIZE, false, EcnMarking::NotEct)
                        .unwrap();
                    SendJournals::sent(journal, sealed, sent_at);
                })
                .unwrap()
                .unwrap();

            self.driver
                .operate(&self.recovery(), |view| {
                    let list_pat![congestion, loss] = view.into_fields::<List![
                        LinkPathCongestionState<Duration>, RecoveryLossDetection<RecordingChoices, Parts>
                    ]>();
                    loss.0.get_mut(InitialSpace).unwrap().accept(
                        number(expected),
                        sent_at,
                        true,
                        false,
                        Some(InFlightCharge {
                            bytes: MIN_DATAGRAM_SIZE,
                            app_limited: false,
                            path_challenge_past_window: false,
                            sent_state: (),
                        }),
                    );
                    congestion.add_in_flight(MIN_DATAGRAM_SIZE);
                })
                .unwrap()
                .unwrap();
        }
    }

    fn in_flight(&mut self) -> usize {
        self.driver
            .operate(&self.recovery(), |view| {
                ViewField::<LinkPathCongestionState<Duration>>::into_field(view).bytes_in_flight()
            })
            .unwrap()
            .unwrap()
    }

    fn ack(&mut self, inbound: u32, ranges: &[(u64, u64)], ecn: bool, at: Duration) {
        advance_to(at);
        let zero = VarIntField::shortest(VarInt::ZERO);
        let frame = AckFrame::from_packet_ranges(
            ranges
                .iter()
                .map(|&(first, last)| number(first)..=number(last)),
            zero,
            ecn.then_some(EcnCounts {
                ect0: zero,
                ect1: zero,
                ce: zero,
            }),
        )
        .unwrap();
        let mut payload = Vec::new();
        write_ack_frame(&mut payload, frame);
        self.routing.deliver(initial(inbound, &payload), &self.link);
        self.pending_at(at);
    }
}

fn with_seeded_flight(count: u64) -> Server {
    let mut server = Server::new(&[0], Bytes::new(), AddressValidation::Validated); // PADDING elicits no ACK.
    assert!(common::take_sent().is_empty());
    server.record(count);
    spy::take();
    server
}

#[test]
fn an_ack_grows_the_new_reno_window_and_returns_feedback_for_each_acked_packet() {
    let mut server = with_seeded_flight(3);
    assert_eq!(server.in_flight(), 3600);
    server.ack(1, &[(0, 2)], true, ms(50));
    assert_eq!(server.in_flight(), 0);
    let metrics = events::last_recovery_metrics(Role::Server).unwrap();
    assert_eq!(metrics.bytes_in_flight, 0);
    assert_eq!(metrics.latest_rtt, ms(40));
    assert_eq!(metrics.smoothed_rtt, ms(40));
    assert_eq!(metrics.congestion_window, 15600);
    assert_eq!(
        spy::take(),
        [
            Feedback::CongestionAcknowledged {
                bytes: 3600,
                in_flight: 0,
                sampled: true
            },
            Feedback::Acknowledged(0),
            Feedback::Acknowledged(1),
            Feedback::Acknowledged(2),
        ]
    );
}

#[test]
fn deliveries_go_back_before_losses_and_a_late_ack_tells_of_a_spurious_loss() {
    let mut server = with_seeded_flight(5);
    server.ack(1, &[(3, 4)], false, ms(50));
    assert_eq!(server.in_flight(), 1200);
    server.ack(2, &[(3, 4), (0, 1)], false, ms(52));
    server.pending_at(ms(55));
    assert_eq!(server.in_flight(), 0);
    server.ack(3, &[(2, 2)], false, ms(60));
    assert_eq!(
        spy::take(),
        [
            Feedback::CongestionLost {
                bytes: 2400,
                in_flight: 3600
            },
            Feedback::CongestionAcknowledged {
                bytes: 2400,
                in_flight: 1200,
                sampled: true
            },
            Feedback::Acknowledged(3),
            Feedback::Acknowledged(4),
            Feedback::Lost(0),
            Feedback::Lost(1),
            Feedback::Spurious(vec![ms(10), ms(10)]),
            Feedback::Acknowledged(0),
            Feedback::Acknowledged(1),
            Feedback::CongestionLost {
                bytes: 1200,
                in_flight: 0
            },
            Feedback::Lost(2),
            Feedback::Spurious(vec![ms(10)]),
            Feedback::Acknowledged(2),
        ]
    );
    let lost = events::recorded(Role::Server)
        .into_iter()
        .filter_map(|event| match event {
            events::Recorded::Lost {
                space: InitialSpace,
                number,
                trigger,
            } => Some((number, trigger)),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        lost,
        [(0, None), (1, None), (2, Some(LossTrigger::TimeThreshold)),]
    );
}

#[test]
fn a_link_path_that_ends_hands_back_what_it_did_not_settle_as_lost() {
    let mut server = with_seeded_flight(2);
    assert_eq!(server.in_flight(), 2400);
    advance_to(ms(20));
    // End just this link path while the open node can still receive
    // feedback. Ending the entire connection also releases the sender.
    let path = Server::at_path();
    server
        .driver
        .operate(&path, |view| {
            view.requests.push(nitori_driver::request::NodeRequest::new(
                path.clone(),
                sakuya_connection::kind::LogicalPathRequest::EndLinkPath(server.link.clone()),
            ));
        })
        .unwrap()
        .unwrap();
    assert_eq!(spy::take(), [Feedback::Lost(0), Feedback::Lost(1)]);
}

#[test]
fn ending_the_last_link_closes_without_returning_crypto_to_a_released_sender() {
    let mut server = with_seeded_flight(2);
    assert_eq!(server.in_flight(), 2400);
    advance_to(ms(20));
    common::end_link(&server.link);
    assert!(server.outer.poll(&mut server.driver).is_ready());
    assert!(events::recorded(Role::Server).iter().any(|event| matches!(
        event,
        events::Recorded::Closed {
            trigger: v1::events::CloseTrigger::LinkEnded,
            ..
        }
    )));
    assert!(spy::take().is_empty());
}

#[test]
fn the_controller_hears_of_the_size_in_use_at_the_first_datagram_and_not_again_while_it_stays() {
    let mut server = Server::new(
        &[1],
        Bytes::from_static(b"server crypto"),
        AddressValidation::NotValidated,
    );
    let first = common::take_sent();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].1.len(), MIN_DATAGRAM_SIZE);
    assert_eq!(
        spy::take(),
        [Feedback::DatagramSize {
            size: MIN_DATAGRAM_SIZE,
            confirmed: false
        }]
    );
    server.pending_at(ms(1003));
    assert!(common::take_sent().is_empty());
    server.pending_at(ms(1004));
    let second = common::take_sent();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].1.len(), MIN_DATAGRAM_SIZE);
    assert!(
        spy::take()
            .iter()
            .all(|event| !matches!(event, Feedback::DatagramSize { .. }))
    );
}
