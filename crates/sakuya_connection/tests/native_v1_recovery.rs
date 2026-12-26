//! Recovery timers and packet number space retirement in the native driver.

#![cfg(feature = "test-util")]
#![recursion_limit = "512"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the in-memory routing domain runs on one thread"
)]

#[path = "common/handshake_native.rs"]
mod fixtures;
#[path = "native_v1_packets/wire.rs"]
mod wire;

use std::time::Duration;

use bytes::Bytes;
use common::{Outer, TestClock, TestLink, TestLinkId, advance_to, events, ms};
use fixtures::{
    CLIENT_CID, CLIENT_DCID, Routing, SERVER_CID, args, cid, client_capacities, first_local, link,
};
use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::HashAlgorithm;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{
    driver::{Driver, ViewField},
    need::EmptyPos,
    structure::KeyAddress,
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::{List, list, list_pat};
use sakuya_connection::{
    feedback::InjectSummary,
    kind::{Connection, ConnectionPriority, LinkPath, LogicalPath, Recovery, start_initial_path},
    share::SoleLogicalPath,
    v1::{
        self,
        advancing::cancel_driver::HandshakeCancellation,
        amplification::AddressValidation,
        driver_declarations::PathSendJournalsOf,
        events::KeyChange,
        feedback::ProbePingSummary,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        keys::{DirectionKeys, HandshakeKeys, InitialKeys},
        loss_detection::RecoveryLossDetection,
        pto::ProbeTimeout,
        recovery::LinkPathCongestionState,
        retry::ContinueOnRetry,
        send::PendingProbePings,
        spaces::PacketNumbers,
    },
};
use sakuya_link::{EcnMarking, MIN_DATAGRAM_SIZE};
use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};
use sakuya_recovery_v1::{
    congestion::cubic::CubicConfig,
    factory::CubicRecoveryFactoryConfig,
    loss_detection::InFlightCharge,
    pacing::TokenBucketPacerConfig,
    packet_number_space::PacketNumberSpaceKind::{self, ApplicationData, Handshake, Initial},
    pmtu::BinarySearchPmtuPolicyConfig,
    send_journals::{PacketSendAttempt, SendJournals, SentPacketState},
};
use sakuya_test_support::{
    common,
    connection_driver::{ClientChoices, ClientDriver, ConfirmHandshake, EnqueueInitialPath},
};
use sakuya_wire_v1::{encryption_level::EncryptionLevel, packet_number::PacketNumber, role::Role};
use wire::protected_long;

type Parts = sakuya_wire::parts::List![v1::Part];
type Root = Connection<ClientChoices, Parts>;
type Path = LogicalPath<ClientChoices, Parts>;
type LinkNode = LinkPath<ClientChoices, Parts>;
type RecoveryNode = Recovery<ClientChoices, Parts>;

struct Client {
    driver: Driver<ClientDriver>,
    routing: Routing,
    link: TestLinkId,
    outer: Outer,
}

#[derive(Debug, PartialEq, Eq)]
struct Flight {
    bytes: usize,
    handshake: Option<usize>,
    application_data: usize,
    permits: u8,
    backoff: u32,
    deadline: Option<Duration>,
}

impl Client {
    fn new(initial_rtt: Duration) -> Self {
        common::reset_links();
        events::reset();
        advance_to(ms(0));
        let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
        let mut inputs = args::<ClientChoices, Parts>(
            ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
            AddressValidation::Validated,
            client_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            receiver,
            &routing,
            first_local(&CLIENT_CID, 0xc1),
        );
        inputs.state.recovery = CubicRecoveryFactoryConfig::new(
            initial_rtt,
            CubicConfig::RECOMMENDED,
            TokenBucketPacerConfig::recommended(ms(1)),
            BinarySearchPmtuPolicyConfig::RECOMMENDED,
        )
        .unwrap();
        let (start, args) = inputs.into_driver_inputs();
        let sakuya_connection::kind::BeforeInitialPath {
            mut driver,
            initial,
        } = sakuya_connection::kind::driver_before_initial_path::<ClientDriver, _, _>(
            TestClock,
            list![start],
            list![args, (), ()],
            ConnectionPriority::Normal,
        );
        let root = KeyAddress::<Root, Root>::here();
        let open = sakuya_connection::kind::Open::<ClientChoices, Parts>::at();
        driver
            .operate(&open, |mut view| {
                ViewField::<HandshakeCancellation>::field_mut(&mut view).cancel();
            })
            .unwrap()
            .unwrap();
        driver
            .operate(&root, |mut view| {
                // The scripted records are already on the logical path. Leave no
                // sending keys for their levels so the sender cannot consume the
                // permits while the test reads recovery.
                let _ =
                    ViewField::<v1::keys::InitialKeySlot<InitialKeys<AwsLcBackend>>>::field_mut(
                        &mut view,
                    )
                    .keys_mut()
                    .keep_receive_only();
                *ViewField::<HandshakeKeys<AwsLcBackend>>::field_mut(&mut view) =
                    HandshakeKeys::ReceiveOnly(Box::new(handshake_receive_keys()));
            })
            .unwrap()
            .unwrap();
        let link = link();
        driver
            .run_scoped::<Root, EnqueueInitialPath, _>(&root, |needs| {
                start_initial_path::<ClientChoices, Parts, EmptyPos>(
                    needs,
                    initial,
                    SoleLogicalPath,
                    TestLink(link.clone()),
                )
            })
            .unwrap()
            .unwrap();
        Self {
            driver,
            routing,
            link,
            outer: Outer::new(),
        }
    }

    fn poll_at(&mut self, at: Duration) {
        advance_to(at);
        assert!(self.outer.poll(&mut self.driver).is_pending());
        assert!(common::take_sent().is_empty());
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

    fn record(&mut self, space: PacketNumberSpaceKind, sent_at: Duration) -> PacketNumber {
        advance_to(sent_at);
        let path = Path::at(SoleLogicalPath);
        let number = self
            .driver
            .operate(&path, |mut view| {
                let journal =
                    ViewField::<PathSendJournalsOf<ClientChoices, Parts>>::field_mut(&mut view)
                        .journals_mut()
                        .get_mut(space)
                        .expect("the space is live");
                let mut attempt = journal.start_attempt(self.link.clone());
                let number = attempt.packet_number();
                attempt.record_frame(InjectSummary::inject_summary(ProbePingSummary), true, true);
                let sealed = attempt
                    .seal(MIN_DATAGRAM_SIZE, false, EcnMarking::NotEct)
                    .unwrap();
                journal.sent(sealed, sent_at);
                number
            })
            .unwrap()
            .unwrap();
        self.driver
            .operate(&self.recovery(), |view| {
                let list_pat![congestion, loss] = view.into_fields::<List![
                    LinkPathCongestionState<Duration>,
                    RecoveryLossDetection<ClientChoices, Parts>,
                ]>();
                loss.0.get_mut(space).unwrap().accept(
                    number,
                    sent_at,
                    true,
                    false,
                    Some(InFlightCharge {
                        bytes: MIN_DATAGRAM_SIZE,
                        app_limited: false,
                        path_challenge_past_window: false,
                        sent_state: Default::default(),
                    }),
                );
                congestion.add_in_flight(MIN_DATAGRAM_SIZE);
            })
            .unwrap()
            .unwrap();
        number
    }

    fn flight(&mut self) -> Flight {
        self.driver
            .operate(&self.recovery(), |view| {
                let waker = ViewField::<ProbeTimeout<Duration>>::waker(&view);
                let list_pat![congestion, loss, probe, timers] = view.into_fields::<List![
                    LinkPathCongestionState<Duration>,
                    RecoveryLossDetection<ClientChoices, Parts>,
                    ProbeTimeout<Duration>,
                    TimerTable<TestClock, ConnectionPriority>,
                ]>();
                Flight {
                    bytes: congestion.bytes_in_flight(),
                    handshake: loss
                        .0
                        .handshake
                        .as_ref()
                        .map(|space| space.outstanding().len()),
                    application_data: loss.0.application_data.outstanding().len(),
                    permits: congestion.probe_permits(),
                    backoff: probe.backoff(),
                    deadline: timers.get(&waker),
                }
            })
            .unwrap()
            .unwrap()
    }

    fn probe_pending(&mut self, space: PacketNumberSpaceKind) -> bool {
        let link = Path::below(
            SoleLogicalPath,
            KeyAddress::child::<LinkNode, _>(self.link.clone()),
        );
        self.driver
            .operate(&link, |view| {
                ViewField::<PendingProbePings>::field(&view).is_pending(space)
            })
            .unwrap()
            .unwrap()
    }

    fn report_confirmation(&mut self, at: Duration) {
        advance_to(at);
        self.driver
            .run_scoped::<Root, ConfirmHandshake, _>(&KeyAddress::here(), |steps| {
                let (state, steps) = steps.next(|state| state);
                if state == sakuya_connection::v1::confirmation::HandshakeConfirmation::Confirmed {
                    return;
                }
                let (_, steps) = steps.next(|mut fire| fire.fire(()));
                steps.next(|requests| {
                    requests.push(nitori_driver::request::NodeRequest::new(
                        KeyAddress::here(),
                        sakuya_connection::kind::ConnectionRequest::test_end_handshake(),
                    ))
                });
            })
            .unwrap()
            .unwrap();
    }

    fn assert_handshake_space_retired(&mut self) {
        self.driver
            .operate(&Path::at(SoleLogicalPath), |view| {
                let list_pat![numbers, sent] = view
                    .into_fields::<List![PacketNumbers, PathSendJournalsOf<ClientChoices, Parts>]>(
                    );
                assert!(numbers.0.handshake.is_none());
                assert!(sent.journals_mut().handshake.is_none());
            })
            .unwrap()
            .unwrap();
    }

    fn content_handed_back(
        &mut self,
        space: PacketNumberSpaceKind,
        first: PacketNumber,
        last: PacketNumber,
    ) -> Vec<bool> {
        self.driver
            .operate(&Path::at(SoleLogicalPath), |mut view| {
                ViewField::<PathSendJournalsOf<ClientChoices, Parts>>::field_mut(&mut view)
                    .journals_mut()
                    .get_mut(space)
                    .expect("the space is live")
                    .take_acknowledged(&(first..=last))
                    .map(|record| record.content_handed_back)
                    .collect()
            })
            .unwrap()
            .unwrap()
    }

    fn assert_application_content_was_handed_back(
        &mut self,
        first: PacketNumber,
        last: PacketNumber,
        sent_at: Duration,
    ) {
        self.driver
            .operate(&Path::at(SoleLogicalPath), |mut view| {
                let sent =
                    ViewField::<PathSendJournalsOf<ClientChoices, Parts>>::field_mut(&mut view);
                let records: Vec<_> = sent
                    .journals_mut()
                    .application_data
                    .take_acknowledged(&(first..=last))
                    .map(|record| (record.number, record.state, record.content_handed_back))
                    .collect();
                assert_eq!(
                    records,
                    [
                        (first, SentPacketState::Sent(sent_at), true),
                        (last, SentPacketState::Sent(sent_at), true),
                    ],
                );
            })
            .unwrap()
            .unwrap();
    }
}

fn send_first_application_packets(client: &mut Client, at: Duration) {
    for number in 0..4 {
        assert_eq!(client.record(ApplicationData, at).get(), number);
    }
}

fn window_after_ack_of_one_through_three(client: &mut Client) -> usize {
    use sakuya_connection::{
        dispatch::{DispatchFacts, ReceivedProtection},
        v1::receive::process_driver::ReceivePacketPhases,
    };
    use sakuya_test_support::connection_driver::ReceiveBatch;
    use sakuya_var_int::{VarInt, VarIntField};
    use sakuya_wire::parts::inject;
    use sakuya_wire_v1::frame::{FrameRun, ack::AckFrame};

    let at = ms(20);
    advance_to(at);
    let over = &client.link;
    let facts = DispatchFacts::new(
        ReceivedProtection::OneRtt { key_generation: 0 },
        cid(&CLIENT_CID),
        at,
        over.clone(),
    );
    let frame = AckFrame::from_packet_ranges(
        [PacketNumber::new(1).unwrap()..=PacketNumber::new(3).unwrap()],
        VarIntField::shortest(VarInt::ZERO),
        None,
    )
    .unwrap();
    client
        .driver
        .run_scoped::<Path, ReceiveBatch, _>(&Path::at(SoleLogicalPath), |mut phases| {
            phases.dispatch_frame(over, inject(FrameRun::Ack(frame)), &facts, false)
        })
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(events::recorded(Role::Client).iter().any(|event| matches!(
        event,
        events::Recorded::Lost {
            space: ApplicationData,
            number: 0,
            ..
        }
    )));
    assert_eq!(client.flight().bytes, 0);
    events::last_recovery_metrics(Role::Client)
        .unwrap()
        .congestion_window
}

#[test]
fn losing_the_first_application_packet_sent_after_confirmation_reduces_the_window() {
    let mut client = Client::new(ms(10));
    client.poll_at(ms(0));
    client.report_confirmation(ms(10));
    send_first_application_packets(&mut client, ms(15));

    assert_eq!(window_after_ack_of_one_through_three(&mut client), 8400);
    assert_eq!(client.flight().permits, 1);
}

#[test]
fn confirmation_does_not_make_an_earlier_application_loss_count_for_congestion() {
    let mut client = Client::new(ms(10));
    client.poll_at(ms(0));
    send_first_application_packets(&mut client, ms(10));
    client.report_confirmation(ms(15));

    assert_eq!(window_after_ack_of_one_through_three(&mut client), 15600);
    assert_eq!(client.flight().permits, 0);
}

#[test]
fn a_new_recovery_layer_after_confirmation_counts_the_first_application_loss() {
    use nitori_driver::request::NodeRequest;
    use sakuya_connection::{
        kind::{ConnectionRequest, LinkPathRequest, LinkPathStart, RecoveryStart, SendSide},
        role::{ActiveLinkPath, LinkPathInitialRole},
    };

    let mut client = Client::new(ms(10));
    client.poll_at(ms(0));
    client.report_confirmation(ms(10));
    client.poll_at(ms(11));

    // Switch addresses before sending any application data. Retire the old
    // recovery so the ACK reports only the new layer's window.
    let side = SendSide::<ClientChoices, Parts>::at(SoleLogicalPath);
    client
        .driver
        .operate(&side, |view| {
            ViewField::<ActiveLinkPath<TestLinkId>>::into_field(view).set(None);
        })
        .unwrap()
        .unwrap();
    let old = Path::below(
        SoleLogicalPath,
        KeyAddress::child::<LinkNode, _>(client.link.clone()),
    );
    client.link = fixtures::link_to("192.0.2.1:4433".parse().unwrap());
    let new = Path::below(
        SoleLogicalPath,
        KeyAddress::child::<LinkNode, _>(client.link.clone()),
    );
    let root = KeyAddress::<Root, Root>::here();
    client
        .driver
        .run_scoped::<Root, EnqueueInitialPath, _>(&root, |list_pat![paths, links]| {
            paths.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLinkPath {
                    path: SoleLogicalPath,
                    link: client.link.clone(),
                    start: LinkPathStart {
                        link: TestLink(client.link.clone()),
                        role: LinkPathInitialRole::Active,
                        peer_switched_local_id: false,
                        amplification_prepayment: 0,
                        validation: None,
                        peer_address_may_change: false,
                    },
                },
            ));
            links.push(NodeRequest::new(
                new,
                LinkPathRequest::AddRecovery(RecoveryStart::default()),
            ));
            links.push(NodeRequest::new(old, LinkPathRequest::EndRecovery));
        })
        .unwrap()
        .unwrap();
    send_first_application_packets(&mut client, ms(15));

    assert_eq!(window_after_ack_of_one_through_three(&mut client), 8400);
    assert_eq!(client.flight().permits, 1);
}

#[test]
fn discarding_the_handshake_keys_retires_the_space_once_and_the_probe_timeout_restarts() {
    let mut client = Client::new(ms(10));
    client.poll_at(ms(0));
    client.record(Handshake, ms(12));

    // The first wake was armed for a client with no packets outstanding.
    // Rechecking after the Handshake send moves it to 12 ms + 30 ms.
    client.poll_at(ms(30));
    assert_eq!(client.flight().deadline, Some(ms(42)));
    client.poll_at(ms(41));
    assert_eq!(client.flight().backoff, 0);
    client.poll_at(ms(42));
    assert_eq!(
        client.flight(),
        Flight {
            bytes: MIN_DATAGRAM_SIZE,
            handshake: Some(1),
            application_data: 0,
            permits: 2,
            backoff: 1,
            deadline: Some(ms(102)),
        }
    );
    client.poll_at(ms(102));
    assert_eq!(client.flight().backoff, 2);

    let first = client.record(ApplicationData, ms(140));
    let last = client.record(ApplicationData, ms(140));
    assert_eq!(
        client.flight(),
        Flight {
            bytes: 3 * MIN_DATAGRAM_SIZE,
            handshake: Some(1),
            application_data: 2,
            permits: 2,
            backoff: 2,
            deadline: Some(ms(222)),
        }
    );
    client.report_confirmation(ms(150));
    client.assert_handshake_space_retired();
    let after_retirement = Flight {
        bytes: 2 * MIN_DATAGRAM_SIZE,
        handshake: None,
        application_data: 2,
        permits: 2,
        backoff: 0,
        deadline: Some(ms(195)), // 140 + 30 ms PTO + 25 ms max_ack_delay
    };
    assert_eq!(client.flight(), after_retirement);

    // A repeated confirmation neither discards keys again nor changes recovery.
    client.report_confirmation(ms(160));
    client.poll_at(ms(194));
    assert_eq!(client.flight(), after_retirement);
    client.poll_at(ms(195));
    let after_pto = client.flight();
    assert_eq!(after_pto.backoff, 1);
    assert_eq!(after_pto.bytes, 2 * MIN_DATAGRAM_SIZE);
    assert_eq!(after_pto.handshake, None);
    assert_eq!(after_pto.application_data, 2);
    assert_eq!(after_pto.permits, 2);
    client.assert_application_content_was_handed_back(first, last, ms(140));

    let recorded = events::recorded(Role::Client);
    let handshake_discards: Vec<_> = recorded
        .iter()
        .filter_map(|event| match event {
            events::Recorded::KeyDiscarded(KeyChange {
                level: EncryptionLevel::Handshake,
                sender,
                ..
            }) => Some(*sender),
            _ => None,
        })
        .collect();
    assert_eq!(handshake_discards, [Role::Client, Role::Server]);
    assert!(
        recorded
            .iter()
            .all(|event| !matches!(event, events::Recorded::Lost { .. }))
    );
}

fn handshake_receive_keys() -> DirectionKeys<AwsLcBackend> {
    let secret = TrafficSecret::new(HashAlgorithm::Sha256, &[0x5e; 32]).unwrap();
    DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secret)
}

#[test]
fn a_late_poll_expires_the_probe_timeout_once_and_counts_the_next_from_then() {
    let mut client = Client::new(ms(10));
    client.poll_at(ms(0));
    client.record(Handshake, ms(12));
    client.poll_at(ms(30));
    assert_eq!(client.flight().deadline, Some(ms(42)));

    client.poll_at(ms(500));
    assert_eq!(
        client.flight(),
        Flight {
            bytes: MIN_DATAGRAM_SIZE,
            handshake: Some(1),
            application_data: 0,
            permits: 2,
            backoff: 1,
            deadline: Some(ms(560)),
        }
    );
    client.poll_at(ms(559));
    assert_eq!(client.flight().backoff, 1);
    client.poll_at(ms(560));
    assert_eq!(client.flight().permits, 2);
    assert_eq!(client.flight().backoff, 2);
}

#[test]
fn the_probe_timeout_backs_off_without_accumulating_unused_permits() {
    let mut client = Client::new(ms(333));
    client.poll_at(ms(0));
    client.record(Initial, ms(10));
    client.poll_at(ms(999));
    assert_eq!(client.flight().deadline, Some(ms(1009)));
    client.poll_at(ms(1008));
    assert_eq!(client.flight().backoff, 0);
    assert_eq!(client.flight().permits, 0);

    client.poll_at(ms(1009));
    let first = client.flight();
    assert_eq!(first.bytes, MIN_DATAGRAM_SIZE);
    assert_eq!(first.backoff, 1);
    assert_eq!(first.permits, 2);
    assert_eq!(first.deadline, Some(ms(3007)));
    client.poll_at(ms(3006));
    assert_eq!(client.flight(), first);

    client.poll_at(ms(3007));
    let second = client.flight();
    assert_eq!(second.bytes, MIN_DATAGRAM_SIZE);
    assert_eq!(second.backoff, 2);
    assert_eq!(second.permits, 2);
}

#[test]
fn with_one_active_link_path_each_probe_timeout_hands_back_only_the_oldest_packets_it_probes_with()
{
    let mut client = Client::new(ms(333));
    client.poll_at(ms(0));
    let numbers = [(); 6].map(|()| client.record(Initial, ms(10)));
    client.poll_at(ms(1009));
    assert_eq!(client.flight().backoff, 1);
    client.poll_at(ms(3007));
    assert_eq!(client.flight().backoff, 2, "the stalled backoff is reached");
    // two probe datagrams a timeout, from the oldest packet: nothing more
    // goes back while no other link path is active
    assert_eq!(
        client.content_handed_back(Initial, numbers[0], numbers[5]),
        [true, true, true, true, false, false]
    );
}

const ACK_ZERO: &[u8] = &[0x02, 0, 0, 0, 0];

/// The server acknowledges the client's first Handshake packet at `at`.
fn acknowledge_handshake_packet(client: &mut Client, at: Duration) {
    advance_to(at);
    client.routing.deliver(
        protected_long(
            0xe3,
            &CLIENT_CID,
            &SERVER_CID,
            &handshake_receive_keys(),
            0,
            ACK_ZERO,
            80,
        ),
        &client.link,
    );
    client.poll_at(at);
}

#[test]
fn the_probe_timeout_leaves_out_application_data_until_the_handshake_is_confirmed() {
    let mut client = Client::new(ms(10));
    client.poll_at(ms(0));
    // Without this acknowledgment the client probes for the handshake.
    client.record(Handshake, ms(0));
    acknowledge_handshake_packet(&mut client, ms(10));
    let first = client.record(ApplicationData, ms(10));
    let last = client.record(ApplicationData, ms(10));
    client.poll_at(ms(30));
    assert_eq!(
        client.flight(),
        Flight {
            bytes: 2 * MIN_DATAGRAM_SIZE,
            handshake: Some(0),
            application_data: 2,
            permits: 0,
            backoff: 0,
            deadline: None,
        }
    );
    // The Application Data PTO would have expired at 10 ms + 55 ms.
    client.poll_at(ms(100));
    assert_eq!(client.flight().permits, 0);
    assert_eq!(client.flight().backoff, 0);
    assert!(!client.probe_pending(ApplicationData));
    client.report_confirmation(ms(150));
    client.poll_at(ms(150));
    let flight = client.flight();
    assert_eq!(flight.bytes, 2 * MIN_DATAGRAM_SIZE);
    assert_eq!(flight.application_data, 2);
    assert_eq!(flight.permits, 2);
    assert_eq!(flight.backoff, 1);
    assert!(client.probe_pending(ApplicationData));
    client.assert_application_content_was_handed_back(first, last, ms(10));
}

#[test]
fn the_client_probes_until_the_server_acknowledges_a_handshake_packet() {
    let mut client = Client::new(ms(10));
    client.poll_at(ms(0));
    assert_eq!(client.record(Initial, ms(12)), PacketNumber::ZERO);
    client.poll_at(ms(30));
    assert_eq!(client.flight().deadline, Some(ms(42)));
    client.poll_at(ms(42));
    assert_eq!(client.flight().backoff, 1);

    let secrets = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
    let initial_keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.server);
    advance_to(ms(50));
    client.routing.deliver(
        protected_long(
            0xc3,
            &CLIENT_CID,
            &SERVER_CID,
            &initial_keys,
            0,
            ACK_ZERO,
            MIN_DATAGRAM_SIZE,
        ),
        &client.link,
    );
    client.poll_at(ms(50));
    let empty = client.flight();
    assert_eq!(empty.bytes, 0);
    assert_eq!(empty.permits, 0);
    assert_eq!(
        empty.backoff, 1,
        "the Initial ACK does not prove validation"
    );

    // The 38 ms sample gives a 114 ms PTO. The existing backoff doubles it.
    let empty_deadline = ms(278);
    assert_eq!(empty.deadline, Some(empty_deadline));
    client.poll_at(empty_deadline - ms(1));
    assert_eq!(client.flight(), empty);
    client.poll_at(empty_deadline);
    let probe = client.flight();
    assert_eq!(probe.bytes, 0);
    assert_eq!(probe.backoff, 2);
    assert_eq!(probe.permits, 2);
    let second_empty_deadline = ms(734);
    assert_eq!(probe.deadline, Some(second_empty_deadline));
    client.poll_at(second_empty_deadline - ms(1));
    assert_eq!(client.flight(), probe);
    client.poll_at(second_empty_deadline);
    let second = client.flight();
    assert_eq!(second.bytes, 0);
    assert_eq!(second.backoff, 3);
    assert_eq!(second.permits, 2);

    assert_eq!(client.record(Handshake, ms(735)), PacketNumber::ZERO);
    acknowledge_handshake_packet(&mut client, ms(745));
    let validated = Flight {
        bytes: 0,
        handshake: Some(0),
        application_data: 0,
        permits: 0,
        backoff: 0,
        deadline: None,
    };
    assert_eq!(client.flight(), validated);
    client.poll_at(ms(5_000));
    assert_eq!(client.flight(), validated);
}
