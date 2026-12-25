use core::task::{Context, Poll, Waker};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::task::Wake;

use nitori_hetero::{List, sum::Sum2};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind::{
    self, ApplicationData, Handshake, Initial,
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::encryption_level::EncryptionLevel;

use super::*;
use crate::{
    frame_source::{
        HandshakePacket, InitialPacket, OneRttPacket, OneRttProbePacket, PartsFrameSources,
        SettlingProbePacket, ZeroRttPacket,
    },
    send_strategy::SendIntentsOf,
    send_strategy::{InjectSendIntent, PathValidationFrame, SendIntentHandle},
    v1::{
        Part,
        path_response::PathResponseIntent,
        path_validation::PathChallengeIntent,
        pmtu_probe::PmtuProbeIntent,
        send::{AckIntent, FrameSourceId, ProbePingIntent, SendItem, test_frame_source},
        streams::send::{StreamIntent, shortest_stream_frame},
    },
};

type Parts = List![Part, datagram_double::TestDatagramPart];

/// A part that stands for one an extension adds, whose intents are
/// datagrams of application data written whole, as DATAGRAM's are.
pub(crate) mod datagram_double {
    use nitori_hetero::{
        list::List,
        sum::{Sum, Sum1},
    };
    use sakuya_stream_v1::send_options::urgency::Urgency;
    use sakuya_var_int::{VarInt, VarIntWidth};
    use sakuya_wire_v1::frame::write::InFlightClass;

    use crate::{
        frame_source::{FrameSourceItemsOf, FrameSourceKind, FrameSourcePart, PacketKind},
        send_strategy::{
            MinimumLengths, PlannedPacketKind, SendIntent, SendIntentPart,
            ranked::{RankedIntent, SendPriority, SendRank},
        },
    };

    /// The part (`TestDatagramPart`).
    #[derive(Debug)]
    pub(crate) enum TestDatagramPart {}

    /// One datagram to send: the length of its payload and its urgency.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub(crate) struct TestDatagramIntent {
        len: usize,
        urgency: Urgency,
    }

    impl TestDatagramIntent {
        /// The intent of a datagram of `len` bytes of payload, of `urgency`.
        pub(crate) fn new(len: usize, urgency: Urgency) -> Self {
            Self { len, urgency }
        }
    }

    /// The whole payload in one frame: with a Length field of the shortest
    /// width, or without one as the last frame.
    impl SendIntent for TestDatagramIntent {
        type SourceKey = ();
        type Class = InFlightClass;

        fn source_key(&self) {}

        fn min_lengths(&self) -> MinimumLengths {
            let width = VarIntWidth::shortest(VarInt::try_from(self.len).unwrap_or(VarInt::MAX));
            MinimumLengths {
                with_length: 1 + width.encoded_len() + self.len,
                as_last: 1 + self.len,
            }
        }
    }

    /// A datagram is application data that does not hold its place.
    impl RankedIntent for TestDatagramIntent {
        fn rank(&self) -> SendRank {
            SendRank {
                priority: SendPriority::ApplicationData,
                holds_place: false,
            }
        }

        fn urgency(&self) -> Urgency {
            self.urgency
        }
    }

    /// The frames of the datagrams' intents, as a kind of frame source.
    #[derive(Debug)]
    pub(crate) enum TestDatagramFrames {}

    impl FrameSourceKind for TestDatagramFrames {
        type Item<'a> = &'a TestDatagramIntent;
        type Summary<I> = ();
    }

    impl SendIntentPart for TestDatagramPart {
        type SendIntents = Sum![TestDatagramIntent];
        type FrameSources = List![TestDatagramFrames];
    }

    /// The datagrams go in 0-RTT and 1-RTT packets of an active link path.
    impl<K: PacketKind> FrameSourcePart<K> for TestDatagramPart {
        fn item(intent: &Sum![TestDatagramIntent]) -> Option<FrameSourceItemsOf<'_, Self>> {
            matches!(
                K::KIND,
                PlannedPacketKind::ZeroRtt | PlannedPacketKind::OneRtt
            )
            .then(|| match intent {
                Sum1::V0(intent) => Sum1::V0(intent),
                Sum1::Next(never) => match *never {},
            })
        }
    }
}

/// The types of the send strategy the unit tests plan with.
#[derive(Debug)]
pub(crate) enum TestTypes {}

impl SendStrategyTypes for TestTypes {
    type SendIntents = <Parts as SendIntentsOf>::SendIntents;
    type FrameSourceId = <Parts as SendIntentsOf>::FrameSourceIds;
    type LinkPathIdentifier = u8;
    type CloseCause = ();
    type InitialFrameSources = PartsFrameSources<InitialPacket, Parts>;
    type HandshakeFrameSources = PartsFrameSources<HandshakePacket, Parts>;
    type ZeroRttFrameSources = PartsFrameSources<ZeroRttPacket, Parts>;
    type OneRttFrameSources = PartsFrameSources<OneRttPacket, Parts>;
    type ProbeFrameSources = PartsFrameSources<OneRttProbePacket, Parts>;
    type SettlingFrameSources = PartsFrameSources<SettlingProbePacket, Parts>;

    fn frame_source(intent: &Self::SendIntents) -> Self::FrameSourceId {
        Parts::frame_source(intent)
    }

    fn min_lengths(intent: &Self::SendIntents) -> MinimumLengths {
        Parts::min_lengths(intent)
    }

    fn flight_class(intent: &Self::SendIntents) -> FlightClass {
        Parts::flight_class(intent)
    }

    fn leads_probe(intent: &Self::SendIntents) -> bool {
        Parts::leads_probe(intent)
    }

    fn only_piggybacks(intent: &Self::SendIntents) -> bool {
        Parts::only_piggybacks(intent)
    }

    fn path_validation(intent: &Self::SendIntents) -> Option<PathValidationFrame> {
        Parts::path_validation(intent)
    }
}

type Core = RankedSendStrategy<TestTypes>;
type Planner = RankedLinkPathSendPlanner<TestTypes>;

struct CountingWaker(AtomicUsize);

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn waker() -> (Arc<CountingWaker>, Waker) {
    let count = Arc::new(CountingWaker(AtomicUsize::new(0)));
    (Arc::clone(&count), Waker::from(count))
}

fn limits(window: usize) -> DatagramLimits {
    DatagramLimits {
        link_ceiling: Some(1500),
        peer_max_udp_payload: 65527,
        pmtu_conclusion: 1200,
        anti_amplification_credit: None,
        congestion_window_left: window,
        path_challenge_window_left: window,
        nothing_in_flight: false,
        pacing_allowance: usize::MAX,
        pacing_release_pending: false,
        probe_permits: 0,
        probe_timeout_backoff: 0,
    }
}

fn overheads() -> PacketOverheads {
    PacketOverheads {
        initial: Some(40),
        handshake: Some(40),
        zero_rtt: Some(40),
        one_rtt: Some(30),
        expands_every_initial: false,
    }
}

fn setup(levels: &[EncryptionLevel], window: usize) -> (Core, Planner) {
    let mut core = Core::new();
    for &level in levels {
        let _ = core.send_keys_available(level);
    }
    let mut planner = core.add_link_path(1, LinkPathRoleKind::Active);
    let _ = planner.observe(limits(window));
    let _ = planner.observe(overheads());
    (core, planner)
}

type Publisher = RankedSendPublisher<TestTypes>;

/// The intents the core took in from the publisher, by urgency.
fn keyed(core: &Core) -> Vec<&Entry<Intents, Keyed>> {
    core.intents
        .occupied()
        .flat_map(|group| &core.intents.group(group).keyed)
        .collect()
}

type Intents = <Parts as SendIntentsOf>::SendIntents;

/// The driver's content of an ACK frame due in `space`.
fn ack(space: PacketNumberSpaceKind) -> Intents {
    <Intents as InjectSendIntent<_, _>>::inject(AckIntent::new(space, 5))
}

/// The driver's content of an ACK frame wanted in a packet of `space` sent
/// anyway.
fn piggyback_ack(space: PacketNumberSpaceKind) -> Intents {
    <Intents as InjectSendIntent<_, _>>::inject(AckIntent::piggyback(space, 5))
}

/// The driver's content of the PING of a probe of `space`.
fn ping(space: PacketNumberSpaceKind) -> Intents {
    <Intents as InjectSendIntent<_, _>>::inject(ProbePingIntent::new(space))
}

/// The driver's content of a PATH_CHALLENGE and of a PATH_RESPONSE, each with
/// its frame source.
fn path_validation() -> [(Intents, FrameSourceId); 2] {
    [
        (
            <Intents as InjectSendIntent<_, _>>::inject(PathChallengeIntent),
            FrameSourceId::PathChallenge,
        ),
        (
            <Intents as InjectSendIntent<_, _>>::inject(PathResponseIntent::new([1; 8])),
            FrameSourceId::PathResponse,
        ),
    ]
}

/// The driver's content of a datagram size probe of `size` bytes.
fn pmtu_probe(size: usize) -> Intents {
    <Intents as InjectSendIntent<_, _>>::inject(PmtuProbeIntent::new(size))
}

/// The driver's content of `intents`, with no close packet.
fn driver(intents: impl IntoIterator<Item = Intents>) -> DriverContent<Intents> {
    DriverContent {
        intents: intents.into_iter().collect(),
        close: None,
        preference: LinkPathPreference::Regular,
    }
}

/// The driver's content of a sealed close packet, `received` datagrams
/// after it was sealed.
fn sealed(received: u64) -> DriverContent<Intents> {
    DriverContent {
        intents: Vec::new(),
        close: Some(CloseResendFacts {
            datagrams_received: received,
        }),
        preference: LinkPathPreference::Regular,
    }
}

const ALL: [EncryptionLevel; 3] = [
    EncryptionLevel::Initial,
    EncryptionLevel::Handshake,
    EncryptionLevel::OneRtt,
];

/// The kinds of the packets of the plan and, in each, the frame sources of
/// the items, as the cursors give them, each item reported as `written`.
fn walk(
    plan: &mut RankedPlan<'_, TestTypes>,
    written: usize,
) -> Vec<(PlannedPacketKind, Vec<FrameSourceId>)> {
    fn items<S: FrameSourceSet>(
        cursor: &mut impl FrameSourceCursor<S, Feedback = RankedFeedback>,
        written: usize,
        into: &mut Vec<FrameSourceId>,
    ) where
        for<'a> S::Item<'a>: Head,
    {
        while let Some(PlannedItem { item, feedback, .. }) = cursor.next() {
            into.push(item.head());
            feedback.supplied(written);
        }
    }
    let mut packets = Vec::new();
    while let Some(packet) = plan.next_packet() {
        let kind = packet.kind();
        let mut planned = Vec::new();
        match packet {
            PlannedPacket::Initial(mut cursor) => items(&mut cursor, written, &mut planned),
            PlannedPacket::Handshake(mut cursor) => items(&mut cursor, written, &mut planned),
            PlannedPacket::ZeroRtt(mut cursor) => items(&mut cursor, written, &mut planned),
            PlannedPacket::OneRtt(mut cursor) => items(&mut cursor, written, &mut planned),
            PlannedPacket::OneRttProbe(mut cursor) => items(&mut cursor, written, &mut planned),
            PlannedPacket::SettlingProbe(mut cursor) => {
                items(&mut cursor, written, &mut planned);
            }
        }
        packets.push((kind, planned));
    }
    packets
}

trait Head {
    fn head(self) -> FrameSourceId;
}

impl<T> Head for Sum2<SendItem, T> {
    fn head(self) -> FrameSourceId {
        match self {
            Sum2::V0(item) => test_frame_source(&item),
            Sum2::V1(_) => panic!("expected a v1 frame source"),
            Sum2::Next(never) => match never {},
        }
    }
}

/// The plan the planner gives now, with nothing published through the
/// publisher.
fn ready<'a>(
    planner: &'a mut Planner,
    core: &'a mut Core,
    driver: &'a DriverContent<Intents>,
    waker: &Waker,
) -> RankedPlan<'a, TestTypes> {
    ready_with(planner, core, &mut Publisher::default(), driver, waker)
}

/// The plan the planner gives now, lent the publisher `published`.
fn ready_with<'a>(
    planner: &'a mut Planner,
    core: &'a mut Core,
    published: &mut Publisher,
    driver: &'a DriverContent<Intents>,
    waker: &Waker,
) -> RankedPlan<'a, TestTypes> {
    match planner.poll_plan(core, published, driver, &mut Context::from_waker(waker)) {
        Poll::Ready(PlannedDatagram::Fill(plan)) => plan,
        Poll::Ready(PlannedDatagram::ResendClose) => panic!("no close packet is planned"),
        Poll::Pending => panic!("a plan was expected"),
    }
}

/// The planner plans nothing now, with nothing published through the
/// publisher.
fn pending(planner: &mut Planner, core: &mut Core, driver: &DriverContent<Intents>, waker: &Waker) {
    pending_with(planner, core, &mut Publisher::default(), driver, waker);
}

/// The planner plans nothing now, lent the publisher `published`.
fn pending_with(
    planner: &mut Planner,
    core: &mut Core,
    published: &mut Publisher,
    driver: &DriverContent<Intents>,
    waker: &Waker,
) {
    assert!(matches!(
        planner.poll_plan(core, published, driver, &mut Context::from_waker(waker)),
        Poll::Pending
    ));
}

#[test]
fn frame_source_identity_keeps_the_intent_position_and_key() {
    let source = Parts::frame_source;
    assert_ne!(source(&ack(Initial)), source(&ping(Initial)));
    assert_ne!(source(&pmtu_probe(1300)), source(&pmtu_probe(1400)));
    assert_eq!(
        source(&ack(ApplicationData)),
        source(&piggyback_ack(ApplicationData)),
    );
}

#[test]
fn acknowledgments_go_in_increasing_levels_and_lower_levels_yield() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    // Ranked after the acknowledgments, the Handshake PING is of a lower
    // level than the 1-RTT ACK: it yields to the next datagram.
    let content = driver([
        ack(ApplicationData),
        ack(Initial),
        ack(Handshake),
        ping(Handshake),
    ]);
    let (_, waker) = waker();
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    let leading = plan.leading_content().unwrap();
    assert_eq!(leading.packet, PlannedPacketKind::Initial);
    assert_eq!(leading.source, Parts::frame_source(&ack(Initial)));
    assert_eq!(
        walk(&mut plan, 10),
        [
            (
                PlannedPacketKind::Initial,
                vec![FrameSourceId::Ack(Initial)]
            ),
            (
                PlannedPacketKind::Handshake,
                vec![FrameSourceId::Ack(Handshake)]
            ),
            (
                PlannedPacketKind::OneRtt,
                vec![FrameSourceId::Ack(ApplicationData)]
            ),
        ]
    );
    drop(plan);
    // The acknowledgments were written, and the driver no longer has them;
    // the PING is planned next.
    let content = driver([ping(Handshake)]);
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        walk(&mut plan, 1),
        [(
            PlannedPacketKind::Handshake,
            vec![FrameSourceId::ProbePing(Handshake)]
        )]
    );
}

/// An ACK frame that only rides along goes first into a packet of its own
/// space that the rest of the datagram has, and opens none: without other
/// content of its space, the planner waits, and the other packets go
/// without it.
#[test]
fn an_acknowledgment_that_rides_along_opens_no_packet() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let (_, waker) = waker();
    pending(
        &mut planner,
        &mut core,
        &driver([piggyback_ack(ApplicationData)]),
        &waker,
    );
    let content = driver([piggyback_ack(ApplicationData), ping(Handshake)]);
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        walk(&mut plan, 1),
        [(
            PlannedPacketKind::Handshake,
            vec![FrameSourceId::ProbePing(Handshake)]
        )]
    );
    drop(plan);
    let content = driver([piggyback_ack(ApplicationData), ping(ApplicationData)]);
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        plan.leading_content().unwrap().source,
        Parts::frame_source(&ping(ApplicationData)),
        "it does not open the datagram"
    );
    assert_eq!(
        walk(&mut plan, 1),
        [(
            PlannedPacketKind::OneRtt,
            vec![
                FrameSourceId::ProbePing(ApplicationData),
                FrameSourceId::Ack(ApplicationData)
            ]
        )]
    );
}

/// An ACK frame that rides along, of a higher level than the rest, does not
/// make that content yield.
#[test]
fn an_acknowledgment_that_rides_along_makes_nothing_yield() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let (_, waker) = waker();
    let content = driver([piggyback_ack(ApplicationData), ack(Handshake)]);
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        walk(&mut plan, 1),
        [(
            PlannedPacketKind::Handshake,
            vec![FrameSourceId::Ack(Handshake)]
        )]
    );
}

/// The planner keeps nothing of the driver's content: what the next
/// request does not have is not planned.
#[test]
fn the_drivers_content_is_planned_as_each_request_gives_it() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let content = driver([ack(Initial)]);
    let (_, waker) = waker();
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        walk(&mut plan, 10),
        [(
            PlannedPacketKind::Initial,
            vec![FrameSourceId::Ack(Initial)]
        )]
    );
    drop(plan);
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        walk(&mut plan, 10).len(),
        1,
        "planned again while it is there"
    );
    drop(plan);
    pending(&mut planner, &mut core, &DriverContent::new(), &waker);
}

/// An intent that stays after writing is not consumed by a supply that
/// wrote part of it: its source resized it, and it is planned again by the
/// room it needs then; the other intents are consumed as before.
#[test]
fn an_intent_that_stays_after_writing_is_planned_again() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let handle = core
        .intake()
        .handle::<StreamIntent<sakuya_stream_v1::send_options::urgency::Urgency>, _>();
    let stream_id = sakuya_wire_v1::stream_id::StreamId::from(sakuya_var_int::VarInt::from_u32(1));
    let mut stream = handle.publish_to(
        StreamIntent::Stream {
            stream_id,
            parameters: sakuya_stream_v1::send_options::urgency::Urgency::default(),
            ready_len: 0,
            min: shortest_stream_frame(stream_id, sakuya_var_int::VarInt::ZERO, true),
        },
        AnyActiveLinkPath,
    );
    let max_data = handle.publish_to(StreamIntent::MaxData { len: 2 }, AnyActiveLinkPath);
    let (_, waker) = waker();
    let none = DriverContent::new();
    let mut plan = ready(&mut planner, &mut core, &none, &waker);
    assert_eq!(
        walk(&mut plan, 10),
        [(
            PlannedPacketKind::OneRtt,
            vec![FrameSourceId::MaxData, FrameSourceId::Stream]
        )]
    );
    drop(plan);
    assert_eq!(max_data.state(), IntentState::Consumed);
    assert_eq!(stream.state(), IntentState::Waiting);
    // what is left needs more room: the next byte has an Offset field
    stream.resize(MinimumLengths {
        with_length: 5,
        as_last: 4,
    });
    let mut plan = ready(&mut planner, &mut core, &none, &waker);
    assert_eq!(
        walk(&mut plan, 10),
        [(PlannedPacketKind::OneRtt, vec![FrameSourceId::Stream])]
    );
    drop(plan);
    assert_eq!(stream.state(), IntentState::Waiting);
    // withdrawn once nothing is left: nothing more is planned
    let _ = stream.withdraw();
    pending(&mut planner, &mut core, &none, &waker);
}

/// An item dropped without being supplied wrote nothing: the plan goes on
/// to the next item, and whether the datagram ends is the filling's, as
/// the item tells whether it holds its place.
#[test]
fn an_item_dropped_without_being_supplied_leaves_the_plan_going_on() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let content = driver([ack(ApplicationData), ping(ApplicationData), ack(Handshake)]);
    let (_, waker) = waker();
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    let Some(PlannedPacket::Handshake(mut cursor)) = plan.next_packet() else {
        panic!("a Handshake packet first")
    };
    let item = cursor.next().unwrap();
    assert!(item.holds_place(), "an ACK holds its place");
    assert!(item.last_in_packet());
    // Not supplied: the item is not used again.
    assert!(cursor.next().is_none());
    let Some(PlannedPacket::OneRtt(mut cursor)) = plan.next_packet() else {
        panic!("then a 1-RTT packet")
    };
    // Not supplied: the item goes out of scope here.
    let _ = cursor.next().unwrap();
    let ping = cursor.next().expect("the item after it");
    assert_eq!(ping.item.head(), FrameSourceId::ProbePing(ApplicationData));
}

#[test]
fn content_that_does_not_fit_holds_its_place_until_the_window_opens() {
    // A server's Initial ACK needs no window; the PING of 1-RTT does.
    let (mut core, mut planner) = setup(&ALL, 0);
    let content = driver([ping(ApplicationData)]);
    let (_, waker) = waker();
    pending(&mut planner, &mut core, &content, &waker);
    // A window still too small for the packet changes no plan.
    assert_eq!(planner.observe(limits(20)), PlanChange::None);
    assert_eq!(planner.observe(limits(31)), PlanChange::Possible);
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        walk(&mut plan, 1),
        [(
            PlannedPacketKind::OneRtt,
            vec![FrameSourceId::ProbePing(ApplicationData)]
        )]
    );
}

#[test]
fn a_client_initial_needs_room_for_the_whole_expanded_datagram() {
    let (mut core, mut planner) = setup(&ALL, 1199);
    let _ = planner.observe(PacketOverheads {
        expands_every_initial: true,
        ..overheads()
    });
    let content = driver([ack(Initial)]);
    let (_, waker) = waker();
    pending(&mut planner, &mut core, &content, &waker);
    assert_eq!(planner.observe(limits(1200)), PlanChange::Possible);
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        walk(&mut plan, 10),
        [(
            PlannedPacketKind::Initial,
            vec![FrameSourceId::Ack(Initial)]
        )]
    );
}

// The datagram is expanded to 1200 bytes (RFC 9000 §8.2.1, §8.2.2), and
// those count in flight.
#[test]
fn path_validation_needs_room_for_the_whole_expanded_datagram() {
    for (content, source) in path_validation() {
        let (mut core, mut planner) = setup(&ALL, 1199);
        // nor does what ranks after it take the window it waits for
        let content = driver([content, ping(ApplicationData)]);
        let (_, waker) = waker();
        pending(&mut planner, &mut core, &content, &waker);
        assert_eq!(planner.observe(limits(1198)), PlanChange::None);
        assert_eq!(planner.observe(limits(1200)), PlanChange::Possible);
        let mut plan = ready(&mut planner, &mut core, &content, &waker);
        assert_eq!(
            walk(&mut plan, 10),
            [(
                PlannedPacketKind::OneRtt,
                vec![source, FrameSourceId::ProbePing(ApplicationData)]
            )]
        );
    }
}

#[test]
fn path_validation_waits_for_pacing_to_release_the_whole_expanded_datagram() {
    for (content, source) in path_validation() {
        let (mut core, mut planner) = setup(&ALL, 12_000);
        let paced = |allowance| DatagramLimits {
            pacing_allowance: allowance,
            pacing_release_pending: allowance < 1200,
            ..limits(12_000)
        };
        let _ = planner.observe(paced(1199));
        let content = driver([content]);
        let (_, waker) = waker();
        pending(&mut planner, &mut core, &content, &waker);
        assert_eq!(planner.observe(paced(1200)), PlanChange::Possible);
        let mut plan = ready(&mut planner, &mut core, &content, &waker);
        assert_eq!(
            walk(&mut plan, 10),
            [(PlannedPacketKind::OneRtt, vec![source])]
        );
    }
}

#[test]
fn an_acknowledgment_goes_while_path_validation_waits_for_the_window() {
    for (content, _) in path_validation() {
        let (mut core, mut planner) = setup(&ALL, 1199);
        let content = driver([content, ack(ApplicationData)]);
        let (_, waker) = waker();
        let mut plan = ready(&mut planner, &mut core, &content, &waker);
        assert_eq!(
            walk(&mut plan, 10),
            [(
                PlannedPacketKind::OneRtt,
                vec![FrameSourceId::Ack(ApplicationData)]
            )]
        );
    }
}

// Only the anti-amplification limit lets the datagram be smaller, as on a
// candidate, whose window and pacing hold nothing back.
#[test]
fn path_validation_goes_in_what_the_anti_amplification_limit_leaves() {
    for (content, source) in path_validation() {
        let (mut core, mut planner) = setup(&ALL, usize::MAX);
        let credited = |window| DatagramLimits {
            anti_amplification_credit: Some(500),
            ..limits(window)
        };
        let content = driver([content]);
        let (_, waker) = waker();
        // the window has to cover what the credit lets it be expanded to
        let _ = planner.observe(credited(499));
        pending(&mut planner, &mut core, &content, &waker);
        for window in [500, usize::MAX] {
            let _ = planner.observe(credited(window));
            let mut plan = ready(&mut planner, &mut core, &content, &waker);
            assert_eq!(
                walk(&mut plan, 10),
                [(PlannedPacketKind::OneRtt, vec![source])],
                "window {window}"
            );
        }
    }
}

#[test]
fn path_validation_goes_past_the_window_on_a_probe_permit() {
    for (content, source) in path_validation() {
        let (mut core, mut planner) = setup(&ALL, 0);
        let content = driver([content]);
        let (_, waker) = waker();
        pending(&mut planner, &mut core, &content, &waker);
        assert_eq!(
            planner.observe(DatagramLimits {
                probe_permits: 1,
                ..limits(0)
            }),
            PlanChange::Possible
        );
        let mut plan = ready(&mut planner, &mut core, &content, &waker);
        assert_eq!(
            walk(&mut plan, 10),
            [(PlannedPacketKind::OneRtt, vec![source])]
        );
    }
}

// The bytes in flight that went over another path do not hold a challenge
// back (RFC 9000 §9.4); everything else still waits for the window.
#[test]
fn a_path_challenge_goes_in_the_window_its_link_path_has_to_itself() {
    let moved = |own, window| DatagramLimits {
        path_challenge_window_left: own,
        ..limits(window)
    };
    let [(challenge, challenged), (response, _)] = path_validation();
    let (mut core, mut planner) = setup(&ALL, 0);
    let (_, waker) = waker();
    let _ = planner.observe(moved(1199, 0));
    // the response came first, and waits
    let content = driver([response, challenge, ping(ApplicationData)]);
    pending(&mut planner, &mut core, &content, &waker);
    assert_eq!(planner.observe(moved(1200, 0)), PlanChange::Possible);
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert!(plan.goes_as_path_challenge());
    assert_eq!(
        walk(&mut plan, 10),
        [(PlannedPacketKind::OneRtt, vec![challenged])]
    );
    drop(plan);
    let others = driver([response, ping(ApplicationData)]);
    pending(&mut planner, &mut core, &others, &waker);

    // what fits the window left goes along
    let _ = planner.observe(moved(1200, 500));
    let content = driver([challenge, ping(ApplicationData)]);
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        walk(&mut plan, 10),
        [(
            PlannedPacketKind::OneRtt,
            vec![challenged, FrameSourceId::ProbePing(ApplicationData)]
        )]
    );
    drop(plan);

    // pacing holds the challenge back all the same
    let _ = planner.observe(DatagramLimits {
        pacing_allowance: 1199,
        pacing_release_pending: true,
        ..moved(12_000, 0)
    });
    pending(&mut planner, &mut core, &driver([challenge]), &waker);
}

// A permit is left for later unless something in the plan needs it (RFC 9002
// §7.5).
#[test]
fn a_plan_goes_as_a_path_challenge_unless_something_in_it_needs_a_permit() {
    let [(challenge, _), (response, _)] = path_validation();
    let ping = ping(ApplicationData);
    for (own, window, probe_permits, content, expected) in [
        (1200, 0, 1, vec![challenge], true),
        (1200, 0, 1, vec![challenge, ping], false),
        (1200, 0, 1, vec![challenge, response], false),
        (1200, 500, 1, vec![challenge, ping], true),
        (1200, 500, 0, vec![challenge, ping], true),
        // the challenge needs the permit itself
        (1199, 0, 1, vec![challenge], false),
        (1200, 1200, 1, vec![ping], false),
    ] {
        let (mut core, mut planner) = setup(&ALL, 0);
        let (_, waker) = waker();
        let _ = planner.observe(DatagramLimits {
            path_challenge_window_left: own,
            probe_permits,
            ..limits(window)
        });
        let content = driver(content);
        let plan = ready(&mut planner, &mut core, &content, &waker);
        assert_eq!(
            plan.goes_as_path_challenge(),
            expected,
            "{own}, {window}, {probe_permits}, {:?}",
            content.intents
        );
    }
}

// An ACK that only rides along is planned whether or not it fits, so it
// tells nothing of the permits: here the anti-amplification limit leaves
// room for the challenge and not for the ACK.
#[test]
fn an_ack_that_rides_along_does_not_keep_a_path_challenge_from_its_window() {
    let [(challenge, _), _] = path_validation();
    let long_ack =
        <Intents as InjectSendIntent<_, _>>::inject(AckIntent::piggyback(ApplicationData, 100));
    for probe_permits in [0, 1] {
        let (mut core, mut planner) = setup(&ALL, 0);
        let (_, waker) = waker();
        let _ = planner.observe(DatagramLimits {
            path_challenge_window_left: 1200,
            anti_amplification_credit: Some(60),
            probe_permits,
            ..limits(0)
        });
        let content = driver([challenge, long_ack]);
        let plan = ready(&mut planner, &mut core, &content, &waker);
        assert!(plan.goes_as_path_challenge(), "{probe_permits}");
    }
}

#[test]
fn what_goes_beside_a_path_challenge_takes_no_more_than_its_expansion_or_the_window() {
    for (own, window, room) in [
        (12_000, 0, 1200),
        (12_000, 1300, 1300),
        (12_000, 12_000, 1400),
        (1100, 0, 1100),
    ] {
        let limits = DatagramLimits {
            pmtu_conclusion: 1400,
            path_challenge_window_left: own,
            ..limits(window)
        };
        assert_eq!(limits.room_beside_path_challenge(), room, "{own}, {window}");
    }
}

#[test]
fn keys_wake_a_waiting_planner() {
    let (mut core, mut planner) = setup(&[EncryptionLevel::Initial], 12_000);
    let content = driver([ack(Handshake)]);
    let (_, waker) = waker();
    // Without Handshake keys there is nothing to plan.
    pending(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        core.send_keys_available(EncryptionLevel::Handshake),
        PlanChange::Possible
    );
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        walk(&mut plan, 10),
        [(
            PlannedPacketKind::Handshake,
            vec![FrameSourceId::Ack(Handshake)]
        )]
    );
}

#[test]
fn a_confirmed_handshake_stops_initial_and_handshake_content() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let content = driver([ack(Initial), ack(Handshake)]);
    let _ = core.handshake_confirmed();
    let (_, waker) = waker();
    pending(&mut planner, &mut core, &content, &waker);
}

/// The planner holds no intents of its own: a role change and its end hand
/// nothing back, and a link path that is not active plans none of the
/// driver's content its packets cannot carry.
#[test]
fn a_planner_holds_nothing_to_end() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let mut ended = Vec::new();
    let _ = planner.role_changed(&mut core, LinkPathRoleKind::Candidate, &mut ended);
    assert!(ended.is_empty());
    let (_, waker) = waker();
    pending(
        &mut planner,
        &mut core,
        &driver([ack(ApplicationData), ping(ApplicationData)]),
        &waker,
    );
    planner.ended(&mut core, &mut ended);
    assert!(ended.is_empty());
}

#[test]
fn closing_ends_waiting_intents_and_later_ones_with_the_reason() {
    let (mut core, _planner) = setup(&ALL, 12_000);
    let handle = core
        .intake()
        .handle::<StreamIntent<sakuya_stream_v1::send_options::urgency::Urgency>, _>();
    let waiting = handle.publish_to(StreamIntent::MaxData { len: 2 }, AnyActiveLinkPath);
    core.no_more_active_link_paths(CloseReason::IdleTimeout);
    let later = handle.publish_to(StreamIntent::MaxData { len: 3 }, AnyActiveLinkPath);
    for ticket in [waiting, later] {
        let IntentState::Ended(error) = ticket.state() else {
            panic!("the intent ended")
        };
        assert_eq!(error, ConnectionClosedError::new(CloseReason::IdleTimeout));
    }
}

#[test]
fn content_of_a_packet_the_link_path_cannot_send_holds_no_place() {
    // The Initial keys went: the link path sends no Initial packet, and the
    // core was never told otherwise.
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let _ = planner.observe(PacketOverheads {
        initial: None,
        ..overheads()
    });
    let content = driver([ack(Initial), ack(Handshake)]);
    let (_, waker) = waker();
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        walk(&mut plan, 10),
        [(
            PlannedPacketKind::Handshake,
            vec![FrameSourceId::Ack(Handshake)]
        )]
    );
    drop(plan);
    // With only the Initial ACK left, nothing is planned and no room is
    // waited for: a larger datagram changes no plan.
    pending(&mut planner, &mut core, &driver([ack(Initial)]), &waker);
    assert_eq!(planner.thresholds.ack_only, None);
    assert_eq!(planner.thresholds.in_flight, None);
    assert_eq!(
        planner.observe(DatagramLimits {
            link_ceiling: Some(65527),
            pmtu_conclusion: 65527,
            ..limits(usize::MAX)
        }),
        PlanChange::None
    );
}

/// Whether the planner gives the close packet to send again now, with
/// `content` the driver's.
fn resends(
    planner: &mut Planner,
    core: &mut Core,
    content: &DriverContent<Intents>,
    waker: &Waker,
) -> bool {
    match planner.poll_plan(
        core,
        &mut Publisher::default(),
        content,
        &mut Context::from_waker(waker),
    ) {
        Poll::Ready(PlannedDatagram::ResendClose) => true,
        Poll::Ready(PlannedDatagram::Fill(_)) => panic!("a closing link path fills nothing"),
        Poll::Pending => false,
    }
}

#[test]
fn a_closing_link_path_resends_once_sealed_and_for_powers_of_two_of_datagrams() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let _ = planner.role_changed(&mut core, LinkPathRoleKind::Closing, &mut Vec::new());
    let (_, waker) = waker();
    assert!(
        !resends(&mut planner, &mut core, &DriverContent::new(), &waker),
        "nothing sealed"
    );
    assert!(resends(&mut planner, &mut core, &sealed(0), &waker));
    assert!(
        !resends(&mut planner, &mut core, &sealed(0), &waker),
        "once"
    );
    let mut answered = Vec::new();
    for datagram in 1..=17 {
        if resends(&mut planner, &mut core, &sealed(datagram), &waker) {
            answered.push(datagram);
        }
    }
    assert_eq!(answered, [1, 2, 4, 8, 16]);
    // two datagrams before the call asks again are one resend
    let mut answered = Vec::new();
    for datagram in [18, 20, 31, 33, 40] {
        if resends(&mut planner, &mut core, &sealed(datagram), &waker) {
            answered.push(datagram);
        }
    }
    assert_eq!(answered, [33]);
}

#[test]
fn a_close_packet_with_fewer_datagrams_than_at_the_last_resend_goes_as_one_just_sealed() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let _ = planner.role_changed(&mut core, LinkPathRoleKind::Closing, &mut Vec::new());
    let (_, waker) = waker();
    assert!(resends(&mut planner, &mut core, &sealed(5), &waker));
    assert!(!resends(&mut planner, &mut core, &sealed(6), &waker));
    assert!(resends(&mut planner, &mut core, &sealed(0), &waker));
    assert!(resends(&mut planner, &mut core, &sealed(1), &waker));
}

#[test]
fn a_close_packet_sealed_before_the_closing_role_waits_for_it() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let (_, waker) = waker();
    pending(&mut planner, &mut core, &sealed(0), &waker);
    assert_eq!(
        planner.role_changed(&mut core, LinkPathRoleKind::Closing, &mut Vec::new()),
        PlanChange::Possible,
        "the role may change the plan"
    );
    assert!(resends(&mut planner, &mut core, &sealed(0), &waker));
}

#[test]
fn a_draining_link_path_resends_nothing() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let _ = planner.role_changed(&mut core, LinkPathRoleKind::Closing, &mut Vec::new());
    let _ = planner.role_changed(&mut core, LinkPathRoleKind::Draining, &mut Vec::new());
    let (_, waker) = waker();
    assert!(!resends(&mut planner, &mut core, &sealed(1), &waker));
}

mod by_turns;
mod carrying;
mod congestion_window;
mod datagram_room;
mod intake;
mod publisher;
mod room_watch;

fn gated_limits() -> DatagramLimits {
    DatagramLimits {
        pacing_allowance: 400,
        pacing_release_pending: true,
        ..limits(12_000)
    }
}

/// A STREAM of `number` that does not tell how much it could write.
fn stream(number: u32) -> Intents {
    stream_ready(number, 0)
}

/// A STREAM of `number` whose data at offset 0 one supply could write is
/// `ready_len` bytes.
fn stream_ready(number: u32, ready_len: usize) -> Intents {
    use sakuya_var_int::VarInt;
    use sakuya_wire_v1::stream_id::StreamId;
    let stream_id = StreamId::from(VarInt::from_u32(number));
    <Intents as InjectSendIntent<_, _>>::inject(StreamIntent::Stream {
        stream_id,
        parameters: Urgency::default(),
        ready_len,
        min: shortest_stream_frame(stream_id, VarInt::ZERO, true),
    })
}

#[test]
fn pacing_wait_tracks_the_current_stream_target_and_release_signal() {
    let start = gated_limits();
    for released in [
        DatagramLimits {
            pacing_allowance: 1200,
            ..start
        },
        DatagramLimits {
            congestion_window_left: 400,
            ..start
        },
        DatagramLimits {
            anti_amplification_credit: Some(400),
            ..start
        },
        DatagramLimits {
            probe_permits: 1,
            probe_timeout_backoff: 0,
            ..start
        },
        DatagramLimits {
            pacing_release_pending: false,
            ..start
        },
    ] {
        let (mut core, mut planner) = setup(&ALL, 12_000);
        let (_, waker) = waker();
        let content = driver([stream(1), stream(5)]);
        let _ = planner.observe(start);
        pending(&mut planner, &mut core, &content, &waker);
        assert_eq!(
            planner.observe(DatagramLimits {
                pacing_allowance: 500,
                ..start
            }),
            PlanChange::None
        );
        assert_eq!(planner.observe(released), PlanChange::Possible);
        let mut plan = ready(&mut planner, &mut core, &content, &waker);
        assert_eq!(
            walk(&mut plan, 10),
            [(PlannedPacketKind::OneRtt, vec![FrameSourceId::Stream; 2])]
        );
    }
}

#[test]
fn pacing_allows_zero_rtt_stream_and_one_rtt_stream_after_ack() {
    let (_, waker) = waker();
    let (mut core, mut planner) = setup(&[EncryptionLevel::ZeroRtt], 12_000);
    let _ = planner.observe(gated_limits());
    let content = driver([stream(1)]);
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        walk(&mut plan, 10),
        [(PlannedPacketKind::ZeroRtt, vec![FrameSourceId::Stream])]
    );
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let _ = planner.observe(gated_limits());
    let content = driver([stream(1), ack(ApplicationData)]);
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        walk(&mut plan, 10),
        [(
            PlannedPacketKind::OneRtt,
            vec![FrameSourceId::Ack(ApplicationData), FrameSourceId::Stream]
        )]
    );
}

#[test]
fn pacing_gives_a_whole_datagram_the_first_supply_then_allows_stream() {
    use datagram_double::TestDatagramIntent;
    use nitori_hetero::sum::Sum1;

    for urgency in [Urgency::default(), Urgency::new(7).unwrap()] {
        for wrote in [0, 350] {
            let (mut core, mut planner) = setup(&ALL, 12_000);
            let (_, waker) = waker();
            let _ = planner.observe(gated_limits());
            let datagram = TestDatagramIntent::new(347, urgency);
            let ticket = core
                .intake()
                .handle::<TestDatagramIntent, _>()
                .publish_to(datagram, AnyActiveLinkPath);
            let content = driver([stream(1)]);
            let mut plan = ready(&mut planner, &mut core, &content, &waker);
            assert!(matches!(
                plan.leading_content().unwrap().source,
                Sum2::V1(Sum1::V0(_))
            ));
            let Some(PlannedPacket::OneRtt(mut cursor)) = plan.next_packet() else {
                panic!("expected a 1-RTT packet")
            };
            let item = cursor.next().unwrap();
            assert!(matches!(item.item, Sum2::V1(Sum1::V0(_))));
            if wrote == 0 {
                assert_eq!(ticket.withdraw(), IntentWithdrawReport::Withdrawn);
            }
            item.feedback.supplied(wrote);
            if wrote > 0 {
                let item = cursor.next().unwrap();
                assert_eq!(item.item.head(), FrameSourceId::Stream);
                item.feedback.supplied(20);
            }
            assert!(cursor.next().is_none());
            drop(plan);
            if wrote == 0 {
                assert_eq!(planner.observe(limits(12_000)), PlanChange::Possible);
                let mut plan = ready(&mut planner, &mut core, &content, &waker);
                assert_eq!(
                    walk(&mut plan, 10),
                    [(PlannedPacketKind::OneRtt, vec![FrameSourceId::Stream])]
                );
            }
        }
    }
}

/// A datagram size probe leads a datagram of its own: after content ranked
/// before it, it waits for the next datagram, and nothing ranked after it
/// joins it.
#[test]
fn a_path_mtu_probe_leads_a_datagram_and_nothing_follows_it() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let handle = core
        .intake()
        .handle::<StreamIntent<sakuya_stream_v1::send_options::urgency::Urgency>, _>();
    let stream_id = sakuya_wire_v1::stream_id::StreamId::from(sakuya_var_int::VarInt::from_u32(1));
    let _stream = handle.publish_to(
        StreamIntent::Stream {
            stream_id,
            parameters: sakuya_stream_v1::send_options::urgency::Urgency::default(),
            ready_len: 0,
            min: shortest_stream_frame(stream_id, sakuya_var_int::VarInt::ZERO, true),
        },
        AnyActiveLinkPath,
    );
    let (_, waker) = waker();
    let content = driver([ack(ApplicationData), pmtu_probe(1400)]);
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        walk(&mut plan, 10),
        [(
            PlannedPacketKind::OneRtt,
            vec![FrameSourceId::Ack(ApplicationData), FrameSourceId::Stream]
        )]
    );
    drop(plan);
    let content = driver([pmtu_probe(1400)]);
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    let leading = plan.leading_content().unwrap();
    assert!(leading.leads_probe);
    assert_eq!(leading.source, Parts::frame_source(&pmtu_probe(1400)));
    assert_eq!(
        walk(&mut plan, 1),
        [(PlannedPacketKind::OneRtt, vec![FrameSourceId::PmtuProbe])]
    );
}

/// A datagram size probe goes only when its whole size can go within the
/// window, past no permit; until then it leaves its size as a threshold,
/// which a larger window reaches.
#[test]
fn a_path_mtu_probe_waits_until_its_whole_size_fits_the_window() {
    let (mut core, mut planner) = setup(&ALL, 1399);
    let _ = planner.observe(DatagramLimits {
        probe_permits: 1,
        probe_timeout_backoff: 0,
        ..limits(1399)
    });
    let content = driver([pmtu_probe(1400)]);
    let (_, waker) = waker();
    pending(&mut planner, &mut core, &content, &waker);
    assert_eq!(planner.thresholds.pmtu_probe, Some(1400));
    // above the ceiling it does not go either
    assert_eq!(
        planner.observe(DatagramLimits {
            link_ceiling: Some(1399),
            ..limits(12_000)
        }),
        PlanChange::None
    );
    assert_eq!(planner.observe(limits(1400)), PlanChange::Possible);
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        walk(&mut plan, 1),
        [(PlannedPacketKind::OneRtt, vec![FrameSourceId::PmtuProbe])]
    );
}

/// A link path that does not carry 1200 bytes sends nothing but a datagram
/// size probe.
#[test]
fn a_path_mtu_probe_goes_while_the_link_path_does_not_carry_1200_bytes() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let _ = planner.observe(DatagramLimits {
        pmtu_conclusion: 1100,
        ..limits(12_000)
    });
    let (_, waker) = waker();
    pending(
        &mut planner,
        &mut core,
        &driver([ack(ApplicationData)]),
        &waker,
    );
    let content = driver([ack(ApplicationData), pmtu_probe(1300)]);
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        walk(&mut plan, 1),
        [(PlannedPacketKind::OneRtt, vec![FrameSourceId::PmtuProbe])]
    );
}

/// While pacing holds back a 1-RTT STREAM, a datagram size probe waits for
/// pacing to release its whole size; each wait is woken on its own, and
/// the STREAM does not join the probe's datagram.
#[test]
fn a_path_mtu_probe_and_a_stream_held_back_by_pacing_wait_each_for_their_own_release() {
    for (allowance, expected) in [
        (1250, FrameSourceId::Stream),
        (1300, FrameSourceId::PmtuProbe),
    ] {
        let (mut core, mut planner) = setup(&ALL, 12_000);
        let (_, waker) = waker();
        let content = driver([stream(1), pmtu_probe(1300)]);
        let _ = planner.observe(gated_limits());
        pending(&mut planner, &mut core, &content, &waker);
        assert!(planner.thresholds.stream_waits_for_pacing);
        assert_eq!(planner.thresholds.pmtu_probe, Some(1300));
        assert_eq!(
            planner.observe(DatagramLimits {
                pacing_allowance: allowance,
                ..gated_limits()
            }),
            PlanChange::Possible
        );
        let mut plan = ready(&mut planner, &mut core, &content, &waker);
        assert_eq!(
            walk(&mut plan, 10),
            [(PlannedPacketKind::OneRtt, vec![expected])]
        );
    }
}

/// A STREAM that could write far more than any window short of a full
/// datagram carries.
fn bulk_stream(number: u32) -> Intents {
    stream_ready(number, 5000)
}

/// A window that leaves less than a full datagram (1200 bytes here) with
/// bytes in flight and no permit: the limits of a window wait. A STREAM of
/// a low number at offset 0 needs 30 bytes of the 1-RTT overhead and 3 of
/// its frame with one byte of data: the datagram carries 768 bytes of it.
fn short_window() -> DatagramLimits {
    limits(800)
}

/// The most data of [`stream_ready`] the [`short_window`] carries.
const SHORT_WINDOW_DATA: usize = 800 - 30 - 3 + 1;

/// A STREAM whose data does not fit what the window leaves does not open a
/// datagram while the window leaves less than a full one; it is woken when
/// the window leaves a full one, when nothing is in flight, or when a
/// permit comes.
#[test]
fn a_bulk_stream_waits_for_a_full_datagram_of_window() {
    for released in [
        limits(1200),
        limits(12_000),
        DatagramLimits {
            nothing_in_flight: true,
            ..short_window()
        },
        DatagramLimits {
            probe_permits: 1,
            probe_timeout_backoff: 0,
            ..short_window()
        },
    ] {
        let (mut core, mut planner) = setup(&ALL, 12_000);
        let (_, waker) = waker();
        let content = driver([bulk_stream(1)]);
        let _ = planner.observe(short_window());
        pending(&mut planner, &mut core, &content, &waker);
        assert!(planner.thresholds.stream_waits_for_window.is_some());
        assert!(!planner.thresholds.stream_waits_for_pacing);
        // a window that still leaves less than a full datagram changes nothing
        assert_eq!(planner.observe(limits(1199)), PlanChange::None);
        assert_eq!(planner.observe(released), PlanChange::Possible);
        let mut plan = ready(&mut planner, &mut core, &content, &waker);
        assert_eq!(
            walk(&mut plan, 10),
            [(PlannedPacketKind::OneRtt, vec![FrameSourceId::Stream])]
        );
    }
}

/// The wait is for a full datagram of the link path: the least of the
/// datagram size and the anti-amplification credit.
#[test]
fn the_window_wait_ends_at_the_full_datagram_of_the_credit() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let (_, waker) = waker();
    let content = driver([bulk_stream(1)]);
    let _ = planner.observe(short_window());
    pending(&mut planner, &mut core, &content, &waker);
    // 800 bytes of credit make 800 the full datagram, and the window leaves that
    assert_eq!(
        planner.observe(DatagramLimits {
            anti_amplification_credit: Some(800),
            ..short_window()
        }),
        PlanChange::Possible
    );
}

/// A STREAM whose data fits what the window leaves goes in it: one that
/// tells nothing, and one whose data the datagram carries to the byte.
#[test]
fn a_stream_whose_data_fits_the_window_left_goes_in_it() {
    for ready_len in [0, 1, SHORT_WINDOW_DATA] {
        let (mut core, mut planner) = setup(&ALL, 12_000);
        let (_, waker) = waker();
        let content = driver([stream_ready(1, ready_len)]);
        let _ = planner.observe(short_window());
        let mut plan = ready(&mut planner, &mut core, &content, &waker);
        assert_eq!(
            walk(&mut plan, 10),
            [(PlannedPacketKind::OneRtt, vec![FrameSourceId::Stream])],
            "{ready_len} bytes"
        );
        drop(plan);
        assert!(planner.thresholds.stream_waits_for_window.is_none());
    }
}

/// One byte more than the window leaves room for makes a STREAM wait, also
/// when it is less than 1200 bytes; the wait ends once a window still short
/// of a full datagram carries all of it.
#[test]
fn a_stream_one_byte_beyond_the_window_left_waits_until_it_fits() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let (_, waker) = waker();
    let content = driver([stream_ready(1, SHORT_WINDOW_DATA + 1)]);
    let _ = planner.observe(short_window());
    pending(&mut planner, &mut core, &content, &waker);
    assert_eq!(planner.thresholds.stream_waits_for_window, Some(801));

    let content = driver([stream_ready(1, 1000)]);
    pending(&mut planner, &mut core, &content, &waker);
    // 1000 bytes, and 32 of overhead and frame header
    assert_eq!(planner.thresholds.stream_waits_for_window, Some(1032));
    assert_eq!(planner.observe(limits(1031)), PlanChange::None);
    assert_eq!(planner.observe(limits(1032)), PlanChange::Possible);
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        walk(&mut plan, 10),
        [(PlannedPacketKind::OneRtt, vec![FrameSourceId::Stream])]
    );
}

/// Nothing waits with nothing in flight, with a permit, or in a packet
/// other than a 1-RTT one; content that opens the datagram takes a bulk
/// STREAM with it, and a STREAM that does not wait opens the datagram
/// for one that does.
#[test]
fn only_a_bulk_one_rtt_stream_alone_in_a_short_window_waits() {
    for (levels, window, content, expected) in [
        (
            ALL.as_slice(),
            DatagramLimits {
                nothing_in_flight: true,
                ..short_window()
            },
            driver([bulk_stream(1)]),
            vec![(PlannedPacketKind::OneRtt, vec![FrameSourceId::Stream])],
        ),
        (
            ALL.as_slice(),
            DatagramLimits {
                probe_permits: 1,
                probe_timeout_backoff: 0,
                ..short_window()
            },
            driver([bulk_stream(1)]),
            vec![(PlannedPacketKind::OneRtt, vec![FrameSourceId::Stream])],
        ),
        (
            [EncryptionLevel::ZeroRtt].as_slice(),
            short_window(),
            driver([bulk_stream(1)]),
            vec![(PlannedPacketKind::ZeroRtt, vec![FrameSourceId::Stream])],
        ),
        (
            ALL.as_slice(),
            short_window(),
            driver([ack(ApplicationData), bulk_stream(1)]),
            vec![(
                PlannedPacketKind::OneRtt,
                vec![FrameSourceId::Ack(ApplicationData), FrameSourceId::Stream],
            )],
        ),
        (
            ALL.as_slice(),
            short_window(),
            driver([bulk_stream(1), stream(5)]),
            vec![(PlannedPacketKind::OneRtt, vec![FrameSourceId::Stream; 2])],
        ),
    ] {
        let (mut core, mut planner) = setup(levels, 12_000);
        let (_, waker) = waker();
        let _ = planner.observe(window);
        let mut plan = ready(&mut planner, &mut core, &content, &waker);
        assert_eq!(walk(&mut plan, 10), expected);
    }
}

/// A piggybacked ACK does not open a datagram for a waiting STREAM.
#[test]
fn a_piggybacked_ack_does_not_open_a_datagram_for_a_waiting_stream() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let (_, waker) = waker();
    let content = driver([piggyback_ack(ApplicationData), bulk_stream(1)]);
    let _ = planner.observe(short_window());
    pending(&mut planner, &mut core, &content, &waker);
}

/// A window wait and a pacing wait hold together, each with its own
/// threshold, and each ends on its own.
#[test]
fn the_window_wait_and_the_pacing_wait_hold_together() {
    let both = DatagramLimits {
        pacing_allowance: 400,
        pacing_release_pending: true,
        ..short_window()
    };
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let (_, waker) = waker();
    let content = driver([bulk_stream(1)]);
    let _ = planner.observe(both);
    pending(&mut planner, &mut core, &content, &waker);
    assert!(planner.thresholds.stream_waits_for_window.is_some());
    assert!(planner.thresholds.stream_waits_for_pacing);
    // the window leaves a full datagram; pacing still holds the STREAM
    assert_eq!(
        planner.observe(DatagramLimits {
            congestion_window_left: 12_000,
            ..both
        }),
        PlanChange::Possible
    );
    pending(&mut planner, &mut core, &content, &waker);
    assert!(planner.thresholds.stream_waits_for_window.is_none());
    assert!(planner.thresholds.stream_waits_for_pacing);
}

/// When the content that opened the datagram writes nothing, a STREAM
/// waiting for the window stays waiting: the planner keeps its threshold,
/// and a window that leaves a full datagram wakes it.
#[test]
fn a_bulk_stream_still_waits_for_the_window_when_the_opener_writes_nothing() {
    use datagram_double::TestDatagramIntent;

    let (mut core, mut planner) = setup(&ALL, 12_000);
    let (_, waker) = waker();
    let _ = planner.observe(short_window());
    let ticket = core.intake().handle::<TestDatagramIntent, _>().publish_to(
        TestDatagramIntent::new(347, Urgency::default()),
        AnyActiveLinkPath,
    );
    let content = driver([bulk_stream(1)]);
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    let Some(PlannedPacket::OneRtt(mut cursor)) = plan.next_packet() else {
        panic!("expected a 1-RTT packet")
    };
    let item = cursor.next().unwrap();
    assert_eq!(ticket.withdraw(), IntentWithdrawReport::Withdrawn);
    item.feedback.supplied(0);
    assert!(
        cursor.next().is_none(),
        "the STREAM does not open a datagram"
    );
    drop(plan);
    assert_eq!(planner.observe(limits(1199)), PlanChange::None);
    assert_eq!(planner.observe(limits(1200)), PlanChange::Possible);
}

/// A STREAM published through the intake with more than the window leaves
/// waits; a lower count set through its ticket wakes no planner, and the
/// next plan reads it: the STREAM goes. A higher one makes it wait again.
#[test]
fn a_ready_length_set_through_a_cell_ticket_is_read_by_the_next_plan_without_a_wake() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let _ = planner.observe(short_window());
    let handle = core
        .intake()
        .handle::<StreamIntent<sakuya_stream_v1::send_options::urgency::Urgency>, _>();
    let stream_id = sakuya_wire_v1::stream_id::StreamId::from(sakuya_var_int::VarInt::from_u32(1));
    let mut ticket = handle.publish_to(
        StreamIntent::Stream {
            stream_id,
            parameters: Urgency::default(),
            ready_len: 5000,
            min: shortest_stream_frame(stream_id, sakuya_var_int::VarInt::ZERO, true),
        },
        AnyActiveLinkPath,
    );
    let (wakes, waker) = waker();
    let none = DriverContent::new();
    pending(&mut planner, &mut core, &none, &waker);
    assert_eq!(planner.thresholds.stream_waits_for_window, Some(5032));
    IntentTicketResize::set_ready_len(&mut ticket, SHORT_WINDOW_DATA);
    assert_eq!(wakes.0.load(Ordering::SeqCst), 0, "no planner is woken");
    let mut plan = ready(&mut planner, &mut core, &none, &waker);
    assert_eq!(
        walk(&mut plan, 10),
        [(PlannedPacketKind::OneRtt, vec![FrameSourceId::Stream])]
    );
    drop(plan);
    IntentTicketResize::set_ready_len(&mut ticket, SHORT_WINDOW_DATA + 1);
    assert_eq!(wakes.0.load(Ordering::SeqCst), 0, "no planner is woken");
    pending(&mut planner, &mut core, &none, &waker);
}

/// The same through the publisher: a count set there marks no link path,
/// and the core takes in the last one before the next plan.
#[test]
fn a_ready_length_set_through_the_publisher_marks_no_planner_and_is_taken_in() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let _ = planner.observe(short_window());
    let mut published = Publisher::default();
    let stream_id = sakuya_wire_v1::stream_id::StreamId::from(sakuya_var_int::VarInt::from_u32(1));
    let mut ticket = published.publish_to(
        StreamIntent::Stream {
            stream_id,
            parameters: Urgency::default(),
            ready_len: 5000,
            min: shortest_stream_frame(stream_id, sakuya_var_int::VarInt::ZERO, true),
        },
        AnyActiveLinkPath,
    );
    let (_, waker) = waker();
    let none = DriverContent::new();
    pending_with(&mut planner, &mut core, &mut published, &none, &waker);
    let _ = published.take_plan_change();
    published.set_ready_len(&mut ticket, 2000);
    published.set_ready_len(&mut ticket, SHORT_WINDOW_DATA);
    assert_eq!(published.take_plan_change(), PlanChange::None);
    assert_eq!(planner.intents_changed(&mut published), PlanChange::None);
    let mut plan = ready_with(&mut planner, &mut core, &mut published, &none, &waker);
    assert_eq!(
        walk(&mut plan, 10),
        [(PlannedPacketKind::OneRtt, vec![FrameSourceId::Stream])]
    );
}

/// A count set before the core took the intent in replaces the one it was
/// published with, and later counts replace the one before: one change.
#[test]
fn a_ready_length_set_before_the_intent_is_taken_in_replaces_the_published_one() {
    let mut published = Publisher::default();
    let stream_id = sakuya_wire_v1::stream_id::StreamId::from(sakuya_var_int::VarInt::from_u32(1));
    let mut ticket: KeyIntentTicket = published.publish_to(
        StreamIntent::Stream {
            stream_id,
            parameters: Urgency::default(),
            ready_len: 5000,
            min: shortest_stream_frame(stream_id, sakuya_var_int::VarInt::ZERO, true),
        },
        AnyActiveLinkPath,
    );
    published.set_ready_len(&mut ticket, 7);
    assert_eq!(
        published.changes.len(),
        1,
        "the publication holds the count"
    );
    let mut core = Core::new();
    core.take_in(&mut published);
    assert_eq!(keyed(&core)[0].state.ready_len, 7);
    published.set_ready_len(&mut ticket, 8);
    published.set_ready_len(&mut ticket, 9);
    assert_eq!(
        published.changes.len(),
        1,
        "the last count replaces the one before"
    );
    core.take_in(&mut published);
    assert_eq!(keyed(&core)[0].state.ready_len, 9);
}

/// An ACK frame that rides along goes ahead of what else follows the content
/// that opens the datagram.
#[test]
fn an_acknowledgment_that_rides_along_goes_before_the_rest_of_its_packet() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let (_, waker) = waker();
    let content = driver([
        piggyback_ack(ApplicationData),
        ping(ApplicationData),
        stream(1),
    ]);
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        walk(&mut plan, 1),
        [(
            PlannedPacketKind::OneRtt,
            vec![
                FrameSourceId::ProbePing(ApplicationData),
                FrameSourceId::Ack(ApplicationData),
                FrameSourceId::Stream
            ]
        )]
    );
}

/// An ACK frame whose space has no packet in the datagram does not keep the
/// one of another space from riding along.
#[test]
fn an_acknowledgment_without_a_packet_leaves_the_others_riding_along() {
    let (mut core, mut planner) = setup(&ALL, 12_000);
    let (_, waker) = waker();
    let content = driver([
        piggyback_ack(Handshake),
        piggyback_ack(ApplicationData),
        ping(ApplicationData),
    ]);
    let mut plan = ready(&mut planner, &mut core, &content, &waker);
    assert_eq!(
        walk(&mut plan, 1),
        [(
            PlannedPacketKind::OneRtt,
            vec![
                FrameSourceId::ProbePing(ApplicationData),
                FrameSourceId::Ack(ApplicationData)
            ]
        )]
    );
}
