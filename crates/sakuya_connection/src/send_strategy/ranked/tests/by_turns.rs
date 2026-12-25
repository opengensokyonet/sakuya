//! Datagrams planned by turns are the ones planning all intents gives: one
//! random sequence of changes and fillings runs on two cores, one of which
//! only ever plans all intents, and every step is compared.
//!
//! The filling follows the rules of the packets' filling
//! (`v1::sending::fill_packet`), with sources that write a random part of
//! what the room allows. In every other test, and wherever the feature
//! `test-util` is on, each plan by turns is compared with the whole plan
//! too (`RankedLinkPathSendPlanner::check_plan_by_turns`).
use core::fmt::Debug;

use sakuya_stream_v1::send_options::urgency::Urgency;
use sakuya_test_support::network::SplitMix64;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::stream_id::StreamId;

use super::{datagram_double::TestDatagramIntent, *};
use crate::send_strategy::{
    IntentTicketChanges, IntentTicketResize, IntentTicketState, IntentTicketWithdraw,
    SharedSendStrategy,
};

/// What one step may change, drawn once for both cores.
#[derive(Debug, Clone)]
enum Change {
    Publish {
        intent: Published,
        through_intake: bool,
    },
    /// Of the ticket at an index.
    Withdraw(usize),
    Resize(usize, MinimumLengths),
    SetReadyLen(usize, usize),
    /// Of either link path.
    Limits(usize, DatagramLimits),
    Overheads(usize, PacketOverheads),
    /// Of the second link path.
    Role(LinkPathRoleKind),
    KeysAvailable(EncryptionLevel),
    HandshakeConfirmed,
    Fill(usize, Vec<Intents>, LinkPathPreference),
}

#[derive(Debug, Clone, Copy)]
enum Published {
    Stream(StreamIntent<Urgency>),
    Datagram(TestDatagramIntent),
}

enum Ticket {
    Key(KeyIntentTicket),
    Cell(CellIntentTicket<()>),
}

type Publish<J> = Box<dyn Fn(J) -> CellIntentTicket<()>>;

/// A core with its two link paths.
struct World {
    core: Core,
    planners: [Planner; 2],
    published: Publisher,
    stream: Publish<StreamIntent<Urgency>>,
    datagram: Publish<TestDatagramIntent>,
    tickets: Vec<Ticket>,
    wakes: Arc<CountingWaker>,
    waker: Waker,
}

/// How a step went, which is the same on both cores.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    change: Option<PlanChange>,
    filled: Option<Filled>,
    /// How each link path waits with the publisher now.
    marks: Vec<PlanChange>,
    wakes: usize,
    /// What ends the wait of each link path.
    waits: Vec<Thresholds>,
    turns: Vec<[Option<IntentOrder>; URGENCIES]>,
    /// The state of each ticket.
    tickets: Vec<String>,
    too_large: Vec<u64>,
}

#[derive(Debug, PartialEq, Eq)]
struct Filled {
    leading: String,
    challenge: bool,
    packets: Vec<(PlannedPacketKind, Vec<Given>, bool)>,
}

/// How often it was planned by turns.
#[derive(Debug, Default)]
struct ByTurns {
    /// A datagram, taken an intent at a time.
    walked: usize,
    /// The same, while pacing or the window makes STREAMs wait.
    walked_held_back: usize,
    /// No datagram, though STREAMs wait that pacing or the window alone keeps
    /// from opening one.
    none_opens: usize,
}

/// An item given to its source.
#[derive(Debug, PartialEq, Eq)]
struct Given {
    item: String,
    last: bool,
    written: usize,
}

impl World {
    fn new(plans_whole: bool) -> Self {
        let mut core = Core::new();
        core.plans_whole = plans_whole;
        let planners = [1, 2].map(|id| {
            let mut planner = core.add_link_path(id, LinkPathRoleKind::Active);
            let _ = planner.observe(limits(12_000));
            let _ = planner.observe(overheads());
            planner
        });
        let streams = core.intake().handle::<StreamIntent<Urgency>, _>();
        let datagrams = core.intake().handle::<TestDatagramIntent, _>();
        let (wakes, waker) = waker();
        Self {
            core,
            planners,
            published: Publisher::default(),
            stream: Box::new(move |intent| streams.publish_to(intent, AnyActiveLinkPath)),
            datagram: Box::new(move |intent| datagrams.publish_to(intent, AnyActiveLinkPath)),
            tickets: Vec::new(),
            wakes,
            waker,
        }
    }

    fn step(&mut self, change: &Change, seed: u64, by_turns: &mut ByTurns) -> Outcome {
        let mut filled = None;
        let changed = match change.clone() {
            Change::Publish {
                intent,
                through_intake,
            } => {
                self.tickets.push(match (intent, through_intake) {
                    (Published::Stream(intent), true) => Ticket::Cell((self.stream)(intent)),
                    (Published::Datagram(intent), true) => Ticket::Cell((self.datagram)(intent)),
                    (Published::Stream(intent), false) => {
                        Ticket::Key(self.published.publish_to(intent, AnyActiveLinkPath))
                    }
                    (Published::Datagram(intent), false) => {
                        Ticket::Key(self.published.publish_to(intent, AnyActiveLinkPath))
                    }
                });
                None
            }
            Change::Withdraw(at) => {
                match self.tickets.remove(at) {
                    Ticket::Key(ticket) => self.published.withdraw(ticket),
                    Ticket::Cell(ticket) => {
                        let _ = ticket.withdraw();
                    }
                }
                None
            }
            Change::Resize(at, min) => {
                match &mut self.tickets[at] {
                    Ticket::Key(ticket) => self.published.resize(ticket, min),
                    Ticket::Cell(ticket) => ticket.resize(min),
                }
                None
            }
            Change::SetReadyLen(at, ready_len) => {
                match &mut self.tickets[at] {
                    Ticket::Key(ticket) => self.published.set_ready_len(ticket, ready_len),
                    Ticket::Cell(ticket) => ticket.set_ready_len(ready_len),
                }
                None
            }
            Change::Limits(link_path, limits) => Some(self.planners[link_path].observe(limits)),
            Change::Overheads(link_path, overheads) => {
                Some(self.planners[link_path].observe(overheads))
            }
            Change::Role(role) => {
                Some(self.planners[1].role_changed(&mut self.core, role, &mut Vec::new()))
            }
            Change::KeysAvailable(level) => {
                let _ = self.core.send_keys_available(level);
                None
            }
            Change::HandshakeConfirmed => {
                let _ = self.core.handshake_confirmed();
                None
            }
            Change::Fill(link_path, intents, preference) => {
                let driver = DriverContent {
                    intents,
                    close: None,
                    preference,
                };
                filled = self.fill(link_path, &driver, seed, by_turns);
                let waits = self.planners[link_path].thresholds;
                if filled.is_none()
                    && (waits.stream_waits_for_pacing || waits.stream_waits_for_window.is_some())
                    && self.core.planned_by_turns
                {
                    by_turns.none_opens += 1;
                }
                None
            }
        };
        Outcome {
            change: changed,
            filled,
            marks: self
                .planners
                .iter_mut()
                .map(|planner| planner.intents_changed(&mut self.published))
                .collect(),
            wakes: self.wakes.0.load(Ordering::SeqCst),
            waits: self
                .planners
                .iter()
                .map(|planner| planner.thresholds)
                .collect(),
            turns: self.planners.iter().map(|planner| planner.turns).collect(),
            tickets: self
                .tickets
                .iter()
                .map(|ticket| match ticket {
                    Ticket::Key(ticket) => {
                        let too_large = self.published.waits_too_large(ticket);
                        format!("{:?} {too_large}", keyed_waits(&self.core, ticket))
                    }
                    Ticket::Cell(ticket) => format!("{:?}", ticket.state()),
                })
                .collect(),
            too_large: self.published.too_large.clone(),
        }
    }

    fn fill(
        &mut self,
        link_path: usize,
        driver: &DriverContent<Intents>,
        seed: u64,
        by_turns: &mut ByTurns,
    ) -> Option<Filled> {
        let planner = &mut self.planners[link_path];
        // the connection ID of the packet may be longer than the overhead had it
        let overhead = 30 + SplitMix64::new(seed).below(4).pow(3) as usize;
        let room = planner.limits.map_or([0; 2], |limits| {
            [FlightClass::AckOnly, FlightClass::InFlight]
                .map(|class| limits.capacity_for(class).saturating_sub(overhead))
        });
        let held_back = planner
            .limits
            .is_some_and(|limits| StreamRoom::of(&limits, 0).makes_wait());
        self.core.planned_by_turns = false;
        let mut plan = match planner.poll_plan(
            &mut self.core,
            &mut self.published,
            driver,
            &mut Context::from_waker(&self.waker),
        ) {
            Poll::Ready(PlannedDatagram::Fill(plan)) => plan,
            Poll::Ready(PlannedDatagram::ResendClose) => panic!("no close packet is planned"),
            Poll::Pending => return None,
        };
        let walked = usize::from(plan.content.rest.goes_on());
        by_turns.walked += walked;
        by_turns.walked_held_back += walked * usize::from(held_back);
        let leading = format!("{:?}", plan.leading_content());
        let challenge = plan.goes_as_path_challenge();
        let mut packets = Vec::new();
        while let Some(packet) = plan.next_packet() {
            let kind = packet.kind();
            let mut given = Vec::new();
            let held = match packet {
                PlannedPacket::Initial(mut cursor) => fill(&mut cursor, room, seed, &mut given),
                PlannedPacket::Handshake(mut cursor) => fill(&mut cursor, room, seed, &mut given),
                PlannedPacket::ZeroRtt(mut cursor) => fill(&mut cursor, room, seed, &mut given),
                PlannedPacket::OneRtt(mut cursor) => fill(&mut cursor, room, seed, &mut given),
                PlannedPacket::OneRttProbe(mut cursor) => fill(&mut cursor, room, seed, &mut given),
                PlannedPacket::SettlingProbe(mut cursor) => {
                    fill(&mut cursor, room, seed, &mut given)
                }
            };
            packets.push((kind, given, held));
            if held {
                break;
            }
        }
        drop(plan);
        Some(Filled {
            leading,
            challenge,
            packets,
        })
    }
}

/// Whether the intent of `ticket` waits; the same whether or not one that
/// waits no more is forgotten.
fn keyed_waits(core: &Core, ticket: &KeyIntentTicket) -> bool {
    keyed(core)
        .iter()
        .any(|entry| entry.state.key == ticket.key && entry.state.waiting)
}

/// Fill a packet from `cursor` as the driver does, which has `rooms` bytes for
/// what is only acknowledged and for what counts in the bytes in flight, each
/// source writing what `seed` and its item decide: whether an item that holds
/// its place wrote nothing.
fn fill<S: FrameSourceSet>(
    cursor: &mut impl FrameSourceCursor<S, Feedback = RankedFeedback>,
    rooms: [usize; 2],
    seed: u64,
    given: &mut Vec<Given>,
) -> bool
where
    for<'a> S::Item<'a>: Debug,
{
    let mut last = false;
    let mut used = 0;
    loop {
        let Some(PlannedItem {
            item,
            min,
            last_in_packet,
            holds_place,
            leads_probe,
            class,
            feedback,
        }) = cursor.next()
        else {
            return false;
        };
        let [ack_only, in_flight] = rooms.map(|room| room.saturating_sub(used));
        let room = match class {
            FlightClass::AckOnly => ack_only,
            FlightClass::InFlight => in_flight,
        };
        last |= last_in_packet || (room < min.with_length && room >= min.as_last);
        let holds_place = holds_place || leads_probe;
        let need = if last { min.as_last } else { min.with_length };
        if room < need {
            drop(item);
            if holds_place {
                return true;
            }
            if !last {
                cursor.pass_over(room);
            }
            continue;
        }
        let item = format!("{item:?}");
        let chosen = item.bytes().fold(seed, |hash, byte| {
            hash.wrapping_mul(0x100_0000_01b3) ^ u64::from(byte)
        });
        let mut random = SplitMix64::new(chosen);
        let written = match random.below(10) {
            0 | 1 => 0,
            2 | 3 => need,
            4 | 5 => room,
            // too little for any more frame
            6 => room.saturating_sub(1).max(need),
            // too little for most frames
            7 => room.saturating_sub(4).max(need),
            _ => need + random.below((room - need + 1) as u64) as usize,
        };
        feedback.supplied(written);
        used += written;
        given.push(Given {
            item,
            last,
            written,
        });
        if written > 0 && last {
            return false;
        }
        if written == 0 && holds_place {
            return true;
        }
    }
}

/// The random choices of a sequence.
struct Random {
    numbers: SplitMix64,
    /// Whether STREAMs are most of the content, and pacing and the window
    /// keep making them wait and letting them go.
    held_back: bool,
}

impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.numbers.below(bound as u64) as usize
    }

    fn one_in(&mut self, count: usize) -> bool {
        self.below(count) == 0
    }

    fn of<T: Clone>(&mut self, choices: &[T]) -> T {
        choices[self.below(choices.len())].clone()
    }

    fn urgency(&mut self) -> Urgency {
        Urgency::new(self.of(&[0, 3, 3, 3, 7])).expect("an urgency")
    }

    /// The least room of a STREAM of `number` at some offset.
    fn stream_min(&mut self, number: u32) -> MinimumLengths {
        let offset = self.of(&[0, 1, 100, 20_000, 2_000_000_000]);
        shortest_stream_frame(
            StreamId::from(VarInt::from_u32(number)),
            VarInt::from_u32(offset),
            !self.one_in(8),
        )
    }

    fn ready_len(&mut self) -> usize {
        self.of(&[0, 1, 300, 2000, 100_000])
    }

    fn publish(&mut self, number: u32) -> Change {
        let intent = if self.one_in(if self.held_back { 200 } else { 24 }) {
            let len = self.of(&[0, 10, 500, 1169, 1170, 1400]);
            Published::Datagram(TestDatagramIntent::new(len, self.urgency()))
        } else if self.one_in(10) {
            Published::Stream(StreamIntent::MaxData { len: 2 })
        } else {
            Published::Stream(StreamIntent::Stream {
                stream_id: StreamId::from(VarInt::from_u32(number)),
                parameters: self.urgency(),
                ready_len: self.ready_len(),
                min: self.stream_min(number),
            })
        };
        Change::Publish {
            intent,
            through_intake: self.one_in(2),
        }
    }

    fn limits(&mut self) -> DatagramLimits {
        let mut limits = limits(12_000);
        if self.one_in(2) {
            return limits;
        }
        if self.held_back && !self.one_in(4) {
            limits.congestion_window_left = self.of(&[0, 32, 36, 45, 330, 400, 1199, 12_000]);
            limits.pacing_allowance = self.of(&[0, 36, 400, usize::MAX, usize::MAX]);
            limits.pacing_release_pending = !self.one_in(4);
            limits.nothing_in_flight = self.one_in(8);
            return limits;
        }
        let window = self.of(&[0, 32, 36, 36, 45, 400, 1199, 1200, 12_000]);
        limits.congestion_window_left = window;
        limits.path_challenge_window_left = self.of(&[window, 1200]);
        limits.nothing_in_flight = self.one_in(4);
        limits.pmtu_conclusion = self.of(&[1200, 1200, 1400]);
        if self.one_in(4) {
            limits.pacing_allowance = self.of(&[0, 400, 1200]);
            limits.pacing_release_pending = self.one_in(2);
        }
        if self.one_in(6) {
            limits.anti_amplification_credit = Some(self.of(&[0, 35, 700, 1200]));
        }
        if self.one_in(6) {
            limits.peer_max_udp_payload = self.of(&[900, 1200]);
        }
        limits.probe_permits = usize::from(self.one_in(2)).try_into().expect("small");
        limits
    }

    fn driver_content(&mut self) -> Vec<Intents> {
        let mut intents = Vec::new();
        let space = if self.one_in(12) {
            Initial
        } else {
            ApplicationData
        };
        if self.one_in(4) {
            intents.push(ack(space));
        } else if self.one_in(4) {
            intents.push(piggyback_ack(space));
            if self.one_in(3) {
                intents.push(piggyback_ack(space));
            }
        }
        if self.one_in(10) {
            intents.push(ping(space));
        }
        if self.one_in(6) {
            let [challenge, response] = path_validation();
            intents.push(self.of(&[challenge.0, response.0]));
        }
        if self.one_in(12) {
            intents.push(pmtu_probe(1400));
        }
        if self.one_in(20) {
            intents.push(stream_ready(7, 100));
        }
        intents
    }

    fn change(&mut self, number: u32, tickets: usize) -> Change {
        loop {
            return match self.below(if self.held_back { 50 } else { 40 }) {
                40.. => Change::Limits(usize::from(self.one_in(4)), self.limits()),
                0..12 => self.publish(number),
                12..15 if tickets > 0 => Change::Withdraw(self.below(tickets)),
                15..18 if tickets > 0 => {
                    Change::Resize(self.below(tickets), self.stream_min(number))
                }
                18 if tickets > 0 => Change::SetReadyLen(self.below(tickets), self.ready_len()),
                19..22 => Change::Limits(self.below(2), self.limits()),
                22 if self.one_in(3) => {
                    let one_rtt = (!self.one_in(4)).then_some(30);
                    Change::Overheads(
                        self.below(2),
                        PacketOverheads {
                            one_rtt,
                            ..overheads()
                        },
                    )
                }
                23 => Change::Role(self.of(&[
                    LinkPathRoleKind::Active,
                    LinkPathRoleKind::Active,
                    LinkPathRoleKind::Candidate,
                    LinkPathRoleKind::Settling,
                ])),
                24 if self.one_in(2) => Change::KeysAvailable(self.of(&ALL)),
                24 if self.one_in(4) => Change::HandshakeConfirmed,
                25.. => Change::Fill(
                    usize::from(self.one_in(4)),
                    self.driver_content(),
                    self.of(&[
                        LinkPathPreference::Regular,
                        LinkPathPreference::Regular,
                        LinkPathPreference::Regular,
                        LinkPathPreference::Standby,
                    ]),
                ),
                _ => continue,
            };
        }
    }
}

#[test]
fn what_is_planned_by_turns_is_what_planning_all_gives() {
    let mut planned_by_turns = ByTurns::default();
    for seed in 0..800 {
        let mut random = Random {
            numbers: SplitMix64::new(seed),
            held_back: seed % 2 == 1,
        };
        let [mut whole, mut by_turns] = [true, false].map(World::new);
        let mut changes = vec![Change::KeysAvailable(random.of(&[
            EncryptionLevel::ZeroRtt,
            EncryptionLevel::OneRtt,
            EncryptionLevel::OneRtt,
            EncryptionLevel::OneRtt,
        ]))];
        for world in [&mut whole, &mut by_turns] {
            world.step(&changes[0], 0, &mut ByTurns::default());
        }
        for step in 0..250 {
            let change = random.change(step, whole.tickets.len());
            let fill_seed = random.numbers.below(u64::MAX);
            changes.push(change.clone());
            let expected = whole.step(&change, fill_seed, &mut ByTurns::default());
            let given = by_turns.step(&change, fill_seed, &mut planned_by_turns);
            assert_eq!(
                given,
                expected,
                "seed {seed}, step {step}, after {:#?}",
                &changes[changes.len().saturating_sub(6)..]
            );
        }
    }
    let ByTurns {
        walked,
        walked_held_back,
        none_opens,
    } = planned_by_turns;
    assert!(
        walked > 5000 && walked_held_back > 1000 && none_opens > 200,
        "{planned_by_turns:?}"
    );
}

/// A core with streams through the intake, and its planner.
fn with_streams(numbers: core::ops::Range<u32>) -> World {
    let mut world = World::new(false);
    let _ = world.core.send_keys_available(EncryptionLevel::OneRtt);
    for number in numbers {
        world.open(number, 3);
    }
    world
}

impl World {
    fn open(&mut self, number: u32, urgency: u8) {
        self.open_with(number, urgency, 0);
    }

    fn open_with(&mut self, number: u32, urgency: u8, ready_len: usize) {
        let stream_id = StreamId::from(VarInt::from_u32(number));
        let ticket = (self.stream)(StreamIntent::Stream {
            stream_id,
            parameters: Urgency::new(urgency).expect("an urgency"),
            ready_len,
            min: shortest_stream_frame(stream_id, VarInt::ZERO, true),
        });
        self.tickets.push(Ticket::Cell(ticket));
    }

    fn reset(&mut self, at: usize) {
        let Ticket::Cell(ticket) = self.tickets.remove(at) else {
            panic!("the streams are published through the intake")
        };
        assert_eq!(ticket.withdraw(), IntentWithdrawReport::Withdrawn);
    }

    /// Fill a datagram from one stream: whether anything was planned.
    fn fill_from_one(&mut self) -> bool {
        self.looked_at_with_no_room().is_some()
    }

    /// Fill a datagram from one stream: how many more were looked at though
    /// it is full, or `None` if nothing was planned.
    fn looked_at_with_no_room(&mut self) -> Option<usize> {
        let driver = DriverContent::new();
        let planned = self.planners[0].poll_plan(
            &mut self.core,
            &mut self.published,
            &driver,
            &mut Context::from_waker(&self.waker),
        );
        let Poll::Ready(PlannedDatagram::Fill(mut plan)) = planned else {
            return None;
        };
        let Some(PlannedPacket::OneRtt(mut cursor)) = plan.next_packet() else {
            panic!("a 1-RTT packet is planned")
        };
        let item = cursor.next().expect("a stream is planned");
        item.feedback.supplied(1170);
        let mut looked_at = 0;
        while cursor.next().is_some() {
            cursor.pass_over(0);
            looked_at += 1;
        }
        Some(looked_at)
    }
}

/// Once a datagram is full, the streams that wait for the next one are not
/// gone through, however many they are.
#[test]
fn a_full_datagram_passes_over_the_streams_left() {
    let mut world = with_streams(0..100);
    for _ in 0..200 {
        let looked_at = world.looked_at_with_no_room().expect("streams wait");
        // one more may be taken ahead, to know which comes last
        assert!(looked_at <= 2, "{looked_at} looked at");
    }
}

/// Of the streams that end while others wait, few are held: those that had
/// their turn lie behind where the walks begin.
#[test]
fn streams_that_ended_are_forgotten_while_others_wait() {
    let mut world = with_streams(0..5);
    for number in 5..500 {
        world.open(number, 3);
        assert!(world.fill_from_one());
        // the oldest had its turn, and is written whole
        world.reset(0);
        let held = world.core.intents.held();
        assert!(held <= 2 * 5 + 20, "{held} held");
    }
}

/// The same for streams of a later urgency, which the walks do not come to.
#[test]
fn streams_reset_before_their_turn_are_forgotten() {
    let mut world = with_streams(0..5);
    for number in 5..500 {
        world.open(number, 7);
        world.reset(5);
        assert!(world.fill_from_one());
        let held = world.core.intents.held();
        assert!(held <= 2 * 5 + 20, "{held} held");
    }
}

/// Streams of a later urgency that are reset at once, with none taken in
/// afterwards, stay until a plan looks at all.
#[test]
fn streams_reset_at_once_are_forgotten_by_a_plan_of_all() {
    let mut world = with_streams(0..5);
    for number in 5..105 {
        world.open(number, 7);
    }
    assert!(world.fill_from_one());
    assert!(world.fill_from_one());
    for _ in 5..105 {
        world.reset(5);
    }
    for _ in 0..10 {
        assert!(world.fill_from_one());
        assert!(world.core.intents.held() <= 105);
    }
    // while the window decides too what goes, all are looked at
    let _ = world.planners[0].observe(short(1199, false));
    assert!(world.fill_from_one());
    assert!(world.fill_from_one());
    assert_eq!(world.core.intents.held(), 5);
}

/// Limits whose window, or pacing, leaves `room` bytes, less than a datagram.
fn short(room: usize, pacing: bool) -> DatagramLimits {
    let mut limits = limits(12_000);
    limits.nothing_in_flight = false;
    if pacing {
        limits.pacing_allowance = room;
        limits.pacing_release_pending = true;
    } else {
        limits.congestion_window_left = room;
    }
    limits
}

/// Streams that pacing or the window held back go once it no longer does, in
/// their turns: what ended their wait came from all of them.
#[test]
fn streams_held_back_go_in_their_turns_once_let_go() {
    for pacing in [false, true] {
        let mut world = World::new(false);
        let _ = world.core.send_keys_available(EncryptionLevel::OneRtt);
        for number in 0..5 {
            world.open_with(number, 3, 100_000);
        }
        assert!(world.fill_from_one());
        assert!(world.fill_from_one());
        let turns = world.planners[0].turns;

        let _ = world.planners[0].observe(short(400, pacing));
        // or all would be listed for nothing
        let room = StreamRoom::of(&short(400, pacing), 30);
        assert!(!world.core.intents.look_at_streams(room).opens);
        assert!(!world.fill_from_one(), "every stream waits");
        assert!(world.core.planned_by_turns, "no list of all was made");
        assert_eq!(world.planners[0].turns, turns);
        let still = world.planners[0].observe(short(500, pacing));
        assert_eq!(still, PlanChange::None, "still less than a datagram");
        let released = world.planners[0].observe(limits(12_000));
        assert_eq!(released, PlanChange::Possible);

        let mut orders = vec![turns[3].expect("one had its turn")];
        for _ in 0..5 {
            assert!(world.fill_from_one());
            orders.push(world.planners[0].turns[3].expect("one had its turn"));
        }
        assert_eq!(orders[0], orders[5], "all five had one turn");
        orders.sort_unstable();
        orders.dedup();
        assert_eq!(orders.len(), 5);
    }
}

/// Of streams the window holds back, one with little to write opens the
/// datagram wherever it is, and the others go beside it from where the turns
/// are.
#[test]
fn a_stream_with_little_to_write_opens_the_datagram_for_those_held_back() {
    let mut world = World::new(false);
    let _ = world.core.send_keys_available(EncryptionLevel::OneRtt);
    for number in 0..5 {
        world.open_with(number, 3, if number == 3 { 100 } else { 100_000 });
    }
    let _ = world.planners[0].observe(short(400, false));
    let driver = DriverContent::new();
    let (_, waker) = waker();
    let mut plan = ready_with(
        &mut world.planners[0],
        &mut world.core,
        &mut world.published,
        &driver,
        &waker,
    );
    let Some(PlannedPacket::OneRtt(mut cursor)) = plan.next_packet() else {
        panic!("a 1-RTT packet is planned")
    };
    let mut given = Vec::new();
    while let Some(item) = cursor.next() {
        given.push(format!("{:?}", item.item));
        item.feedback.supplied(20);
    }
    drop(plan);
    assert_eq!(given.len(), 5, "{given:?}");
    // the one that opens it had the first turn, and the last came last
    let last = world.planners[0].turns[3].expect("one had its turn");
    assert_eq!(last.1, 4, "{given:?}");
}

/// Streams that get more to write while a datagram is filled, and into which
/// nothing goes, wait for the window then: it lets them go once it opens.
#[test]
fn a_stream_that_comes_to_wait_while_the_datagram_is_filled_goes_once_let_go() {
    let mut world = World::new(false);
    let _ = world.core.send_keys_available(EncryptionLevel::OneRtt);
    for number in 0..4 {
        world.open_with(number, 3, 100);
    }
    let _ = world.planners[0].observe(short(400, false));
    let driver = DriverContent::new();
    let (_, waker) = waker();
    let mut plan = ready_with(
        &mut world.planners[0],
        &mut world.core,
        &mut world.published,
        &driver,
        &waker,
    );
    let Some(PlannedPacket::OneRtt(mut cursor)) = plan.next_packet() else {
        panic!("a 1-RTT packet is planned")
    };
    for ticket in &mut world.tickets {
        let Ticket::Cell(ticket) = ticket else {
            panic!("the streams are published through the intake")
        };
        ticket.set_ready_len(100_000);
    }
    let mut given = 0;
    while let Some(item) = cursor.next() {
        item.feedback.supplied(0);
        given += 1;
    }
    drop(plan);
    assert!(given < 4, "those taken from the rest by then wait");
    let released = world.planners[0].observe(limits(12_000));
    assert_eq!(released, PlanChange::Possible);
}

/// A planner that waits holds none of the streams that were reset.
#[test]
fn nothing_that_ended_is_held_while_the_planner_waits() {
    let mut world = with_streams(0..100);
    assert!(world.fill_from_one());
    for _ in 0..100 {
        world.reset(0);
    }
    assert!(!world.fill_from_one());
    assert_eq!(world.core.intents.held(), 0);
}

/// Once a datagram that kept the streams from taking turns was written, they
/// take turns again.
#[test]
fn streams_take_turns_again_after_a_datagram() {
    let mut world = with_streams(0..100);
    let datagram = TestDatagramIntent::new(10, Urgency::new(0).expect("an urgency"));
    let _ticket = (world.datagram)(datagram);
    let driver = DriverContent::new();
    let takes_turns = [(); 2].map(|()| {
        let (_, waker) = waker();
        let mut plan = ready_with(
            &mut world.planners[0],
            &mut world.core,
            &mut world.published,
            &driver,
            &waker,
        );
        let takes_turns = plan.content.rest.goes_on();
        let Some(PlannedPacket::OneRtt(mut cursor)) = plan.next_packet() else {
            panic!("a 1-RTT packet is planned")
        };
        let item = cursor.next().expect("the most urgent is planned");
        item.feedback.supplied(20);
        takes_turns
    });
    assert_eq!(takes_turns, [false, true]);
}
