//! Fill native packet plans with sources that can decline their turns.

#![cfg(feature = "test-util")]
#![recursion_limit = "512"]

use bytes::BytesMut;
use nitori_driver::capability::{BranchOwner, DispatchBranch};
use nitori_hetero::{List, position::In, sum::Sum1};
use sakuya_connection::{
    feedback::InjectSummary,
    frame_source::{
        FrameSource, FrameSourceKind, FrameSourcePart, InitialPacket, PartsFrameSources,
        driver::{FrameWritePlans, PacketForFrameSource},
    },
    send_strategy::{
        FrameSourceCursor, FrameSourceSet, MinimumLengths, PlannedItem, SendIntent, SendIntentPart,
        SupplyFeedback,
    },
    v1::sending::fill_packet_driver::fill_contributed_packet,
    write::{ClassOfSource, OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind, send_journals::PacketSendAttempt,
};
use sakuya_stream_v1::send_options::destination::Unfulfilled;
use sakuya_wire_v1::{
    frame::{
        ping::PingFrame,
        write::{FlightClass, InFlightClass},
    },
    packet_number::PacketNumber,
};

#[derive(Clone, Copy)]
struct Filler {
    id: u8,
    bytes: usize,
    length_field: usize,
    holds_place: bool,
    writes: bool,
}

impl SendIntent for Filler {
    type SourceKey = u8;
    type Class = InFlightClass;

    fn source_key(&self) -> u8 {
        self.id
    }

    fn min_lengths(&self) -> MinimumLengths {
        MinimumLengths {
            with_length: self.bytes + self.length_field,
            as_last: self.bytes,
        }
    }
}

struct FillerPart;
struct FillerKind;

impl FrameSourceKind for FillerKind {
    type Item<'a> = Filler;
    type Summary<I> = u8;
}

impl SendIntentPart for FillerPart {
    type SendIntents = Sum1<Filler>;
    type FrameSources = List![FillerKind];

    fn intent_item(intent: &Sum1<Filler>) -> Sum1<Filler> {
        *intent
    }
}

impl FrameSourcePart<InitialPacket> for FillerPart {
    fn item(intent: &Sum1<Filler>) -> Option<Sum1<Filler>> {
        Some(*intent)
    }
}

type Parts = List![FillerPart];
type Sources = PartsFrameSources<InitialPacket, Parts>;
type Summary = Sum1<Sum1<u8>>;

#[derive(Default)]
struct Fillers {
    supplied: Vec<(u8, bool, bool)>,
}

impl FrameSource for Fillers {
    type Summary = u8;
    type Class = InFlightClass;
    type Item<'a> = Filler;

    fn supply<W, P, I>(
        &mut self,
        item: Filler,
        mut packet: OpenPacket<W, InFlightClass, P>,
    ) -> Supplied<W, InFlightClass, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<u8, I>,
        P: PacketPosition,
    {
        let last = P::LAST;
        self.supplied.push((item.id, item.writes, last));
        if item.writes {
            for _ in 0..item.bytes {
                packet
                    .write_frame(
                        PingFrame,
                        <SummaryOf<W> as InjectSummary<u8, I>>::inject_summary(item.id),
                    )
                    .unwrap();
            }
        }
        Supplied::Open(packet)
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, _: u8) {}
    fn lost(&mut self, _: PacketNumberSpaceKind, _: &u8) {}
    fn unfulfilled(&mut self, _: Filler, _: Unfulfilled) {}
}

struct FillerBranch;
impl BranchOwner for FillerBranch {
    type Part = FillerPart;
}

impl<'l, 'a, 'w, P: PacketPosition>
    DispatchBranch<
        &'l mut Fillers,
        Sum1<Filler>,
        PacketForFrameSource<'a, Capture<'w>, P>,
        Supplied<Capture<'w>, ClassOfSource, P>,
    > for FillerBranch
{
    fn run(
        source: &mut &'l mut Fillers,
        item: Sum1<Filler>,
        packet: PacketForFrameSource<'a, Capture<'w>, P>,
    ) -> Supplied<Capture<'w>, ClassOfSource, P> {
        match item {
            Sum1::V0(filler) => packet.supply::<Fillers, (In<0>, In<0>)>(*source, filler),
            Sum1::Next(never) => match never {},
        }
    }
}

struct Writers;
impl FrameWritePlans<Parts> for Writers {
    type Loan<'a> = &'a mut Fillers;
    type Branches = List![FillerBranch];
}

struct Capture<'a>(&'a mut BytesMut);

impl PacketWriting for Capture<'_> {
    type Attempt = NoAttempt;
    type FillToken = ();

    fn room(&self, _: FlightClass) -> usize {
        1152 - self.0.len()
    }

    fn buffer(&mut self) -> &mut BytesMut {
        self.0
    }

    fn buffer_len(&self) -> usize {
        self.0.len()
    }

    fn frame_written(&mut self, _: Summary, _: bool, _: bool, _: bool) {}
    fn close(&mut self) {}
    fn conclude(&mut self, _: bool) {}
}

enum NoAttempt {}

impl PacketSendAttempt for NoAttempt {
    type Summary = Summary;
    type Sealed = ();

    fn packet_number(&self) -> PacketNumber {
        match *self {}
    }

    fn record_frame(&mut self, _: Summary, _: bool, _: bool) {
        match *self {}
    }

    fn seal(self, _: usize, _: bool, _: EcnMarking) -> Option<()> {
        match self {}
    }
}

struct Plan<'a> {
    upcoming: std::slice::Iter<'a, Filler>,
    supplied_bytes: Vec<usize>,
}

impl SupplyFeedback for Plan<'_> {
    fn supplied(&mut self, written: usize) {
        self.supplied_bytes.push(written);
    }
}

impl FrameSourceCursor<Sources> for Plan<'_> {
    type Feedback = Self;

    fn next(&mut self) -> Option<PlannedItem<'_, <Sources as FrameSourceSet>::Item<'_>, Self>> {
        let filler = *self.upcoming.next()?;
        Some(PlannedItem::new(
            Sum1::V0(Sum1::V0(filler)),
            filler.min_lengths(),
            FlightClass::InFlight,
            false,
            filler.holds_place,
            false,
            self,
        ))
    }
}

fn filler(id: u8, bytes: usize, holds_place: bool, writes: bool) -> Filler {
    Filler {
        id,
        bytes,
        length_field: 0,
        holds_place,
        writes,
    }
}

fn fill(fillers: &[Filler], expected_packets: &[usize], expected_supplied: &[(u8, bool, bool)]) {
    let mut pending = fillers.to_vec();
    let mut writer = Fillers::default();
    for &count in expected_packets {
        let mut bytes = BytesMut::new();
        let mut plan = Plan {
            upcoming: pending.iter(),
            supplied_bytes: Vec::new(),
        };
        let written_before = writer.supplied.len();
        let written = fill_contributed_packet::<Parts, Writers, InitialPacket, _, _>(
            OpenPacket::new(Capture(&mut bytes), &()),
            &(),
            &mut plan,
            &mut writer,
            |_| false,
        )
        .0
        .buffer_len();
        assert_eq!(written, count);
        assert_eq!(plan.supplied_bytes.iter().sum::<usize>(), count);
        assert!(bytes.iter().all(|byte| *byte == 0x01));
        pending.retain(|item| {
            !writer.supplied[written_before..]
                .iter()
                .any(|(id, _, _)| item.id == *id)
        });
    }
    assert!(pending.is_empty(), "every intent has been supplied");
    assert_eq!(writer.supplied, expected_supplied);
}

#[test]
fn content_that_holds_its_place_and_does_not_fit_ends_the_datagram() {
    fill(
        &[
            filler(1, 400, true, true),
            filler(2, 900, true, true),
            filler(3, 100, true, true),
        ],
        &[400, 1000],
        &[(1, true, false), (2, true, false), (3, true, false)],
    );
}

#[test]
fn content_that_does_not_hold_its_place_and_does_not_fit_is_passed_over() {
    fill(
        &[
            filler(1, 400, false, true),
            filler(2, 900, false, true),
            filler(3, 100, false, true),
        ],
        &[500, 900],
        &[(1, true, false), (3, true, false), (2, true, false)],
    );
}

#[test]
fn content_that_holds_its_place_and_writes_nothing_ends_the_datagram() {
    fill(
        &[
            filler(1, 400, true, true),
            filler(2, 10, true, false),
            filler(3, 100, true, true),
        ],
        &[400, 100],
        &[(1, true, false), (2, false, false), (3, true, false)],
    );
}

#[test]
fn content_that_does_not_hold_its_place_and_writes_nothing_is_passed_over() {
    fill(
        &[
            filler(1, 400, false, true),
            filler(2, 10, false, false),
            filler(3, 100, false, true),
        ],
        &[500],
        &[(1, true, false), (2, false, false), (3, true, false)],
    );
}

#[test]
fn content_that_does_not_hold_its_place_and_writes_nothing_in_the_last_position_lets_the_next_try_it()
 {
    let second = Filler {
        length_field: 100,
        ..filler(2, 700, false, false)
    };
    fill(
        &[
            filler(1, 400, false, true),
            second,
            filler(3, 100, false, true),
        ],
        &[500],
        &[(1, true, false), (2, false, true), (3, true, true)],
    );
}

#[test]
fn content_that_holds_its_place_and_writes_nothing_in_the_last_position_ends_the_datagram() {
    let second = Filler {
        length_field: 100,
        ..filler(2, 700, true, false)
    };
    fill(
        &[
            filler(1, 400, false, true),
            second,
            filler(3, 100, false, true),
        ],
        &[400, 100],
        &[(1, true, false), (2, false, true), (3, true, false)],
    );
}
