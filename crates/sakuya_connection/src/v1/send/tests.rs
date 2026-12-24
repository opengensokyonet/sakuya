//! ACK frame encoding and how send intents map to packet kinds.

use nitori_hetero::sum::{Alternative, Sum1};
use sakuya_link::EcnCodepoint;
use sakuya_wire_v1::frame::write::AckOnlyClass;

use super::*;
use crate::v1::feedback::FeedbackSummary;

type Instant = core::time::Duration;

fn pn(number: u64) -> PacketNumber {
    PacketNumber::new(number).unwrap()
}

// ---- the ACK frame written ----

/// The receive journals of the Application Data space, which the ACK frame
/// source writes from.
struct Received(ReceiveJournals<Instant>);

impl AckFrameState<Instant> for Received {
    fn journals(&self, space: PacketNumberSpaceKind) -> Option<&ReceiveJournals<Instant>> {
        (space == PacketNumberSpaceKind::ApplicationData).then_some(&self.0)
    }

    fn ack_written(
        &mut self,
        _: PacketNumberSpaceKind,
        largest: PacketNumber,
        ranges: usize,
    ) -> AckDue<Instant> {
        self.0.on_ack_written(ranges);
        // the peer acknowledges it at once
        self.0.acknowledged_up_to(largest);
        AckDue::NotDue
    }

    fn ack_delivered(&mut self, _: PacketNumberSpaceKind, _: PacketNumber) {}

    fn ack_lost(&mut self, _: PacketNumberSpaceKind, _: AckDue<Instant>) {}
}

/// The receive journals of the packets `numbers`, each arrived at 10 ms.
fn received(numbers: impl IntoIterator<Item = u64>) -> Received {
    let mut journals = ReceiveJournals::new();
    for number in numbers {
        let admission = journals.admit(pn(number)).unwrap();
        journals.record(admission, Instant::from_millis(10), None);
    }
    Received(journals)
}

/// The ACK frame the ACK frame source writes at 12 ms from `received`
/// into a 1-RTT packet, in a datagram of at most `max_len` bytes, read back
/// as the peer reads it; and the room the packet had for it.
fn ack_frame_written(received: Received, max_len: usize) -> (AckFrame, usize) {
    let written = ack_packet_written(received, max_len, 8);
    (written.frame, written.room)
}

/// A 1-RTT packet that starts with an ACK frame.
struct AckPacket {
    /// The first byte of the packet's payload.
    frame_type: u8,
    frame: AckFrame,
    /// How many ranges are still to report once it is acknowledged.
    unreported: usize,
    /// The room the packet had for it.
    room: usize,
    /// The length of the packet's payload.
    payload_len: usize,
    datagram_len: usize,
    in_flight: bool,
}

/// As [`ack_frame_written`], from a side that asks for connection IDs of
/// `local_id_length` bytes; those of the peer have 8.
fn ack_packet_written(received: Received, max_len: usize, local_id_length: usize) -> AckPacket {
    use core::num::NonZeroUsize;

    use bytes::BytesMut;
    use sakuya_recovery_v1::send_journals::{DequeSendJournals, SendJournals as _};
    use sakuya_wire_v1::{
        connection_id::ConnectionIdLength,
        frame::{FrameRun, set::Frames},
        role::Role,
    };

    use crate::v1::{
        aead_usage::AeadUsage,
        datagram_batch::tests::{Accounts, Batch, one_rtt_keys},
        receive::open_one_rtt,
    };

    let (sender, receiver) = one_rtt_keys();
    let mut journals = DequeSendJournals::<u64, Sum1<FeedbackSummary<Instant>>, ()>::new();
    let mut usage = AeadUsage::new();
    let mut accounts = Accounts::new();
    accounts.local_id_length = ConnectionIdLength::new(local_id_length).unwrap();
    let mut batch = Batch::new(NonZeroUsize::MIN);
    let mut source = AckFrameSource::new(received, Instant::from_millis(12));
    let room;
    {
        let mut datagram = accounts.start(&mut batch, Role::Server, max_len, max_len, false);
        let packet = datagram
            .start_one_rtt_packet(
                journals.start_attempt(()),
                sender.send().unwrap(),
                &mut usage,
                None,
            )
            .unwrap();
        let open = packet.open::<AckOnlyClass>();
        room = open.remaining();
        let _ = source.supply(PacketNumberSpaceKind::ApplicationData, open);
    }
    let mut packet = BytesMut::from(batch.datagrams().next().unwrap());
    let datagram_len = packet.len();
    let sealed = batch.take_first().unwrap().application_data.unwrap();
    let (opened, _) = open_one_rtt(
        receiver.receive().unwrap(),
        &crate::share::SoleLogicalPath,
        None,
        &mut packet,
        9,
        None,
    )
    .unwrap();
    let payload = &packet[opened.payload.clone()];
    let mut frames = Frames::new(
        payload,
        PhantomData::<sakuya_wire::parts::List![sakuya_wire_v1::Part]>,
    );
    let Some(FrameRun::Ack(frame)) = frames.next().map(|run| run.unwrap().extract()) else {
        panic!("the packet starts with an ACK frame: {payload:?}")
    };
    AckPacket {
        frame_type: payload[0],
        frame,
        unreported: source.state.0.ranges().len(),
        room,
        payload_len: payload.len(),
        datagram_len,
        in_flight: sealed.in_flight.is_some(),
    }
}

/// The ranges `frame` acknowledges, from the largest packet number down.
fn ranges_of(frame: &AckFrame) -> Vec<(u64, u64)> {
    frame
        .packet_ranges()
        .map(|range| (range.start().get(), range.end().get()))
        .collect()
}

/// Process packet `number`, which arrived with `ecn`.
fn process(
    journals: &mut ReceiveJournals<Instant>,
    number: u64,
    ecn: impl Into<Option<EcnCodepoint>>,
) {
    let admission = journals.admit(pn(number)).unwrap();
    journals.record(admission, Instant::from_millis(10), ecn.into());
}

/// The type and the ECN counts, ECT(0), ECT(1) and CE, of the ACK frame
/// written from `journals`.
fn ecn_written(journals: &ReceiveJournals<Instant>) -> (u8, Option<[u64; 3]>) {
    let written = ack_packet_written(Received(journals.clone()), 1200, 8);
    let counts = written.frame.ecn_counts();
    (
        written.frame_type,
        counts.map(|counts| [counts.ect0, counts.ect1, counts.ce].map(|count| count.get().get())),
    )
}

#[test]
fn an_ack_frame_has_no_ecn_counts_while_no_packet_was_marked() {
    let mut journals = ReceiveJournals::new();
    process(&mut journals, 0, None);
    assert_eq!(ecn_written(&journals), (0x02, None));
    for number in 1..4 {
        process(&mut journals, number, EcnCodepoint::NotEct);
        assert_eq!(ecn_written(&journals), (0x02, None));
    }
    // type, largest, delay, range count and first range, a byte each
    assert_eq!(shortest_ack_frame(&journals), Some(5));
}

#[test]
fn an_ack_frame_has_the_ecn_counts_from_the_first_marked_packet_on() {
    for (codepoint, counts) in [
        (EcnCodepoint::Ect0, [1, 0, 0]),
        (EcnCodepoint::Ect1, [0, 1, 0]),
        (EcnCodepoint::Ce, [0, 0, 1]),
    ] {
        let mut journals = ReceiveJournals::new();
        process(&mut journals, 0, EcnCodepoint::NotEct);
        process(&mut journals, 1, codepoint);
        assert_eq!(ecn_written(&journals), (0x03, Some(counts)));
        // three counts of a byte each
        assert_eq!(shortest_ack_frame(&journals), Some(8));

        // neither unmarked packets nor dropped ranges take them away
        process(&mut journals, 3, EcnCodepoint::NotEct);
        process(&mut journals, 4, None);
        assert_eq!(ecn_written(&journals), (0x03, Some(counts)));
        journals.on_ack_written(journals.ranges().len());
        journals.acknowledged_up_to(pn(4));
        assert!(journals.ranges().is_empty());
        process(&mut journals, 5, None);
        assert_eq!(ecn_written(&journals), (0x03, Some(counts)));
    }
}

#[test]
fn an_ack_frame_without_room_for_every_range_leaves_out_the_smallest() {
    // 100 ranges of one packet each: 0, 2, … 198
    let numbers: Vec<u64> = (0..100).map(|n| 2 * n).collect();
    // a 1-RTT packet takes 26 bytes beyond its frames here
    let (frame, room) = ack_frame_written(received(numbers.iter().copied()), 26 + 50);
    assert_eq!(room, 50);
    let ranges = ranges_of(&frame);
    let kept = ranges.len();
    assert!(kept < numbers.len(), "{ranges:?}");
    // the largest ranges are kept, the smallest packet numbers go
    // (RFC 9000 §13.2.3)
    let expected: Vec<(u64, u64)> = numbers.iter().rev().take(kept).map(|&n| (n, n)).collect();
    assert_eq!(ranges, expected);
    assert!(frame.encoded_len() <= room);
    // one range more would not have fit
    let longer = AckFrame::from_packet_ranges(
        numbers.iter().rev().take(kept + 1).map(|&n| pn(n)..=pn(n)),
        frame.ack_delay(),
        None,
    )
    .unwrap();
    assert!(longer.encoded_len() > room);
    // 2 ms after the largest arrived, at the exponent 3
    assert_eq!(frame.ack_delay().get(), VarInt::from_u32(2000 >> 3));
}

#[test]
fn the_ranges_an_ack_frame_left_out_are_reported_after_it_is_acknowledged() {
    let numbers = || (1..=100).map(|n| 2 * n);
    let trimmed = ack_packet_written(received(numbers()), 26 + 50, 8);
    assert!(ranges_of(&trimmed.frame).len() < 100);
    assert_eq!(trimmed.unreported, 100);
    // the shortest frame, which has no ACK Delay
    let shortest = ack_packet_written(received([196, 198]), 26 + 6, 8);
    assert_eq!(ranges_of(&shortest.frame), [(198, 198)]);
    assert_eq!(shortest.unreported, 2);
    let whole = ack_packet_written(received(numbers()), 1200, 8);
    assert_eq!(ranges_of(&whole.frame).len(), 100);
    assert_eq!(whole.unreported, 0);
    // a frame with longer encodings
    let lengthened = ack_packet_written(received([196, 198]), 1200, 20);
    assert!(!lengthened.in_flight);
    assert_eq!(lengthened.unreported, 0);
}

#[test]
fn an_ack_frame_without_room_for_its_ack_delay_is_the_shortest() {
    // with its ACK Delay of 2 ms, the first range alone takes 7 bytes;
    // the shortest frame, without a delay, 6
    let (frame, room) = ack_frame_written(received([196, 198]), 26 + 6);
    assert_eq!(room, 6);
    assert_eq!(frame.encoded_len(), 6);
    assert_eq!(ranges_of(&frame), [(198, 198)]);
    assert_eq!(frame.ack_delay().get(), VarInt::ZERO);
}

#[test]
fn an_ack_frame_is_long_enough_for_a_packet_without_padding() {
    // a 1-RTT packet takes 26 bytes beyond its frames here, and an ACK
    // frame of one packet with its delay 7
    for (local_id_length, datagram_len) in [(8, 33), (11, 33), (12, 34), (19, 41), (20, 42)] {
        let packet = ack_packet_written(received([198]), 1200, local_id_length);
        assert!(!packet.in_flight, "{local_id_length}");
        assert_eq!(packet.datagram_len, datagram_len);
        assert_eq!(packet.frame.encoded_len(), packet.payload_len, "no PADDING");
        assert_eq!(ranges_of(&packet.frame), [(198, 198)]);
        assert_eq!(packet.frame.ack_delay().get(), VarInt::from_u32(2000 >> 3));
    }
}

// ---- which packets carry CRYPTO and HANDSHAKE_DONE ----

/// The frame source a packet of kind `K` gives `intent` to, if it carries
/// it.
fn carried<K: PacketKind>(intent: SendIntents) -> Option<FrameSourceId> {
    <Part as FrameSourcePart<K>>::item(&intent).map(|item| test_frame_source(&item))
}

/// What packets of each kind carry of `intent`: Initial, Handshake, 0-RTT,
/// 1-RTT, a candidate's probe and a settling link path's probe.
fn carried_by_each(intent: SendIntents) -> [Option<FrameSourceId>; 6] {
    [
        carried::<InitialPacket>(intent),
        carried::<HandshakePacket>(intent),
        carried::<ZeroRttPacket>(intent),
        carried::<OneRttPacket>(intent),
        carried::<OneRttProbePacket>(intent),
        carried::<SettlingProbePacket>(intent),
    ]
}

#[test]
fn each_level_s_crypto_frames_go_in_packets_of_that_level_only() {
    for (level, at) in [
        (CryptoLevel::Initial, 0),
        (CryptoLevel::Handshake, 1),
        (CryptoLevel::OneRtt, 3),
    ] {
        let intent = SendIntents::inject(CryptoIntent::new(level, VarInt::from_u32(0)));
        let mut expected = [None; 6];
        expected[at] = Some(FrameSourceId::Crypto(level));
        assert_eq!(carried_by_each(intent), expected, "{level:?}");
    }
}

#[test]
fn handshake_done_goes_in_1_rtt_packets_only() {
    let intent = SendIntents::inject(HandshakeDoneIntent);
    assert_eq!(
        carried_by_each(intent),
        [
            None,
            None,
            None,
            Some(FrameSourceId::HandshakeDone),
            None,
            None
        ]
    );
}

#[test]
fn ack_intents_go_only_in_their_own_space_and_never_in_zero_rtt_or_probes() {
    for (space, at) in [
        (PacketNumberSpaceKind::Initial, 0),
        (PacketNumberSpaceKind::Handshake, 1),
        (PacketNumberSpaceKind::ApplicationData, 3),
    ] {
        let mut expected = [None; 6];
        expected[at] = Some(FrameSourceId::Ack(space));
        for intent in [AckIntent::new(space, 6), AckIntent::piggyback(space, 6)] {
            assert_eq!(
                carried_by_each(SendIntents::inject(intent)),
                expected,
                "{intent:?}"
            );
        }
    }
}

#[test]
fn the_shortest_crypto_frame_grows_with_its_offset() {
    let at = |offset: u32| CryptoIntent::new(CryptoLevel::Initial, VarInt::from_u32(offset));
    assert_eq!(at(0).shortest(), 4);
    assert_eq!(at(63).shortest(), 4);
    assert_eq!(at(64).shortest(), 5);
    assert_eq!(at(16_384).shortest(), 7);
    assert_eq!(
        at(0).min_lengths(),
        MinimumLengths {
            with_length: 4,
            as_last: 4
        }
    );
}

#[test]
fn a_sealed_datagram_counts_one_probe_off_in_each_space_it_carries_ack_eliciting() {
    use PacketNumberSpaceKind::{ApplicationData, Handshake, Initial};
    let mut pings = PendingProbePings::default();
    drop(pings.probe(
        [Initial, Handshake],
        ProbeCount::Two {
            second: SecondProbe::TakesRest,
        },
    ));
    assert_eq!(pings.spaces().collect::<Vec<_>>(), [Initial, Handshake]);
    assert_eq!(pings.second(), Some(SecondProbe::TakesRest));
    // a datagram whose Initial packet CRYPTO made ack-eliciting, without
    // a PING, and a Handshake packet of ACK frames only
    assert!(pings.sealed([Initial], false).is_some());
    assert_eq!((pings.pending(Initial), pings.pending(Handshake)), (1, 2));
    // a space without a probe to send is left as it is
    assert!(pings.sealed([ApplicationData], false).is_none());
    assert!(pings.sealed([Initial, Handshake], false).is_some());
    assert_eq!((pings.pending(Initial), pings.pending(Handshake)), (0, 1));
    assert!(pings.sealed([Initial], false).is_none());
    assert_eq!(pings.spaces().collect::<Vec<_>>(), [Handshake]);
    // the next expiry replaces them all
    drop(pings.probe([ApplicationData], ProbeCount::One));
    assert_eq!(pings.spaces().collect::<Vec<_>>(), [ApplicationData]);
    assert_eq!(pings.second(), None);
}

#[test]
fn path_challenge_and_path_response_go_in_every_one_rtt_packet() {
    use crate::v1::{path_response::PathResponseIntent, path_validation::PathChallengeIntent};
    let challenge = Some(FrameSourceId::PathChallenge);
    assert_eq!(
        carried_by_each(SendIntents::inject(PathChallengeIntent)),
        [None, None, None, challenge, challenge, challenge]
    );
    let response = Some(FrameSourceId::PathResponse);
    assert_eq!(
        carried_by_each(SendIntents::inject(PathResponseIntent::new([1; 8]))),
        [None, None, None, response, response, response]
    );
}

#[test]
fn path_challenge_and_path_response_rank_right_after_acknowledgments() {
    use crate::{
        send_strategy::ranked::{RankedIntent, SendPriority, SendRank},
        v1::{path_response::PathResponseIntent, path_validation::PathChallengeIntent},
    };
    let rank = SendRank {
        priority: SendPriority::PathValidation,
        holds_place: true,
    };
    assert_eq!(PathChallengeIntent.rank(), rank);
    assert_eq!(PathResponseIntent::new([1; 8]).rank(), rank);
}

#[test]
fn new_token_goes_in_1_rtt_packets_of_the_active_link_path_only() {
    let intent = SendIntents::inject(crate::v1::new_token::NewTokenIntent::of_frame_len(10));
    assert_eq!(
        carried_by_each(intent),
        [None, None, None, Some(FrameSourceId::NewToken), None, None]
    );
}

#[test]
fn build_ack_for_room_measures_custom_frame_and_falls_back_to_zero_delay() {
    use bytes::BytesMut;
    use sakuya_wire_v1::frame::write::{DelimitedFrame, FrameProperties};

    struct WrappedAck {
        inner: AckFrame,
        extra_bytes: usize,
    }

    impl FrameProperties for WrappedAck {
        type Class = AckOnlyClass;
        const ACK_ELICITING: bool = false;
    }

    impl DelimitedFrame for WrappedAck {
        fn encoded_len(&self) -> usize {
            self.inner.encoded_len() + self.extra_bytes
        }

        fn write_to(self, buffer: &mut BytesMut) {
            self.inner.write_to(buffer);
        }
    }

    // Two disjoint ranges so trimming drops the older one (0), plus a long delay
    // so zero-delay fallback shrinks the encoded length when room is tight.
    let mut journals = ReceiveJournals::new();
    for number in [0, 500_000] {
        let admission = journals.admit(pn(number)).unwrap();
        journals.record(admission, Instant::from_millis(10), None);
    }
    let now = Instant::from_millis(200);
    let extra = 4;

    let BuiltAck {
        largest: largest_full,
        frame: full,
    } = build_ack_for_room(&journals, now, 128, |inner| WrappedAck {
        inner,
        extra_bytes: extra,
    })
    .unwrap();
    assert_eq!(largest_full, pn(500_000));
    assert_eq!(ranges_of(&full.inner), [(500_000, 500_000), (0, 0)]);

    // Leave room for one range with delay, not two.
    let one_range_with_delay =
        AckFrame::from_packet_ranges([pn(500_000)..=pn(500_000)], var_int(23_750), None)
            .unwrap()
            .encoded_len()
            + extra;
    let BuiltAck { frame: trimmed, .. } =
        build_ack_for_room(&journals, now, one_range_with_delay, |inner| WrappedAck {
            inner,
            extra_bytes: extra,
        })
        .unwrap();
    assert_eq!(ranges_of(&trimmed.inner), [(500_000, 500_000)]);
    assert_ne!(trimmed.inner.ack_delay().get().get(), 0);

    // Leave room for the shortest (zero-delay) wrapped frame, less than with delay.
    let shortest_wrapped = shortest_ack_frame(&journals).unwrap() + extra;
    assert!(shortest_wrapped < one_range_with_delay);
    let BuiltAck {
        frame: fallback, ..
    } = build_ack_for_room(&journals, now, shortest_wrapped, |inner| WrappedAck {
        inner,
        extra_bytes: extra,
    })
    .unwrap();
    assert_eq!(ranges_of(&fallback.inner), [(500_000, 500_000)]);
    assert_eq!(fallback.inner.ack_delay().get().get(), 0);

    // One byte short of the shortest wrapped frame fits nothing.
    assert!(
        build_ack_for_room(&journals, now, shortest_wrapped - 1, |inner| WrappedAck {
            inner,
            extra_bytes: extra,
        })
        .is_none()
    );
}

#[test]
fn supply_ack_with_writes_frame_and_updates_state() {
    use core::num::NonZeroUsize;
    use sakuya_recovery_v1::send_journals::{DequeSendJournals, SendJournals as _};
    use sakuya_wire_v1::role::Role;

    use crate::v1::{
        aead_usage::AeadUsage,
        datagram_batch::tests::{Accounts, Batch, one_rtt_keys},
    };

    struct TrackedAckState {
        journals: ReceiveJournals<Instant>,
        written: Option<(PacketNumber, usize)>,
    }

    impl AckFrameState<Instant> for TrackedAckState {
        fn journals(&self, space: PacketNumberSpaceKind) -> Option<&ReceiveJournals<Instant>> {
            (space == PacketNumberSpaceKind::ApplicationData).then_some(&self.journals)
        }

        fn ack_written(
            &mut self,
            _: PacketNumberSpaceKind,
            largest: PacketNumber,
            ranges: usize,
        ) -> AckDue<Instant> {
            self.written = Some((largest, ranges));
            AckDue::NotDue
        }

        fn ack_delivered(&mut self, _: PacketNumberSpaceKind, _: PacketNumber) {}
        fn ack_lost(&mut self, _: PacketNumberSpaceKind, _: AckDue<Instant>) {}
    }

    let mut journals = ReceiveJournals::new();
    let admission = journals.admit(pn(9)).unwrap();
    journals.record(admission, Instant::from_millis(10), None);
    let mut state = TrackedAckState {
        journals,
        written: None,
    };

    let (sender, _) = one_rtt_keys();
    let mut send_journals = DequeSendJournals::<u64, Sum1<FeedbackSummary<Instant>>, ()>::new();
    let mut usage = AeadUsage::new();
    let mut accounts = Accounts::new();
    let mut batch = Batch::new(NonZeroUsize::MIN);
    {
        let mut datagram = accounts.start(&mut batch, Role::Server, 1200, 1200, false);
        let packet = datagram
            .start_one_rtt_packet(
                send_journals.start_attempt(()),
                sender.send().unwrap(),
                &mut usage,
                None,
            )
            .unwrap();
        let _ = supply_ack_with(
            &mut state,
            Instant::from_millis(12),
            PacketNumberSpaceKind::ApplicationData,
            packet.open::<AckOnlyClass>(),
            |ack| ack,
            |largest, before| AckSummary { largest, before },
        );
    }
    assert_eq!(state.written, Some((pn(9), 1)));
    let summaries: Vec<_> = send_journals
        .take_link_path(&())
        .flat_map(|record| record.summaries)
        .collect();
    assert_eq!(summaries.len(), 1);
    assert!(matches!(
        nitori_hetero::sum::get::<AckSummary<Instant>, _, _>(&summaries[0].extract()),
        Some(AckSummary { largest, .. }) if *largest == pn(9)
    ));
}

#[test]
fn a_request_waits_for_a_one_rtt_ping_independently_of_timeout_counts() {
    use PacketNumberSpaceKind::{ApplicationData, Initial};

    let mut pings = PendingProbePings::default();
    assert!(pings.set_requested(true).is_some());
    assert!(pings.set_requested(true).is_none());
    assert_eq!(pings.pending(ApplicationData), 0);
    let ping = Some(FrameSourceId::ProbePing(ApplicationData));
    let intents = |pings: &PendingProbePings| {
        pings
            .intents()
            .map(|intent| carried_by_each(SendIntents::inject(intent)))
            .collect::<Vec<_>>()
    };
    assert_eq!(intents(&pings), [[None, None, None, ping, None, None]]);

    drop(pings.probe([ApplicationData], ProbeCount::One));
    assert_eq!(intents(&pings), [[None, None, ping, ping, None, None]]);
    // A packet with other ack-eliciting frames (or a 0-RTT timeout
    // probe) accounts for the timeout alone.
    assert!(pings.sealed([ApplicationData], false).is_some());
    assert_eq!(pings.pending(ApplicationData), 0);
    assert!(pings.is_pending(ApplicationData));
    drop(pings.probe([Initial, ApplicationData], ProbeCount::One));
    assert!(pings.set_requested(false).is_some());
    assert_eq!(pings.pending(Initial), 1);
    assert_eq!(pings.pending(ApplicationData), 1);
    assert!(pings.set_requested(true).is_some());
    assert!(pings.sealed([ApplicationData], true).is_some());
    assert_eq!(pings.spaces().collect::<Vec<_>>(), [Initial]);
}

#[test]
fn only_a_ping_that_fits_is_reported_and_sealing_answers_the_request() {
    use crate::{
        frame_source::driver::{FrameWriteEvent, FrameWriteRecorder, PacketForFrameSource},
        v1::{
            aead_usage::AeadUsage,
            datagram_batch::tests::{Accounts, Batch, one_rtt_keys},
            packet_writer::FILL_TOKEN,
        },
    };
    use PacketNumberSpaceKind::ApplicationData;
    use core::num::NonZeroUsize;
    use sakuya_recovery_v1::send_journals::{DequeSendJournals, SendJournals as _};
    use sakuya_wire_v1::role::Role;

    let mut pings = PendingProbePings::default();
    assert!(pings.set_requested(true).is_some());
    let (sender, _) = one_rtt_keys();
    let mut journals = DequeSendJournals::<u64, Sum1<FeedbackSummary<Instant>>, ()>::new();
    let mut usage = AeadUsage::new();
    let mut accounts = Accounts::new();
    for room in [0, 1200] {
        let mut batch = Batch::new(NonZeroUsize::MIN);
        let mut datagram = accounts.start(&mut batch, Role::Server, 1200, room, false);
        let packet = datagram
            .start_one_rtt_packet(
                journals.start_attempt(()),
                sender.send().unwrap(),
                &mut usage,
                None,
            )
            .unwrap();
        let recorder = FrameWriteRecorder::default();
        let supplied = PacketForFrameSource::new(packet.open(), &FILL_TOKEN)
            .recording(Some(recorder.for_packet(PlannedPacketKind::OneRtt)))
            .supply_reporting(&mut pings, ApplicationData, FrameWriteEvent::OneRttPing);
        assert!(pings.is_pending(ApplicationData));
        supplied.conclude(&FILL_TOKEN, false);
        let ping = recorder.into_events().contains(FrameWriteEvent::OneRttPing);
        assert_eq!(ping, room != 0);
        assert_eq!(datagram.finish().is_some(), room != 0);
        if room != 0 {
            assert!(pings.sealed([ApplicationData], ping).is_some());
        }
        assert_eq!(pings.is_pending(ApplicationData), room == 0);
    }
}
