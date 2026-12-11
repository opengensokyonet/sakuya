//! ACK frame encoding and how send intents map to packet kinds.

use nitori_hetero::sum::{Alternative, Sum1};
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

    fn ack_written(&mut self, _: PacketNumberSpaceKind, _: PacketNumber) -> AckDue<Instant> {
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
    use core::num::NonZeroUsize;

    use bytes::BytesMut;
    use sakuya_recovery_v1::send_journals::{DequeSendJournals, SendJournals as _};
    use sakuya_wire_v1::{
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
    (frame, room)
}

/// The ranges `frame` acknowledges, from the largest packet number down.
fn ranges_of(frame: &AckFrame) -> Vec<(u64, u64)> {
    frame
        .packet_ranges()
        .map(|range| (range.start().get(), range.end().get()))
        .collect()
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
fn an_ack_frame_without_room_for_its_ack_delay_is_the_shortest() {
    // with its ACK Delay of 2 ms, the first range alone takes 7 bytes;
    // the shortest frame, without a delay, 6
    let (frame, room) = ack_frame_written(received([196, 198]), 26 + 6);
    assert_eq!(room, 6);
    assert_eq!(frame.encoded_len(), 6);
    assert_eq!(ranges_of(&frame), [(198, 198)]);
    assert_eq!(frame.ack_delay().get(), VarInt::ZERO);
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
    assert!(pings.sealed([Initial]).is_some());
    assert_eq!((pings.pending(Initial), pings.pending(Handshake)), (1, 2));
    // a space without a probe to send is left as it is
    assert!(pings.sealed([ApplicationData]).is_none());
    assert!(pings.sealed([Initial, Handshake]).is_some());
    assert_eq!((pings.pending(Initial), pings.pending(Handshake)), (0, 1));
    assert!(pings.sealed([Initial]).is_none());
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
        written: Option<PacketNumber>,
    }

    impl AckFrameState<Instant> for TrackedAckState {
        fn journals(&self, space: PacketNumberSpaceKind) -> Option<&ReceiveJournals<Instant>> {
            (space == PacketNumberSpaceKind::ApplicationData).then_some(&self.journals)
        }

        fn ack_written(
            &mut self,
            _: PacketNumberSpaceKind,
            largest: PacketNumber,
        ) -> AckDue<Instant> {
            self.written = Some(largest);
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
    assert_eq!(state.written, Some(pn(9)));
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
