//! Boundary cases where the target, sequence or retirement floor changes width.

use super::*;
use sakuya_connection::{
    connection_id::{local::PendingNewConnectionId, sequence_map::PendingRetireConnectionId},
    v1::send::shortest_ack_frame,
};
use sakuya_link::EcnCodepoint;

const PATHS: [u32; 8] = [0, 63, 64, 16_383, 16_384, (1 << 30) - 1, 1 << 30, u32::MAX];

fn assert_packet<S: core::fmt::Debug + PartialEq>(
    packet: &Packet<S>,
    frames: &[Frame],
    summaries: &[S],
) {
    let decoded = Frames::new(&packet.bytes[..], PhantomData::<List![crate::Part]>)
        .map(|frame| frame.unwrap().extract())
        .collect::<Vec<_>>();
    assert_eq!(decoded, frames);
    assert_eq!(
        packet.bytes.len(),
        frames.iter().map(Frame::encoded_len).sum::<usize>()
    );
    assert_eq!(packet.summaries, summaries);
}

#[test]
fn a_second_path_ack_clears_only_the_obligation_that_fits() {
    let targets = [PathId::ZERO, PathId::new(64)];
    let number = PacketNumber::new(7).unwrap();
    let due = [AckDue::By(Duration::from_millis(4)), AckDue::Now];
    let frames = targets.map(|path| {
        Frame::PathAck(
            PathAckFrame::from_packet_ranges(
                VarIntField::shortest(path),
                [number..=number],
                VarIntField::shortest(VarInt::ZERO),
                None,
            )
            .unwrap(),
        )
    });
    let summaries = [0, 1].map(|i| PathSummary {
        path: targets[i],
        summary: AckSummary {
            largest: number,
            before: due[i],
        },
    });
    let full = frames[0].encoded_len() + frames[1].encoded_len();
    for (limit, count, remaining) in [(full - 1, 1, due[1]), (full, 2, AckDue::NotDue)] {
        let [mut first, mut second] = due.map(|due| {
            let mut journals = ReceiveJournals::new();
            journals.record(journals.admit(number).unwrap(), Duration::ZERO, None);
            Received { journals, due }
        });
        let mut packet = Packet::new(limit);
        let Supplied::Open(open) =
            Ack::supply(targets[0], &mut first, Duration::ZERO, packet.open())
        else {
            panic!("a PATH_ACK leaves the packet open")
        };
        let _ = Ack::supply(targets[1], &mut second, Duration::ZERO, open);
        assert_packet(&packet, &frames[..count], &summaries[..count]);
        assert_eq!(first.due, AckDue::NotDue);
        assert_eq!(second.due, remaining);
    }
}

#[test]
fn repeated_retirement_intents_do_not_consume_another_paths_sequence() {
    let targets = [PathId::ZERO, PathId::new(64)];
    let sequence = VarInt::from_u32(64);
    let intent = RetireConnectionIdIntent::new(sequence.get());
    let frames = targets.map(|path| {
        Frame::PathRetireConnectionId(PathRetireConnectionIdFrame::new(
            VarIntField::shortest(path),
            VarIntField::shortest(sequence),
        ))
    });
    let summaries = targets.map(|path| PathSummary {
        path,
        summary: RetireConnectionIdSummary {
            sequence: sequence.get(),
        },
    });
    let full = frames[0].encoded_len() + frames[1].encoded_len();
    let pending = Some(PendingRetireConnectionId::new(sequence));
    for (limit, count, remaining) in [(full - 1, 1, pending), (full, 2, None)] {
        let mut first = OneRetirement(pending);
        let mut second = OneRetirement(pending);
        let mut packet = Packet::new(limit);
        let Supplied::Open(open) =
            Cids::supply_retire(targets[0], &mut first, intent, packet.open())
        else {
            panic!("a retirement leaves the packet open")
        };
        // Even the shorter packet has room to repeat the first retirement.
        assert!(open.remaining() >= frames[0].encoded_len());
        let Supplied::Open(open) = Cids::supply_retire(targets[0], &mut first, intent, open) else {
            panic!("a stale retirement leaves the packet open")
        };
        let _ = Cids::supply_retire(targets[1], &mut second, intent, open);
        assert_packet(&packet, &frames[..count], &summaries[..count]);
        assert_eq!(first.0, None);
        assert_eq!(second.0, remaining);
    }
}

#[test]
fn the_shortest_path_ack_includes_the_path_and_all_ecn_counts() {
    for raw in PATHS {
        let target = PathId::new(raw);
        let mut state = Received {
            journals: ReceiveJournals::new(),
            due: AckDue::Now,
        };
        // Keep a gap before the largest range, and force a two-byte CE count.
        for value in (0..64).chain([16_384]) {
            let number = PacketNumber::new(value).unwrap();
            state.journals.record(
                state.journals.admit(number).unwrap(),
                Duration::ZERO,
                Some(EcnCodepoint::Ce),
            );
        }
        // Both ACK variants and both PATH_ACK variants have one-byte types.
        let minimum = shortest_ack_frame(&state.journals).unwrap()
            + VarIntField::shortest(target).encoded_len();
        let mut packet = Packet::new(minimum - 1);
        let now = Duration::from_secs(2);
        let _ = Ack::supply(target, &mut state, now, packet.open());
        assert!(packet.bytes.is_empty() && packet.summaries.is_empty());
        assert_eq!(state.due, AckDue::Now);
        packet.limit = minimum;
        let _ = Ack::supply(target, &mut state, now, packet.open());
        let Frame::PathAck(ack) = packet.frame() else {
            panic!()
        };
        assert_eq!(ack.path_id().get(), target);
        assert_eq!(ack.encoded_len(), minimum);
        assert_eq!(ack.ack().packet_ranges().count(), 1);
        assert_eq!(ack.ack().largest_acknowledged().get().get(), 16_384);
        assert_eq!(ack.ack().ecn_counts().unwrap().ce.get().get(), 65);
        assert_eq!(state.due, AckDue::NotDue);
        assert_eq!(packet.summaries[0].path, target);
    }
}

#[test]
fn a_path_ack_has_ecn_counts_from_the_first_marked_packet_on() {
    let target = PathId::new(64);
    let mut state = Received {
        journals: ReceiveJournals::new(),
        due: AckDue::Now,
    };
    for (number, ecn, frame_type, ce) in [
        (0, None, 0x3e, None),
        (1, Some(EcnCodepoint::NotEct), 0x3e, None),
        (2, Some(EcnCodepoint::Ce), 0x3f, Some(1)),
        (3, Some(EcnCodepoint::NotEct), 0x3f, Some(1)),
        (4, None, 0x3f, Some(1)),
    ] {
        let number = PacketNumber::new(number).unwrap();
        let admission = state.journals.admit(number).unwrap();
        state.journals.record(admission, Duration::ZERO, ecn);
        let mut packet = Packet::new(1200);
        let _ = Ack::supply(target, &mut state, Duration::ZERO, packet.open());
        assert_eq!(packet.bytes[0], frame_type, "{number:?}");
        let Frame::PathAck(ack) = packet.frame() else {
            panic!()
        };
        let counts = ack.ack().ecn_counts();
        assert_eq!(counts.map(|counts| counts.ce.get().get()), ce);
    }
}

#[test]
fn a_path_ack_takes_up_the_bytes_padding_would() {
    let number = PacketNumber::new(7).unwrap();
    let target = PathId::new(64);
    // type, a two-byte Path ID, and one byte for each of the other fields
    let shortest = 7;
    for unpadded in [0, shortest, shortest + 1, shortest + 5, 24] {
        let mut state = Received {
            journals: ReceiveJournals::new(),
            due: AckDue::Now,
        };
        let admission = state.journals.admit(number).unwrap();
        state.journals.record(admission, Duration::ZERO, None);
        let mut packet = Packet::new(1200);
        packet.unpadded = unpadded;
        let _ = Ack::supply(target, &mut state, Duration::ZERO, packet.open());
        let Frame::PathAck(ack) = packet.frame() else {
            panic!()
        };
        assert_eq!(packet.bytes.len(), unpadded.max(shortest));
        assert_eq!(ack.path_id().get(), target);
        assert!(ack.ack().packet_ranges().eq([number..=number]));
        assert_eq!(state.due, AckDue::NotDue);
    }
}

struct OneDisclosure(Option<PendingNewConnectionId>);

impl PendingNewConnectionIds for OneDisclosure {
    fn peek_pending(&self, sequence: u64) -> Option<PendingNewConnectionId> {
        self.0.filter(|record| record.sequence().get() == sequence)
    }

    fn mark_written(&mut self, sequence: u64) -> bool {
        self.0
            .take_if(|record| record.sequence().get() == sequence)
            .is_some()
    }

    fn on_delivered(&mut self, _: u64) {
        unreachable!()
    }
    fn on_lost(&mut self, _: u64) {
        unreachable!()
    }
}

struct OneRetirement(Option<PendingRetireConnectionId>);

impl PendingRetireConnectionIds for OneRetirement {
    fn peek_pending(&self, sequence: u64) -> Option<PendingRetireConnectionId> {
        self.0.filter(|record| record.sequence().get() == sequence)
    }

    fn mark_written(&mut self, sequence: u64) -> bool {
        self.0
            .take_if(|record| record.sequence().get() == sequence)
            .is_some()
    }

    fn on_delivered(&mut self, _: u64) {
        unreachable!()
    }
    fn on_lost(&mut self, _: u64) {
        unreachable!()
    }
}

#[test]
fn path_id_frames_require_room_for_every_variable_length_field() {
    let id = NonEmptyCid::new(ConnectionId::new(&[0x5a; ConnectionId::MAX_LEN]).unwrap()).unwrap();
    let token = StatelessResetToken::new([0x5b; StatelessResetToken::LEN]);
    for raw in PATHS {
        let target = PathId::new(raw);
        let path = VarIntField::shortest(target);
        for value in [
            VarInt::ZERO,
            VarInt::from_u32(64),
            VarInt::from_u32(16_384),
            VarInt::MAX,
        ] {
            let sequence = VarIntField::shortest(value);
            let mut local = OneDisclosure(Some(
                PendingNewConnectionId::new(value, value, id, token).unwrap(),
            ));
            let expected =
                PathNewConnectionIdFrame::new(path, sequence, sequence, id, token).unwrap();
            let intent = NewConnectionIdIntent::new(value.get());
            let mut packet = Packet::new(expected.encoded_len() - 1);
            let _ = Cids::supply_new(target, &mut local, intent, packet.open());
            assert!(packet.bytes.is_empty() && packet.summaries.is_empty());
            assert!(local.0.is_some());
            packet.limit += 1;
            let _ = Cids::supply_new(target, &mut local, intent, packet.open());
            assert_eq!(packet.frame(), Frame::PathNewConnectionId(expected));
            assert!(local.0.is_none());
            assert_eq!(packet.summaries[0].path, target);
            assert_eq!(packet.summaries[0].summary.sequence, value.get());

            let mut peer = OneRetirement(Some(PendingRetireConnectionId::new(value)));
            let expected = PathRetireConnectionIdFrame::new(path, sequence);
            let intent = RetireConnectionIdIntent::new(value.get());
            let mut packet = Packet::new(expected.encoded_len() - 1);
            let _ = Cids::supply_retire(target, &mut peer, intent, packet.open());
            assert!(packet.bytes.is_empty() && packet.summaries.is_empty());
            assert!(peer.0.is_some());
            packet.limit += 1;
            let _ = Cids::supply_retire(target, &mut peer, intent, packet.open());
            assert_eq!(packet.frame(), Frame::PathRetireConnectionId(expected));
            assert!(peer.0.is_none());
            assert_eq!(packet.summaries[0].path, target);
            assert_eq!(packet.summaries[0].summary.sequence, value.get());
        }
    }
}
