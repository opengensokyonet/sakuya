//! Small reads take their bytes and nothing else, and the next other
//! operation tells the connection what they released.

use sakuya_wire_v1::frame::{data_blocked::DataBlockedFrame, reset_stream::ResetStreamFrame};

use super::*;
use crate::v1::streams::locked::tests::{Read as WrittenFrame, written_through};

/// The peer's stream 1 with `len` bytes, and its reader.
struct Bed {
    set: Set,
    layer: Layer,
    intake: Intake,
    publish: Publish,
    reader: TestReader<Option<kasen_handshake::extension::alpn::ProtocolName<Bytes>>, NoEvents>,
    received: u32,
}

impl Bed {
    fn new(window: u32, len: usize) -> Self {
        let (mut set, layer, intake, mut publish) = client_receiving(window, 1000, window);
        lent(&mut set)
            .on_stream_frame(
                &mut publish,
                EncryptionLevel::OneRtt,
                stream_frame(1, 0, len),
            )
            .expect("taken");
        let (writer, reader) = now(layer.accept_bi()).expect("stream 1");
        let received = u32::try_from(len).expect("a short frame");
        let bed = Self {
            set,
            layer,
            intake,
            publish,
            reader,
            received,
        };
        // dropped open, it asks for a reset
        drop(writer);
        bed.intake.published();
        bed
    }

    /// `len` more bytes of the peer.
    fn data(&mut self, len: usize) {
        let frame = stream_frame(1, self.received, len);
        lent(&mut self.set)
            .on_stream_frame(&mut self.publish, EncryptionLevel::OneRtt, frame)
            .expect("taken");
        self.received += u32::try_from(len).expect("a short frame");
    }

    /// Read into room for `room` bytes; how many came.
    fn read(&mut self, room: usize) -> usize {
        let mut into = Vec::new().limit(room);
        let read = self.reader.access().poll_read_into(
            &mut None,
            &mut Context::from_waker(Waker::noop()),
            &mut into,
        );
        let Poll::Ready(Ok(count)) = read else {
            panic!("there is data");
        };
        assert_eq!(into.into_inner(), vec![7; count]);
        count
    }

    /// What the connection heard was released.
    fn released(&self) -> VarInt {
        lock(&self.layer.shared.connection_receive).flow.released()
    }
}

/// Small reads up to 511 bytes are put off; the read that makes it 512 tells
/// of all of them, and those after it are put off again.
#[test]
fn small_reads_are_reported_together() {
    let mut bed = Bed::new(4000, 2000);
    for _ in 0..5 {
        assert_eq!(bed.read(100), 100);
        assert_eq!(bed.released(), v(0));
    }
    assert_eq!(bed.read(11), 11);
    assert_eq!(bed.released(), v(0));
    assert_eq!(bed.read(1), 1);
    assert_eq!(bed.released(), v(512));

    assert_eq!(bed.read(511), 511);
    assert_eq!(bed.released(), v(512));
    assert_eq!(bed.read(512), 512);
    assert_eq!(bed.released(), v(1535));
}

/// The read that takes the last of what arrived is not small, however few
/// bytes it takes, and neither is one with room for more.
#[test]
fn a_read_that_leaves_nothing_reports() {
    for room in [5, 6, 100] {
        let mut bed = Bed::new(4000, 10);
        assert_eq!(bed.read(5), 5);
        assert_eq!(bed.released(), v(0));
        assert_eq!(bed.read(room), 5);
        assert_eq!(bed.released(), v(10));
    }
}

/// A frame of the stream reports what was read before it, once.
#[test]
fn a_frame_reports_the_small_reads_before_it() {
    let mut bed = Bed::new(4000, 1000);
    assert_eq!(bed.read(400), 400);
    bed.data(100);
    assert_eq!(bed.released(), v(400));
    // counted from the report on
    assert_eq!(bed.read(400), 400);
    assert_eq!(bed.released(), v(400));
    assert_eq!(bed.read(300), 300);
    assert_eq!(bed.released(), v(1100));
}

/// The MAX_DATA and MAX_STREAM_DATA that small reads make due are asked for
/// with the next read that is not small.
#[test]
fn small_reads_ask_for_more_credit_with_the_next_read() {
    let mut bed = Bed::new(100, 100);
    for _ in 0..9 {
        assert_eq!(bed.read(10), 10);
    }
    assert_eq!(bed.intake.published(), []);
    assert_eq!(bed.read(10), 10);
    let mut published = bed.intake.published();
    published.sort_unstable_by_key(|key| format!("{key:?}"));
    assert_eq!(
        published,
        [
            StreamIntentKey::MaxData,
            StreamIntentKey::MaxStreamData(id(1))
        ]
    );
}

/// While the peer is blocked at the limit in effect no read is small; a report
/// at another limit changes nothing, and neither does one after the limit was
/// raised.
#[test]
fn no_read_is_small_while_the_peer_is_blocked() {
    let blocked = |bed: &mut Bed, limit| {
        let frame = DataBlockedFrame::new(VarIntField::shortest(v(limit)));
        lent(&mut bed.set)
            .on_data_blocked(&mut bed.publish, frame)
            .expect("taken");
    };
    let mut bed = Bed::new(100, 100);
    blocked(&mut bed, 99);
    assert_eq!(bed.read(10), 10);
    assert_eq!(bed.released(), v(0));

    blocked(&mut bed, 100);
    assert_eq!(bed.intake.published(), []);
    assert_eq!(bed.read(1), 1);
    assert_eq!(bed.released(), v(11));
    assert_eq!(bed.intake.published(), [StreamIntentKey::MaxData]);

    let written = written_through(
        &mut bed.set,
        &mut bed.publish,
        StreamIntentKey::MaxData,
        60,
        false,
    );
    assert!(matches!(written[..], [WrittenFrame::MaxData { limit }] if limit == v(111)));
    blocked(&mut bed, 100);
    assert_eq!(bed.read(10), 10);
    assert_eq!(bed.released(), v(11));
}

/// A reset reports what was read before it, and no read after it is small,
/// though the data before the end of the stream still comes.
#[test]
fn a_reset_after_small_reads_reports_them() {
    let mut bed = Bed::new(4000, 1000);
    assert_eq!(bed.read(100), 100);
    let frame = ResetStreamFrame::new(
        VarIntField::shortest(id(1)),
        VarIntField::shortest(ApplicationErrorCode::new(v(1))),
        VarIntField::shortest(v(1000)),
    );
    lent(&mut bed.set)
        .on_reset_stream(&mut bed.publish, frame)
        .expect("taken");
    assert_eq!(bed.released(), v(100));
    assert_eq!(bed.read(1), 1);
    assert_eq!(bed.released(), v(101));
}

/// Blocks are small reads as well.
#[test]
fn a_small_block_is_a_small_read() {
    let bed = Bed::new(4000, 1000);
    let chunk = |maximum| {
        let chunk = bed.reader.access().poll_read_chunk(
            &mut None,
            &mut Context::from_waker(Waker::noop()),
            NonZeroUsize::new(maximum).expect("some"),
        );
        let Poll::Ready(Ok(Some(chunk))) = chunk else {
            panic!("there is data");
        };
        chunk.remaining()
    };
    assert_eq!(chunk(200), 200);
    assert_eq!(bed.released(), v(0));
    assert_eq!(chunk(800), 800);
    assert_eq!(bed.released(), v(1000));
}

/// Nothing that was read stays unreported once the reading is given up, which
/// releases the rest too, or the peer is asked to stop.
#[test]
fn ending_the_reading_after_small_reads_reports_them() {
    type End = fn(
        &mut TestReader<Option<kasen_handshake::extension::alpn::ProtocolName<Bytes>>, NoEvents>,
    );
    let ends: [Option<End>; 3] = [
        Some(|reader| reader.abort_reading(ApplicationErrorCode::new(v(1)))),
        Some(|reader| reader.stop(ApplicationErrorCode::new(v(1))).expect("open")),
        None,
    ];
    let mut seen = Vec::new();
    for end in ends {
        let mut bed = Bed::new(4000, 1000);
        assert_eq!(bed.read(100), 100);
        assert_eq!(bed.released(), v(0));
        let Bed {
            layer,
            mut reader,
            set: _set,
            ..
        } = bed;
        match end {
            Some(end) => end(&mut reader),
            None => drop(reader),
        }
        let released = lock(&layer.shared.connection_receive).flow.released();
        seen.push(released);
    }
    assert_eq!(seen, [v(1000), v(100), v(1000)]);
}
