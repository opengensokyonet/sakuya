//! The writes of one poll through a view of the writer: they share a loan,
//! nothing is locked between them, and what they wrote is in the stream once
//! the view is dropped, whatever happened meanwhile.

use nitori_call::ReceiverFamily;
use nitori_io::{Filled, LentBuffer, LentOutcome, Write, WriteLent};
use sakuya_stream_v1::send::{EndSource, StreamResetError};
use sakuya_wire_v1::frame::stop_sending::StopSendingFrame;

use super::{
    wakes::{PanickingInput, every_lock_is_free, probe},
    *,
};
use crate::v1::streams::set_state::DATA_DUE_CALLS;

/// The first writer of a stream, its parts shared.
pub(super) type SharedWriter = <Writer as IntoShared<SyncShare>>::Shared;
pub(super) type View<'v> = <SharedWriter as ReceiverFamily>::ReceiverView<'v>;
type Failed = <SharedWriter as Write<()>>::Error;

/// The first block of a stream's send buffer.
const BLOCK: usize = 1024;

pub(super) fn open_shared(layer: &Layer) -> SharedWriter {
    IntoShared::<SyncShare>::into_shared(open_writer(layer))
}

pub(super) fn view(writer: &mut SharedWriter) -> View<'_> {
    nitori_call::Receiver::view(Pin::new(writer))
}

fn try_write(
    view: &mut View<'_>,
    input: &mut impl Buf,
    waker: &Waker,
) -> Poll<Result<usize, Failed>> {
    <SharedWriter as Write<()>>::poll_write(
        Pin::new(view),
        &mut Context::from_waker(waker),
        input,
        &(),
    )
    .map_ok(|taken| taken.map_or(0, |taken| taken.count.get()))
}

/// Writes `count` bytes `byte` in one piece.
pub(super) fn write(view: &mut View<'_>, byte: u8, count: usize) {
    let mut input = Bytes::from(vec![byte; count]);
    let written = try_write(view, &mut input, Waker::noop());
    assert!(matches!(written, Poll::Ready(Ok(taken)) if taken == count));
}

fn try_fill<T, A>(
    view: &mut View<'_>,
    wanted: usize,
    fill: impl for<'l> FnOnce(&mut LentBuffer<&'l mut BytesMut>) -> Result<T, A>,
) -> LentOutcome<(), T, A> {
    let wanted = NonZeroUsize::new(wanted).expect("wanted");
    let cx = &mut Context::from_waker(Waker::noop());
    let fill = |lent: &mut LentBuffer<&mut BytesMut>| {
        fill(lent).map(|value| Filled { value, options: () })
    };
    match <SharedWriter as WriteLent<()>>::poll_write_lent(Pin::new(view), cx, wanted, fill) {
        Poll::Ready(Ok(Some(outcome))) => outcome,
        _ => panic!("the write goes on"),
    }
}

/// Fills `count` bytes `byte` of lent storage.
fn fill(view: &mut View<'_>, byte: u8, count: usize) {
    let outcome = try_fill(view, count, |lent| {
        lent.buffer().put_bytes(byte, count);
        Ok::<_, ()>(())
    });
    assert!(matches!(outcome, LentOutcome::Kept(segment) if segment.count.get() == count));
}

/// The pieces the stream of `writer` keeps, in order.
fn pieces(writer: &SharedWriter) -> Vec<Vec<u8>> {
    let end = writer.share.part.lock();
    let buffer = &end.sender.composition().buffer;
    buffer.retained().map(|(_, bytes)| bytes.to_vec()).collect()
}

fn final_size(writer: &SharedWriter) -> Option<VarInt> {
    writer.share.part.lock().sender.end_state().final_size()
}

/// A loan taken once the one before is full brings what that held into the
/// stream, and has it published while the view goes on.
#[test]
fn the_next_loan_has_what_was_written_before_sent() {
    let (_set, layer, intake, _publish) = client(100_000, 100_000);
    let mut writer = open_shared(&layer);
    let other = writer.clone();
    let mut view = view(&mut writer);
    write(&mut view, 1, 1000);
    intake.published();
    DATA_DUE_CALLS.set(0);
    write(&mut view, 2, 1000);
    assert_eq!(DATA_DUE_CALLS.get(), 1);
    assert_eq!(intake.published(), [StreamIntentKey::Stream(id(0))]);
    assert_eq!(pieces(&other), [[1; 1000]]);
}

/// A write that does not fit while much is left of the block reaches the
/// stream once: the same room would be lent again.
#[test]
fn a_write_that_no_loan_would_fit_reaches_the_stream_once() {
    let (_set, layer, _intake, _publish) = client(100_000, 100_000);
    let mut writer = open_shared(&layer);
    let other = writer.clone();
    let mut view = view(&mut writer);
    write(&mut view, 1, 3);
    DATA_DUE_CALLS.set(0);
    write(&mut view, 2, 1024);
    assert_eq!(DATA_DUE_CALLS.get(), 1);
    assert_eq!(pieces(&other), [vec![1; 3], vec![2; 1024]]);
}

/// An empty write is taken at once, also where there is no credit for a loan.
#[test]
fn an_empty_write_of_a_view_takes_nothing() {
    for (stream, connection) in [(0, 1000), (1000, 0)] {
        let (_set, layer, intake, _publish) = client(stream, connection);
        let mut writer = open_shared(&layer);
        intake.published();
        let written = try_write(&mut view(&mut writer), &mut Bytes::new(), Waker::noop());
        assert!(matches!(written, Poll::Ready(Ok(0))));
        assert_eq!(intake.published(), []);
        assert_eq!(layer.shared.connection_send.reserved(), v(0));
    }
}

/// Many small writes, both ways, become one piece that moves to the transport
/// once: between the first and the end of the view the stream sees nothing,
/// and no lock is held; what it has due is looked at once, at the end.
#[test]
fn small_writes_of_a_view_reach_the_stream_as_one_piece() {
    let events = Recording::default();
    let (_set, layer, intake, _publish) = made_with(
        Role::Client,
        None::<kasen_handshake::extension::alpn::ProtocolName<Bytes>>,
        5000,
        5000,
        1000,
        events.clone(),
    );
    let (writer, _reader) = layer.try_open_bi().expect("a stream");
    let mut writer = writer.with_send_options(Urgency::default(), AnyActiveLinkPath);
    events.taken();
    intake.published();
    DATA_DUE_CALLS.set(0);
    let cx = &mut Context::from_waker(Waker::noop());
    {
        let mut view = nitori_call::Receiver::view(Pin::new(&mut writer));
        for at in 0..50_u8 {
            let mut input: &[u8] = &[at, at];
            let written = <TestWriter<Recording> as Write<()>>::poll_write(
                Pin::new(&mut view),
                cx,
                &mut input,
                &(),
            );
            assert!(written.is_ready() && input.is_empty());
            let lent = <TestWriter<Recording> as WriteLent<()>>::poll_write_lent(
                Pin::new(&mut view),
                cx,
                NonZeroUsize::MIN,
                |lent| {
                    lent.buffer().put_u8(at);
                    Ok::<_, ()>(Filled {
                        value: (),
                        options: (),
                    })
                },
            );
            assert!(matches!(lent, Poll::Ready(Ok(Some(LentOutcome::Kept(_))))));
            assert!(every_lock_is_free(&layer.shared));
            // a whole block and no more counts as used
            assert_eq!(layer.shared.connection_send.reserved(), v(BLOCK as u32));
        }
        assert_eq!(events.taken(), []);
        assert_eq!(intake.published(), []);
        // lending changes nothing that is due
        assert_eq!(DATA_DUE_CALLS.get(), 0);
    }
    assert_eq!(DATA_DUE_CALLS.get(), 1);
    let moved = moved(0, 0, 150, DataLocation::Application, None);
    assert_eq!(events.taken(), [moved]);
    assert_eq!(intake.published(), [StreamIntentKey::Stream(id(0))]);
    assert_eq!(layer.shared.connection_send.reserved(), v(150));
    let end = writer.share.part.lock();
    let expected: Vec<u8> = (0..50).flat_map(|at| [at, at, at]).collect();
    let kept: Vec<_> = end.sender.composition().buffer.retained().collect();
    assert_eq!(kept, [(v(0), expected.as_slice())]);
}

/// A view that writes nothing takes nothing, so it neither waits nor fails.
#[test]
fn a_view_without_a_write_does_not_touch_the_stream() {
    let (_set, layer, intake, _publish) = client(10, 10);
    let mut writer = open_shared(&layer);
    writer.close().expect("open");
    intake.published();
    let end = writer.share.part.lock();
    let mut other = writer.clone();
    drop(view(&mut other));
    drop(end);
    assert_eq!(intake.published(), []);
}

/// What does not fit the block goes on in the next, and what is large is not
/// copied: all of it stays in the order it was written.
#[test]
fn writes_across_blocks_and_large_ones_stay_in_order() {
    let (_set, layer, _intake, _publish) = client(100_000, 100_000);
    let mut writer = open_shared(&layer);
    let large = Bytes::from(vec![4; 20_000]);
    {
        let mut view = view(&mut writer);
        write(&mut view, 1, 1000);
        // 24 bytes of the block are left
        write(&mut view, 2, 100);
        fill(&mut view, 3, 10);
        let mut input = large.clone();
        let written = try_write(&mut view, &mut input, Waker::noop());
        assert!(matches!(written, Poll::Ready(Ok(20_000))));
        write(&mut view, 5, 7);
    }
    let expected: Vec<u8> = [(1, 1000), (2, 100), (3, 10), (4, 20_000), (5, 7)]
        .into_iter()
        .flat_map(|(byte, count)| vec![byte; count])
        .collect();
    assert_eq!(pieces(&writer).concat(), expected);
    let end = writer.share.part.lock();
    assert!(
        end.sender
            .composition()
            .buffer
            .retained()
            .any(|(_, bytes)| bytes.as_ptr() == large.as_ptr()),
        "the large write is not copied"
    );
}

/// A write of more than 1024 bytes is copied only into room the view has
/// already; without that it is handed over as it is, though a new block would
/// have room for it.
#[test]
fn a_long_write_takes_no_room_of_its_own() {
    let copied = |before: &[usize], len: usize| {
        let (_set, layer, _intake, _publish) = client(100_000, 100_000);
        let mut writer = open_shared(&layer);
        let long = Bytes::from(vec![9; len]);
        {
            let mut view = view(&mut writer);
            for count in before {
                write(&mut view, 1, *count);
            }
            let mut input = long.clone();
            let written = try_write(&mut view, &mut input, Waker::noop());
            assert!(matches!(written, Poll::Ready(Ok(taken)) if taken == len));
            write(&mut view, 2, 3);
        }
        let mut expected = vec![1; before.iter().sum()];
        expected.extend_from_slice(&long);
        expected.extend_from_slice(&[2; 3]);
        assert_eq!(pieces(&writer).concat(), expected);
        let end = writer.share.part.lock();
        let mut kept = end.sender.composition().buffer.retained();
        !kept.any(|(_, bytes)| bytes.as_ptr() == long.as_ptr())
    };
    assert!(copied(&[], 1024));
    assert!(!copied(&[], 1025));
    // so much is left of the first block that no other is lent
    assert!(copied(&[3], 1021));
    assert!(!copied(&[3], 1022));
    // the second write took a block of 2 KiB, and left more than half of it
    assert!(copied(&[1000, 1000], 1025));
}

/// With little left of a block the view takes the next one along: it goes on
/// there without reaching the stream again. A panic in a write across the two
/// leaves what was written before it, and the next goes on behind that.
#[test]
fn a_view_goes_on_into_the_next_block_without_the_stream() {
    for panics in [false, true] {
        let (_set, layer, intake, _publish) = client(100_000, 100_000);
        let mut writer = open_shared(&layer);
        let other = writer.clone();
        write(&mut view(&mut writer), 1, 1000);
        intake.published();
        {
            let mut view = view(&mut writer);
            write(&mut view, 2, 22);
            assert_eq!(
                layer.shared.connection_send.reserved(),
                v(1000 + 24 + 2 * BLOCK as u32)
            );
            if panics {
                let mut input = PanicsAfterAChunk { given: false };
                let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = try_write(&mut view, &mut input, Waker::noop());
                }));
                assert!(unwound.is_err());
            }
            write(&mut view, 3, 300);
            // one block at a time is lent
            fill(&mut view, 4, 5);
            write(&mut view, 5, 1000);
            assert_eq!(pieces(&other), [[1; 1000]]);
            assert_eq!(intake.published(), []);
        }
        let expected = [(1, 1000), (2, 22), (3, 300), (4, 5), (5, 1000)];
        let expected: Vec<u8> = expected
            .into_iter()
            .flat_map(|(byte, count)| vec![byte; count])
            .collect();
        let kept = pieces(&writer);
        assert_eq!(kept.concat(), expected);
        assert_eq!(kept.len(), 2, "a piece in each block");
        assert_eq!(layer.shared.connection_send.reserved(), v(2327));
    }
}

/// A fill gets the rest of a block, and the next one gets the block behind.
#[test]
fn a_fill_of_a_view_stays_in_one_block() {
    let (_set, layer, _intake, _publish) = client(100_000, 100_000);
    let mut writer = open_shared(&layer);
    write(&mut view(&mut writer), 1, 1000);
    {
        let mut view = view(&mut writer);
        for expected in [24, 100] {
            let outcome = try_fill(&mut view, 100, |lent| {
                let granted = lent.granted().get();
                lent.buffer().put_bytes(2, granted);
                Ok::<_, ()>(granted)
            });
            let LentOutcome::Kept(segment) = outcome else {
                panic!("it is kept");
            };
            assert_eq!((segment.value, segment.count.get()), (expected, expected));
        }
    }
    assert_eq!(pieces(&writer).concat().len(), 1124);
}

/// Without room a write of the view waits as any write: what the view wrote
/// before is in the stream, it holds no credit meanwhile, and more room wakes
/// it.
#[test]
fn a_view_without_room_waits_and_holds_nothing() {
    for (stream, connection) in [(10, 1000), (1000, 10)] {
        let (mut set, layer, _intake, mut publish) = client(stream, connection);
        let mut writer = open_shared(&layer);
        let other = writer.clone();
        let (wakes, waker) = counting();
        {
            let mut view = view(&mut writer);
            write(&mut view, 1, 6);
            write(&mut view, 2, 4);
            let mut input: &[u8] = &[3; 5];
            assert!(try_write(&mut view, &mut input, &waker).is_pending());
            assert_eq!(input.len(), 5);
            // it waits with nothing in its hands: all it wrote is handed over
            assert_eq!(
                pieces(&other).concat(),
                [[1; 6].as_slice(), &[2; 4]].concat()
            );
            assert_eq!(layer.shared.connection_send.reserved(), v(10));
            let cx = &mut Context::from_waker(&waker);
            let filled = <SharedWriter as WriteLent<()>>::poll_write_lent(
                Pin::new(&mut view),
                cx,
                NonZeroUsize::MIN,
                |_| -> Result<Filled<(), ()>, ()> { panic!("nothing is lent") },
            );
            assert!(filled.is_pending());
        }
        if stream == 10 {
            lent(&mut set)
                .on_max_stream_data(&mut publish, max_stream_data(0, 30))
                .expect("raised");
        } else {
            lent(&mut set)
                .on_max_data(&mut publish, max_data(30))
                .expect("raised");
        }
        assert!(wakes.count() > 0);
        write(&mut view(&mut writer), 3, 5);
        assert_eq!(final_size(&writer), None);
        assert_eq!(layer.shared.connection_send.reserved(), v(15));
    }
}

/// A write that is larger than the credit left takes what there is.
#[test]
fn a_view_writes_a_prefix_when_the_credit_ends() {
    let (_set, layer, _intake, _publish) = client(10, 1000);
    let mut writer = open_shared(&layer);
    {
        let mut view = view(&mut writer);
        write(&mut view, 1, 6);
        let mut input = Bytes::from(vec![2; 9]);
        let written = try_write(&mut view, &mut input, Waker::noop());
        assert!(matches!(written, Poll::Ready(Ok(4))));
        assert_eq!(input.len(), 5);
    }
    assert_eq!(
        pieces(&writer).concat(),
        [[1; 6].as_slice(), &[2; 4]].concat()
    );
}

/// An input that gives one chunk and then panics.
struct PanicsAfterAChunk {
    given: bool,
}

impl Buf for PanicsAfterAChunk {
    fn remaining(&self) -> usize {
        if self.given { 4 } else { 8 }
    }

    fn chunk(&self) -> &[u8] {
        assert!(!self.given, "the input panics");
        &[9; 4]
    }

    fn advance(&mut self, _: usize) {
        self.given = true;
    }
}

/// A panic drops the write it happens in and keeps those before it, wherever
/// it happens; the credit is given back.
#[test]
fn a_panic_keeps_the_writes_before_it() {
    let panics: [fn(&mut View<'_>); 3] = [
        |_| panic!("between two writes"),
        |view| {
            let _ = try_fill(view, 5, |lent| -> Result<(), ()> {
                lent.buffer().put_bytes(9, 3);
                panic!("the fill panics")
            });
        },
        |view| {
            let _ = try_write(view, &mut PanicsAfterAChunk { given: false }, Waker::noop());
        },
    ];
    for panics in panics {
        let (_set, layer, _intake, _publish) = client(100, 100);
        let mut writer = open_shared(&layer);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut view = view(&mut writer);
            write(&mut view, 1, 6);
            fill(&mut view, 2, 2);
            panics(&mut view);
        }));
        assert!(unwound.is_err());
        assert_eq!(pieces(&writer), [[1, 1, 1, 1, 1, 1, 2, 2]]);
        assert_eq!(layer.shared.connection_send.reserved(), v(8));
        // and the writer goes on
        write(&mut view(&mut writer), 3, 1);
        assert_eq!(pieces(&writer).concat().len(), 9);
    }
}

/// A write too large for a loan reads its input under the stream's lock, right
/// after what the view wrote before was handed over. A panic of the input
/// leaves that in the stream and to be sent, and wakes who waits for the
/// credit the view had taken, with no lock held.
#[test]
fn a_panic_in_a_large_write_leaves_the_earlier_ones_to_be_sent() {
    for (stream, connection) in [(1000, 5000), (5000, 1000)] {
        let (_set, layer, intake, _publish) = client(stream, connection);
        let mut writer = open_shared(&layer);
        let mut other = if stream == 1000 {
            writer.clone()
        } else {
            open_shared(&layer)
        };
        let (seen, waker) = probe(&layer);
        let mut waiting: &[u8] = &[2; 4];
        intake.published();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut one = view(&mut writer);
            write(&mut one, 1, 6);
            let mut two = view(&mut other);
            assert!(try_write(&mut two, &mut waiting, &waker).is_pending());
            drop(two);
            intake.published();
            let mut input = PanickingInput(|| (), Bytes::from(vec![9; 20_000]));
            let _ = try_write(&mut one, &mut input, Waker::noop());
        }));
        assert!(unwound.is_err());
        assert_eq!(pieces(&writer), [[1; 6]]);
        let published = intake.published();
        assert!(published.contains(&StreamIntentKey::Stream(id(0))));
        seen.assert_woken_outside();
        assert_eq!(layer.shared.connection_send.reserved(), v(6));
        write(&mut view(&mut other), 2, 4);
        assert_eq!(layer.shared.connection_send.reserved(), v(10));
    }
}

/// A panic of the publisher, called under the stream's lock as the view hands
/// over, still wakes who waits for the credit the view gives back, with no
/// lock held.
#[test]
fn a_panic_of_the_publisher_wakes_who_waits_for_a_view() {
    for (stream, connection) in [(1000, 5000), (5000, 1000)] {
        let (_set, layer, intake, _publish) = client(stream, connection);
        let mut writer = open_shared(&layer);
        let mut other = if stream == 1000 {
            writer.clone()
        } else {
            open_shared(&layer)
        };
        let (seen, waker) = probe(&layer);
        let mut waiting: &[u8] = &[2; 4];
        let mut one = view(&mut writer);
        write(&mut one, 1, 6);
        let mut two = view(&mut other);
        assert!(try_write(&mut two, &mut waiting, &waker).is_pending());
        drop(two);
        intake.panics.store(true, Ordering::Relaxed);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(one)));
        intake.panics.store(false, Ordering::Relaxed);
        assert!(unwound.is_err());
        seen.assert_woken_outside();
        assert_eq!(pieces(&writer), [[1; 6]]);
        assert_eq!(layer.shared.connection_send.reserved(), v(6));
    }
}

/// The same when the panic is caught while the view lives: it goes on after
/// what it kept.
#[test]
fn a_view_goes_on_after_a_write_that_panicked_or_gave_up() {
    let (_set, layer, _intake, _publish) = client(5000, 5000);
    let mut writer = open_shared(&layer);
    {
        let mut view = view(&mut writer);
        write(&mut view, 1, 6);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = try_fill(&mut view, 5, |lent| -> Result<(), ()> {
                lent.buffer().put_bytes(9, 3);
                panic!("the fill panics")
            });
        }));
        assert!(unwound.is_err());
        write(&mut view, 2, 2);
        let gave_up = try_fill(&mut view, 5, |lent| {
            lent.buffer().put_bytes(9, 3);
            Err::<(), _>("up")
        });
        assert_eq!(gave_up, LentOutcome::GaveUp("up"));
        fill(&mut view, 3, 1);
    }
    assert_eq!(pieces(&writer).concat(), [1, 1, 1, 1, 1, 1, 2, 2, 3]);
}

/// While a view holds storage and credit, the application uses the
/// connection as it likes: other streams, new ones and the same one.
#[test]
fn a_view_leaves_the_connection_to_others() {
    let (mut set, layer, _intake, mut publish) = client(5000, 5000);
    lent(&mut set)
        .on_stream_frame(&mut publish, EncryptionLevel::OneRtt, fin_frame(1, 0, 5))
        .expect("taken");
    let mut writer = open_shared(&layer);
    let mut same = writer.clone();
    {
        let mut one = view(&mut writer);
        write(&mut one, 1, 3);
        let mut other = open_shared(&layer);
        write(&mut view(&mut other), 2, 4);
        assert_eq!(pieces(&other), [[2; 4]]);
        let (_, mut reader) = now(layer.accept_bi()).expect("stream 1");
        let maximum = NonZeroUsize::new(64).expect("some");
        let read = now(reader.read_chunk_unpin(maximum)).expect("open");
        assert_eq!(read.expect("data").chunk.len(), 5);
        write(&mut view(&mut same), 3, 2);
        // the peer's feedback goes on too
        lent(&mut set)
            .on_max_stream_data(&mut publish, max_stream_data(0, 6000))
            .expect("raised");
        write(&mut one, 1, 1);
    }
    // the view that ended first comes first
    assert_eq!(pieces(&writer).concat(), [3, 3, 1, 1, 1, 1]);
}

/// Two views of one stream overlap: each keeps the order of its own bytes,
/// and a loan's bytes stay together. A view that takes room again lets the
/// other in between.
#[test]
fn views_that_overlap_each_keep_their_order() {
    let (_set, layer, _intake, _publish) = client(100_000, 100_000);
    let mut writer = open_shared(&layer);
    let mut second = writer.clone();
    {
        let mut one = view(&mut writer);
        let mut two = view(&mut second);
        write(&mut one, 1, 1);
        write(&mut two, 2, 1);
        // hands over what `one` wrote, which comes before what `two` did
        write(&mut one, 1, 20_000);
        write(&mut one, 1, 1);
        write(&mut two, 2, 1);
        drop(two);
        write(&mut one, 1, 1);
    }
    let kept = pieces(&writer).concat();
    assert_eq!(kept.len(), 20_005);
    assert!(kept[..20_001].iter().all(|byte| *byte == 1));
    assert_eq!(kept[20_001..], [2, 2, 1, 1]);
    // a write that begins after both ended comes after both
    write(&mut view(&mut second), 5, 1);
    assert_eq!(pieces(&writer).concat().last(), Some(&5));
}

/// A view holds all the credit there is; a writer that waits for it is woken
/// when the view gives the rest back, with no lock held.
#[test]
fn what_a_view_leaves_wakes_who_waits_for_it() {
    for (stream, connection) in [(10, 1000), (1000, 10)] {
        let (_set, layer, _intake, _publish) = client(stream, connection);
        let mut writer = open_shared(&layer);
        let mut other = if stream == 10 {
            writer.clone()
        } else {
            open_shared(&layer)
        };
        let (seen, waker) = probe(&layer);
        let mut one = view(&mut writer);
        write(&mut one, 1, 3);
        let mut two = view(&mut other);
        let mut input: &[u8] = &[2; 4];
        assert!(try_write(&mut two, &mut input, &waker).is_pending());
        drop(one);
        seen.assert_woken_outside();
        write(&mut two, 2, 4);
        drop(two);
        assert_eq!(layer.shared.connection_send.reserved(), v(7));
    }
}

/// A close beside two views waits for both: what they wrote is in the
/// stream, also what they write after the close while their room lasts, and
/// then no more room is given.
#[test]
fn a_close_waits_for_the_views_that_are_out() {
    let (_set, layer, _intake, _publish) = client(5000, 5000);
    let mut writer = open_shared(&layer);
    let (mut second, mut closes) = (writer.clone(), writer.clone());
    let mut one = view(&mut writer);
    let mut two = view(&mut second);
    write(&mut one, 1, 2);
    write(&mut two, 2, 2);
    closes.close().expect("open");
    write(&mut one, 1, 1);
    drop(one);
    assert_eq!(final_size(&closes), None);
    // a write that begins after the close fails, beside the view too
    let mut input: &[u8] = &[3];
    let mut third = closes.clone();
    let after = try_write(&mut view(&mut third), &mut input, Waker::noop());
    assert!(matches!(after, Poll::Ready(Err(WriteError::Closed))));
    // more than the room the view has
    let mut input = Bytes::from(vec![2; 4000]);
    let more = try_write(&mut two, &mut input, Waker::noop());
    assert!(matches!(more, Poll::Ready(Err(WriteError::Closed))));
    assert_eq!(final_size(&closes), Some(v(5)), "nothing is out any more");
    drop(two);
    assert_eq!(pieces(&closes).concat(), [1, 1, 1, 2, 2]);
}

/// A reset, or the layer's end, drops what a view did not hand over. The view
/// does not learn it before it takes room again; a write that begins after it
/// fails at once, for the same reason. A view that writes nothing more just
/// ends.
#[test]
fn what_ends_the_stream_drops_what_a_view_holds() {
    type End = fn(&mut Set, &mut Publish, &mut SharedWriter);
    let reset_code = ApplicationErrorCode::new(v(1));
    let ended = || WriteError::from(LayerEndedError::new(idle_end()));
    let ends: [(End, Failed); 4] = [
        (
            |_, _, writer| {
                let code = ApplicationErrorCode::new(v(1));
                writer.reset(code).expect("open");
            },
            WriteError::from(StreamResetError::Local {
                reset_code,
                initiated_by: EndSource::Application,
            }),
        ),
        (
            |set, publish, _| {
                lent(set)
                    .on_stop_sending(
                        publish,
                        StopSendingFrame::new(
                            VarIntField::shortest(id(0)),
                            VarIntField::shortest(ApplicationErrorCode::new(v(1))),
                        ),
                    )
                    .expect("open");
            },
            WriteError::from(StreamResetError::ForStopSending {
                reset_code,
                stop_sending_code: reset_code,
            }),
        ),
        (
            |set, publish, _| lent(set).layer_ended(publish, idle_end()),
            ended(),
        ),
        (|set, _, _| lent(set).driver_panicked(idle_end()), ended()),
    ];
    for (end, expected) in ends {
        for writes_on in [false, true] {
            let (mut set, layer, _intake, mut publish) = client(5000, 5000);
            let mut writer = open_shared(&layer);
            let mut other = writer.clone();
            write(&mut view(&mut other), 1, 3);
            let mut one = view(&mut writer);
            write(&mut one, 2, 4);
            end(&mut set, &mut publish, &mut other);
            let mut input: &[u8] = &[3];
            let begun_after = try_write(&mut view(&mut other), &mut input, Waker::noop());
            assert_failed(begun_after, &expected);
            if writes_on {
                write(&mut one, 2, 4);
                let mut input = Bytes::from(vec![2; 2000]);
                let next = try_write(&mut one, &mut input, Waker::noop());
                assert_failed(next, &expected);
                assert_eq!(input.len(), 2000);
            }
            drop(one);
            assert_eq!(other.share.part.lock().sender.written_end(), v(3));
        }
    }
}

#[track_caller]
fn assert_failed(written: Poll<Result<usize, Failed>>, expected: &Failed) {
    let Poll::Ready(Err(error)) = written else {
        panic!("the write goes on");
    };
    assert_eq!(format!("{error:?}"), format!("{expected:?}"));
}

/// The view writes with the options it was made with, also through a borrow
/// of the writer that has its own.
#[test]
fn a_view_writes_with_its_options() {
    let (_set, layer, _intake, _publish) = client(5000, 5000);
    let mut writer = open_shared(&layer);
    let urgent = Urgency::new(0).expect("an urgency");
    write(&mut view(&mut writer), 1, 2);
    {
        let mut borrowed = writer.borrow_with_send_options(urgent, AnyActiveLinkPath);
        let mut input: &[u8] = &[2; 2];
        let cx = &mut Context::from_waker(Waker::noop());
        let written = Pin::new(&mut borrowed).poll_write(cx, &mut input, &());
        assert!(written.is_ready() && input.is_empty());
    }
    // other options, so another piece
    assert_eq!(pieces(&writer), [[1; 2], [2; 2]]);
}

#[test]
fn publisher_preparation_panics_keep_the_loan_and_finish_close() {
    for fail in [&FAIL_CLONE, &FAIL_HOLD] {
        for mode in 0..3 {
            let (mut set, layer, _, mut publish) = client(5000, 5000);
            let mut writer = open_shared(&layer);
            let mut closer = writer.clone();
            let mut held = Some(view(&mut writer));
            write(held.as_mut().unwrap(), 7, 6);
            closer.close().unwrap();
            fail.set(true);
            let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match mode {
                0 => drop(held.take()),
                1 => {
                    let _ = try_write(
                        held.as_mut().unwrap(),
                        &mut Bytes::from(vec![8; 2048]),
                        Waker::noop(),
                    );
                }
                _ => {
                    let options = SendOptions::new(Urgency::new(1).unwrap(), AnyActiveLinkPath);
                    let _ = <SharedWriter as Write<_>>::poll_write(
                        Pin::new(held.as_mut().unwrap()),
                        &mut Context::from_waker(Waker::noop()),
                        &mut &b"x"[..],
                        &options,
                    );
                }
            }));
            assert!(panic.is_err());
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(held)));
            fail.set(false);
            assert_eq!(pieces(&closer), [[7; 6]]);
            assert_eq!(final_size(&closer), Some(v(6)));
            let sent = closer.share.part.lock().send_all();
            for summary in sent {
                lent(&mut set)
                    .on_frame_delivered(&mut publish, StreamSetFrameSummary::Stream(summary));
            }
            assert_eq!(layer.shared.send_buffer_budget.used(), 0);
        }
    }
}

#[test]
fn persistent_clone_failure_during_fill_unwind_returns_the_loan() {
    let (mut set, layer, _, mut publish) = client(5000, 5000);
    let mut writer = open_shared(&layer);
    let mut closer = writer.clone();
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut held = view(&mut writer);
        write(&mut held, 7, 6);
        closer.close().unwrap();
        try_fill(&mut held, 1, |_| -> Result<(), ()> {
            FAIL_CLONE.set(true);
            panic!("fill")
        });
    }))
    .unwrap_err();
    FAIL_CLONE.set(false);
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"fill"));
    assert_eq!(pieces(&closer), [[7; 6]]);
    assert_eq!(final_size(&closer), Some(v(6)));
    let sent = closer.share.part.lock().send_all();
    for summary in sent {
        lent(&mut set).on_frame_delivered(&mut publish, StreamSetFrameSummary::Stream(summary));
    }
    assert_eq!(layer.shared.send_buffer_budget.used(), 0);
}

#[test]
fn last_writer_survives_persistent_clone_failure_during_fill_unwind() {
    let (_set, layer, _, _) = client(5000, 5000);
    let mut part = None;
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (writer, reader) = layer.try_open_bi().unwrap();
        let mut writer = IntoShared::<SyncShare>::into_shared(writer);
        part = Some((writer.share.part.clone(), reader.part.clone()));
        let mut held = view(&mut writer);
        write(&mut held, 7, 6);
        try_fill(&mut held, 1, |_| -> Result<(), ()> {
            FAIL_CLONE.set(true);
            panic!("fill")
        });
    }))
    .unwrap_err();
    FAIL_CLONE.set(false);
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"fill"));
    let (part, reader) = part.unwrap();
    assert!(!reader.is_held());
    assert!(reader.lock().receiver.pending_stop().is_some());
    let end = part.lock();
    assert_eq!(end.sender.written_end(), v(6));
    assert!(matches!(
        end.sender.end_state(),
        sakuya_stream_v1::send::SendEndState::Reset { .. }
    ));
    assert_eq!(layer.shared.send_buffer_budget.used(), 0);
}

#[test]
fn explicit_fill_then_default_fill_keeps_options_separate() {
    let (_set, layer, _, _) = client(5000, 5000);
    let mut writer = open_shared(&layer);
    let urgent = Urgency::new(0).unwrap();
    assert_ne!(urgent, Urgency::default());
    {
        let mut view = view(&mut writer);
        let filled =
            <SharedWriter as WriteLent<SendOptions<Urgency, AnyActiveLinkPath>>>::poll_write_lent(
                Pin::new(&mut view),
                &mut Context::from_waker(Waker::noop()),
                NonZeroUsize::MIN,
                |buf| {
                    buf.buffer().put_u8(1);
                    Ok::<_, ()>(Filled {
                        value: (),
                        options: SendOptions::new(urgent, AnyActiveLinkPath),
                    })
                },
            );
        assert!(matches!(
            filled,
            Poll::Ready(Ok(Some(LentOutcome::Kept(_))))
        ));
        fill(&mut view, 2, 1);
    }
    let mut end = writer.share.part.lock();
    for (expected, byte) in [(urgent, 1), (Urgency::default(), 2)] {
        assert_eq!(
            *end.sender
                .next_segment(&AnyActiveLinkPath)
                .unwrap()
                .marker
                .parameters(),
            expected
        );
        assert_eq!(
            end.sender
                .select(&AnyActiveLinkPath, 5)
                .unwrap()
                .bytes
                .as_ref(),
            [byte]
        );
    }
}

#[test]
fn flush_returns_the_loan_before_the_visit_ends() {
    let (_set, layer, _intake, _publish) = client(100_000, 100_000);
    let mut writer = open_shared(&layer);
    let other = writer.clone();
    let mut view = view(&mut writer);
    write(&mut view, 1, 3);
    assert!(pieces(&other).is_empty());
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(matches!(
        <SharedWriter as nitori_io::Flush>::poll_flush(Pin::new(&mut view), cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(pieces(&other), [[1; 3]]);
    drop(view);
    assert_eq!(pieces(&other), [[1; 3]]);
}
