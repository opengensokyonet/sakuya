//! The writes of one poll through a view of the writer: the connection is not
//! borrowed between them, and what they wrote is in the stream once the view
//! is dropped.

use bytes::{Buf, BufMut as _, Bytes};
use kasen_handshake::role;
use nitori_call::ReceiverFamily;
use nitori_io::{Filled, LentOutcome, ReadHostExt as _, Write, WriteLent};
use nitori_sync::{IntoShared, LocalShare};

use super::{
    ends::{Layer, Writer},
    *,
};
use crate::v1::application_handles::stream::CloseStream as _;

type SharedWriter = <Writer as IntoShared<LocalShare>>::Shared;
type View<'v> = <SharedWriter as ReceiverFamily>::ReceiverView<'v>;
type Failed = <SharedWriter as Write<()>>::Error;

fn open_shared(layer: &Layer) -> SharedWriter {
    let (writer, _reader) = layer.try_open_bi().expect("a stream");
    IntoShared::<LocalShare>::into_shared(writer)
}

fn view(writer: &mut SharedWriter) -> View<'_> {
    nitori_call::Receiver::view(core::pin::Pin::new(writer))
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

/// Writes `count` bytes in one piece.
fn write(view: &mut View<'_>, count: usize) {
    let mut input = Bytes::from(vec![1; count]);
    let written = try_write(view, &mut input, Waker::noop());
    assert!(matches!(written, Poll::Ready(Ok(taken)) if taken == count));
}

/// Small writes go out in one frame, and are published once, when the view
/// ends; what the stream has due is looked at only then.
#[test]
fn small_writes_of_a_view_reach_the_stream_as_one_piece() {
    let layer = Layer::new();
    let mut writer = open_shared(&layer);
    layer.seen();
    DATA_DUE_CALLS.set(0);
    {
        let mut view = view(&mut writer);
        for _ in 0..10 {
            write(&mut view, 2);
            let cx = &mut Context::from_waker(Waker::noop());
            let lent = <SharedWriter as WriteLent<()>>::poll_write_lent(
                Pin::new(&mut view),
                cx,
                NonZeroUsize::MIN,
                |lent| {
                    lent.buffer().put_u8(2);
                    Ok::<_, ()>(Filled {
                        value: (),
                        options: (),
                    })
                },
            );
            assert!(matches!(lent, Poll::Ready(Ok(Some(LentOutcome::Kept(_))))));
        }
        assert!(layer.seen().is_empty());
        assert_eq!(DATA_DUE_CALLS.get(), 0);
    }
    assert_eq!(DATA_DUE_CALLS.get(), 1);
    assert_eq!(layer.seen().len(), 1);
    assert_eq!(layer.reserved(), v(30));
    let sent = layer.sent(writer.stream_id());
    assert_eq!((sent.offset, sent.len, sent.fin), (VarInt::ZERO, 30, false));
}

/// Between two writes of a view, and while one is filled, the application
/// reads, writes and opens streams of the connection.
#[test]
fn a_view_leaves_the_connection_to_others() {
    let layer = Layer::new();
    layer.data(1, 4, false);
    let (_, mut reader) = layer.accepted_bi::<role::Client>();
    let mut writer = open_shared(&layer);
    {
        let mut one = view(&mut writer);
        write(&mut one, 3);
        write(&mut view(&mut open_shared(&layer)), 4);
        let cx = &mut Context::from_waker(Waker::noop());
        let wanted = NonZeroUsize::new(20).unwrap();
        let echoed = <SharedWriter as WriteLent<()>>::poll_write_lent(
            Pin::new(&mut one),
            cx,
            wanted,
            |lent| {
                let read = core::pin::pin!(reader.read_unpin(lent.buffer()))
                    .poll(&mut Context::from_waker(Waker::noop()));
                assert!(matches!(read, Poll::Ready(Ok(Some(_)))));
                Ok::<_, ()>(Filled {
                    value: (),
                    options: (),
                })
            },
        );
        let Poll::Ready(Ok(Some(LentOutcome::Kept(segment)))) = echoed else {
            panic!("the data is there");
        };
        assert_eq!(segment.count.get(), 4);
    }
    let sent = layer.sent(writer.stream_id());
    assert_eq!((sent.offset, sent.len), (VarInt::ZERO, 7));
}

/// Without room a write of the view waits, holding nothing, and is woken.
#[test]
fn a_view_without_room_waits_and_holds_nothing() {
    let layer = Layer::new();
    let mut writer = open_shared(&layer);
    let (wakes, waker) = counting();
    {
        let mut view = view(&mut writer);
        // the peer grants the stream 40 bytes
        write(&mut view, 30);
        write(&mut view, 10);
        let mut input: &[u8] = &[3; 5];
        layer.seen();
        assert!(try_write(&mut view, &mut input, &waker).is_pending());
        assert_eq!(layer.reserved(), v(40));
        // what it wrote is in the stream while it waits
        assert!(!layer.seen().is_empty());
    }
    layer.allow_data(writer.stream_id(), 60);
    assert!(wakes.0.load(Ordering::Relaxed) > 0);
    write(&mut view(&mut writer), 5);
    assert_eq!(layer.reserved(), v(45));
}

/// A stream closed while a view is out takes what the view writes, and ends
/// after it.
#[test]
fn a_close_waits_for_a_view() {
    let layer = Layer::new();
    let mut writer = open_shared(&layer);
    let mut other = writer.clone();
    {
        let mut view = view(&mut writer);
        write(&mut view, 3);
        other.close().expect("open");
        write(&mut view, 2);
    }
    let sent = layer.sent(other.stream_id());
    assert_eq!((sent.offset, sent.len, sent.fin), (VarInt::ZERO, 5, true));
}

/// Two views of one stream overlap: the stream takes what each wrote as the
/// view ends, and a close beside them waits for both.
#[test]
fn a_close_waits_for_both_views_that_overlap() {
    let layer = Layer::new();
    let mut writer = open_shared(&layer);
    let (mut second, mut closes) = (writer.clone(), writer.clone());
    let mut one = view(&mut writer);
    // the peer grants the stream 40 bytes, and the first view takes them all
    write(&mut one, 3);
    let mut two = view(&mut second);
    let (wakes, waker) = counting();
    let mut input: &[u8] = &[2; 4];
    assert!(try_write(&mut two, &mut input, &waker).is_pending());
    layer.allow_data(closes.stream_id(), 80);
    assert!(wakes.0.load(Ordering::Relaxed) > 0);
    write(&mut two, 4);
    closes.close().expect("open");
    drop(two);
    let sent = layer.sent(closes.stream_id());
    assert_eq!((sent.offset, sent.len, sent.fin), (VarInt::ZERO, 4, false));
    drop(one);
    let sent = layer.sent(closes.stream_id());
    assert_eq!((sent.offset, sent.len, sent.fin), (v(4), 3, true));
}

/// A reset, or the layer's end, drops what a view did not hand over; a panic
/// between two writes does not.
#[test]
fn what_a_view_holds_is_dropped_with_the_stream_and_kept_by_a_panic() {
    let ends: [fn(&Layer, &mut SharedWriter); 2] = [
        |_, writer| {
            let code = ApplicationErrorCode::new(v(1));
            crate::v1::application_handles::stream::ResetStream::reset(writer, code).expect("open");
        },
        |layer, _| layer.end(LayerEnd::ZeroRttRejected),
    ];
    for (end, writes_on) in ends.into_iter().flat_map(|end| [(end, false), (end, true)]) {
        let layer = Layer::new();
        let mut writer = open_shared(&layer);
        let mut other = writer.clone();
        let mut one = view(&mut writer);
        write(&mut one, 3);
        end(&layer, &mut other);
        if writes_on {
            write(&mut one, 3);
            let mut input = Bytes::from(vec![2; 2000]);
            let next = try_write(&mut one, &mut input, Waker::noop());
            assert!(matches!(next, Poll::Ready(Err(_))));
            assert_eq!(input.len(), 2000);
        }
        drop(one);
        assert_eq!(layer.reserved(), VarInt::ZERO);
        let mut input: &[u8] = &[3];
        let begun_after = try_write(&mut view(&mut other), &mut input, Waker::noop());
        assert!(matches!(begun_after, Poll::Ready(Err(_))));
    }

    let layer = Layer::new();
    let mut writer = open_shared(&layer);
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut view = view(&mut writer);
        write(&mut view, 3);
        panic!("between two writes")
    }));
    assert!(unwound.is_err());
    assert_eq!(layer.sent(writer.stream_id()).len, 3);
}

#[test]
fn flush_publishes_a_short_write_before_the_visit_ends() {
    let layer = Layer::new();
    let mut writer = open_shared(&layer);
    let id = writer.stream_id();
    layer.seen();
    let mut view = view(&mut writer);
    write(&mut view, 3);
    assert!(layer.seen().is_empty());
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(matches!(
        <SharedWriter as nitori_io::Flush>::poll_flush(Pin::new(&mut view), cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(layer.sent(id).len, 3);
    write(&mut view, 2);
    drop(view);
    assert_eq!(layer.sent(id).offset, v(3));
}
