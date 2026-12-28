//! Writing into storage the set lends: the connection is not borrowed while
//! it is filled.

use bytes::BufMut as _;
use kasen_handshake::role;
use nitori_io::{Filled, LentBuffer, LentOutcome, ReadHostExt as _};
use nitori_sync::{IntoShared, LocalShare};

use super::{ends::Layer, *};
use crate::v1::application_handles::stream::{CloseStream as _, StreamSendOptions, StreamWriter};

fn poll_lent<T, A, E>(
    writer: &mut StreamWriter<E>,
    waker: &Waker,
    fill: impl for<'l> FnOnce(&mut LentBuffer<&'l mut bytes::BytesMut>) -> Result<T, A>,
) -> Poll<LentOutcome<(), T, A>>
where
    E: StreamSendOptions,
    StreamWriter<E>: nitori_call::Receiver<Family = StreamWriter<E>>
        + Unpin
        + for<'v> nitori_io::WriteLent<
            (),
            Buffer<'v> = &'v mut bytes::BytesMut,
            Report = (),
            Error: core::fmt::Debug,
        >,
{
    let fill = |lent: &mut LentBuffer<&mut bytes::BytesMut>| {
        fill(lent).map(|value| Filled { value, options: () })
    };
    Pin::new(writer)
        .poll_write_lent(
            &mut Context::from_waker(waker),
            NonZeroUsize::new(64).unwrap(),
            fill,
        )
        .map(|result| {
            result
                .expect("the write goes on")
                .expect("something is lent")
        })
}

fn count<T, A>(outcome: Poll<LentOutcome<(), T, A>>) -> Option<usize> {
    match outcome {
        Poll::Ready(LentOutcome::Kept(segment)) => Some(segment.count.get()),
        _ => None,
    }
}

/// An echo: what the peer sent is read into the storage of the stream's own
/// writing side.
#[test]
fn a_fill_reads_from_the_same_connection() {
    let layer = Layer::new();
    layer.data(1, 4, false);
    let (mut writer, mut reader) = layer.accepted_bi::<role::Client>();
    let outcome = poll_lent(&mut writer, Waker::noop(), |lent| {
        let read = core::pin::pin!(reader.read_unpin(lent.buffer()))
            .poll(&mut Context::from_waker(Waker::noop()));
        match read {
            Poll::Ready(Ok(Some(segment))) => Ok(segment.count.get()),
            _ => Err(()),
        }
    });
    assert_eq!(count(outcome), Some(4));
}

/// A fill that panics or gives up leaves the stream as it was.
#[test]
fn a_fill_that_panics_or_gives_up_leaves_nothing() {
    let layer = Layer::new();
    let (mut writer, _reader) = layer.try_open_bi().expect("a stream");
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        poll_lent(&mut writer, Waker::noop(), |lent| -> Result<(), ()> {
            lent.buffer().put_bytes(1, 5);
            panic!("the fill panics")
        })
    }));
    assert!(unwound.is_err());
    let gave_up = poll_lent(&mut writer, Waker::noop(), |_| Err::<(), _>("up"));
    assert_eq!(gave_up, Poll::Ready(LentOutcome::GaveUp("up")));
    assert_eq!(layer.reserved(), VarInt::ZERO);
}

/// A stream closed through a copy of the writer while the storage is filled
/// takes what was put there, and ends after it.
#[test]
fn a_stream_closed_while_it_is_filled_ends_after_the_write() {
    let layer = Layer::new();
    let (writer, _reader) = layer.try_open_bi().expect("a stream");
    let mut writer = IntoShared::<LocalShare>::into_shared(writer);
    let mut other = writer.clone();
    let outcome = poll_lent(&mut writer, Waker::noop(), |lent| {
        other.close().expect("open");
        lent.buffer().put_bytes(1, 5);
        Ok::<_, ()>(())
    });
    assert_eq!(count(outcome), Some(5));
    let sent = layer.sent(writer.stream_id());
    assert_eq!((sent.offset, sent.len, sent.fin), (VarInt::ZERO, 5, true));
    assert!(matches!(
        core::pin::pin!(writer.flush()).poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok(()))
    ));
    let next = Pin::new(&mut writer).poll_write(
        &mut Context::from_waker(Waker::noop()),
        &mut Bytes::from_static(b"x"),
        &(),
    );
    assert!(matches!(next, Poll::Ready(Err(WriteError::Closed))));
}

/// The layer ends while the storage is filled: the write is taken, and what
/// follows tells of the end.
#[test]
fn a_layer_that_ends_while_storage_is_filled_is_told_afterwards() {
    let layer = Layer::new();
    let (mut writer, _reader) = layer.try_open_bi().expect("a stream");
    let outcome = poll_lent(&mut writer, Waker::noop(), |lent| {
        lent.buffer().put_bytes(1, 5);
        layer.end(LayerEnd::ZeroRttRejected);
        Ok::<_, ()>(())
    });
    assert_eq!(count(outcome), Some(5));
    assert!(writer.close().is_err());
}
