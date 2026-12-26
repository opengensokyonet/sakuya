//! Abandoning the reading of a stream whose reader another task still holds.

use sakuya_stream_v1::receive::read::ReadError;

use super::*;
use crate::v1::application_handles::stream::AbortReading;

fn code(value: u32) -> ApplicationErrorCode {
    ApplicationErrorCode::new(v(value))
}

/// The data not read is dropped, the read that waits through another share is
/// woken, and every share reads the caller's code.
#[test]
fn abandoning_wakes_the_other_readers_and_drops_what_was_not_read() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let (_writer, reader) = layer.try_open_bi().expect("a stream");
    let mut first = IntoShared::<SyncShare>::into_shared(reader);
    let second = first.clone();
    let (wakes, waker) = counting();
    let mut cx = Context::from_waker(&waker);
    assert!(
        second
            .access()
            .poll_read_chunk(&mut None, &mut cx, NonZeroUsize::MAX)
            .is_pending()
    );
    first.abort_reading(code(7));
    assert_eq!(wakes.count(), 1);
    // what still arrives is not read either
    lent(&mut set)
        .on_stream_frame(
            &mut publish,
            EncryptionLevel::OneRtt,
            stream_frame(0, 0, 10),
        )
        .expect("taken");
    for reader in [&first, &second] {
        assert!(matches!(
            reader.access().poll_read_chunk(&mut None, &mut cx, NonZeroUsize::MAX),
            Poll::Ready(Err(ReadError::Abandoned { code: read })) if read == code(7)
        ));
    }
}

/// Once the layer ended there is nothing to abandon: a read gives the layer's
/// end, not the code.
#[test]
fn abandoning_after_the_layers_end_does_nothing() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let (_writer, mut reader) = layer.try_open_bi().expect("a stream");
    lent(&mut set).layer_ended(&mut publish, LayerEnd::ZeroRttRejected);
    reader.abort_reading(code(7));
    assert!(matches!(
        reader.access().poll_read_chunk(
            &mut None,
            &mut Context::from_waker(Waker::noop()),
            NonZeroUsize::MAX
        ),
        Poll::Ready(Err(ReadError::LayerEnded { .. }))
    ));
}
