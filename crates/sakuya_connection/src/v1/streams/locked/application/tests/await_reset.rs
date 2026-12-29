//! Waiting for the peer to reset a stream without reading it, and whether the
//! reading of a stream ended.

use crate::v1::application_handles::stream::ResetWhen;
use nitori_sync::LocalShare;
use sakuya_stream_v1::receive::read::ReadError;
use sakuya_wire_v1::frame::reset_stream::ResetStreamFrame;

use super::*;
use crate::v1::application_handles::stream::{AbortReading, PeerReceive, ReadProgress};

fn code(value: u32) -> ApplicationErrorCode {
    ApplicationErrorCode::new(v(value))
}

fn reset(set: &mut Set, publish: &mut Publish, stream: u32, final_size: u32) {
    let frame = ResetStreamFrame::new(
        VarIntField::shortest(id(stream)),
        VarIntField::shortest(code(2)),
        VarIntField::shortest(v(final_size)),
    );
    lent(set).on_reset_stream(publish, frame).expect("taken");
}

fn data(set: &mut Set, publish: &mut Publish, frame: StreamFrame<&'static [u8]>) {
    lent(set)
        .on_stream_frame(publish, EncryptionLevel::OneRtt, frame)
        .expect("taken");
}

#[test]
fn a_reset_wakes_the_wait_and_leaves_the_data_to_read() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let (_writer, mut reader) = layer.try_open_bi().expect("a stream");
    let (wakes, waker) = counting();
    let mut cx = Context::from_waker(&waker);
    data(&mut set, &mut publish, stream_frame(0, 0, 10));
    assert!(reader.poll_peer_reset(&mut cx, ResetWhen::Any).is_pending());
    assert_eq!(wakes.count(), 0);
    reset(&mut set, &mut publish, 0, 20);
    assert_eq!(wakes.count(), 1);
    assert!(matches!(
        reader.poll_peer_reset(&mut cx, ResetWhen::Any),
        Poll::Ready(Ok(Some(reset))) if reset.code == code(2)
    ));
    assert!(!reader.reading_ended().unwrap());
    let chunk = now(reader.read_chunk_unpin(NonZeroUsize::MAX))
        .expect("the data goes first")
        .expect("data");
    assert_eq!(chunk.chunk.len(), 10);
    assert!(matches!(
        now(reader.read_chunk_unpin(NonZeroUsize::MAX)),
        Err(ReadError::Reset { .. })
    ));
    assert!(reader.reading_ended().unwrap());
}

/// The normal end leaves it waiting without waking it, and the end of the layer
/// ends it.
#[test]
fn a_normal_end_leaves_it_waiting_until_the_layer_ends() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let (_writer, mut reader) = layer.try_open_bi().expect("a stream");
    let (wakes, waker) = counting();
    let mut cx = Context::from_waker(&waker);
    assert!(reader.poll_peer_reset(&mut cx, ResetWhen::Any).is_pending());
    data(&mut set, &mut publish, fin_frame(0, 0, 10));
    assert!(reader.poll_peer_reset(&mut cx, ResetWhen::Any).is_pending());
    assert!(!reader.reading_ended().unwrap());
    let before = wakes.count();
    lent(&mut set).layer_ended(&mut publish, idle_end());
    assert_eq!(wakes.count(), before + 1);
    assert!(matches!(
        reader.poll_peer_reset(&mut cx, ResetWhen::Any),
        Poll::Ready(Err(_))
    ));
    assert!(reader.reading_ended().is_err());
}

/// One share waits and another abandons reading; both know that it ended.
#[test]
fn abandonment_does_not_resolve_a_peer_wait() {
    let (_set, layer, _intake, _publish) = client(100, 1000);
    let (_writer, reader) = layer.try_open_bi().expect("a stream");
    let mut waiting = IntoShared::<SyncShare>::into_shared(reader);
    let mut other = waiting.clone();
    let (wakes, waker) = counting();
    let mut cx = Context::from_waker(&waker);
    assert!(
        waiting
            .poll_peer_reset(&mut cx, ResetWhen::Any)
            .is_pending()
    );
    other.abort_reading(code(7));
    assert_eq!(wakes.count(), 0);
    assert!(matches!(
        waiting.poll_peer_reset(&mut cx, ResetWhen::Any),
        Poll::Pending
    ));
    assert!(waiting.reading_ended().unwrap() && other.reading_ended().unwrap());
}

/// The end one share read is known through another, also once the stream was
/// reclaimed.
#[test]
fn a_share_knows_that_another_read_the_end() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    data(&mut set, &mut publish, fin_frame(3, 0, 10));
    let reader = now(layer.accept_uni()).expect("a stream");
    let mut reading = IntoShared::<SyncShare>::into_shared(reader);
    let mut kept = reading.clone();
    for last in [false, true] {
        assert!(!kept.reading_ended().unwrap());
        let read = now(reading.read_chunk_unpin(NonZeroUsize::MAX)).expect("read");
        assert_eq!(read.is_none(), last);
    }
    assert!(is_reclaimed(&set, 3));
    assert!(kept.reading_ended().unwrap());
    assert_eq!(
        kept.poll_peer_reset(&mut Context::from_waker(Waker::noop()), ResetWhen::Any),
        Poll::Ready(Ok(None))
    );
}

/// Reclaimed FINs no longer retain a task. Layer errors still take precedence.
#[test]
fn the_layers_end_ends_the_wait_on_a_reclaimed_stream() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    data(&mut set, &mut publish, fin_frame(3, 0, 10));
    let reader = now(layer.accept_uni()).expect("a stream");
    let mut reading = IntoShared::<SyncShare>::into_shared(reader);
    let mut kept = reading.clone();
    assert!(
        now(reading.read_chunk_unpin(NonZeroUsize::MAX))
            .expect("read")
            .is_some()
    );
    assert!(
        now(reading.read_chunk_unpin(NonZeroUsize::MAX))
            .expect("read")
            .is_none()
    );
    assert!(is_reclaimed(&set, 3));
    assert!(kept.reading_ended().unwrap());

    let (wakes, waker) = counting();
    assert_eq!(
        kept.poll_peer_reset(&mut Context::from_waker(&waker), ResetWhen::Any),
        Poll::Ready(Ok(None))
    );
    drop(waker);
    assert_eq!(Arc::strong_count(&wakes), 1);

    lent(&mut set).layer_ended(&mut publish, idle_end());
    assert_eq!(wakes.count(), 0);
    assert_eq!(Arc::strong_count(&wakes), 1);
    assert!(matches!(
        kept.poll_peer_reset(&mut Context::from_waker(Waker::noop()), ResetWhen::Any),
        Poll::Ready(Err(source)) if source == LayerEndedError::new(idle_end())
    ));
    drop((reading, kept));
    assert!(lock(&set.shared.set).held_receivers.is_empty());
}

/// Reclaimed FINs no longer retain a task. Layer errors still take precedence.
#[test]
fn the_drivers_panic_ends_the_wait_on_a_reclaimed_stream() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    data(&mut set, &mut publish, fin_frame(3, 0, 10));
    let reader = now(layer.accept_uni()).expect("a stream");
    let mut reading = IntoShared::<SyncShare>::into_shared(reader);
    let mut kept = reading.clone();
    assert!(
        now(reading.read_chunk_unpin(NonZeroUsize::MAX))
            .expect("read")
            .is_some()
    );
    assert!(
        now(reading.read_chunk_unpin(NonZeroUsize::MAX))
            .expect("read")
            .is_none()
    );
    assert!(is_reclaimed(&set, 3));

    let (wakes, waker) = counting();
    assert_eq!(
        kept.poll_peer_reset(&mut Context::from_waker(&waker), ResetWhen::Any),
        Poll::Ready(Ok(None))
    );
    drop(waker);
    assert_eq!(Arc::strong_count(&wakes), 1);

    lent(&mut set).driver_panicked(idle_end());
    assert_eq!(wakes.count(), 0);
    assert_eq!(Arc::strong_count(&wakes), 1);
    assert!(matches!(
        kept.poll_peer_reset(&mut Context::from_waker(Waker::noop()), ResetWhen::Any),
        Poll::Ready(Err(source)) if source == LayerEndedError::new(idle_end())
    ));
}

/// Polling the same handle with a new waker drops the earlier waker and wakes
/// only the last one when the stream resets.
#[test]
fn polling_with_a_new_waker_replaces_and_drops_the_earlier_one() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let (_writer, mut reader) = layer.try_open_bi().expect("a stream");
    let (first, first_waker) = counting();
    let (second, second_waker) = counting();
    assert!(
        reader
            .poll_peer_reset(&mut Context::from_waker(&first_waker), ResetWhen::Any)
            .is_pending()
    );
    drop(first_waker);
    assert_eq!(Arc::strong_count(&first), 2);

    assert!(
        reader
            .poll_peer_reset(&mut Context::from_waker(&second_waker), ResetWhen::Any)
            .is_pending()
    );
    drop(second_waker);
    assert_eq!(Arc::strong_count(&first), 1);
    assert_eq!(Arc::strong_count(&second), 2);

    reset(&mut set, &mut publish, 0, 0);
    assert_eq!(first.count(), 0);
    assert_eq!(second.count(), 1);
    assert_eq!(Arc::strong_count(&second), 1);
    assert!(matches!(
        reader.poll_peer_reset(&mut Context::from_waker(Waker::noop()), ResetWhen::Any),
        Poll::Ready(Ok(Some(_)))
    ));
}

/// Dropping a handle that waited withdraws its waker immediately, even while
/// another share keeps the stream alive.
#[test]
fn dropping_a_waiting_share_withdraws_its_waker() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let (_writer, reader) = layer.try_open_bi().expect("a stream");
    let _reading = IntoShared::<SyncShare>::into_shared(reader);
    let mut kept = _reading.clone();

    let (wakes, waker) = counting();
    assert!(
        kept.poll_peer_reset(&mut Context::from_waker(&waker), ResetWhen::Any)
            .is_pending()
    );
    drop(waker);
    assert_eq!(Arc::strong_count(&wakes), 2);

    drop(kept);
    assert_eq!(Arc::strong_count(&wakes), 1);

    reset(&mut set, &mut publish, 0, 0);
    assert_eq!(wakes.count(), 0);
}

/// Normal stream data leaves the last reset waker intact; the layer's end
/// wakes that last waker once and releases it. Reader handles retain their
/// `Clone`, `Send`, `Sync`, and `Unpin` properties.
#[test]
fn last_waker_wakes_once_on_layer_end_and_reader_traits_hold() {
    fn assert_exclusive<T: Send + Sync + Unpin>(_: &T) {}
    fn assert_shared<T: Clone + Send + Sync + Unpin>(_: &T) {}
    fn assert_local<T: Clone + Unpin>(_: &T) {}

    let (_set, layer, _intake, _publish) = client(100, 1000);
    let (_w1, r1) = layer.try_open_bi().expect("a stream");
    assert_exclusive(&r1);
    let shared = IntoShared::<SyncShare>::into_shared(r1);
    assert_shared(&shared);
    let (_w2, r2) = layer.try_open_bi().expect("another stream");
    let local = IntoShared::<LocalShare>::into_shared(r2);
    assert_local(&local);

    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let (_writer, mut reader) = layer.try_open_bi().expect("a stream");
    let (first, first_waker) = counting();
    let (second, second_waker) = counting();
    assert!(
        reader
            .poll_peer_reset(&mut Context::from_waker(&first_waker), ResetWhen::Any)
            .is_pending()
    );
    drop(first_waker);
    assert!(
        reader
            .poll_peer_reset(&mut Context::from_waker(&second_waker), ResetWhen::Any)
            .is_pending()
    );
    drop(second_waker);

    data(&mut set, &mut publish, stream_frame(0, 0, 5));
    assert_eq!(first.count(), 0);
    assert_eq!(second.count(), 0);
    assert_eq!(Arc::strong_count(&second), 2);

    lent(&mut set).layer_ended(&mut publish, idle_end());
    assert_eq!(first.count(), 0);
    assert_eq!(second.count(), 1);
    assert_eq!(Arc::strong_count(&second), 1);
}

#[test]
fn the_drivers_panic_ends_the_wait() {
    let (mut set, layer, _intake, _publish) = client(100, 1000);
    let (_writer, mut reader) = layer.try_open_bi().expect("a stream");
    let (wakes, waker) = counting();
    let mut cx = Context::from_waker(&waker);
    assert!(reader.poll_peer_reset(&mut cx, ResetWhen::Any).is_pending());
    lent(&mut set).driver_panicked(idle_end());
    assert_eq!(wakes.count(), 1);
    assert!(matches!(
        reader.poll_peer_reset(&mut cx, ResetWhen::Any),
        Poll::Ready(Err(source)) if source == LayerEndedError::new(idle_end())
    ));
    assert!(reader.reading_ended().is_err());
}
