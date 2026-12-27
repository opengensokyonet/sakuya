//! What was received and not read stays in the state the queues share: it is
//! not moved as the layer ends.

use super::*;

/// A share of the queues and the layer's record read the same datagrams,
/// in order and each once, before and after the layer ended; then the
/// share reports the end, and the record has nothing.
#[test]
fn the_record_and_the_queues_read_the_same_unread_datagrams() {
    let (mut queues, _core, handle) = receiving(DatagramQueueBounds::default());
    let mut record = lent(&mut queues).remains();
    for data in [&b"one"[..], b"two", b"three", b"four"] {
        lent(&mut queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(data));
    }
    assert_eq!(
        record.pop_received().map(|datagram| datagram.value),
        Some(Bytes::from_static(b"one"))
    );
    lent(&mut queues).layer_ended(&mut Publisher::default(), idle());
    let mut late = lent(&mut queues).remains();
    assert_eq!(recv(&handle), Poll::Ready(Ok(Bytes::from_static(b"two"))));
    assert_eq!(
        record.pop_received().map(|datagram| datagram.value),
        Some(Bytes::from_static(b"three"))
    );
    assert_eq!(
        late.pop_received().map(|datagram| datagram.value),
        Some(Bytes::from_static(b"four"))
    );
    assert!(matches!(recv(&handle), Poll::Ready(Err(error)) if *error.end() == idle()));
    assert_eq!(record.pop_received(), None);
}

/// The record alone keeps what was not read once the queues are gone with
/// the layer.
#[test]
fn the_record_keeps_what_was_unread_once_the_queues_are_gone() {
    let (mut queues, _core, handle) = receiving(bounds(
        2 * crate::RECEIVE_DATAGRAM_OVERHEAD + 12,
        DatagramOverflow::RejectNew,
    ));
    let mut record = lent(&mut queues).remains();
    for data in [&b"one"[..], b"two", b"three"] {
        lent(&mut queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(data));
    }
    lent(&mut queues).layer_ended(&mut Publisher::default(), idle());
    drop((queues, handle));
    assert_eq!(record.dropped(), 1);
    assert_eq!(
        record.pop_received().map(|datagram| datagram.value),
        Some(Bytes::from_static(b"one"))
    );
    assert_eq!(
        record.pop_received().map(|datagram| datagram.value),
        Some(Bytes::from_static(b"two"))
    );
    assert_eq!(record.pop_received(), None);
}
