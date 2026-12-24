//! How the layer ended, as told by a writer whose stream was reclaimed
//! before.

use super::*;

/// The driver panicked while it ended the layer for another reason: a writer
/// of a stream reclaimed before tells of the panic, as one of an open stream
/// does.
#[test]
fn a_panic_as_the_layer_ends_is_told_by_every_writer() {
    let (mut set, layer, _intake, mut publish) = client(100, 1000);
    let mut open = layer.try_open_uni().expect("a stream");
    let mut reclaimed = layer.try_open_uni().expect("a stream");
    now(reclaimed.write_all_unpin(Bytes::from_static(b"data"), ())).expect("written");
    reclaimed.close().expect("open");
    send_and_acknowledge(&mut set, &mut publish, &reclaimed);
    assert!(is_reclaimed(&set, 6));
    lent(&mut set).layer_ended(&mut publish, LayerEnd::ZeroRttRejected);
    lent(&mut set).driver_panicked(idle_end());
    for writer in [&mut open, &mut reclaimed] {
        assert!(matches!(
            writer.close(),
            Err(CloseError::LayerEnded { source }) if *source.end() == idle_end()
        ));
        assert!(matches!(
            now(writer.flush()),
            Err(FlushError::LayerEnded { source }) if *source.end() == idle_end()
        ));
    }
}
