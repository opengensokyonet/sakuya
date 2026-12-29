//! Waiting for the acknowledgment of what a stream sent.

use crate::v1::application_handles::stream::{SendProgress, SendTarget};

use super::*;

/// One poll of a wait for the reliable part of the stream of `held`.
fn poll_reliable(
    set: &mut TestSet,
    held: StreamId,

    waker: &Waker,
) -> Poll<Result<VarInt, LayerEndedError<()>>> {
    lent(set)
        .poll_send(
            held,
            &mut Context::from_waker(waker),
            SendTarget::Confirmation,
        )
        .map_ok(|p| match p {
            SendProgress::Confirmed { final_size, .. } => final_size,
            _ => panic!(),
        })
}

/// The set reclaimed what it keeps of the stream; its writer still gets the
/// size.
#[test]
fn a_reclaimed_stream_keeps_its_reliable_size() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    reclaimed_peer_stream(&mut set, &mut watched);
    assert_eq!(
        poll_reliable(&mut set, id(1), Waker::noop()),
        Poll::Ready(Ok(v(3)))
    );
}

/// The layer's end and the driver's panic reach the waits of every stream.
#[test]
fn the_end_of_the_layer_ends_the_waits_of_every_stream() {
    let ended: fn(&mut TestSet, &mut Watched) = |set, watched| {
        lent(set).layer_ended(&mut watched.publisher, LayerEnd::ZeroRttRejected);
    };
    let panicked: fn(&mut TestSet, &mut Watched) =
        |set, _| lent(set).driver_panicked(LayerEnd::ZeroRttRejected);
    for end in [ended, panicked] {
        let mut set = client_set(500, 1000);
        let mut watched = Watched::new();
        let mut waits = [(); 2].map(|()| {
            let held = open(&mut set, &mut watched);
            let (wakes, waker) = counting();

            assert!(poll_reliable(&mut set, held, &waker).is_pending());
            (held, wakes, waker)
        });
        end(&mut set, &mut watched);
        for (held, wakes, waker) in &mut waits {
            assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
            assert_eq!(
                poll_reliable(&mut set, *held, waker),
                Poll::Ready(Err(LayerEndedError::new(LayerEnd::ZeroRttRejected)))
            );
        }
    }
}
