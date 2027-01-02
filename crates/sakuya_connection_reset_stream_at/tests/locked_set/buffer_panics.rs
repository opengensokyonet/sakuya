//! A stricter reset threshold survives a panic during reliable delivery.
//! A later frame shortens the prefix and wakes the original registration.

use core::pin::pin;
use sakuya_connection::v1::application_handles::stream::{PeerReceive as _, ResetWhen};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Mutex, atomic::Ordering},
};

use bytes::{BufMut, buf::UninitSlice};
use kasen_handshake::role;
use nitori_io::PollReadExt as _;
use nitori_sync::{IntoShared, LocalShare, SyncShare};
use sakuya_connection::{
    send_strategy::ranked::KeyIntentTicket,
    v1::{
        application_handles::{layer_call::LayerCall, stream_layer::ApplicationStreams},
        events::NoEvents,
        streams::owned::{OwnedStreamSet, OwnedStreamSetConfig},
    },
};

use super::{
    await_reset::{Layer, Wakes},
    publisher_panics::{Reentrant, resets},
    *,
};

/// Room that panics when it is asked how much is left once bytes were put
/// into it.
struct PanickingBuffer {
    room: [u8; 64],
    filled: usize,
}

impl PanickingBuffer {
    fn new() -> Self {
        Self {
            room: [0; 64],
            filled: 0,
        }
    }
}

#[allow(unsafe_code)]
// SAFETY: `chunk_mut` gives the rest of the room after what was filled, and
// `remaining_mut`, when it returns, all of it.
unsafe impl BufMut for PanickingBuffer {
    fn remaining_mut(&self) -> usize {
        assert!(self.filled == 0, "the buffer panics");
        self.room.len()
    }

    unsafe fn advance_mut(&mut self, count: usize) {
        self.filled += count;
    }

    fn chunk_mut(&mut self) -> &mut UninitSlice {
        UninitSlice::new(&mut self.room[self.filled..])
    }

    fn put_slice(&mut self, bytes: &[u8]) {
        self.chunk_mut()[..bytes.len()].copy_from_slice(bytes);
        self.filled += bytes.len();
    }
}

/// A share waits for the reset, and another reads the reliable part, all of
/// it, into the buffer that panics. `$waker` gives the waker of the wait, from
/// the count of its wakes and the share that waits.
macro_rules! reset_precedes_read_panic {
    ($layer:expr, $Set:ty, $Ij:ty, $Share:ty, $waker:expr) => {{
        let layer: Layer<$Set> = $layer;
        layer.data();
        let accept = LayerCall::new(
            layer.clone(),
            <$Set as ApplicationStreams<Layer<$Set>, $Ij, role::Client>>::accept_bi(),
        );
        let Poll::Ready(Ok((_writer, reader))) = pin!(accept).poll(&mut context()) else {
            panic!("the peer opened a stream");
        };
        let mut waiting = IntoShared::<$Share>::into_shared(reader);
        let mut reading = waiting.clone();
        let wakes = Arc::new(Wakes::default());
        let waker: Waker = $waker(Arc::clone(&wakes), &waiting);
        let mut cx = Context::from_waker(&waker);
        resets(&layer);
        let lower = ResetWhen::OwedBelow(sakuya_var_int::VarInt::from_u32(10));
        assert!(waiting.poll_peer_reset(&mut cx, lower).is_pending());
        drop(waker);
        assert_eq!(Arc::strong_count(&wakes), 2);
        assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
        let mut into = PanickingBuffer::new();
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            let _ = Pin::new(&mut reading).poll_read(&mut context(), &mut into);
        }));
        assert!(unwound.is_err(), "the buffer was not asked again");
        assert_eq!(into.filled, 10);

        assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
        assert_eq!(Arc::strong_count(&wakes), 2);
        $crate::publisher_panics::shorten(&layer);
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
        assert_eq!(Arc::strong_count(&wakes), 1);
        assert!(matches!(
            waiting.poll_peer_reset(&mut context(), lower),
            Poll::Ready(Ok(Some(reset))) if reset.reliable_size().get() == 9
        ));
    }};
}

#[test]
fn a_panic_of_the_buffer_in_the_locked_sets_read_preserves_the_reset() {
    let layer = Layer::new(
        LockedStreamSetConfig::default(),
        SendingState::default(),
        TestPublish,
    );
    let waker = |wakes, waiting: &<Reader as IntoShared<SyncShare>>::Shared| {
        Waker::from(Arc::new(Reentrant {
            wakes,
            reader: Mutex::new(waiting.clone()),
        }))
    };
    reset_precedes_read_panic!(layer, ReliableSet, (), SyncShare, waker);
}

#[test]
fn a_panic_of_the_buffer_in_the_owned_sets_read_preserves_the_reset() {
    type Set = OwnedStreamSet<(), KeyIntentTicket, ReliableStreamResets>;
    let layer = Layer::new(OwnedStreamSetConfig::default(), NoEvents, ());
    reset_precedes_read_panic!(layer, Set, _, LocalShare, |wakes, _| Waker::from(wakes));
}
