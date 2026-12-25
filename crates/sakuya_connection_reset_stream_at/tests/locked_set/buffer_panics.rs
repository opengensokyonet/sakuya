//! The application's buffer panics after a read put the last byte of the
//! reliable part into it: that byte was delivered, so who waits for the reset
//! is woken all the same, with no driver's panic to do it.

use core::pin::pin;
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
        application_handles::{
            layer_call::LayerCall, stream::ResetReceived, stream_layer::ApplicationStreams,
        },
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
macro_rules! the_wait_for_the_reset_is_woken {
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
        assert!(waiting.poll_reset_received(&mut cx).is_pending());

        let mut into = PanickingBuffer::new();
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            let _ = Pin::new(&mut reading).poll_read(&mut context(), &mut into);
        }));
        assert!(unwound.is_err(), "the buffer was not asked again");
        assert_eq!(into.filled, 10);

        assert_eq!(wakes.0.load(Ordering::SeqCst), 1, "nobody was woken");
        assert!(waiting.poll_reset_received(&mut cx).is_ready());
    }};
}

#[test]
fn a_panic_of_the_buffer_in_the_locked_sets_read_wakes_the_wait_for_the_reset() {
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
    the_wait_for_the_reset_is_woken!(layer, ReliableSet, (), SyncShare, waker);
}

#[test]
fn a_panic_of_the_buffer_in_the_owned_sets_read_wakes_the_wait_for_the_reset() {
    type Set = OwnedStreamSet<(), KeyIntentTicket, ReliableStreamResets>;
    let layer = Layer::new(OwnedStreamSetConfig::default(), NoEvents, ());
    the_wait_for_the_reset_is_woken!(layer, Set, _, LocalShare, |wakes, _| Waker::from(wakes));
}
