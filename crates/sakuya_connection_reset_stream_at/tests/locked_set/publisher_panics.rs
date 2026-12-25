//! The publisher panics as a read that took the last byte of the reliable part
//! reports what it released: who waits for the reset is woken all the same.

use core::{future::Future as _, num::NonZeroUsize, pin::pin};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Mutex, atomic::Ordering},
    task::Wake,
};

use kasen_handshake::role;
use nitori_io::ReadChunkHostExt as _;
use nitori_sync::{IntoShared, LocalShare, SyncShare};
use sakuya_connection::{
    send_strategy::ranked::KeyIntentTicket,
    v1::{
        application_handles::{
            layer_call::LayerCall,
            stream::{IsReadingEnded, ResetReceived},
            stream_layer::ApplicationStreams,
        },
        events::NoEvents,
        streams::owned::{OwnedStreamSet, OwnedStreamSetConfig},
    },
};

use super::{
    await_reset::{Layer, Wakes},
    *,
};

/// A waker that counts its wakes and asks the stream it was registered with
/// of its reading, which takes the stream's lock.
pub(super) struct Reentrant<R> {
    pub(super) wakes: Arc<Wakes>,
    pub(super) reader: Mutex<R>,
}

impl<R: IsReadingEnded + Send + 'static> Wake for Reentrant<R> {
    fn wake(self: Arc<Self>) {
        self.wakes.0.fetch_add(1, Ordering::SeqCst);
        self.reader.lock().expect("not poisoned").is_reading_ended();
    }
}

/// A client's set whose connection window is sixteen bytes: MAX_DATA is due
/// once eight were read.
pub(super) fn small_window<S>(config: S::Config, events: S::Events, intake: S::Intake) -> Layer<S>
where
    S: StreamSet<(), TestTypes, ReliableStreamResets, SendParameters = Urgency>,
{
    let granted_to_peer = FlowControlParameters {
        initial_max_data: InitialMaxData::new(v(16)),
        ..flow()
    };
    let facts = StreamSetFacts {
        role: Role::Client,
        granted_to_peer,
        granted_by_peer: flow(),
        peer_reset_support: Some(PeerResetStreamAtSupport::from_peer_parameter(ResetStreamAt)),
    };
    Layer(Rc::new(RefCell::new(S::new(facts, config, events, intake))))
}

pub(super) fn resets<S>(layer: &Layer<S>)
where
    S: StreamSet<(), TestTypes, ReliableStreamResets, SendParameters = Urgency>,
{
    layer
        .0
        .borrow_mut()
        .on_reset_frame(&mut publisher(), reset_stream_at(1, 3, 10, 10))
        .expect("the first reset");
}

/// A share waits for the reset, and another reads the reliable part; the
/// read of its last byte panics, as `$panicking` has it run, and no panic of
/// the driver follows. `$waker` gives
/// the waker of the wait, from the count of its wakes and the share that
/// waits.
macro_rules! the_wait_for_the_reset_is_woken {
    ($layer:expr, $Set:ty, $Ij:ty, $Share:ty, $waker:expr, $panicking:expr) => {{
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

        let five = NonZeroUsize::new(5).expect("not zero");
        let read = pin!(reading.read_chunk_unpin(five)).poll(&mut context());
        assert!(matches!(read, Poll::Ready(Ok(Some(_)))));
        $panicking(|| {
            let _ = pin!(reading.read_chunk_unpin(five)).poll(&mut context());
        });
        assert!(wakes.0.load(Ordering::SeqCst) > 0, "nobody was woken");
        assert!(waiting.poll_reset_received(&mut cx).is_ready());
    }};
}

pub(super) use the_wait_for_the_reset_is_woken;

/// Run `read`, in which publishing what it released panics.
#[track_caller]
fn publisher_panics(read: impl FnOnce()) {
    PUBLISHING_PANICS.set(true);
    let unwound = catch_unwind(AssertUnwindSafe(read));
    PUBLISHING_PANICS.set(false);
    assert!(unwound.is_err(), "nothing was published");
}

#[test]
fn a_panic_of_the_locked_sets_read_wakes_the_wait_for_the_reset() {
    let layer = small_window::<ReliableSet>(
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
    the_wait_for_the_reset_is_woken!(layer, ReliableSet, (), SyncShare, waker, publisher_panics);
}

#[test]
fn a_panic_of_the_owned_sets_read_wakes_the_wait_for_the_reset() {
    type Set = OwnedStreamSet<(), KeyIntentTicket, ReliableStreamResets>;
    let layer = small_window::<Set>(OwnedStreamSetConfig::default(), NoEvents, ());
    the_wait_for_the_reset_is_woken!(
        layer,
        Set,
        _,
        LocalShare,
        |wakes, _| Waker::from(wakes),
        publisher_panics
    );
}
