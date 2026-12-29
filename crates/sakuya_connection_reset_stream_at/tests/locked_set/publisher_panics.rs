//! A stricter reset threshold survives a panic during reliable delivery.
//! A later frame shortens the prefix and wakes the original registration.

use core::{future::Future as _, num::NonZeroUsize, pin::pin};
use sakuya_connection::v1::application_handles::stream::ResetWhen;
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
            stream::{PeerReceive, ReadProgress},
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

impl<R: ReadProgress + Send + 'static> Wake for Reentrant<R> {
    fn wake(self: Arc<Self>) {
        self.wakes.0.fetch_add(1, Ordering::SeqCst);
        assert!(
            self.reader
                .lock()
                .expect("not poisoned")
                .reading_ended()
                .is_ok()
        );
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

pub(super) fn shorten<S>(layer: &Layer<S>)
where
    S: StreamSet<(), TestTypes, ReliableStreamResets, SendParameters = Urgency>,
{
    layer
        .0
        .borrow_mut()
        .on_reset_frame(&mut publisher(), reset_stream_at(1, 3, 10, 9))
        .unwrap();
}

/// A share waits for the reset, and another reads the reliable part; the
/// read of its last byte panics, as `$panicking` has it run, and no panic of
/// the driver follows. `$waker` gives
/// the waker of the wait, from the count of its wakes and the share that
/// waits.
macro_rules! reset_precedes_read_panic {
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
        let lower = ResetWhen::OwedBelow(sakuya_var_int::VarInt::from_u32(10));
        assert!(waiting.poll_peer_reset(&mut cx, lower).is_pending());
        drop(waker);
        assert_eq!(Arc::strong_count(&wakes), 2);
        assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
        let five = NonZeroUsize::new(5).expect("not zero");
        let read = pin!(reading.read_chunk_unpin(five)).poll(&mut context());
        assert!(matches!(read, Poll::Ready(Ok(Some(_)))));
        $panicking(|| {
            let _ = pin!(reading.read_chunk_unpin(five)).poll(&mut context());
        });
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

pub(super) use reset_precedes_read_panic;

/// Run `read`, in which publishing what it released panics.
#[track_caller]
fn publisher_panics(read: impl FnOnce()) {
    PUBLISHING_PANICS.set(true);
    let unwound = catch_unwind(AssertUnwindSafe(read));
    PUBLISHING_PANICS.set(false);
    assert!(unwound.is_err(), "nothing was published");
}

#[test]
fn a_panic_of_the_locked_sets_read_preserves_the_reset() {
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
    reset_precedes_read_panic!(layer, ReliableSet, (), SyncShare, waker, publisher_panics);
}

#[test]
fn a_panic_of_the_owned_sets_read_preserves_the_reset() {
    type Set = OwnedStreamSet<(), KeyIntentTicket, ReliableStreamResets>;
    let layer = small_window::<Set>(OwnedStreamSetConfig::default(), NoEvents, ());
    reset_precedes_read_panic!(
        layer,
        Set,
        _,
        LocalShare,
        |wakes, _| Waker::from(wakes),
        publisher_panics
    );
}
