//! Waiting for a RESET_STREAM_AT without reading: it counts once the reliable
//! part was read.

use core::{future::Future as _, num::NonZeroUsize, pin::pin};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    task::Wake,
};

use kasen_handshake::role;
use nitori_io::ReadChunkHostExt as _;
use nitori_sync::{IntoShared, LocalShare};
use sakuya_connection::{
    send_strategy::ranked::KeyIntentTicket,
    v1::{
        application_handles::{
            layer_call::{LayerCall, LayerLender},
            stream::{IsReadingEnded as _, ResetReceived as _},
            stream_layer::ApplicationStreams,
        },
        events::NoEvents,
        streams::owned::{OwnedStreamSet, OwnedStreamSetConfig},
    },
};
use sakuya_stream_v1::{receive::read::ReadError, send_options::urgency::Urgency};

use super::*;

#[derive(Default)]
pub(super) struct Wakes(pub(super) AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// The entry to the layer of a set the test shares with it.
pub(super) struct Layer<S>(pub(super) Rc<RefCell<S>>);

impl<S> Clone for Layer<S> {
    fn clone(&self) -> Self {
        Self(Rc::clone(&self.0))
    }
}

impl<S> LayerLender for Layer<S> {
    type Set = S;
    type Publisher = TestPublisher;
    type CloseCause = ();

    fn with<R>(
        &self,
        op: impl FnOnce(&mut S, &mut TestPublisher) -> R,
    ) -> Result<R, LayerEndedError<()>> {
        Ok(op(&mut self.0.borrow_mut(), &mut publisher()))
    }
}

impl<S: StreamSet<(), TestTypes, ReliableStreamResets, SendParameters = Urgency>> Layer<S> {
    pub(super) fn new(config: S::Config, events: S::Events, intake: S::Intake) -> Self {
        let flow = flow();
        let facts = StreamSetFacts {
            role: Role::Client,
            granted_to_peer: flow,
            granted_by_peer: flow,
            peer_reset_support: Some(PeerResetStreamAtSupport::from_peer_parameter(ResetStreamAt)),
        };
        Self(Rc::new(RefCell::new(S::new(facts, config, events, intake))))
    }

    /// Ten bytes of the peer on its first stream.
    pub(super) fn data(&self) {
        self.0
            .borrow_mut()
            .on_stream_frame(
                &mut publisher(),
                EncryptionLevel::OneRtt,
                stream_frame(1, 10, false),
            )
            .expect("within the limits");
    }

    /// The peer's reset at 20 bytes, of which it owes eight.
    pub(super) fn partial_reset(&self) {
        self.0
            .borrow_mut()
            .on_reset_frame(&mut publisher(), reset_stream_at(1, 3, 20, 8))
            .expect("the first reset");
    }
}

/// A share that waits and one that reads: the last byte of the reliable part,
/// read through the second, ends the wait of the first.
macro_rules! a_partial_reset_counts_once_the_reliable_part_was_read {
    ($layer:expr, $Set:ty, $Ij:ty) => {{
        let layer: Layer<$Set> = $layer;
        layer.data();
        let accept = LayerCall::new(
            layer.clone(),
            <$Set as ApplicationStreams<Layer<$Set>, $Ij, role::Client>>::accept_bi(),
        );
        let Poll::Ready(Ok((_writer, reader))) = pin!(accept).poll(&mut context()) else {
            panic!("the peer opened a stream");
        };
        let mut waiting = IntoShared::<LocalShare>::into_shared(reader);
        let mut reading = waiting.clone();
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);
        layer.partial_reset();
        assert!(
            waiting.poll_reset_received(&mut cx).is_pending(),
            "the peer still owes the application eight bytes"
        );
        for (bytes, woken) in [(5, 0), (3, 1)] {
            let maximum = NonZeroUsize::new(bytes).expect("not zero");
            let read = pin!(reading.read_chunk_unpin(maximum)).poll(&mut context());
            assert!(matches!(read, Poll::Ready(Ok(Some(segment))) if segment.chunk.len() == bytes));
            assert_eq!(wakes.0.load(Ordering::SeqCst), woken);
        }
        assert!(matches!(
            waiting.poll_reset_received(&mut cx),
            Poll::Ready(ReadError::Reset {
                complete: false,
                ..
            })
        ));
        assert!(!waiting.is_reading_ended(), "two bytes can still be read");
    }};
}

#[test]
fn a_reader_of_the_locked_set_waits_until_another_read_the_reliable_part() {
    let layer = Layer::new(
        LockedStreamSetConfig::default(),
        SendingState::default(),
        TestPublish,
    );
    a_partial_reset_counts_once_the_reliable_part_was_read!(layer, ReliableSet, ());
}

/// Without events the set has small reads, which end no wait: after the reset
/// no read is one.
#[test]
fn a_small_read_of_the_reliable_part_ends_the_wait() {
    type Set = LockedStreamSet<(), TestTicket, TestPublish, ReliableStreamResets>;
    let layer = Layer::new(LockedStreamSetConfig::default(), NoEvents, TestPublish);
    a_partial_reset_counts_once_the_reliable_part_was_read!(layer, Set, ());
}

#[test]
fn a_reader_of_the_owned_set_waits_until_another_read_the_reliable_part() {
    type Set = OwnedStreamSet<(), KeyIntentTicket, ReliableStreamResets>;
    let layer = Layer::new(OwnedStreamSetConfig::default(), NoEvents, ());
    a_partial_reset_counts_once_the_reliable_part_was_read!(layer, Set, _);
}
