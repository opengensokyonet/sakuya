//! A reliable reset is observable before its prefix is read.

use core::{future::Future as _, num::NonZeroUsize, pin::pin};
use sakuya_connection::v1::application_handles::stream::ResetWhen;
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
            stream::{PeerReceive as _, ReadProgress as _},
            stream_layer::ApplicationStreams,
        },
        events::NoEvents,
        streams::owned::{OwnedStreamSet, OwnedStreamSetConfig},
    },
};
use sakuya_stream_v1::send_options::urgency::Urgency;

use super::*;

#[derive(Default)]
pub(super) struct Wakes(pub(super) AtomicUsize);

thread_local! {
    static REENTER:RefCell<Option<Box<dyn Fn()>>>=const{RefCell::new(None)};
}
impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        REENTER.with_borrow(|probe| {
            if let Some(probe) = probe {
                probe()
            }
        });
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

/// The reset arrives first. Committing the read error freezes its boundary
/// while the other direction remains open.
macro_rules! a_partial_reset_precedes_the_reliable_read {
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
        assert!(waiting.poll_peer_reset(&mut cx, ResetWhen::Any).is_pending());
        layer.partial_reset();
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
        assert!(matches!(
            waiting.poll_peer_reset(&mut cx, ResetWhen::Any),
            Poll::Ready(Ok(Some(facts))) if facts.reliable_size() == v(8)
        ));
        let lower = ResetWhen::OwedBelow(v(8));
        assert!(waiting.poll_peer_reset(&mut cx, lower).is_pending());
        let probe = layer.clone();
        REENTER.set(Some(Box::new(move || probe.with(|_, _| ()).unwrap())));
        for (bytes, delivered) in [(5, 5), (3, 8), (2, 10)] {
            let maximum = NonZeroUsize::new(bytes).expect("not zero");
            let read = pin!(reading.read_chunk_unpin(maximum)).poll(&mut context());
            assert!(matches!(read, Poll::Ready(Ok(Some(segment))) if segment.chunk.len() == bytes));
            assert_eq!(waiting.delivered_end().unwrap(), v(delivered));
            assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
            assert!(!waiting.reading_ended().unwrap());
        }
        let reset = pin!(reading.read_chunk_unpin(NonZeroUsize::MAX)).poll(&mut context());
        assert!(matches!(reset, Poll::Ready(Err(_))));
        REENTER.take();
        assert_eq!(wakes.0.load(Ordering::SeqCst), 2);
        assert!(matches!(waiting.poll_peer_reset(&mut cx, lower), Poll::Ready(Ok(None))));
        assert_eq!(waiting.delivered_end().unwrap(), v(10));
        assert!(waiting.reading_ended().unwrap());
        <$Set as StreamSet<(), TestTypes, ReliableStreamResets>>::on_reset_stream(
            &mut layer.0.borrow_mut(),
            &mut publisher(),
            reset_stream_with_code(1, 3, 20),
        )
            .expect("a late valid reset while the writer remains open");
        assert!(matches!(
            waiting.poll_peer_reset(&mut cx, ResetWhen::Any),
            Poll::Ready(Ok(Some(facts))) if facts.reliable_size() == v(8)
        ));
    }};
}

#[test]
fn a_reader_of_the_locked_set_observes_reset_before_delivery() {
    let layer = Layer::new(
        LockedStreamSetConfig::default(),
        SendingState::default(),
        TestPublish,
    );
    a_partial_reset_precedes_the_reliable_read!(layer, ReliableSet, ());
}

/// Without events the set has small reads, which end no wait: after the reset
/// no read is one.
#[test]
fn a_small_read_is_independent_of_reset_observation() {
    type Set = LockedStreamSet<(), TestTicket, TestPublish, ReliableStreamResets>;
    let layer = Layer::new(LockedStreamSetConfig::default(), NoEvents, TestPublish);
    a_partial_reset_precedes_the_reliable_read!(layer, Set, ());
}

#[test]
fn a_reader_of_the_owned_set_observes_reset_before_delivery() {
    type Set = OwnedStreamSet<(), KeyIntentTicket, ReliableStreamResets>;
    let layer = Layer::new(OwnedStreamSetConfig::default(), NoEvents, ());
    a_partial_reset_precedes_the_reliable_read!(layer, Set, _);
}

fn check_automatic_reset<S, Ij>(
    make: impl Fn(StreamSetFacts<Option<PeerResetStreamAtSupport>>) -> S,
) where
    S: StreamSet<(), TestTypes, ReliableStreamResets, SendParameters = Urgency>
        + ApplicationStreams<Layer<S>, Ij, role::Client>
        + 'static,
{
    for (initial, refresh) in [(false, false), (false, true), (true, false)] {
        let facts = StreamSetFacts {
            role: Role::Client,
            granted_to_peer: flow(),
            granted_by_peer: flow(),
            peer_reset_support: initial
                .then(|| PeerResetStreamAtSupport::from_peer_parameter(ResetStreamAt)),
        };
        let layer = Layer(Rc::new(RefCell::new(make(facts))));
        layer.data();
        let accept = LayerCall::new(layer.clone(), S::accept_bi());
        let Poll::Ready(Ok((writer, _reader))) = pin!(accept).poll(&mut context()) else {
            panic!("peer opened a stream")
        };
        if refresh {
            layer.0.borrow_mut().peer_transport_parameters_known(
                &mut publisher(),
                flow(),
                Some(PeerResetStreamAtSupport::from_peer_parameter(ResetStreamAt)),
            );
        }
        drop(writer);
        let frames = written(
            &mut *layer.0.borrow_mut(),
            StreamIntentKey::ResetStream(id(1)),
            100,
        );
        if initial || refresh {
            assert!(
                matches!(frames.as_slice(),[Read::ResetStreamAt{reliable_size,..}] if *reliable_size==v(0))
            );
        } else {
            assert!(matches!(frames.as_slice(), [Read::ResetStream { .. }]));
        }
    }
}

#[test]
fn early_and_new_streams_follow_the_current_peer_advertisement() {
    check_automatic_reset::<ReliableSet, ()>(|facts| {
        <ReliableSet as StreamSet<(), TestTypes, ReliableStreamResets>>::new(
            facts,
            LockedStreamSetConfig::default(),
            SendingState::default(),
            TestPublish,
        )
    });
    type Set = OwnedStreamSet<(), KeyIntentTicket, ReliableStreamResets>;
    check_automatic_reset::<Set, _>(|facts| {
        <Set as StreamSet<(), TestTypes, ReliableStreamResets>>::new(
            facts,
            OwnedStreamSetConfig::default(),
            NoEvents,
            (),
        )
    });
}

#[test]
fn abandonment_during_handshake_credit_wake_uses_new_support() {
    type Streams = ReliableSet;
    struct Abandon(Mutex<Option<Writer>>);
    impl Wake for Abandon {
        fn wake(self: Arc<Self>) {
            let writer = self.0.lock().unwrap().take().unwrap();
            std::thread::spawn(move || drop(writer)).join().unwrap();
        }
    }
    let layer = Layer(Rc::new(RefCell::new(reliable_client_set(false))));
    layer.data();
    let accept = LayerCall::new(
        layer.clone(),
        <Streams as ApplicationStreams<Layer<Streams>, (), role::Client>>::accept_bi(),
    );
    let Poll::Ready(Ok((writer, _reader))) = pin!(accept).poll(&mut context()) else {
        panic!("peer stream")
    };
    let _full: Vec<_> = (0..3)
        .map(|_| {
            <Streams as ApplicationStreams<Layer<Streams>, (), role::Client>>::try_open_uni(
                &mut *layer.0.borrow_mut(),
                &mut publisher(),
                &layer,
            )
            .unwrap()
        })
        .collect();
    let mut call = pin!(LayerCall::new(
        layer.clone(),
        <Streams as ApplicationStreams<Layer<Streams>, (), role::Client>>::open_uni()
    ));
    let wake = Waker::from(Arc::new(Abandon(Mutex::new(Some(writer)))));
    assert!(
        call.as_mut()
            .poll(&mut Context::from_waker(&wake))
            .is_pending()
    );
    let mut granted = flow();
    granted.initial_max_streams_uni = InitialMaxStreamsUni::new(count(4));
    lent(&mut layer.0.borrow_mut()).peer_transport_parameters_known(
        &mut publisher(),
        granted,
        Some(PeerResetStreamAtSupport::from_peer_parameter(ResetStreamAt)),
    );
    let frames = written(
        &mut *layer.0.borrow_mut(),
        StreamIntentKey::ResetStream(id(1)),
        100,
    );
    assert!(
        matches!(frames.as_slice(),[Read::ResetStreamAt{reliable_size,..}] if *reliable_size==v(0))
    );
}

#[test]
fn abandonment_during_connection_credit_wake_uses_new_support() {
    type Streams = ReliableSet;
    struct Abandon(Mutex<Option<Writer>>);
    impl Wake for Abandon {
        fn wake(self: Arc<Self>) {
            let writer = self.0.lock().unwrap().take().unwrap();
            std::thread::spawn(move || drop(writer)).join().unwrap();
        }
    }
    let mut granted = flow();
    granted.initial_max_data = InitialMaxData::new(v(0));
    let layer = Layer(Rc::new(RefCell::new(<ReliableSet as StreamSet<
        (),
        TestTypes,
        ReliableStreamResets,
    >>::new(
        StreamSetFacts {
            role: Role::Client,
            granted_to_peer: flow(),
            granted_by_peer: granted,
            peer_reset_support: None,
        },
        LockedStreamSetConfig::default(),
        SendingState::default(),
        TestPublish,
    ))));
    layer.data();
    let accept = LayerCall::new(
        layer.clone(),
        <Streams as ApplicationStreams<Layer<Streams>, (), role::Client>>::accept_bi(),
    );
    let Poll::Ready(Ok((writer, _reader))) = pin!(accept).poll(&mut context()) else {
        panic!("peer stream")
    };
    let mut blocked =
        <Streams as ApplicationStreams<Layer<Streams>, (), role::Client>>::try_open_uni(
            &mut *layer.0.borrow_mut(),
            &mut publisher(),
            &layer,
        )
        .unwrap();
    let wake = Waker::from(Arc::new(Abandon(Mutex::new(Some(writer)))));
    assert!(
        Pin::new(&mut blocked)
            .poll_write(
                &mut Context::from_waker(&wake),
                &mut Bytes::from_static(b"x"),
                &()
            )
            .is_pending()
    );
    let granted = flow();
    lent(&mut layer.0.borrow_mut()).peer_transport_parameters_known(
        &mut publisher(),
        granted,
        Some(PeerResetStreamAtSupport::from_peer_parameter(ResetStreamAt)),
    );
    let frames = written(
        &mut *layer.0.borrow_mut(),
        StreamIntentKey::ResetStream(id(1)),
        100,
    );
    assert!(
        matches!(frames.as_slice(),[Read::ResetStreamAt{reliable_size,..}] if *reliable_size==v(0))
    );
}
