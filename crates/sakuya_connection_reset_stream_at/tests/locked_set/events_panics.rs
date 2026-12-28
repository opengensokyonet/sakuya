//! The host's receiver of the stream events panics as it hears of a read that
//! took the last byte of the reliable part, or of a loan given back that ended
//! the stream: who waits for the reset, or for the acknowledgments, is woken
//! all the same, with no driver's panic to do it.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Mutex, atomic::Ordering},
};

use bytes::BufMut as _;
use core::{cell::Cell, future::Future as _, num::NonZeroUsize, pin::pin};
use kasen_handshake::role;
use nitori_io::{Filled, ReadChunkHostExt as _};
use nitori_sync::{IntoShared, LocalShare, SyncShare};
use sakuya_connection::{
    send_strategy::ranked::KeyIntentTicket,
    v1::{
        application_handles::{
            layer_call::LayerCall, stream::ResetReceived, stream_layer::ApplicationStreams,
        },
        events::DataLocation,
        streams::owned::{OwnedStreamSet, OwnedStreamSetConfig},
    },
};
use sakuya_connection_reset_stream_at::required_prefix::RequirePrefix as _;
use sakuya_wire_v1::frame::stop_sending::StopSendingFrame;

use super::{
    await_reset::{Layer, Wakes},
    publisher_panics::{Reentrant, resets, small_window, the_wait_for_the_reset_is_woken},
    *,
};

std::thread_local! {
    /// The receiver panics at data moving there.
    static PANICS_AT: Cell<Option<DataLocation>> = const { Cell::new(None) };
}

#[derive(Debug, Clone, Copy, Default)]
struct PanickingEvents;

impl SharedEvents for PanickingEvents {
    const ENABLED: bool = true;

    fn enabled(&self) -> bool {
        true
    }

    fn stream_state(&self, _: StreamId, _: StreamStateChange, _: EventInitiator) {}

    fn stream_data_moved(&self, moved: &StreamDataMoved) {
        assert!(
            PANICS_AT.get() != Some(moved.to),
            "the events' receiver panics"
        );
    }

    type PartEvents = NoPartEvents;

    fn part_event(&self, event: NoPartEvents) {
        match event {}
    }
}

/// Run `operation`, in which the receiver panics at what moves to `at`, and
/// catch the panic.
#[track_caller]
fn events_panic(at: DataLocation, operation: impl FnOnce()) {
    PANICS_AT.set(Some(at));
    let unwound = catch_unwind(AssertUnwindSafe(operation));
    PANICS_AT.set(None);
    assert!(unwound.is_err(), "no such event was given");
}

/// As [`events_panic`], at what a read moved.
#[track_caller]
fn a_read_panics(read: impl FnOnce()) {
    events_panic(DataLocation::Application, read);
}

#[test]
fn a_panic_of_the_events_in_the_locked_sets_read_wakes_the_wait_for_the_reset() {
    type Set = LockedStreamSet<
        (),
        TestTicket,
        TestPublish,
        ReliableStreamResets,
        Urgency,
        PanickingEvents,
    >;
    let layer = small_window::<Set>(
        LockedStreamSetConfig::default(),
        PanickingEvents,
        TestPublish,
    );
    let waker = |wakes, waiting: &_| {
        Waker::from(Arc::new(Reentrant {
            wakes,
            reader: Mutex::new(Clone::clone(waiting)),
        }))
    };
    the_wait_for_the_reset_is_woken!(layer, Set, (), SyncShare, waker, a_read_panics);
}

#[test]
fn a_panic_of_the_events_in_the_owned_sets_read_wakes_the_wait_for_the_reset() {
    type Set = OwnedStreamSet<(), KeyIntentTicket, ReliableStreamResets, Urgency, PanickingEvents>;
    let layer = small_window::<Set>(OwnedStreamSetConfig::default(), PanickingEvents, ());
    the_wait_for_the_reset_is_woken!(
        layer,
        Set,
        _,
        LocalShare,
        |wakes, _| Waker::from(wakes),
        a_read_panics
    );
}

/// The peer's STOP_SENDING for its first stream.
fn stops<S>(layer: &Layer<S>)
where
    S: StreamSet<(), TestTypes, ReliableStreamResets, SendParameters = Urgency>,
{
    let code = VarIntField::shortest(ApplicationErrorCode::new(v(9)));
    layer
        .0
        .borrow_mut()
        .on_stop_sending(&mut publisher(), StopSendingFrame::new(field(1), code))
        .expect("a stream with a sending part");
}

/// The peer asked to stop, and the stream stays open for the prefix it
/// requires. A share closes it while another fills storage, and waits for the
/// acknowledgments; nobody waits to write. Given back, what completes the
/// prefix is appended, and the stream is reset.
macro_rules! the_wait_for_the_acknowledgments_is_woken {
    ($layer:expr, $Set:ty, $Ij:ty, $Share:ty) => {{
        let layer: Layer<$Set> = $layer;
        layer.data();
        let accept = LayerCall::new(
            layer.clone(),
            <$Set as ApplicationStreams<Layer<$Set>, $Ij, role::Client>>::accept_bi(),
        );
        let Poll::Ready(Ok((writer, _reader))) = pin!(accept).poll(&mut context()) else {
            panic!("the peer opened a stream");
        };
        let mut writer = IntoShared::<$Share>::into_shared(writer);
        writer.require_prefix(v(3)).expect("the stream is open");
        stops(&layer);
        let mut other = writer.clone();
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);
        let mut waiting = None;

        let (closes, waits) = (&mut other, &mut waiting);
        events_panic(DataLocation::Transport, || {
            let _ = Pin::new(&mut writer).poll_write_lent(
                &mut context(),
                NonZeroUsize::new(3).expect("not zero"),
                |lent| {
                    closes.close().expect("open");
                    let mut wait = Box::pin(closes.all_acknowledged());
                    assert!(wait.as_mut().poll(&mut cx).is_pending());
                    *waits = Some(wait);
                    lent.buffer().put_slice(b"abc");
                    Ok::<_, ()>(Filled {
                        value: (),
                        options: (),
                    })
                },
            );
        });

        assert_eq!(wakes.0.load(Ordering::SeqCst), 1, "nobody was woken");
        let mut waiting = waiting.expect("the storage was filled");
        assert!(matches!(
            waiting.as_mut().poll(&mut cx),
            Poll::Ready(Err(AllAcknowledgedError::Reset { .. }))
        ));
    }};
}

#[test]
fn a_panic_of_the_events_as_a_loan_ends_a_stream_of_the_locked_set_wakes_the_wait() {
    type Set = LockedStreamSet<
        (),
        TestTicket,
        TestPublish,
        ReliableStreamResets,
        Urgency,
        PanickingEvents,
    >;
    let layer = Layer::new(
        LockedStreamSetConfig::default(),
        PanickingEvents,
        TestPublish,
    );
    the_wait_for_the_acknowledgments_is_woken!(layer, Set, (), SyncShare);
}

#[test]
fn a_panic_of_the_events_as_a_loan_ends_a_stream_of_the_owned_set_wakes_the_wait() {
    type Set = OwnedStreamSet<(), KeyIntentTicket, ReliableStreamResets, Urgency, PanickingEvents>;
    let layer = Layer::new(OwnedStreamSetConfig::default(), PanickingEvents, ());
    the_wait_for_the_acknowledgments_is_woken!(layer, Set, _, LocalShare);
}

pub(super) mod comparison {
    use super::*;
    use sakuya_connection::v1::{application_handles::layer_call::LayerLender, events::NoEvents};
    use sakuya_stream_v1::send_options::urgency::SendUrgency;
    thread_local! {
        static FAIL:Cell<bool>=const{Cell::new(false)};
        static PUBLISHED:Cell<Option<StreamIntentKey>>=const{Cell::new(None)};
        static COMPARISONS:Cell<usize>=const{Cell::new(0)};
    }

    pub(crate) fn note<P>(intent: &StreamIntent<P>) {
        PUBLISHED.set(Some(intent.source_key()));
    }
    #[derive(Clone, Copy, Debug, Default)]
    struct Parameter;
    impl PartialEq for Parameter {
        fn eq(&self, _: &Self) -> bool {
            if FAIL.get() {
                COMPARISONS.set(COMPARISONS.get() + 1);
                panic!("merge");
            }
            true
        }
    }
    impl SendUrgency for Parameter {
        fn urgency(&self) -> Urgency {
            Urgency::default()
        }
    }
    type TestIntents = Sum1<Sum1<StreamIntent<Parameter>>>;

    fn inner(intent: &TestIntents) -> &StreamIntent<Parameter> {
        match intent {
            Sum1::V0(Sum1::V0(intent)) => intent,
            Sum1::V0(Sum1::Next(never)) => match *never {},
            Sum1::Next(never) => match *never {},
        }
    }

    /// Every kind of packet carries the stream intents.
    #[derive(Debug)]
    enum Sources {}

    impl FrameSourceSet for Sources {
        type Intents = TestIntents;
        type Item<'a> = &'a StreamIntent<Parameter>;

        fn item(intent: &TestIntents) -> Option<&StreamIntent<Parameter>> {
            Some(inner(intent))
        }
    }

    /// The strategy types the set is made over: the ranked strategy's, whose
    /// publisher the set is lent.
    #[derive(Debug)]
    enum Strategy {}

    impl SendStrategyTypes for Strategy {
        type SendIntents = TestIntents;
        type FrameSourceId = StreamIntentKey;
        type LinkPathIdentifier = u8;
        type CloseCause = ();
        type InitialFrameSources = Sources;
        type HandshakeFrameSources = Sources;
        type ZeroRttFrameSources = Sources;
        type OneRttFrameSources = Sources;
        type ProbeFrameSources = Sources;
        type SettlingFrameSources = Sources;

        fn frame_source(intent: &TestIntents) -> StreamIntentKey {
            inner(intent).source_key()
        }

        fn min_lengths(intent: &TestIntents) -> MinimumLengths {
            // the publisher asks this of every intent it takes
            note(inner(intent));
            inner(intent).min_lengths()
        }

        fn flight_class(_: &TestIntents) -> FlightClass {
            FlightClass::InFlight
        }
    }

    impl HostSendStrategyTypes for Strategy {
        type Strategy = RankedSendStrategy<Strategy>;
    }

    struct Entry<S>(Rc<RefCell<S>>);
    impl<S> Clone for Entry<S> {
        fn clone(&self) -> Self {
            Self(self.0.clone())
        }
    }
    impl<S> LayerLender for Entry<S> {
        type Set = S;
        type Publisher = RankedSendPublisher<Strategy>;
        type CloseCause = ();
        fn with<R>(
            &self,
            op: impl FnOnce(&mut S, &mut Self::Publisher) -> R,
        ) -> Result<R, LayerEndedError<()>> {
            Ok(op(
                &mut self.0.borrow_mut(),
                &mut Self::Publisher::default(),
            ))
        }
    }
    macro_rules! check {
        ($set:ty,$place:ty,$intake:expr) => {{
            let facts=StreamSetFacts {
                role:Role::Client, granted_to_peer:flow(),granted_by_peer:flow(),
                peer_reset_support:Some(PeerResetStreamAtSupport::from_peer_parameter(ResetStreamAt)),
            };
            let set=<$set as StreamSet<(),Strategy,ReliableStreamResets>>::new(facts,Default::default(),NoEvents,$intake);
            let entry=Entry(Rc::new(RefCell::new(set)));
            let mut open=LayerCall::new(entry.clone(),<$set as ApplicationStreams<Entry<$set>,$place,role::Client>>::open_uni());
            let Poll::Ready(Ok(writer))=Pin::new(&mut open).poll(&mut context()) else {panic!("open")};
            let mut writer=IntoShared::<LocalShare>::into_shared(writer);
            let mut closer=writer.clone();
            let written=Pin::new(&mut writer).poll_write(&mut context(),&mut &b"abcdef"[..],&());
            assert!(matches!(written,Poll::Ready(Ok(Some(s))) if s.count.get()==6));
            assert_eq!(PUBLISHED.take(),Some(StreamIntentKey::Stream(id(2))));
            writer.require_prefix(v(6)).unwrap();
            let panic=catch_unwind(AssertUnwindSafe(|| {
                let _=Pin::new(&mut writer).poll_write_lent(&mut context(),NonZeroUsize::new(6).unwrap(),|lent| {
                    lent.buffer().put_slice(b"123456");
                    closer.close().unwrap();
                    FAIL.set(true);
                    Ok::<_,()>(Filled {value:(),options:()})
                });
            })).unwrap_err();
            FAIL.set(false);
            assert_eq!(panic.downcast_ref::<&str>(),Some(&"merge"));
            assert_eq!(COMPARISONS.take(),1);
            assert_eq!(PUBLISHED.take(),Some(StreamIntentKey::ResetStream(id(2))));
            let out=Rc::default();
            entry.with(|set,publish| {
                let packet=OpenPacket::<_,InFlightClass,NotLast>::new(SummaryWriter {
                    buffer:BytesMut::new(),room:100,out:Rc::clone(&out)
                },&());
                drop(<$set as StreamSet<(),Strategy,ReliableStreamResets>>::supply_reset_stream(set,publish,id(2),packet));
            }).unwrap();
            assert_eq!(read_packet(&out.borrow()),[Read::ResetStreamAt{stream:id(2),final_size:v(6),reliable_size:v(6)}]);
        }}
    }

    #[test]
    fn locked_reset_precedes_failed_parameter_refresh() {
        check!(LockedStreamSet<(),TestTicket,TestPublish,ReliableStreamResets,Parameter>,(),TestPublish);
    }
    #[test]
    fn owned_reset_precedes_failed_parameter_refresh() {
        check!(OwnedStreamSet<(),KeyIntentTicket,ReliableStreamResets,Parameter>,_,());
    }
}
