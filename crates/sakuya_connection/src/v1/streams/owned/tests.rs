use crate::v1::streams::set_state::DATA_DUE_CALLS;
use alloc::{collections::BTreeMap, sync::Arc};
use core::{
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
};
use nitori_io::PollWriteExt as _;
use sakuya_stream_sets::resets::Rfc9000StreamResets;

use alloc::task::Wake;
use bytes::Bytes;
use nitori_hetero::sum::Sum1;
use sakuya_stream_v1::{
    receive::read::ReadError,
    send::write::WriteError,
    send_options::{SendOptions, urgency::Urgency},
};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    encryption_level::EncryptionLevel,
    frame::{max_data::MaxDataFrame, max_stream_data::MaxStreamDataFrame, stream::StreamFrame},
    role::Role,
    stream_count::StreamCount,
    stream_id::{Directionality, StreamId},
    transport_error::TransportErrorCode,
    transport_parameters::integer::{
        InitialMaxData, InitialMaxStreamDataBidiLocal, InitialMaxStreamDataBidiRemote,
        InitialMaxStreamDataUni, InitialMaxStreamsBidi, InitialMaxStreamsUni,
    },
};

use super::*;
use crate::{
    send_strategy::ranked::{KeyIntentTicket, PublisherChange},
    v1::streams::{
        CongestionScaledSendBufferLimit, FlowControlParameters, StreamSetFrameError,
        held_ends::HeldEnds,
        locked::tests::{
            Read, TestPublisher, TestTypes, lent, publisher, sent_stream, written_through,
        },
        send::shortest_stream_frame,
    },
};

/// The set the tests use: no close cause, the ranked publisher's tickets.
type TestSet = OwnedStreamSet<(), KeyIntentTicket, Rfc9000StreamResets>;

/// The set of a client, as the locked set's tests make theirs: the peer, a
/// server, opens 1, 5, 9, … (bidirectional) and 3, 7, … (unidirectional),
/// three of each, with 100 bytes of each bidirectional stream and 1000
/// bytes of the connection; the server grants each bidirectional stream
/// this side opens 40 bytes, and the connection `send_credit` bytes.
fn client_set(send_credit: u32, receive_credit: u32) -> TestSet {
    let granted_to_peer = FlowControlParameters {
        initial_max_data: InitialMaxData::new(v(receive_credit)),
        initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(70)),
        initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(100)),
        initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(60)),
        initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(3)),
        initial_max_streams_uni: InitialMaxStreamsUni::new(count(3)),
    };
    let granted_by_peer = FlowControlParameters {
        initial_max_data: InitialMaxData::new(v(send_credit)),
        initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(50)),
        initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(40)),
        initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(30)),
        initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(2)),
        initial_max_streams_uni: InitialMaxStreamsUni::new(count(2)),
    };
    <TestSet as StreamSet<(), TestTypes, Rfc9000StreamResets>>::new(
        StreamSetFacts {
            role: Role::Client,
            granted_to_peer,
            granted_by_peer,
            peer_reset_support: (),
        },
        OwnedStreamSetConfig::default(),
        NoEvents,
        (),
    )
}

fn v(value: u32) -> VarInt {
    VarInt::from_u32(value)
}

fn count(value: u64) -> StreamCount {
    StreamCount::new(value).expect("a small count")
}

fn id(value: u32) -> StreamId {
    StreamId::from(v(value))
}

fn code(value: u32) -> ApplicationErrorCode {
    ApplicationErrorCode::new(v(value))
}

/// The data of the test frames: `len` bytes of 7.
static SEVENS: [u8; 16384] = [7; 16384];

/// A STREAM frame of `stream` with `len` bytes at offset 0.
fn stream_frame(stream: u32, len: usize, fin: bool) -> StreamFrame<&'static [u8]> {
    StreamFrame::new(VarIntField::shortest(id(stream)), None, &SEVENS[..len], fin)
        .expect("a short frame")
        .into_without_length()
        .into()
}

/// What the publisher took, with the key of each intent.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seen {
    Published(StreamIntent<Urgency>),
    Resized(StreamIntentKey),
    /// How much one supply could write, the last count of the key since
    /// the changes were last taken.
    ReadyLenSet(StreamIntentKey, usize),
    Withdrawn(StreamIntentKey),
}

/// The publisher the set is lent, kept across calls as the connection keeps
/// it, with the keys of the intents published through it.
struct Watched {
    publisher: TestPublisher,
    keys: BTreeMap<u64, StreamIntentKey>,
}

impl Watched {
    fn new() -> Self {
        Self {
            publisher: publisher(),
            keys: BTreeMap::new(),
        }
    }

    /// What the publisher took since the last call.
    fn seen(&mut self) -> Vec<Seen> {
        let mut seen = Vec::new();
        for change in self.publisher.take_changes() {
            seen.push(match change {
                PublisherChange::Published { key, intent } => {
                    let intent = match intent {
                        Sum1::V0(Sum1::V0(intent)) => intent,
                        Sum1::V0(Sum1::Next(never)) | Sum1::Next(never) => match never {},
                    };
                    self.keys.insert(key, intent.key());
                    Seen::Published(intent)
                }
                PublisherChange::Resized { key, .. } => Seen::Resized(self.keys[&key]),
                PublisherChange::ReadyLenSet { key, ready_len } => {
                    Seen::ReadyLenSet(self.keys[&key], ready_len)
                }
                PublisherChange::Withdrawn { key } => Seen::Withdrawn(self.keys[&key]),
            });
        }
        seen
    }
}

/// A waker that counts how often it is woken.
#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn counting() -> (Arc<Wakes>, Waker) {
    let wakes = Arc::new(Wakes::default());
    (Arc::clone(&wakes), Waker::from(Arc::clone(&wakes)))
}

/// Write `len` bytes into the stream of `held` once; how many it took.
fn write(
    set: &mut TestSet,
    watched: &mut Watched,
    held: StreamId,
    len: usize,
    waker: &Waker,
) -> Poll<usize> {
    let mut input = Bytes::from(vec![1; len]);
    match lent(set).poll_write(
        &mut watched.publisher,
        held,
        &mut Context::from_waker(waker),
        &mut None,
        &mut input,
        &SendOptions::default(),
    ) {
        Poll::Ready(Ok(report)) => Poll::Ready(report.new_bytes.get() as usize),
        Poll::Ready(Err(_)) => panic!("the write fails"),
        Poll::Pending => Poll::Pending,
    }
}

/// Read the stream of `held` into `into` once; how many bytes it read.
fn read(
    set: &mut TestSet,
    watched: &mut Watched,
    held: StreamId,
    into: &mut Vec<u8>,
) -> Poll<usize> {
    match lent(set).poll_read_into(
        &mut watched.publisher,
        held,
        &mut Context::from_waker(Waker::noop()),
        into,
    ) {
        Poll::Ready(Ok(read)) => Poll::Ready(read),
        Poll::Ready(Err(_)) => panic!("the read fails"),
        Poll::Pending => Poll::Pending,
    }
}

/// Accept a bidirectional stream of the peer, with the wait of `token`.
fn accept(
    set: &mut TestSet,
    token: &mut Option<StreamWaiterToken>,
    waker: &Waker,
) -> Poll<Result<StreamId, LayerEndedError<()>>> {
    lent(set).poll_accept_held(
        Directionality::Bidirectional,
        StreamWaiter::new(token, waker),
    )
}

/// The peer's data of `stream`, one byte.
fn data(set: &mut TestSet, watched: &mut Watched, stream: u32) {
    lent(set)
        .on_stream_frame(
            &mut watched.publisher,
            EncryptionLevel::OneRtt,
            stream_frame(stream, 1, false),
        )
        .expect("within the limits");
}

#[test]
fn streams_a_higher_one_opened_are_accepted_first_with_their_parts() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    data(&mut set, &mut watched, 9);
    assert!(!set.set.receivers.contains_key(&id(1)));
    for stream in [1, 5, 9] {
        assert_eq!(
            accept(&mut set, &mut None, Waker::noop()),
            Poll::Ready(Ok(id(stream)))
        );
        assert!(set.set.receivers.contains_key(&id(stream)));
        assert!(set.set.senders.contains_key(&id(stream)));
    }
    data(&mut set, &mut watched, 5);
    assert!(accept(&mut set, &mut None, Waker::noop()).is_pending());
}

#[test]
fn accept_waiters_are_woken_fifo_one_a_stream_and_a_cancelled_one_passes_on() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let waits: [_; 4] = core::array::from_fn(|_| counting());
    let mut tokens = [None; 4];
    for (token, (_, waker)) in tokens.iter_mut().zip(&waits) {
        assert!(accept(&mut set, token, waker).is_pending());
    }
    let woken = || {
        waits
            .each_ref()
            .map(|(wakes, _)| wakes.0.load(Ordering::Relaxed))
    };

    data(&mut set, &mut watched, 5);
    assert_eq!(woken(), [1, 1, 0, 0], "streams 1 and 5 opened");
    data(&mut set, &mut watched, 1);
    assert_eq!(woken(), [1, 1, 0, 0], "stream 1 was open");

    // The second is given up while a stream is there for it.
    lent(&mut set)
        .cancel_wait(tokens[1].expect("it waited"))
        .expect("the third is next")
        .wake();
    assert_eq!(woken(), [1, 1, 1, 0]);
    for (index, stream) in [(0, 1), (2, 5)] {
        assert_eq!(
            accept(&mut set, &mut tokens[index], &waits[index].1),
            Poll::Ready(Ok(id(stream)))
        );
        assert!(tokens[index].is_none(), "nothing left to give up");
    }
    // The fourth is given up before it is woken.
    assert!(
        lent(&mut set)
            .cancel_wait(tokens[3].expect("it waits"))
            .is_none()
    );
    assert_eq!(set.set.accept_waiters.bidirectional.len(), 0);
}

#[test]
fn a_stream_frame_of_the_peer_is_accepted_and_read_through_the_set() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    assert!(accept(&mut set, &mut None, Waker::noop()).is_pending());
    lent(&mut set)
        .on_stream_frame(
            &mut watched.publisher,
            EncryptionLevel::OneRtt,
            stream_frame(1, 10, true),
        )
        .expect("within the limits");
    assert!(matches!(
        accept(&mut set, &mut None, Waker::noop()),
        Poll::Ready(Ok(accepted)) if accepted == id(1)
    ));
    let held = id(1);
    let mut into = Vec::new();
    assert_eq!(
        read(&mut set, &mut watched, held, &mut into),
        Poll::Ready(10)
    );
    assert_eq!(into, vec![7; 10]);
    assert_eq!(
        read(&mut set, &mut watched, held, &mut into),
        Poll::Ready(0)
    );
    assert!(!lent(&mut set).received_zero_rtt(held));

    lent(&mut set)
        .on_stream_frame(
            &mut watched.publisher,
            EncryptionLevel::ZeroRtt,
            stream_frame(5, 10, false),
        )
        .expect("within the limits");
    assert!(matches!(
        accept(&mut set, &mut None, Waker::noop()),
        Poll::Ready(Ok(accepted)) if accepted == id(5)
    ));
    assert!(lent(&mut set).received_zero_rtt(id(5)));
    assert!(!lent(&mut set).received_zero_rtt(held));
}

#[test]
fn data_beyond_the_connection_limit_is_a_flow_control_error() {
    let mut set = client_set(500, 10);
    lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(1, 6, false),
        )
        .expect("within the connection's limit");
    let error = lent(&mut set)
        .on_stream_frame(
            &mut publisher(),
            EncryptionLevel::OneRtt,
            stream_frame(5, 6, false),
        )
        .expect_err("12 bytes of the connection, beyond 10");
    assert!(matches!(error, StreamSetFrameError::Stream { .. }));
    assert_eq!(
        error.transport_error_code(),
        TransportErrorCode::FLOW_CONTROL_ERROR
    );
}

#[test]
fn a_write_publishes_its_intent_and_a_partial_frame_resizes_it() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let opened = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    assert_eq!(opened, id(0));
    assert!(watched.seen().is_empty());
    assert_eq!(
        write(&mut set, &mut watched, opened, 30, Waker::noop()),
        Poll::Ready(30)
    );
    assert_eq!(
        watched.seen(),
        [Seen::Published(StreamIntent::Stream {
            stream_id: opened,
            parameters: Urgency::default(),
            ready_len: 30,
            min: shortest_stream_frame(opened, VarInt::ZERO, true),
        })]
    );
    let read = written_through(
        &mut set,
        &mut watched.publisher,
        StreamIntentKey::Stream(opened),
        20,
        false,
    );
    let [Read::Stream { offset, len, .. }] = read[..] else {
        panic!("one STREAM frame is written: {read:?}");
    };
    assert_eq!(offset, VarInt::ZERO);
    assert!(len > 0 && len < 30, "a part of the data fits: {len}");
    assert_eq!(
        watched.seen(),
        [
            Seen::Resized(StreamIntentKey::Stream(opened)),
            Seen::ReadyLenSet(StreamIntentKey::Stream(opened), 30 - len),
        ],
        "the rest needs room for its offset, and is what is left"
    );
}

/// Each write adds to how much one supply could write, through the same
/// ticket: the intent is neither withdrawn nor published again.
#[test]
fn writes_add_to_the_ready_length_through_the_same_ticket() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let opened = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    let key = StreamIntentKey::Stream(opened);
    assert_eq!(
        write(&mut set, &mut watched, opened, 10, Waker::noop()),
        Poll::Ready(10)
    );
    assert!(matches!(
        watched.seen().as_slice(),
        [Seen::Published(StreamIntent::Stream { ready_len: 10, .. })]
    ));
    assert_eq!(
        write(&mut set, &mut watched, opened, 5, Waker::noop()),
        Poll::Ready(5)
    );
    assert_eq!(watched.seen(), [Seen::ReadyLenSet(key, 15)]);
    assert_eq!(
        write(&mut set, &mut watched, opened, 5, Waker::noop()),
        Poll::Ready(5)
    );
    assert_eq!(watched.seen(), [Seen::ReadyLenSet(key, 20)]);
}

#[test]
fn an_unchanged_queue_only_keeps_a_matching_data_intent() {
    #[derive(Clone, Default, PartialEq)]
    struct Parameters(f32);

    impl SendUrgency for Parameters {
        fn urgency(&self) -> Urgency {
            Urgency::default()
        }
    }

    let intent = |value, ready_len| StreamIntent::Stream {
        stream_id: id(0),
        parameters: Parameters(value),
        ready_len,
        min: shortest_stream_frame(id(0), v(9), ready_len > 0),
    };
    let unchanged = DataIntentSync::WaitingDataUnchanged;
    assert!(unchanged.keeps(&intent(1.0, 21)));
    assert!(!unchanged.keeps(&intent(f32::NAN, 21)));
    assert!(!unchanged.keeps(&intent(1.0, 0)));
    assert!(!DataIntentSync::Refresh.keeps(&intent(1.0, 21)));
}

#[test]
fn a_late_ack_removes_only_one_owned_retransmission() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let stream = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .unwrap();
    let key = StreamIntentKey::Stream(stream);
    assert_eq!(
        write(&mut set, &mut watched, stream, 30, Waker::noop()),
        Poll::Ready(30),
    );
    watched.seen();

    let first = sent_stream(&mut set, &mut watched.publisher, stream, 12, false);
    let second = sent_stream(&mut set, &mut watched.publisher, stream, 13, false);
    assert_eq!(
        (first.offset, first.len, second.offset, second.len),
        (v(0), 9, v(9), 9)
    );
    watched.seen();

    for lost in [first, second] {
        lent(&mut set).on_frame_lost(&mut watched.publisher, StreamSetFrameSummary::Stream(lost));
    }
    assert!(watched.seen().contains(&Seen::ReadyLenSet(key, 30)));
    DATA_DUE_CALLS.set(0);
    lent(&mut set).on_frame_delivered(&mut watched.publisher, StreamSetFrameSummary::Stream(first));
    assert_eq!(DATA_DUE_CALLS.get(), 1);
    assert_eq!(
        watched.seen(),
        [Seen::Resized(key), Seen::ReadyLenSet(key, 21)]
    );

    assert_eq!(
        sent_stream(&mut set, &mut watched.publisher, stream, 13, false),
        second
    );
    assert_eq!(
        sent_stream(&mut set, &mut watched.publisher, stream, 100, true),
        StreamSummary {
            stream_id: stream,
            offset: v(18),
            len: 12,
            fin: false
        },
    );
}

#[test]
fn a_reset_withdraws_the_data_intent_and_publishes_its_frame() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let opened = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Unidirectional, None)
        .expect("the peer allows two");
    assert_eq!(
        write(&mut set, &mut watched, opened, 10, Waker::noop()),
        Poll::Ready(10)
    );
    let sent = sent_stream(&mut set, &mut watched.publisher, opened, 12, false);
    assert_eq!((sent.offset, sent.len), (v(0), 9));
    watched.seen();
    lent(&mut set)
        .reset(&mut watched.publisher, opened, code(3))
        .expect("open");
    let seen = watched.seen();
    assert!(seen.contains(&Seen::Withdrawn(StreamIntentKey::Stream(opened))));
    assert!(seen.iter().any(|seen| matches!(
        seen,
        Seen::Published(intent) if intent.key() == StreamIntentKey::ResetStream(opened)
    )));
    lent(&mut set).on_frame_delivered(&mut watched.publisher, StreamSetFrameSummary::Stream(sent));
    assert!(watched.seen().is_empty());
    assert_eq!(
        written_through(
            &mut set,
            &mut watched.publisher,
            StreamIntentKey::ResetStream(opened),
            100,
            false,
        ),
        [Read::ResetStream {
            stream: opened,
            final_size: v(9)
        }],
    );
}

#[test]
fn a_stop_sending_written_is_let_go_and_not_withdrawn() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    lent(&mut set)
        .on_stream_frame(
            &mut watched.publisher,
            EncryptionLevel::OneRtt,
            stream_frame(1, 5, false),
        )
        .expect("within the limits");
    watched.seen();
    lent(&mut set)
        .stop(&mut watched.publisher, id(1), code(4))
        .expect("open");
    assert!(matches!(
        &watched.seen()[..],
        [Seen::Published(intent)] if intent.key() == StreamIntentKey::StopSending(id(1))
    ));
    let read = written_through(
        &mut set,
        &mut watched.publisher,
        StreamIntentKey::StopSending(id(1)),
        100,
        false,
    );
    assert_eq!(read, [Read::Other]);
    assert!(
        watched.seen().is_empty(),
        "the written intent goes with its packet, and nothing is due again"
    );
}

/// The peer's stream 3 lacks its start and its reader is gone: the STOP_SENDING
/// frame written is the last thing the stream owes, and gives its place back.
#[test]
fn writing_the_stop_sending_of_an_ended_stream_with_a_gap_reclaims_it() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let end = StreamFrame::new(
        VarIntField::shortest(id(3)),
        Some(VarIntField::shortest(v(5))),
        &SEVENS[..5],
        true,
    )
    .expect("a short frame");
    lent(&mut set)
        .on_stream_frame(
            &mut watched.publisher,
            EncryptionLevel::OneRtt,
            end.into_without_length().into(),
        )
        .expect("within the limits");
    lent(&mut set).reclaim_reader(&mut watched.publisher, id(3));
    assert!(!set.set.ledger.is_reclaimed(id(3)));
    watched.seen();
    let read = written_through(
        &mut set,
        &mut watched.publisher,
        StreamIntentKey::StopSending(id(3)),
        100,
        false,
    );
    assert_eq!(read, [Read::Other]);
    assert!(set.set.ledger.is_reclaimed(id(3)));
    assert!(matches!(
        &watched.seen()[..],
        [Seen::Published(intent)]
            if intent.key() == StreamIntentKey::MaxStreams(Directionality::Unidirectional)
    ));
}

#[test]
fn a_write_at_the_stream_limit_waits_for_max_stream_data() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let opened = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    let (wakes, waker) = counting();
    assert_eq!(
        write(&mut set, &mut watched, opened, 100, &waker),
        Poll::Ready(40)
    );
    assert!(write(&mut set, &mut watched, opened, 60, &waker).is_pending());
    assert!(watched.seen().iter().any(|seen| matches!(
        seen,
        Seen::Published(intent)
            if intent.key() == StreamIntentKey::StreamDataBlocked(opened)
    )));
    lent(&mut set)
        .on_max_stream_data(
            &mut watched.publisher,
            MaxStreamDataFrame::new(VarIntField::shortest(opened), VarIntField::shortest(v(100))),
        )
        .expect("taken");
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert_eq!(
        write(&mut set, &mut watched, opened, 60, &waker),
        Poll::Ready(60)
    );
}

#[test]
fn a_write_without_connection_credit_waits_for_max_data() {
    let mut set = client_set(30, 1000);
    let mut watched = Watched::new();
    let opened = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    let (wakes, waker) = counting();
    assert_eq!(
        write(&mut set, &mut watched, opened, 50, &waker),
        Poll::Ready(30)
    );
    watched.seen();
    assert!(write(&mut set, &mut watched, opened, 20, &waker).is_pending());
    assert!(watched.seen().iter().any(|seen| matches!(
        seen,
        Seen::Published(intent) if intent.key() == StreamIntentKey::DataBlocked
    )));
    lent(&mut set)
        .on_max_data(
            &mut watched.publisher,
            MaxDataFrame::new(VarIntField::shortest(v(60))),
        )
        .expect("taken");
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert_eq!(
        write(&mut set, &mut watched, opened, 20, &waker),
        Poll::Ready(10),
        "the stream's own limit of 40 holds the rest back"
    );
}

/// The peer's stream 1 is read to its end and answered, and the answer
/// acknowledged: the stream is reclaimed, but its reader and writer keep
/// their last results until they are given back.
fn reclaimed_peer_stream(set: &mut TestSet, watched: &mut Watched) {
    lent(set)
        .on_stream_frame(
            &mut watched.publisher,
            EncryptionLevel::OneRtt,
            stream_frame(1, 4, true),
        )
        .expect("within the limits");
    let mut into = Vec::new();
    let receive = id(1);
    assert_eq!(read(set, watched, receive, &mut into), Poll::Ready(4));
    assert_eq!(read(set, watched, receive, &mut into), Poll::Ready(0));
    let send = id(1);
    assert_eq!(write(set, watched, send, 3, Waker::noop()), Poll::Ready(3));
    lent(set).close(&mut watched.publisher, send).expect("open");
    let read = written_through(
        set,
        &mut watched.publisher,
        StreamIntentKey::Stream(id(1)),
        100,
        false,
    );
    assert_eq!(
        read,
        [Read::Stream {
            stream: id(1),
            offset: VarInt::ZERO,
            len: 3,
            fin: true
        }]
    );
    lent(set).on_frame_delivered(
        &mut watched.publisher,
        StreamSetFrameSummary::Stream(StreamSummary {
            stream_id: id(1),
            offset: VarInt::ZERO,
            len: 3,
            fin: true,
        }),
    );
    assert!(set.set.ledger.is_reclaimed(id(1)));
    assert!(set.set.senders.is_empty() && set.set.receivers.is_empty());
}

#[test]
fn a_reclaimed_stream_keeps_its_last_results_for_its_holders() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    reclaimed_peer_stream(&mut set, &mut watched);
    let mut into = Vec::new();
    assert_eq!(
        read(&mut set, &mut watched, id(1), &mut into),
        Poll::Ready(0),
        "the reader reads the end again"
    );
    assert!(matches!(
        lent(&mut set).poll_write(
            &mut watched.publisher,
            id(1),
            &mut Context::from_waker(Waker::noop()),
            &mut None,
            &mut Bytes::from_static(b"late"),
            &SendOptions::default(),
        ),
        Poll::Ready(Err(WriteError::Closed))
    ));
    assert!(matches!(
        lent(&mut set).poll_all_acknowledged(
            id(1),
            &mut None,
            &mut Context::from_waker(Waker::noop()),
        ),
        Poll::Ready(Ok(()))
    ));
}

#[test]
#[cfg_attr(debug_assertions, should_panic(expected = "is gone"))]
fn once_it_is_given_back_a_part_is_forgotten() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    reclaimed_peer_stream(&mut set, &mut watched);
    lent(&mut set).reclaim_writer(&mut watched.publisher, id(1));
    lent(&mut set).reclaim_reader(&mut watched.publisher, id(1));
    assert!(set.set.held_senders.is_empty() && set.set.held_receivers.is_empty());
    // no holder names it any more; the ID given here stands for one that
    // would
    let read = lent(&mut set).poll_read_into(
        &mut watched.publisher,
        id(1),
        &mut Context::from_waker(Waker::noop()),
        &mut Vec::new(),
    );
    assert!(matches!(
        read,
        Poll::Ready(Err(ReadError::LayerEnded { .. }))
    ));
}

#[test]
fn a_stream_given_back_before_it_was_done_is_not_kept() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let opened = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Unidirectional, None)
        .expect("the peer allows two");
    lent(&mut set)
        .close(&mut watched.publisher, opened)
        .expect("open");
    lent(&mut set).reclaim_writer(&mut watched.publisher, opened);
    let read = written_through(
        &mut set,
        &mut watched.publisher,
        StreamIntentKey::Stream(opened),
        100,
        false,
    );
    assert_eq!(read.len(), 1, "the FIN is still sent: {read:?}");
    lent(&mut set).on_frame_delivered(
        &mut watched.publisher,
        StreamSetFrameSummary::Stream(StreamSummary {
            stream_id: opened,
            offset: VarInt::ZERO,
            len: 0,
            fin: true,
        }),
    );
    assert!(set.set.ledger.is_reclaimed(opened));
    assert!(set.set.senders.is_empty() && set.set.held_senders.is_empty());
}

#[test]
fn the_end_of_the_layer_ends_every_wait_and_withdraws_nothing_more() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let opened = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    let (wakes, waker) = counting();
    let mut into = Vec::new();
    assert!(
        lent(&mut set)
            .poll_read_into(
                &mut watched.publisher,
                opened,
                &mut Context::from_waker(&waker),
                &mut into,
            )
            .is_pending()
    );
    let end = LayerEnd::ConnectionClosed(sakuya_stream_v1::connection::CloseReason::Aborted(
        sakuya_stream_v1::connection::AbortCause::DriverDropped,
    ));
    lent(&mut set).layer_ended(&mut watched.publisher, end);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert!(matches!(
        lent(&mut set).poll_read_into(
            &mut watched.publisher,
            opened,
            &mut Context::from_waker(&waker),
            &mut into,
        ),
        Poll::Ready(Err(ReadError::LayerEnded { .. }))
    ));
    assert!(matches!(
        lent(&mut set).open_held(&mut watched.publisher, Directionality::Bidirectional, None),
        Err(TryOpenStreamError::LayerEnded { .. })
    ));
}

/// The end of the layer withdraws every intent of the set, as when the
/// server rejected 0-RTT and the connection goes on: the data of a stream
/// and the STREAMS_BLOCKED of the limit reached.
#[test]
fn the_end_of_the_layer_withdraws_the_intents_of_the_set() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let first = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    assert!(matches!(
        lent(&mut set).open_held(&mut watched.publisher, Directionality::Bidirectional, None),
        Err(TryOpenStreamError::AtLimit)
    ));
    assert_eq!(
        write(&mut set, &mut watched, first, 10, Waker::noop()),
        Poll::Ready(10)
    );
    watched.seen();
    lent(&mut set).layer_ended(&mut watched.publisher, LayerEnd::ZeroRttRejected);
    let seen = watched.seen();
    assert!(
        seen.contains(&Seen::Withdrawn(StreamIntentKey::Stream(first))),
        "{seen:?}"
    );
    assert!(
        seen.contains(&Seen::Withdrawn(StreamIntentKey::StreamsBlocked(
            Directionality::Bidirectional
        ))),
        "{seen:?}"
    );
    assert!(
        seen.iter().all(|seen| matches!(seen, Seen::Withdrawn(_))),
        "{seen:?}"
    );
}

/// The peer's transport parameters of this handshake, in place of the
/// remembered ones the set was made on, raise the connection's send
/// credit, the limit of a stream opened and the limit on the streams this
/// side opens; a stream opened after gets its limit from them.
#[test]
fn the_peers_parameters_of_this_handshake_raise_the_limits() {
    let mut set = client_set(30, 1000);
    let mut watched = Watched::new();
    let first = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    assert!(matches!(
        lent(&mut set).open_held(&mut watched.publisher, Directionality::Bidirectional, None),
        Err(TryOpenStreamError::AtLimit)
    ));
    let (wakes, waker) = counting();
    assert_eq!(
        write(&mut set, &mut watched, first, 50, &waker),
        Poll::Ready(30)
    );
    assert!(write(&mut set, &mut watched, first, 20, &waker).is_pending());
    watched.seen();
    lent(&mut set).peer_transport_parameters_known(
        &mut watched.publisher,
        FlowControlParameters {
            initial_max_data: InitialMaxData::new(v(500)),
            initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(50)),
            initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(100)),
            initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(30)),
            initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(3)),
            initial_max_streams_uni: InitialMaxStreamsUni::new(count(2)),
        },
        (),
    );
    assert!(wakes.0.load(Ordering::Relaxed) >= 1, "the writer is woken");
    let seen = watched.seen();
    assert!(
        seen.contains(&Seen::Withdrawn(StreamIntentKey::StreamsBlocked(
            Directionality::Bidirectional
        ))),
        "{seen:?}"
    );
    assert_eq!(
        write(&mut set, &mut watched, first, 80, &waker),
        Poll::Ready(70),
        "the stream's new limit of 100 holds the rest back"
    );
    let third = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows three now");
    assert_eq!(
        write(&mut set, &mut watched, third, 150, &waker),
        Poll::Ready(100),
        "a stream opened after gets the new limit"
    );
}

#[test]
fn an_intent_the_strategy_ends_is_withdrawn_and_published_again() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    let opened = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows two");
    assert_eq!(
        write(&mut set, &mut watched, opened, 10, Waker::noop()),
        Poll::Ready(10)
    );
    watched.seen();
    lent(&mut set).on_intent_unfulfilled(
        &mut watched.publisher,
        StreamIntentKey::Stream(opened),
        Unfulfilled::Ended,
    );
    let seen = watched.seen();
    assert_eq!(
        seen.first(),
        Some(&Seen::Withdrawn(StreamIntentKey::Stream(opened))),
        "what the strategy ended is withdrawn, which changes nothing there: {seen:?}"
    );
    assert!(
        seen.iter().any(|seen| matches!(
            seen,
            Seen::Published(intent) if intent.key() == StreamIntentKey::Stream(opened)
        )),
        "the data's intent is published again: {seen:?}"
    );
}

/// The owned set with a reset kind that stands for an extension's.
mod extension_resets {
    use super::*;
    use crate::v1::streams::test_resets::{ExtensionTestResets, TestResetError, TestResetRequest};

    type ExtensionSet = OwnedStreamSet<(), KeyIntentTicket, ExtensionTestResets>;

    /// The set `set` as the driver lends it, with the kind's resets.
    fn lent(
        set: &mut ExtensionSet,
    ) -> &mut impl HeldEnds<(), TestTypes, ExtensionTestResets, SendParameters = Urgency> {
        set
    }

    /// A set made on parameters that do not allow the kind's resets, as a
    /// client's early layer on remembered ones, refuses a reset the kind's
    /// request asks for until the server's parameters of this handshake
    /// allow it; from then on its writers reset so.
    #[test]
    fn the_peers_parameters_of_this_handshake_allow_the_kinds_reset() {
        let flow = FlowControlParameters {
            initial_max_data: InitialMaxData::new(v(1000)),
            initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(100)),
            initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(100)),
            initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(100)),
            initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(3)),
            initial_max_streams_uni: InitialMaxStreamsUni::new(count(3)),
        };
        let mut set = <ExtensionSet as StreamSet<(), TestTypes, ExtensionTestResets>>::new(
            StreamSetFacts {
                role: Role::Client,
                granted_to_peer: flow,
                granted_by_peer: flow,
                peer_reset_support: false,
            },
            OwnedStreamSetConfig::default(),
            NoEvents,
            (),
        );
        let mut watched = Watched::new();
        let opened = lent(&mut set)
            .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
            .expect("the peer allows three");
        let reset = |set: &mut ExtensionSet, watched: &mut Watched| {
            set.reset_with_through(
                &mut placed::<_, Urgency, _>(&mut watched.publisher),
                opened,
                TestResetRequest { code: code(3) },
            )
        };
        assert!(matches!(
            reset(&mut set, &mut watched),
            Err(TestResetError::NotSupportedByPeer)
        ));
        lent(&mut set).peer_transport_parameters_known(&mut watched.publisher, flow, true);
        reset(&mut set, &mut watched).expect("the peer allows it now");
        let seen = watched.seen();
        assert!(
            seen.iter().any(|seen| matches!(
                seen,
                Seen::Published(StreamIntent::ResetStream { stream_id, .. }) if *stream_id == opened
            )),
            "the reset is due: {seen:?}"
        );
    }
}

#[test]
fn open_waiters_are_woken_fifo_up_to_credit_and_cancelled_waiters_are_removed() {
    let mut set = client_set(500, 1000);
    let mut watched = Watched::new();
    for _ in 0..2 {
        lent(&mut set)
            .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
            .expect("the peer allows two");
    }

    let (wakes_1, waker_1) = counting();
    let (wakes_2, waker_2) = counting();
    let (wakes_3, waker_3) = counting();
    let mut token_1 = None;
    let mut token_2 = None;
    let mut token_3 = None;

    for (token, waker) in [
        (&mut token_1, &waker_1),
        (&mut token_2, &waker_2),
        (&mut token_3, &waker_3),
    ] {
        assert!(matches!(
            lent(&mut set).open_held(
                &mut watched.publisher,
                Directionality::Bidirectional,
                Some(StreamWaiter::new(token, waker)),
            ),
            Err(TryOpenStreamError::AtLimit)
        ));
    }
    assert_eq!(set.set.open_waiters.bidirectional.len(), 3);

    // Cancel waiter 2 before any MAX_STREAMS arrives.
    assert!(lent(&mut set).cancel_wait(token_2.unwrap()).is_none());
    assert_eq!(set.set.open_waiters.bidirectional.len(), 2);

    // Grow limit by 1: only waiter 1 wakes.
    lent(&mut set)
        .on_max_streams(
            &mut watched.publisher,
            MaxStreamsFrame::new(
                Directionality::Bidirectional,
                VarIntField::shortest(count(3)),
            ),
        )
        .expect("valid MAX_STREAMS");
    assert_eq!(wakes_1.0.load(Ordering::Relaxed), 1);
    assert_eq!(wakes_2.0.load(Ordering::Relaxed), 0);
    assert_eq!(wakes_3.0.load(Ordering::Relaxed), 0);
    assert_eq!(set.set.open_waiters.bidirectional.len(), 1);

    // Waiter 1 cancels before opening: baton passes to waiter 3.
    let next = lent(&mut set)
        .cancel_wait(token_1.unwrap())
        .expect("credit is still available for waiter 3");
    next.wake();
    assert_eq!(wakes_3.0.load(Ordering::Relaxed), 1);
    assert_eq!(set.set.open_waiters.bidirectional.len(), 0);
}

mod acknowledged;
mod ends;
mod lending;
mod publisher_panics;
mod send_buffer_limit;
mod views;

/// A fixed send buffer limit of `bytes`.
fn fixed(bytes: usize) -> SendBufferLimit {
    SendBufferLimit::Fixed(NonZeroUsize::new(bytes).expect("a test limit is non-zero"))
}

fn client_set_with_budget(
    send_credit: u32,
    stream_credit: u32,
    send_buffer_limit: SendBufferLimit,
) -> TestSet {
    let granted_to_peer = FlowControlParameters {
        initial_max_data: InitialMaxData::new(v(1000)),
        initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(70)),
        initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(100)),
        initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(60)),
        initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(3)),
        initial_max_streams_uni: InitialMaxStreamsUni::new(count(3)),
    };
    let granted_by_peer = FlowControlParameters {
        initial_max_data: InitialMaxData::new(v(send_credit)),
        initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(v(stream_credit)),
        initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(v(stream_credit)),
        initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(stream_credit)),
        initial_max_streams_bidi: InitialMaxStreamsBidi::new(count(4)),
        initial_max_streams_uni: InitialMaxStreamsUni::new(count(4)),
    };
    <TestSet as StreamSet<(), TestTypes, Rfc9000StreamResets>>::new(
        StreamSetFacts {
            role: Role::Client,
            granted_to_peer,
            granted_by_peer,
            peer_reset_support: (),
        },
        OwnedStreamSetConfig {
            send_buffer_limit,
            ..Default::default()
        },
        NoEvents,
        (),
    )
}

#[test]
fn default_config_sets_congestion_scaled_send_buffer_limit() {
    assert_eq!(
        OwnedStreamSetConfig::default().send_buffer_limit,
        SendBufferLimit::CongestionScaled(CongestionScaledSendBufferLimit::default())
    );
}

#[test]
fn send_buffer_budget_caps_across_streams_and_wakes_on_ack_without_blocked_frames() {
    let mut set = client_set_with_budget(
        10_000,
        10_000,
        fixed(100 + 2 * SharedSendBufferBudget::PIECE_OVERHEAD),
    );
    let mut watched = Watched::new();
    let stream_a = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("stream A");
    let stream_b = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("stream B");

    assert_eq!(
        write(&mut set, &mut watched, stream_a, 80, Waker::noop()),
        Poll::Ready(80)
    );
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 50, Waker::noop()),
        Poll::Ready(20)
    );

    let (wakes_b, waker_b) = counting();
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 40, &waker_b),
        Poll::Pending
    );

    let seen = watched.seen();
    assert!(
        !seen.iter().any(|s| matches!(
            s,
            Seen::Published(
                StreamIntent::DataBlocked { .. } | StreamIntent::StreamDataBlocked { .. }
            )
        )),
        "local budget exhaustion must not emit DATA_BLOCKED or STREAM_DATA_BLOCKED: {seen:?}"
    );

    let prefix = sent_stream(&mut set, &mut watched.publisher, stream_a, 40, false);
    assert_eq!(
        prefix,
        StreamSummary {
            stream_id: stream_a,
            offset: v(0),
            len: 37,
            fin: false
        }
    );
    let key = StreamIntentKey::Stream(stream_a);
    assert!(watched.seen().contains(&Seen::ReadyLenSet(key, 43)));
    let intent = set.set.senders[&stream_a].end.data.as_ref().unwrap().intent;
    assert!(matches!(intent, StreamIntent::Stream { ready_len: 43, .. }));

    DATA_DUE_CALLS.set(0);
    for _ in 0..2 {
        lent(&mut set).on_frame_delivered(
            &mut watched.publisher,
            StreamSetFrameSummary::Stream(prefix),
        );
        assert_eq!(DATA_DUE_CALLS.get(), 0);
        assert_eq!(wakes_b.0.load(Ordering::Relaxed), 0);
        assert!(watched.seen().is_empty());
        assert_eq!(
            set.set.senders[&stream_a].end.data.as_ref().unwrap().intent,
            intent
        );
    }

    // sending split what stream A keeps, and what is left of it is a piece
    // with its own overhead: one more write has no room yet
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 100, &waker_b),
        Poll::Pending
    );
    let rest = sent_stream(&mut set, &mut watched.publisher, stream_a, 100, true);
    assert_eq!(
        rest,
        StreamSummary {
            stream_id: stream_a,
            offset: v(37),
            len: 43,
            fin: false
        },
    );
    lent(&mut set).on_frame_delivered(&mut watched.publisher, StreamSetFrameSummary::Stream(rest));
    assert_eq!(wakes_b.0.load(Ordering::Relaxed), 1);
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 100, &waker_b),
        Poll::Ready(80)
    );
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 10, &waker_b),
        Poll::Pending
    );
}

#[test]
fn send_buffer_budget_wakes_blocked_writer_on_reset_and_stop_sending() {
    let mut set = client_set_with_budget(10_000, 10_000, fixed(100));
    let mut watched = Watched::new();
    let stream_a = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("stream A");
    let stream_b = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("stream B");

    assert_eq!(
        write(&mut set, &mut watched, stream_a, 100, Waker::noop()),
        Poll::Ready(100)
    );
    let (wakes_b, waker_b) = counting();
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 100, &waker_b),
        Poll::Pending
    );

    lent(&mut set)
        .reset(&mut watched.publisher, stream_a, code(1))
        .expect("reset stream A");
    assert_eq!(wakes_b.0.load(Ordering::Relaxed), 1);
    assert_eq!(
        write(&mut set, &mut watched, stream_b, 100, &waker_b),
        Poll::Ready(100)
    );

    let stream_c = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("stream C");
    let (wakes_c, waker_c) = counting();
    assert_eq!(
        write(&mut set, &mut watched, stream_c, 50, &waker_c),
        Poll::Pending
    );

    lent(&mut set)
        .on_stop_sending(
            &mut watched.publisher,
            sakuya_wire_v1::frame::stop_sending::StopSendingFrame::new(
                VarIntField::shortest(stream_b),
                VarIntField::shortest(code(2)),
            ),
        )
        .expect("STOP_SENDING accepted");
    assert_eq!(wakes_c.0.load(Ordering::Relaxed), 1);
    assert_eq!(
        write(&mut set, &mut watched, stream_c, 50, &waker_c),
        Poll::Ready(50)
    );
}

#[test]
fn none_send_buffer_budget_imposes_no_local_cap() {
    let nine_mib = 9 * 1024 * 1024;
    let mut set = client_set_with_budget(10_000_000, 10_000_000, SendBufferLimit::Unbounded);
    let mut watched = Watched::new();
    let stream_a = lent(&mut set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("stream A");
    assert_eq!(
        write(&mut set, &mut watched, stream_a, nine_mib, Waker::noop()),
        Poll::Ready(nine_mib)
    );
}

fn stop_sending(stream: StreamId) -> sakuya_wire_v1::frame::stop_sending::StopSendingFrame {
    sakuya_wire_v1::frame::stop_sending::StopSendingFrame::new(
        VarIntField::shortest(stream),
        VarIntField::shortest(code(2)),
    )
}

/// Two sets whose first stream took all that the streams share: the
/// connection's credit in one, the send buffer budget in the other.
fn exhausted_sets() -> [(TestSet, Watched); 2] {
    [
        client_set_with_budget(100, 10_000, SendBufferLimit::Unbounded),
        client_set_with_budget(10_000, 10_000, fixed(100)),
    ]
    .map(|mut set| {
        let mut watched = Watched::new();
        let full = open(&mut set, &mut watched);
        assert_eq!(
            write(&mut set, &mut watched, full, 100, Waker::noop()),
            Poll::Ready(100)
        );
        (set, watched)
    })
}

fn open(set: &mut TestSet, watched: &mut Watched) -> StreamId {
    lent(set)
        .open_held(&mut watched.publisher, Directionality::Bidirectional, None)
        .expect("the peer allows four")
}

/// The peer stops a stream whose write waits for what the streams share: the
/// write is woken, and its waker is let go although nothing was granted.
#[test]
fn a_stopped_stream_keeps_no_waker_of_its_waiting_write() {
    for (mut set, mut watched) in exhausted_sets() {
        let held = open(&mut set, &mut watched);
        let (wakes, waker) = counting();
        assert!(write(&mut set, &mut watched, held, 10, &waker).is_pending());
        drop(waker);
        lent(&mut set)
            .on_stop_sending(&mut watched.publisher, stop_sending(held))
            .expect("taken");
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert_eq!(Arc::strong_count(&wakes), 1, "no waker is kept");
    }
}

/// The application closes, resets or gives up a stream while a write of it
/// waits: closing and resetting wake the write, and the waker is let go with
/// the writer at the latest.
#[test]
fn an_ended_stream_keeps_no_waker_of_its_waiting_write() {
    #[derive(Clone, Copy, PartialEq)]
    enum End {
        Close,
        Reset,
        GiveUp,
    }
    for end in [End::Close, End::Reset, End::GiveUp] {
        for (mut set, mut watched) in exhausted_sets() {
            let held = open(&mut set, &mut watched);
            let (wakes, waker) = counting();
            assert!(write(&mut set, &mut watched, held, 10, &waker).is_pending());
            drop(waker);
            match end {
                End::Close => lent(&mut set)
                    .close(&mut watched.publisher, held)
                    .expect("open"),
                End::Reset => lent(&mut set)
                    .reset(&mut watched.publisher, held, code(3))
                    .expect("open"),
                End::GiveUp => {}
            }
            assert_eq!(
                wakes.0.load(Ordering::Relaxed),
                usize::from(end != End::GiveUp)
            );
            lent(&mut set).reclaim_writer(&mut watched.publisher, held);
            assert_eq!(Arc::strong_count(&wakes), 1, "no waker is kept");
        }
    }
}

/// A write waits for the stream's own limit: closing or resetting the stream
/// wakes it, as nothing else would before the peer answers.
#[test]
fn the_end_of_a_stream_wakes_a_write_waiting_for_its_own_limit() {
    for reset in [false, true] {
        let mut set = client_set_with_budget(10_000, 50, SendBufferLimit::Unbounded);
        let mut watched = Watched::new();
        let held = open(&mut set, &mut watched);
        assert_eq!(
            write(&mut set, &mut watched, held, 100, Waker::noop()),
            Poll::Ready(50)
        );
        let (wakes, waker) = counting();
        assert!(write(&mut set, &mut watched, held, 10, &waker).is_pending());
        if reset {
            lent(&mut set)
                .reset(&mut watched.publisher, held, code(3))
                .expect("open");
        } else {
            lent(&mut set)
                .close(&mut watched.publisher, held)
                .expect("open");
        }
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    }
}

/// The stream ends between a write's try and its registration: nothing is
/// registered, and the write is to be tried again.
#[test]
fn a_write_registers_nothing_once_its_stream_ended() {
    for (mut set, mut watched) in exhausted_sets() {
        let held = open(&mut set, &mut watched);
        lent(&mut set)
            .reset(&mut watched.publisher, held, code(3))
            .expect("open");
        let (wakes, waker) = counting();
        for wait in [WriteWait::ConnectionCredit, WriteWait::Admission] {
            assert!(matches!(
                set.wait_for_shared(held, wait, &mut None, &waker),
                Ok(SharedWaiting::Ended)
            ));
        }
        drop(waker);
        assert_eq!(Arc::strong_count(&wakes), 1, "no waker is kept");
    }
}

/// Trying a waiting write again does not register its waker once more, and
/// its result lets the registration go.
#[test]
fn a_write_tried_again_waits_once() {
    for (mut set, mut watched) in exhausted_sets() {
        let held = open(&mut set, &mut watched);
        let (wakes, waker) = counting();
        assert!(write(&mut set, &mut watched, held, 10, &waker).is_pending());
        let kept = Arc::strong_count(&wakes);
        for _ in 0..10 {
            assert!(write(&mut set, &mut watched, held, 10, &waker).is_pending());
        }
        assert_eq!(Arc::strong_count(&wakes), kept);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
        grant(&mut set, &mut watched);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert_eq!(
            write(&mut set, &mut watched, held, 10, &waker),
            Poll::Ready(10)
        );
        assert_eq!(
            wakes.0.load(Ordering::Relaxed),
            1,
            "the result wakes nobody again"
        );
    }
}

/// Make room in both of what the streams share.
fn grant(set: &mut TestSet, watched: &mut Watched) {
    lent(set)
        .on_max_data(
            &mut watched.publisher,
            MaxDataFrame::new(VarIntField::shortest(v(20_000))),
        )
        .expect("taken");
    if set.send_buffer_budget.limit().is_some() {
        set.send_buffer_budget
            .set_limit(NonZeroUsize::new(1000).expect("not zero"));
    }
}

/// A stream given up, closed or reset after its write was woken for the send
/// buffer budget has the next one woken at once.
#[test]
fn a_stream_that_ends_passes_its_turn_on() {
    for end in 0..3 {
        let mut set = client_set_with_budget(10_000, 10_000, fixed(1000));
        let mut watched = Watched::new();
        assert_eq!(set.send_buffer_budget.reserve_up_to(v(1000)), v(1000));
        let [first, second] = [(); 2].map(|()| open(&mut set, &mut watched));
        let (wakes_first, waker_first) = counting();
        let (wakes_second, waker_second) = counting();
        assert!(write(&mut set, &mut watched, first, 10, &waker_first).is_pending());
        assert!(write(&mut set, &mut watched, second, 10, &waker_second).is_pending());
        set.send_buffer_budget.release(500);
        assert_eq!(wakes_first.0.load(Ordering::Relaxed), 1);
        assert_eq!(wakes_second.0.load(Ordering::Relaxed), 0);
        let layer = lent(&mut set);
        match end {
            0 => layer.reclaim_writer(&mut watched.publisher, first),
            1 => layer.close(&mut watched.publisher, first).expect("open"),
            _ => layer
                .reset(&mut watched.publisher, first, code(3))
                .expect("open"),
        }
        assert_eq!(wakes_second.0.load(Ordering::Relaxed), 1);
    }
}

/// A write of nothing says nothing of the one that waits, which stays; the
/// result of a write ends the wait without waking anyone.
#[test]
fn a_write_of_nothing_leaves_the_wait() {
    let mut set = client_set_with_budget(10_000, 10_000, fixed(100));
    let mut watched = Watched::new();
    let held = open(&mut set, &mut watched);
    assert_eq!(set.send_buffer_budget.reserve_up_to(v(100)), v(100));
    let (wakes, waker) = counting();
    assert!(write(&mut set, &mut watched, held, 10, &waker).is_pending());
    drop(waker);
    let kept = Arc::strong_count(&wakes);
    assert_eq!(
        write(&mut set, &mut watched, held, 0, Waker::noop()),
        Poll::Ready(0)
    );
    assert_eq!(Arc::strong_count(&wakes), kept);
    let used = set.send_buffer_budget.used();
    assert!(set.send_buffer_budget.release_without_wake(used));
    assert_eq!(
        write(&mut set, &mut watched, held, 10, Waker::noop()),
        Poll::Ready(10)
    );
    assert_eq!(Arc::strong_count(&wakes), 1, "no waker is kept");
    assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
}
