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

mod budget;
mod frames;
mod lifecycle;
