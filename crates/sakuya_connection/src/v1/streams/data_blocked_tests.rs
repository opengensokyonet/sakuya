//! A peer blocked at the connection limit in effect is given what was
//! released, however little, in both sets (RFC 9000 §4.2, §19.12).
//!
//! The set grants the peer a window of 100 bytes on the connection. The
//! peer's unidirectional stream 3 brings 60 bytes that the application
//! leaves unread, and stream 7 the 40 that use the window up. Reading stream
//! 7 releases less than half a window, which alone sends no MAX_DATA. An
//! application that waits for more of stream 7 before it reads stream 3
//! waits for good, unless the peer's DATA_BLOCKED has the 40 bytes granted.

use core::task::{Context, Poll, Waker};

use sakuya_stream_sets::resets::Rfc9000StreamResets;
use sakuya_stream_v1::send_options::urgency::Urgency;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{data_blocked::DataBlockedFrame, stream::StreamFrame},
    role::Role,
    stream_count::StreamCount,
    stream_id::{Directionality, StreamId},
    transport_parameters::integer::{
        InitialMaxData, InitialMaxStreamDataUni, InitialMaxStreamsUni,
    },
};

use super::{
    FlowControlParameters, StreamSet, StreamSetFacts, StreamWaiter,
    frame_release_tests::{Intake, Ticket, published_through},
    held_ends::HeldEnds,
    locked::{
        LockedStreamSet, LockedStreamSetConfig,
        tests::{Read, TestPublisher, TestTypes, publisher, written_through},
    },
    owned::{OwnedStreamSet, OwnedStreamSetConfig},
    send::{MaxDataSummary, StreamIntentKey, StreamSetFrameSummary},
};
use crate::{send_strategy::ranked::KeyIntentTicket, v1::events::NoEvents};

/// The connection window.
const WINDOW: u32 = 100;
/// The peer's stream the application leaves unread, and the one it reads.
const UNREAD: u32 = 3;
const READ: u32 = 7;

static SEVENS: [u8; 100] = [7; 100];

fn v(value: u32) -> VarInt {
    VarInt::from_u32(value)
}

fn id(value: u32) -> StreamId {
    StreamId::from(v(value))
}

/// The facts of a client that grants the server the window, each stream all
/// of it.
fn facts() -> StreamSetFacts {
    StreamSetFacts {
        role: Role::Client,
        granted_to_peer: FlowControlParameters {
            initial_max_data: InitialMaxData::new(v(WINDOW)),
            // so much that no stream is ever short of credit
            initial_max_stream_data_uni: InitialMaxStreamDataUni::new(v(10_000)),
            initial_max_streams_uni: InitialMaxStreamsUni::new(
                StreamCount::new(3).expect("a small count"),
            ),
            ..FlowControlParameters::default()
        },
        granted_by_peer: FlowControlParameters::default(),
        peer_reset_support: (),
    }
}

/// A set the scenarios run on.
trait TestedSet: HeldEnds<(), TestTypes, Rfc9000StreamResets, SendParameters = Urgency> {
    fn made(intake: &Intake) -> Self;

    /// The keys of the intents published since the last call.
    fn published(publish: &mut TestPublisher, intake: &Intake) -> Vec<StreamIntentKey>;
}

type Owned = OwnedStreamSet<(), KeyIntentTicket, Rfc9000StreamResets>;
type Locked = LockedStreamSet<(), Ticket, Intake, Rfc9000StreamResets>;

impl TestedSet for Owned {
    fn made(_: &Intake) -> Self {
        <Self as StreamSet<(), TestTypes, Rfc9000StreamResets>>::new(
            facts(),
            OwnedStreamSetConfig::default(),
            NoEvents,
            (),
        )
    }

    fn published(publish: &mut TestPublisher, _: &Intake) -> Vec<StreamIntentKey> {
        published_through(publish)
    }
}

impl TestedSet for Locked {
    fn made(intake: &Intake) -> Self {
        <Self as StreamSet<(), TestTypes, Rfc9000StreamResets>>::new(
            facts(),
            LockedStreamSetConfig::default(),
            NoEvents,
            intake.clone(),
        )
    }

    fn published(_: &mut TestPublisher, intake: &Intake) -> Vec<StreamIntentKey> {
        intake.published()
    }
}

/// A set with what it publishes through.
struct Bed<X> {
    set: X,
    publish: TestPublisher,
    intake: Intake,
}

impl<X: TestedSet> Bed<X> {
    /// The peer has used the window up, and nothing is read yet.
    fn used_up() -> Self {
        let intake = Intake::default();
        let mut bed = Self {
            set: X::made(&intake),
            publish: publisher(),
            intake,
        };
        bed.data(UNREAD, 0, 60);
        bed.data(READ, 0, 40);
        for stream in [UNREAD, READ] {
            assert!(matches!(
                bed.set.poll_accept_held(
                    Directionality::Unidirectional,
                    StreamWaiter::new(&mut None, Waker::noop()),
                ),
                Poll::Ready(Ok(accepted)) if accepted == id(stream)
            ));
        }
        assert_eq!(bed.max_data_published(), 0);
        bed
    }

    /// The peer's `len` bytes of `stream` at `offset`.
    fn data(&mut self, stream: u32, offset: u32, len: usize) {
        let offset = (offset > 0).then(|| VarIntField::shortest(v(offset)));
        let frame = StreamFrame::new(
            VarIntField::shortest(id(stream)),
            offset,
            &SEVENS[..len],
            false,
        )
        .expect("a short frame")
        .into_without_length()
        .into();
        self.set
            .on_stream_frame(&mut self.publish, EncryptionLevel::OneRtt, frame)
            .expect("within the limits");
    }

    /// The application reads the `len` bytes that `stream` has.
    fn read(&mut self, stream: u32, len: usize) {
        let mut into = Vec::new();
        let read = self.set.poll_read_into(
            &mut self.publish,
            id(stream),
            &mut Context::from_waker(Waker::noop()),
            &mut into,
        );
        assert!(matches!(read, Poll::Ready(Ok(read)) if read == len));
    }

    /// The peer's DATA_BLOCKED at `limit`.
    fn blocked(&mut self, limit: u32) {
        let frame = DataBlockedFrame::new(VarIntField::shortest(v(limit)));
        self.set
            .on_data_blocked(&mut self.publish, frame)
            .expect("taken");
    }

    /// How many MAX_DATA intents were published since the last call.
    fn max_data_published(&mut self) -> usize {
        X::published(&mut self.publish, &self.intake)
            .into_iter()
            .filter(|key| *key == StreamIntentKey::MaxData)
            .count()
    }

    /// The limit of the MAX_DATA written now, if one is due.
    fn max_data_written(&mut self) -> Option<VarInt> {
        let key = StreamIntentKey::MaxData;
        match written_through(&mut self.set, &mut self.publish, key, 60, false)[..] {
            [] => None,
            [Read::MaxData { limit }] => Some(limit),
            ref other => panic!("one MAX_DATA at most: {other:?}"),
        }
    }
}

fn a_report_grants_what_was_read_before<X: TestedSet>() {
    let mut bed = Bed::<X>::used_up();
    bed.read(READ, 40);
    assert_eq!(bed.max_data_published(), 0, "less than half a window");
    assert_eq!(bed.max_data_written(), None);
    bed.blocked(WINDOW);
    assert_eq!(bed.max_data_published(), 1);
    assert_eq!(bed.max_data_written(), Some(v(140)));
}

#[test]
fn a_report_grants_what_was_read_before_it() {
    a_report_grants_what_was_read_before::<Owned>();
    a_report_grants_what_was_read_before::<Locked>();
}

fn a_report_is_kept_until_something_is_read<X: TestedSet>() {
    let mut bed = Bed::<X>::used_up();
    bed.blocked(WINDOW);
    assert_eq!(bed.max_data_published(), 0, "nothing is released yet");
    assert_eq!(bed.max_data_written(), None);
    bed.read(READ, 40);
    assert_eq!(bed.max_data_published(), 1);
    assert_eq!(bed.max_data_written(), Some(v(140)));
}

#[test]
fn a_report_before_the_read_grants_what_is_read_next() {
    a_report_is_kept_until_something_is_read::<Owned>();
    a_report_is_kept_until_something_is_read::<Locked>();
}

fn a_limit_is_granted_once<X: TestedSet>() {
    let mut bed = Bed::<X>::used_up();
    bed.read(READ, 40);
    bed.blocked(WINDOW);
    assert_eq!(bed.max_data_published(), 1);
    // reported again while MAX_DATA waits to be written
    bed.blocked(WINDOW);
    assert_eq!(bed.max_data_published(), 0);
    assert_eq!(bed.max_data_written(), Some(v(140)));

    // and once it was written, with more read since
    bed.data(READ, 40, 40);
    bed.read(READ, 40);
    for limit in [WINDOW, 1000] {
        bed.blocked(limit);
        assert_eq!(bed.max_data_published(), 0, "at {limit}, not at 140");
        assert_eq!(bed.max_data_written(), None);
    }

    // a lost MAX_DATA is sent again by its loss, whatever the peer reports
    bed.set.on_frame_lost(
        &mut bed.publish,
        StreamSetFrameSummary::MaxData(MaxDataSummary {
            maximum_data: v(140),
        }),
    );
    assert_eq!(bed.max_data_published(), 1);
    bed.blocked(WINDOW);
    assert_eq!(bed.max_data_published(), 0);
    assert_eq!(bed.max_data_written(), Some(v(140)));

    bed.blocked(140);
    assert_eq!(bed.max_data_published(), 1);
    assert_eq!(bed.max_data_written(), Some(v(180)));
}

#[test]
fn only_a_report_at_the_limit_in_effect_grants_more_and_once() {
    a_limit_is_granted_once::<Owned>();
    a_limit_is_granted_once::<Locked>();
}
