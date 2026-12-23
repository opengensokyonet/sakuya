//! `[v1, multipath, RESET_STREAM_AT]`: both ends negotiate the two
//! extensions, one stream's data goes on both paths, part of it is lost on
//! one of them, and the client resets the stream at a reliable size: the
//! data of the reliable size is delivered whichever path brought it, the
//! rest of the stream is given up, and the server's application reads the
//! reliable size and then the reset.
//!
//! The parts end with the external part the claims of paths need; see
//! [`fixture`].

use core::{
    marker::PhantomData,
    num::NonZeroUsize,
    ops::Range,
    task::{Context, Poll, Waker},
};

use nitori_driver::nitori_hetero::sum::Sum4;
use nitori_io::ReadChunkHostExt as _;
use sakuya_connection::{prelude::*, v1};
use sakuya_connection_multipath as multipath;
use sakuya_connection_reset_stream_at::{
    self as reset_stream_at, ResetStreamAt as _, ResetStreamAtChoices, ResetStreamAtConnectionArgs,
};
use sakuya_stream_v1::receive::read::ReadError;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{List, list};
use sakuya_wire_reset_stream_at::ResetStreamAt;
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    frame::{FrameRun, set::Frames},
    role::Role,
    stream_id::StreamId,
};

use self::fixture::{Flight, Wire};
use crate::v1_edition::{Recognizer, Version, client_head, routing, server_head};
use crate::{
    common,
    ext_fixture::{ExtChoices, ServerRole, mock_ext},
    fixtures::{ClientConfiguration, poll_now, ready},
};

/// The argument list: those of the version and of multipath, those of the
/// extension, and those of the external part.
macro_rules! arguments {
    ($head:expr, $multipath:expr, $role:expr) => {
        nitori_driver::nitori_hetero::list![$head, $multipath, super::extension($role), ()]
    };
}

#[allow(
    clippy::duplicate_mod,
    reason = "each combination runs the fixture on the types of its own"
)]
#[path = "fixture.rs"]
mod fixture;

type Events = common::events::RecordingEvents;
type ClientChoices = ExtChoices<
    v1::Client<ClientConfiguration, common::TestTokenSink, v1::retry::ContinueOnRetry>,
    Events,
>;
type ServerChoices = ExtChoices<ServerRole, Events>;
impl<S: 'static> ResetStreamAtChoices for ExtChoices<S, Events> {}

type Parts = List![
    v1::Part,
    multipath::Part,
    reset_stream_at::Part,
    mock_ext::Part
];

struct ClientComp;
sakuya_connection::composition!(
    impl for ClientComp: client ClientChoices,
    [v1::Part, multipath::Part, reset_stream_at::Part, mock_ext::Part]
);
struct ServerComp;
sakuya_connection::composition!(
    impl for ServerComp: server ServerChoices,
    [v1::Part, multipath::Part, reset_stream_at::Part, mock_ext::Part]
);

/// Both ends announce `reset_stream_at`.
fn extension(_: Role) -> ResetStreamAtConnectionArgs {
    ResetStreamAtConnectionArgs {
        transport_parameters: list![Some(ResetStreamAt)],
        resumed_parameters_policy: Default::default(),
    }
}

/// What the tests look for in a packet.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seen {
    /// The bytes of a stream in a STREAM frame.
    Stream(StreamId, Range<u64>),
    /// A RESET_STREAM_AT frame.
    ResetAt {
        stream: StreamId,
        code: ApplicationErrorCode,
        final_size: u64,
        reliable_size: u64,
    },
}

fn seen(payload: &[u8]) -> Vec<Seen> {
    Frames::new(payload, PhantomData::<Parts>)
        .filter_map(|frame| match frame.unwrap() {
            Sum4::V0(FrameRun::Stream(stream)) if !stream.data().is_empty() => {
                let start = stream.data_offset().get();
                let end = start + stream.data().len() as u64;
                Some(Seen::Stream(stream.stream_id().get(), start..end))
            }
            Sum4::V2(frame) => Some(Seen::ResetAt {
                stream: frame.stream_id().get(),
                code: frame.application_error_code().get(),
                final_size: frame.final_size().get().into(),
                reliable_size: frame.reliable_size().get().into(),
            }),
            _ => None,
        })
        .collect()
}

/// The byte of the stream at `offset`: they differ from one byte to the
/// next for a stretch, so that a byte out of place is noticed.
fn byte_at(offset: u64) -> u8 {
    (offset % 251) as u8
}

/// The ranges of stream data in `flights` that `keep` takes, with the
/// path they went on.
fn ranges<'a>(
    flights: &'a [Flight],
    keep: impl Fn(&Flight) -> bool + 'a,
) -> impl Iterator<Item = (Range<u64>, bool)> + 'a {
    flights
        .iter()
        .filter(move |flight| keep(flight))
        .flat_map(|flight| {
            flight.seen.iter().filter_map(|seen| match seen {
                Seen::Stream(_, range) => Some((range.clone(), flight.on_path_one)),
                Seen::ResetAt { .. } => None,
            })
        })
}

/// The bytes among `bytes` that no range of `covering` has.
fn not_covered(bytes: &[u64], covering: &[Range<u64>]) -> Vec<u64> {
    bytes
        .iter()
        .copied()
        .filter(|byte| !covering.iter().any(|range| range.contains(byte)))
        .collect()
}

/// The client writes a stream of 16 000 bytes, which does not fit one
/// path's window, so that both paths carry it, and path one is cut: what
/// it carried is lost. The client resets the stream at a reliable size
/// within the lost bytes. What of the reliable size was lost is sent again
/// on path zero and the server receives it; what is beyond the reliable size
/// is not sent again, on either path. The server's application reads the
/// bytes of the reliable size, and then the reset with its code and its
/// reliable size.
#[test]
fn a_reset_at_a_reliable_size_resends_the_lost_part_of_it_on_the_other_path_and_gives_up_the_rest()
{
    const LEN: u64 = 16_000;
    let code = ApplicationErrorCode::new(VarInt::from_u32(7));
    let mut wire = Wire::open(8);
    let client = ready(wire.net.client.established()).expect("the client is established");
    let server = ready(wire.net.server.established()).expect("the server is established");
    let (mut writer, _reader) = client.try_open_bi().expect("the server grants streams");
    let data: Vec<u8> = (0..LEN).map(byte_at).collect();
    let mut input = &data[..];
    let written = writer.poll_write_with(
        &mut Context::from_waker(Waker::noop()),
        &mut input,
        &Default::default(),
        &sakuya_stream_v1::send_options::destination::AnyActiveLinkPath,
    );
    assert!(matches!(written, Poll::Ready(Ok(_))), "{written:?}");
    assert!(input.is_empty(), "the stream takes all {LEN} bytes");

    // Path one carries a part of the stream, and the network loses it.
    wire.cut_to_server = true;
    wire.run(5);
    let on_zero: Vec<_> = ranges(&wire.log, |flight| !flight.on_path_one).collect();
    let on_one: Vec<_> = ranges(&wire.log, |flight| flight.on_path_one).collect();
    assert!(
        !on_zero.is_empty() && !on_one.is_empty(),
        "the stream went on one path only: zero {on_zero:?}, one {on_one:?}"
    );
    let arrived: Vec<Range<u64>> = ranges(&wire.log, |flight| flight.delivered)
        .map(|(range, _)| range)
        .collect();
    let lost: Vec<u64> = (0..LEN)
        .filter(|byte| {
            ranges(&wire.log, |flight| !flight.delivered).any(|(range, _)| range.contains(byte))
        })
        .filter(|byte| !arrived.iter().any(|range| range.contains(byte)))
        .collect();
    assert!(lost.len() >= 2, "path one carried too little: {on_one:?}");

    // The reliable size is in the middle of the lost bytes.
    let reliable = lost[lost.len() / 2];
    let (lost_inside, lost_beyond): (Vec<u64>, Vec<u64>) =
        lost.iter().partition(|byte| **byte < reliable);
    assert!(!lost_inside.is_empty() && !lost_beyond.is_empty());
    writer
        .reset_at(code, VarInt::try_from(reliable).unwrap())
        .expect("the server announced reset_stream_at");
    let from = wire.log.len();
    wire.run(600);
    let after = &wire.log[from..];

    // The frame goes out and reaches the server.
    let resets: Vec<_> = after
        .iter()
        .flat_map(|flight| {
            flight.seen.iter().filter_map(|seen| match seen {
                Seen::ResetAt { .. } => Some((seen.clone(), flight.delivered)),
                Seen::Stream(..) => None,
            })
        })
        .collect();
    assert!(!resets.is_empty(), "no RESET_STREAM_AT was sent");
    let expected = Seen::ResetAt {
        stream: first_stream(),
        code,
        final_size: LEN,
        reliable_size: reliable,
    };
    assert!(
        resets.iter().all(|(seen, _)| *seen == expected),
        "{resets:?}, expected {expected:?}"
    );
    assert!(
        resets.iter().any(|(_, delivered)| *delivered),
        "none of the frames reached the server: {resets:?}"
    );
    // The path the frame goes on is the strategy's to choose, among the
    // paths that are open: the test does not fix it, and a copy may go on
    // path one before the sender knows it is cut. What is certain is that
    // the copy that reached the server did not go on path one, as the
    // network cuts path one in the direction the client sends: it went on
    // path zero.
    let delivered_on: Vec<bool> = after
        .iter()
        .filter(|flight| {
            flight.delivered
                && flight
                    .seen
                    .iter()
                    .any(|seen| matches!(seen, Seen::ResetAt { .. }))
        })
        .map(|flight| flight.on_path_one)
        .collect();
    assert!(
        !delivered_on.is_empty() && delivered_on.iter().all(|on_path_one| !on_path_one),
        "the delivered RESET_STREAM_AT frames went on path one: {delivered_on:?}"
    );

    // What of the reliable size was lost is delivered on path zero; nothing
    // beyond it is sent again, on either path.
    let resent: Vec<_> = ranges(after, |_| true).collect();
    assert!(
        resent.iter().all(|(range, _)| range.end <= reliable),
        "bytes beyond the reliable size {reliable} were sent again: {resent:?}"
    );
    let delivered_on_zero: Vec<Range<u64>> =
        ranges(after, |flight| flight.delivered && !flight.on_path_one)
            .map(|(range, _)| range)
            .collect();
    assert_eq!(
        not_covered(&lost_inside, &delivered_on_zero),
        [],
        "what was lost inside the reliable size {reliable} was not delivered on path zero: {resent:?}"
    );
    assert!(
        ranges(after, |flight| flight.delivered && flight.on_path_one)
            .next()
            .is_none(),
        "path one is cut"
    );

    // The application at the server reads the reliable size and then the
    // reset.
    let (_, mut reader) = ready(server.accept_bi()).expect("the client's stream is accepted");
    let mut read = Vec::new();
    let maximum = NonZeroUsize::new(4096).expect("not zero");
    let reset = loop {
        match poll_now(reader.read_chunk_unpin(maximum)) {
            Poll::Ready(Ok(Some(nitori_io::ChunkSegment {
                chunk,
                metadata: (),
            }))) => {
                read.extend_from_slice(&chunk);
            }
            Poll::Ready(Ok(None)) => panic!("the stream was reset, not ended"),
            Poll::Ready(Err(ReadError::Reset { reset, .. })) => break reset,
            other => panic!("the read did not end with the reset: {other:?}"),
        }
    };
    assert_eq!(read.len() as u64, reliable);
    assert!(
        read.iter()
            .zip(0..)
            .all(|(byte, offset)| *byte == byte_at(offset)),
        "the bytes read are those written"
    );
    assert_eq!(reset.code(), code);
    assert_eq!(reset.reliable_size(), VarInt::try_from(reliable).unwrap());
}

/// The ID of the first stream the client opens.
fn first_stream() -> StreamId {
    StreamId::new(
        sakuya_wire_v1::stream_id::Initiator::Client,
        sakuya_wire_v1::stream_id::Directionality::Bidirectional,
        0,
    )
    .unwrap()
}
