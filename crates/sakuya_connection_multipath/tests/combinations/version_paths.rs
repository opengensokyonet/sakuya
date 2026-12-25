//! Multipath beside a version other than 1, whose packets protect the second
//! path's 1-RTT packets with the version's own keys (the label of the
//! version's key, and the path ID in the nonce): stream data in both
//! directions goes on both paths and is read whole, so that what one end
//! sealed on path one the other opened; the same when keys are updated in
//! the middle of the transfer; and after the peer abandoned path one, the
//! data goes on path zero, what path one lost included.
//!
//! The including module gives the combination of its own, see
//! [`fixture`](super); this module gives its tests and the frames they look
//! for.

use core::{
    marker::PhantomData,
    num::{NonZeroU64, NonZeroUsize},
    ops::Range,
    task::{Context, Poll, Waker},
};

use nitori_driver::nitori_hetero::sum::Sum3;
use nitori_io::ReadChunkHostExt as _;
use sakuya_connection::{prelude::*, v1::aead_usage::KeyUpdateThreshold};
use sakuya_connection_multipath::application::AbandonPaths as _;
use sakuya_wire_multipath::{error::APPLICATION_ABANDON_PATH, frame::Frame, path_id::PathId};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{FrameRun, set::Frames},
    role::Role,
    stream_id::StreamId,
};

use super::{
    Parts,
    fixture::{Flight, PATH_ONE, Wire},
};
use crate::{
    common,
    fixtures::{poll_now, ready},
};

/// What the tests look for in a packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Seen {
    /// The bytes of a stream in a STREAM frame.
    Stream(StreamId, Range<u64>),
    /// A PATH_ACK frame, for this path.
    PathAck(PathId),
    /// A PATH_ABANDON frame, for this path.
    PathAbandon(PathId),
}

pub(super) fn seen(payload: &[u8]) -> Vec<Seen> {
    Frames::new(payload, PhantomData::<Parts>)
        .filter_map(|frame| match frame.unwrap() {
            Sum3::V0(FrameRun::Stream(stream)) if !stream.data().is_empty() => {
                let start = stream.data_offset().get();
                let end = start + stream.data().len() as u64;
                Some(Seen::Stream(stream.stream_id().get(), start..end))
            }
            Sum3::V1(Frame::PathAck(frame)) => Some(Seen::PathAck(frame.path_id().get())),
            Sum3::V1(Frame::PathAbandon(frame)) => Some(Seen::PathAbandon(frame.path_id().get())),
            _ => None,
        })
        .collect()
}

/// The level and the Version field of each packet with a long header that
/// `role` sent, in the order it sent them.
pub(super) fn long_headers(role: Role) -> Vec<(EncryptionLevel, u32)> {
    common::events::sent_details(role)
        .into_iter()
        .zip(common::events::sent_headers(role))
        .filter(|(_, header)| header[0] & 0x80 != 0)
        .map(|((level, ..), header)| {
            let version = u32::from_be_bytes(header[1..5].try_into().expect("four bytes"));
            (level, version)
        })
        .collect()
}

/// The bytes a transfer of `len` bytes carries, which differ from one byte
/// to the next for a stretch, and from one `salt` to the next.
fn bytes(len: u64, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|offset| ((offset % 251) as u8).wrapping_add(salt))
        .collect()
}

/// The ranges of stream data in `flights`, on path one or on path zero.
fn ranges(flights: &[Flight], path_one: bool) -> Vec<Range<u64>> {
    flights
        .iter()
        .filter(|flight| flight.on_path_one == path_one)
        .flat_map(|flight| {
            flight.seen.iter().filter_map(|seen| match seen {
                Seen::Stream(_, range) => Some(range.clone()),
                Seen::PathAck(_) | Seen::PathAbandon(_) => None,
            })
        })
        .collect()
}

/// Whether the ranges of both paths together are the bytes `0..len`, each
/// once: nothing was sent again.
fn tile(mut ranges: Vec<Range<u64>>, len: u64) -> bool {
    ranges.sort_by_key(|range| range.start);
    let mut next = 0;
    for range in ranges {
        if range.start != next {
            return false;
        }
        next = range.end;
    }
    next == len
}

fn has(flights: &[Flight], frame: &Seen) -> bool {
    flights.iter().any(|flight| flight.seen.contains(frame))
}

/// Write `data` to `writer` at once.
macro_rules! write_all {
    ($writer:expr, $data:expr) => {{
        let mut input = &$data[..];
        let written = $writer.poll_write_with(
            &mut Context::from_waker(Waker::noop()),
            &mut input,
            &Default::default(),
            &sakuya_stream_v1::send_options::destination::AnyActiveLinkPath,
        );
        assert!(matches!(written, Poll::Ready(Ok(_))), "{written:?}");
        assert!(input.is_empty(), "the stream takes all the bytes");
    }};
}

/// Read what `reader` has now.
macro_rules! read_available {
    ($reader:expr) => {{
        let mut read = Vec::new();
        let maximum = NonZeroUsize::new(4096).expect("not zero");
        while let Poll::Ready(Ok(Some(nitori_io::ChunkSegment { chunk, .. }))) =
            poll_now($reader.read_chunk_unpin(maximum))
        {
            read.extend_from_slice(&chunk);
        }
        read
    }};
}

const LEN: u64 = 16_000;

/// The client writes a stream of 16 000 bytes, more than a path's window
/// takes at once, so that both paths carry it; the server reads it whole
/// and writes 16 000 other bytes back, which both paths carry as well and
/// the client reads whole. No path sent a byte of either stream again, and
/// each end acknowledged the packets it received on path one.
#[test]
fn stream_data_goes_on_both_paths_in_both_directions_and_is_read_whole_by_the_peer() {
    let mut wire = Wire::open(8);
    let client = ready(wire.net.client.established()).expect("the client is established");
    let server = ready(wire.net.server.established()).expect("the server is established");
    let (up, down) = (bytes(LEN, 0), bytes(LEN, 7));

    let (mut client_writer, mut client_reader) = client.try_open_bi().expect("streams are granted");
    write_all!(client_writer, up);
    wire.run(100);
    let (mut server_writer, mut server_reader) =
        ready(server.accept_bi()).expect("the client's stream is accepted");
    assert!(
        read_available!(server_reader) == up,
        "the server did not read the bytes the client wrote"
    );

    write_all!(server_writer, down);
    wire.run(100);
    assert!(
        read_available!(client_reader) == down,
        "the client did not read the bytes the server wrote"
    );

    for (end, log) in [("client", &wire.log), ("server", &wire.server_log)] {
        let (zero, one) = (ranges(log, false), ranges(log, true));
        assert!(
            !zero.is_empty() && !one.is_empty(),
            "the {end}'s stream went on one path only: zero {zero:?}, one {one:?}"
        );
        assert!(
            log.iter().all(|flight| flight.delivered),
            "the network lost a datagram"
        );
        assert!(
            tile(zero.into_iter().chain(one).collect(), LEN),
            "the {end} did not send each byte of its stream once"
        );
        assert!(
            has(log, &Seen::PathAck(PATH_ONE)),
            "the {end} did not acknowledge what it received on path one"
        );
    }
}

/// The server abandons path one and the client answers with its own
/// PATH_ABANDON. The client's next stream, and the server's answer, go on
/// path zero alone, and the peer reads each whole.
#[test]
fn stream_data_goes_on_on_path_zero_after_the_peer_abandons_path_one() {
    const LEN: u64 = 8_000;
    let mut wire = Wire::open(8);
    let client = ready(wire.net.client.established()).expect("the client is established");
    let server = ready(wire.net.server.established()).expect("the server is established");
    wire.net
        .server
        .abandon_path(PATH_ONE, APPLICATION_ABANDON_PATH);
    wire.run(100);
    assert!(
        has(&wire.log, &Seen::PathAbandon(PATH_ONE)),
        "the client did not abandon path one"
    );

    let (from_client, from_server) = (wire.log.len(), wire.server_log.len());
    let (up, down) = (bytes(LEN, 3), bytes(LEN, 11));
    let (mut client_writer, mut client_reader) = client.try_open_bi().expect("streams are granted");
    write_all!(client_writer, up);
    wire.run(100);
    let (mut server_writer, mut server_reader) =
        ready(server.accept_bi()).expect("the client's stream is accepted");
    assert!(read_available!(server_reader) == up);
    write_all!(server_writer, down);
    wire.run(100);
    assert!(read_available!(client_reader) == down);

    for (end, log) in [
        ("client", &wire.log[from_client..]),
        ("server", &wire.server_log[from_server..]),
    ] {
        assert_eq!(
            ranges(log, true),
            [],
            "the {end} sent stream data on path one"
        );
        assert!(
            tile(ranges(log, false), LEN),
            "the {end} did not send each byte of its stream on path zero once"
        );
    }
}

/// Path one loses all the client sends on it, and then the server abandons
/// it: the client sends the bytes that went on path one again, on path zero,
/// as soon as it hears of that, long before a probe timeout would have them
/// sent again, and the server reads the stream whole.
#[test]
fn stream_data_lost_on_path_one_goes_again_on_path_zero_after_the_peer_abandons_path_one() {
    let mut wire = Wire::open(8);
    let client = ready(wire.net.client.established()).expect("the client is established");
    let server = ready(wire.net.server.established()).expect("the server is established");
    let up = bytes(LEN, 5);

    wire.cut_to_server = true;
    let (mut client_writer, _client_reader) = client.try_open_bi().expect("streams are granted");
    write_all!(client_writer, up);
    wire.step();
    let lost = ranges(&wire.log, true);
    assert!(!lost.is_empty(), "the client sent nothing on path one");

    let from_client = wire.log.len();
    wire.net
        .server
        .abandon_path(PATH_ONE, APPLICATION_ABANDON_PATH);
    wire.run(5);
    assert!(
        has(&wire.log[from_client..], &Seen::PathAbandon(PATH_ONE)),
        "the client did not abandon path one"
    );
    let again = ranges(&wire.log[from_client..], false);
    for range in lost {
        assert!(
            range
                .clone()
                .all(|byte| again.iter().any(|sent| sent.contains(&byte))),
            "the client did not send {range:?} again on path zero: {again:?}"
        );
    }

    wire.run(100);
    let (_server_writer, mut server_reader) =
        ready(server.accept_bi()).expect("the client's stream is accepted");
    assert!(
        read_available!(server_reader) == up,
        "the server did not read the bytes the client wrote"
    );
}

/// Each end starts a key update once it sealed eight packets with its keys.
/// The transfer of the first test goes on beside updates: the client's
/// packets carry both values of the Key Phase bit, what it sent on path one
/// went in the keys of the second generation, and what each end sealed
/// with them the other opened with the keys it derived for that generation
/// and path: both streams are read whole and nothing is sent again.
#[test]
fn a_key_update_in_the_middle_of_the_transfer_does_not_stop_the_second_path() {
    let mut wire = Wire::open_updating(
        8,
        KeyUpdateThreshold {
            after_packets: NonZeroU64::new(8),
        },
    );
    let client = ready(wire.net.client.established()).expect("the client is established");
    let server = ready(wire.net.server.established()).expect("the server is established");
    let (up, down) = (bytes(LEN, 0), bytes(LEN, 7));
    let updates = |role| {
        common::events::recorded(role)
            .iter()
            .filter(|recorded| {
                matches!(recorded, common::events::Recorded::KeyUpdated(change) if change.key_phase.is_some())
            })
            .count()
    };
    let before = (updates(Role::Client), updates(Role::Server));

    let (mut client_writer, mut client_reader) = client.try_open_bi().expect("streams are granted");
    write_all!(client_writer, up);
    wire.run(100);
    let (mut server_writer, mut server_reader) =
        ready(server.accept_bi()).expect("the client's stream is accepted");
    assert!(read_available!(server_reader) == up);
    write_all!(server_writer, down);
    wire.run(100);
    assert!(read_available!(client_reader) == down);

    assert!(
        updates(Role::Client) > before.0 && updates(Role::Server) > before.1,
        "the transfer started no key update: {before:?}"
    );
    // The client's keys changed in the middle of its transfer, and what it
    // sent on path one went in the second generation's keys, which the server
    // opened.
    let phases: Vec<bool> = wire
        .log
        .iter()
        .filter_map(|flight| flight.key_phase)
        .collect();
    let first = phases[0];
    assert!(
        phases.contains(&!first),
        "the client's packets had one Key Phase only: {phases:?}"
    );
    // The test rests on two things, which it checks: the client updates its
    // keys once only in the whole transfer (a second update would turn the
    // Key Phase bit back, and `!first` would name the first generation's
    // again), and it does so before it sends the first stream data on path
    // one (which is up to the order in which the strategy fills the paths
    // with the first packets: with another order the update could fall
    // after the first of them, which is no fault of the connection).
    let flips = phases.windows(2).filter(|pair| pair[0] != pair[1]).count();
    assert_eq!(
        flips, 1,
        "the client's Key Phase did not flip once only: {phases:?}"
    );
    let first_on_one = wire
        .log
        .iter()
        .filter(|flight| flight.key_phase.is_some())
        .position(|flight| {
            flight.on_path_one && !ranges(core::slice::from_ref(flight), true).is_empty()
        })
        .expect("the client sent stream data on path one");
    assert!(
        phases[first_on_one..].iter().all(|phase| *phase == !first),
        "the key update came after the first stream data on path one: {phases:?}"
    );
    let on_one: Vec<_> = wire
        .log
        .iter()
        .filter(|flight| {
            flight.on_path_one && !ranges(core::slice::from_ref(flight), true).is_empty()
        })
        .collect();
    assert!(
        !on_one.is_empty(),
        "the client sent no stream data on path one"
    );
    assert!(
        on_one.iter().all(|flight| flight.key_phase == Some(!first)),
        "the client sent stream data on path one in the first generation's keys: {on_one:?}"
    );
    for (end, log) in [("client", &wire.log), ("server", &wire.server_log)] {
        assert!(
            tile(
                ranges(log, false)
                    .into_iter()
                    .chain(ranges(log, true))
                    .collect(),
                LEN
            ),
            "the {end} did not send each byte of its stream once"
        );
    }
}
