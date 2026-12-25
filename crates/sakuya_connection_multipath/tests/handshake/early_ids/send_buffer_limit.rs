//! The send buffer limit of the client's stream set follows what the send
//! strategy answers from the congestion windows of every active link path,
//! the sum of them by default, whichever path an acknowledgment is on: a
//! path marked as backup still counts, a path that was abandoned does not,
//! and with one path the limit is that of its window alone.

use super::*;
use core::{
    pin::Pin,
    task::{Context, Poll, Waker},
};
use sakuya_connection::v1::streams::{SendBufferLimit, owned::OwnedStreamSetConfig};
use sakuya_connection_multipath::{application::SetPathStatuses as _, paths::PathStatus};
use sakuya_stream_v1::send::flow_control::SharedSendBufferBudget;
use sakuya_wire_multipath::frame::path_status::{
    PathStatusBackupFrame, codec::write_path_status_backup_frame,
};
use v1::application_handles::stream::{StreamWrite, StreamWriter};

/// The limit before any acknowledgment: the floor of the default limit.
const FLOOR: usize = 32 * 1024;
/// What each piece of data kept counts beside its bytes.
const OVERHEAD: usize = SharedSendBufferBudget::PIECE_OVERHEAD;
/// What the streams take before any acknowledgment: the floor less the
/// overhead of the two writes that fill it.
const FILLED: usize = FLOOR - 2 * OVERHEAD;
/// What the server lets the client send on each stream.
const STREAM_CREDIT: usize = 16_384;
const STREAMS: usize = 4;

/// The client's streams, with the bytes each took so far.
struct Streams<E: StreamWrite, R> {
    writers: Vec<StreamWriter<E>>,
    _readers: Vec<R>,
    taken: [usize; STREAMS],
}

fn open_streams(
    links: &TwoLinks,
) -> Streams<
    impl StreamWrite<Parameters: Unpin, Destination: Unpin> + Unpin + use<>,
    impl Sized + use<>,
> {
    let handle = ConnectionHandle::new(Rc::clone(&links.client));
    let layer = ready(handle.established()).expect("the handshake completed");
    let (writers, readers) = (0..STREAMS)
        .map(|_| layer.try_open_bi().expect("the peer grants streams"))
        .unzip();
    Streams {
        writers,
        _readers: readers,
        taken: [0; STREAMS],
    }
}

impl<E, R> Streams<E, R>
where
    E: StreamWrite<Parameters: Unpin, Destination: Unpin> + Unpin,
{
    /// Offers every stream the rest of its credit once; the bytes they took.
    fn fill(&mut self) -> usize {
        let mut total = 0;
        for (writer, taken) in self.writers.iter_mut().zip(&mut self.taken) {
            let data = vec![0u8; STREAM_CREDIT - *taken];
            let mut input = &data[..];
            let written = Pin::new(writer).poll_write(
                &mut Context::from_waker(Waker::noop()),
                &mut input,
                &(),
            );
            match written {
                Poll::Ready(Ok(_)) => {
                    let took = data.len() - input.len();
                    *taken += took;
                    total += took;
                }
                Poll::Pending => {}
                Poll::Ready(Err(_)) => panic!("the stream is writable"),
            }
        }
        total
    }
}

/// The stream data in the client's 1-RTT packets sent so far, split by
/// whether the packet went on path one: `(path zero, path one)`.
fn stream_bytes_sent() -> (usize, usize) {
    use core::marker::PhantomData;
    use nitori_driver::nitori_hetero::sum::Sum2;
    use sakuya_wire_v1::{
        encryption_level::EncryptionLevel,
        frame::{FrameRun, set::Frames},
    };

    let headers = common::events::sent_headers(Role::Client);
    let mut bytes = (0, 0);
    for ((level, _, _, payload), header) in common::events::sent_details(Role::Client)
        .into_iter()
        .zip(headers)
    {
        if level != EncryptionLevel::OneRtt {
            continue;
        }
        let on_path_one = header[1..9] == [0x51; 8] || header[1..9] == [0x52; 8];
        for frame in Frames::new(&payload[..], PhantomData::<Parts>) {
            if let Sum2::V0(FrameRun::Stream(stream)) = frame.unwrap() {
                if on_path_one {
                    bytes.1 += stream.data().len();
                } else {
                    bytes.0 += stream.data().len();
                }
            }
        }
    }
    bytes
}

/// The streams took `room` bytes, less the overhead of the pieces kept: one
/// for each packet of the window in flight, about twenty, and a few of the
/// writes themselves.
#[track_caller]
fn assert_fills(took: usize, room: usize) {
    assert!(
        (room.saturating_sub(30 * OVERHEAD)..room).contains(&took),
        "took {took} of {room}"
    );
}

/// A PATH_ACK for every packet the client has sent on `path`.
fn path_ack_all(links: &TwoLinks, path: PathId) -> Vec<u8> {
    use sakuya_connection::v1::driver_declarations::PathSendJournalsOf;
    use sakuya_recovery_v1::{
        packet_number_space::PacketNumberSpaceKind::ApplicationData,
        send_journals::SendJournals as _,
    };
    use sakuya_wire_multipath::frame::path_ack::{PathAckFrame, codec::write_path_ack_frame};

    let next = links
        .client
        .borrow_mut()
        .operate(&Path::at(path), |view| {
            ViewField::<PathSendJournalsOf<ClientChoices, Parts>>::into_field(view)
                .journals_mut()
                .get(ApplicationData)
                .unwrap()
                .next_packet_number()
        })
        .unwrap()
        .expect("the logical path is there");
    let last = next.checked_sub(1).expect("the client sent on the path");
    let mut payload = Vec::new();
    write_path_ack_frame(
        &mut payload,
        PathAckFrame::from_packet_ranges(
            VarIntField::shortest(path),
            [PacketNumber::ZERO..=last],
            VarIntField::shortest(VarInt::ZERO),
            None,
        )
        .unwrap(),
    );
    payload
}

/// The congestion window the client reported after the ACK it settled last.
fn reported_window() -> usize {
    common::events::last_recovery_metrics(Role::Client)
        .expect("the client reports its recovery")
        .congestion_window
}

/// What the client's streams still take after the peer acknowledged every
/// packet of `acked`, the other path's packets still in flight, and what
/// the limit of the acknowledged path's window alone would have let them
/// take.
struct Taken {
    /// The bytes the streams took.
    took: usize,
    /// The bytes of credit the peer left unused.
    credit_left: usize,
    /// What the limit of the acknowledged path's window alone leaves of the
    /// buffer.
    one_window_left: usize,
}

/// Both paths send what the floor lets the streams write, then `between`
/// happens, then the peer acknowledges every packet of `acked` only.
fn after_an_ack_on_with(acked: PathId, between: impl FnOnce(&mut TwoLinks)) -> Taken {
    let mut links = TwoLinks::new();
    let mut streams = open_streams(&links);
    assert_eq!(streams.fill(), FILLED);
    links.poll();
    let (zero, one) = stream_bytes_sent();
    assert!(zero > 0 && one > 0, "both paths send: {zero} and {one}");
    between(&mut links);
    // What `between` made the client send is acknowledged as well.
    let (zero, one) = stream_bytes_sent();
    let payload = path_ack_all(&links, acked);
    links.deliver(2000, &payload);
    let window = reported_window();
    let held = FILLED - if acked == PathId::ZERO { zero } else { one };
    Taken {
        took: streams.fill(),
        credit_left: STREAMS * STREAM_CREDIT - FILLED,
        one_window_left: limit_for(window).saturating_sub(held),
    }
}

/// Both paths send what the floor lets the streams write, then the peer
/// acknowledges every packet of `acked` only.
fn after_an_ack_on(acked: PathId) -> Taken {
    after_an_ack_on_with(acked, |_| {})
}

// The limit is twice the sum of the windows of both active link paths: an
// acknowledgment on path zero leaves path one's window, still the initial
// one, in the sum, so that the streams take all the credit left, which
// twice path zero's window alone would not let them.
#[test]
fn an_ack_on_path_zero_sets_the_send_buffer_limit_from_both_windows() {
    let Taken {
        took,
        credit_left,
        one_window_left,
    } = after_an_ack_on(PathId::ZERO);
    assert!(
        one_window_left < credit_left,
        "path zero's window alone allows {one_window_left} of {credit_left}"
    );
    assert_eq!(took, credit_left);
}

// The same for an acknowledgment on path one.
#[test]
fn an_ack_on_path_one_sets_the_send_buffer_limit_from_both_windows() {
    let Taken {
        took,
        credit_left,
        one_window_left,
    } = after_an_ack_on(ADDITIONAL_PATH);
    assert!(
        one_window_left < credit_left,
        "path one's window alone allows {one_window_left} of {credit_left}"
    );
    assert_eq!(took, credit_left);
}

// A path marked as backup, by this end, still counts in the sum: the
// limit follows the windows of every active link path, not only those
// that carry stream data. With path one marked after both sent, an
// acknowledgment on path zero leaves the limit at twice both windows, so
// that the streams take all the credit left, which path zero's window alone
// would not let them.
#[test]
fn a_path_this_end_marked_as_backup_still_counts_in_the_send_buffer_limit() {
    let Taken {
        took,
        credit_left,
        one_window_left,
    } = after_an_ack_on_with(PathId::ZERO, |links| {
        ConnectionHandle::new(Rc::clone(&links.client))
            .set_path_status(ADDITIONAL_PATH, PathStatus::Backup)
            .unwrap();
        links.poll();
    });
    assert!(
        one_window_left < credit_left,
        "path zero's window alone allows {one_window_left} of {credit_left}"
    );
    assert_eq!(took, credit_left);
}

// The same when the peer marks path one as backup, in a packet on path
// zero.
#[test]
fn a_path_the_peer_marked_as_backup_still_counts_in_the_send_buffer_limit() {
    let Taken {
        took,
        credit_left,
        one_window_left,
    } = after_an_ack_on_with(PathId::ZERO, |links| {
        let mut payload = Vec::new();
        write_path_status_backup_frame(
            &mut payload,
            PathStatusBackupFrame::new(
                VarIntField::shortest(ADDITIONAL_PATH),
                VarIntField::shortest(VarInt::ZERO),
            ),
        );
        links.deliver(1500, &payload);
    });
    assert!(
        one_window_left < credit_left,
        "path zero's window alone allows {one_window_left} of {credit_left}"
    );
    assert_eq!(took, credit_left);
}

/// The limit the client's stream set makes of a window, from the
/// configuration the connection runs with.
fn limit_for(window: usize) -> usize {
    let SendBufferLimit::CongestionScaled(scaled) =
        OwnedStreamSetConfig::default().send_buffer_limit
    else {
        panic!("the default limit follows the congestion window");
    };
    scaled.limit_for(window).get()
}

// Path one is abandoned, and its send side ended, before the
// acknowledgment on path zero: the limit follows path zero's window alone,
// which the streams show by taking exactly what that limit leaves them,
// where with both paths they took all the credit that was left.
#[test]
fn an_abandoned_path_no_longer_counts_in_the_send_buffer_limit() {
    let both = after_an_ack_on(PathId::ZERO);
    assert_eq!(both.took, both.credit_left);

    let alone = after_an_ack_on_with(PathId::ZERO, |links| {
        links.abandon_path_one();
        links.poll();
        assert!(!links.has_send_side(), "path one still sends");
    });
    assert!(
        alone.took < both.took,
        "the limit did not shrink: {} bytes with path one gone, {} with it",
        alone.took,
        both.took
    );
    assert_fills(alone.took, alone.one_window_left);
}

// With path zero alone, which is all there is before path one has a link
// path, an acknowledgment leaves the limit at what the stream set makes of
// path zero's window: the window the recovery layer reported, times the
// multiplier, between the floor and the ceiling, which are those of the
// stream set's configuration. The streams take what it leaves them.
#[test]
fn with_one_path_the_send_buffer_limit_is_that_of_its_window() {
    let links = TwoLinks::prepared();
    let mut streams = open_streams(&links);
    assert_eq!(streams.fill(), FILLED);
    links.poll();
    let (zero, one) = stream_bytes_sent();
    assert!(zero > 0 && one == 0, "only path zero sends: {zero}, {one}");
    let mut links = links;
    let payload = path_ack_all(&links, PathId::ZERO);
    links.deliver(2000, &payload);
    let window = reported_window();
    let limit = limit_for(window);
    let held = FILLED - zero;
    let credit_left = STREAMS * STREAM_CREDIT - FILLED;
    assert!(limit > held, "the limit {limit} is not above what is held");
    assert!(
        limit - held < credit_left,
        "the limit {limit} does not tell from the credit"
    );
    assert_fills(streams.fill(), limit - held);
}
