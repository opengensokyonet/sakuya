//! Which link path carries what, once a path is marked as backup (RFC 10069
//! §3.3) or stops hearing from the peer: the client's stream data is on the
//! regular paths while there is one that is not stalled, and on the
//! backup path otherwise.
//!
//! The peer is not a connection here: its packets are sealed by the test, so
//! that a path is "cut" by not acknowledging what it carried, and "restored"
//! by acknowledging it.

use super::*;
use core::ops::Range;
use sakuya_connection_multipath::{
    application::{ReadPathStatuses as _, SetPathStatuses as _},
    paths::PathStatus,
};
use sakuya_wire_multipath::frame::{
    Frame,
    path_status::{
        PathStatusAvailableFrame, PathStatusBackupFrame,
        codec::{write_path_status_available_frame, write_path_status_backup_frame},
    },
};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{
        FrameRun,
        ping::{PingFrame, codec::write_ping_frame},
        set::Frames,
    },
    stream_id::StreamId,
};

#[path = "scheduling/abandoned.rs"]
mod abandoned;
#[path = "scheduling/limits.rs"]
mod datagram_limits;
#[path = "scheduling/stalled.rs"]
mod stalled;
#[path = "scheduling/standby.rs"]
mod standby;
#[path = "scheduling/wire.rs"]
mod wire;

/// One 1-RTT packet the client sent: where, and the frames of the kinds
/// the tests look for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Carried {
    /// Whether it went on path one, to the server's ID 0x51 or 0x52.
    on_path_one: bool,
    /// The stream data in it: the stream and the byte range.
    stream: Vec<(StreamId, Range<u64>)>,
    /// The paths the PATH_ACK frames in it name.
    path_acks: Vec<PathId>,
    /// The status frames in it.
    status: Vec<(PathId, PathStatus)>,
}

/// The client's 1-RTT packets from its `from`th sent packet on.
fn carried_from(from: usize) -> Vec<Carried> {
    use core::marker::PhantomData;
    use nitori_driver::nitori_hetero::sum::Sum2;

    let headers = common::events::sent_headers(Role::Client);
    common::events::sent_details(Role::Client)
        .into_iter()
        .zip(headers)
        .skip(from)
        .filter(|((level, ..), _)| *level == EncryptionLevel::OneRtt)
        .map(|((_, _, _, payload), header)| {
            let mut packet = Carried {
                on_path_one: header[1..9] == [0x51; 8] || header[1..9] == [0x52; 8],
                stream: Vec::new(),
                path_acks: Vec::new(),
                status: Vec::new(),
            };
            for frame in Frames::new(&payload[..], PhantomData::<Parts>) {
                match frame.unwrap() {
                    Sum2::V0(FrameRun::Stream(stream)) if !stream.data().is_empty() => {
                        let start = stream.data_offset().get();
                        let end = start + stream.data().len() as u64;
                        packet.stream.push((stream.stream_id().get(), start..end));
                    }
                    Sum2::V1(Frame::PathAck(ack)) => packet.path_acks.push(ack.path_id().get()),
                    Sum2::V1(Frame::PathStatusBackup(status)) => packet
                        .status
                        .push((status.path_id().get(), PathStatus::Backup)),
                    Sum2::V1(Frame::PathStatusAvailable(status)) => packet
                        .status
                        .push((status.path_id().get(), PathStatus::Available)),
                    _ => {}
                }
            }
            packet
        })
        .collect()
}

/// The stream data of `packets` on one path: path one's, or path zero's.
fn stream_on(packets: &[Carried], path_one: bool) -> Vec<(StreamId, Range<u64>)> {
    packets
        .iter()
        .filter(|packet| packet.on_path_one == path_one)
        .flat_map(|packet| packet.stream.clone())
        .collect()
}

/// How many bytes `ranges` hold.
fn bytes(ranges: &[(StreamId, Range<u64>)]) -> u64 {
    ranges
        .iter()
        .map(|(_, range)| range.end - range.start)
        .sum()
}

/// The bytes of `of`, on the stream `id`, that no range of `ranges` covers.
fn uncovered(id: StreamId, of: &Range<u64>, ranges: &[(StreamId, Range<u64>)]) -> Vec<u64> {
    of.clone()
        .filter(|byte| {
            !ranges
                .iter()
                .any(|(stream, range)| *stream == id && range.contains(byte))
        })
        .collect()
}

/// The streams the client sent data on, with the bytes of each: the least
/// and the greatest offset.
fn extent(ranges: &[(StreamId, Range<u64>)]) -> Vec<(StreamId, Range<u64>)> {
    let mut ids: Vec<StreamId> = ranges.iter().map(|(id, _)| *id).collect();
    ids.sort();
    ids.dedup();
    ids.into_iter()
        .map(|id| {
            let of = ranges.iter().filter(|(stream, _)| *stream == id);
            let start = of.clone().map(|(_, range)| range.start).min().unwrap();
            let end = of.map(|(_, range)| range.end).max().unwrap();
            (id, start..end)
        })
        .collect()
}

/// The packet number of the next packet the tests have the server send:
/// they are all unique, whichever connection they are for.
fn next_server_packet() -> u32 {
    use core::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(3000);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// A ping, for the server's packet to be acknowledged.
fn ping(payload: &mut Vec<u8>) {
    write_ping_frame(payload, PingFrame);
}

/// The peer marks `path` as backup, with the status sequence number
/// `sequence`.
fn peer_backup(payload: &mut Vec<u8>, path: PathId, sequence: u32) {
    write_path_status_backup_frame(
        payload,
        PathStatusBackupFrame::new(
            VarIntField::shortest(path),
            VarIntField::shortest(VarInt::from_u32(sequence)),
        ),
    );
}

/// The peer marks `path` as available, with the status sequence number
/// `sequence`.
fn peer_available(payload: &mut Vec<u8>, path: PathId, sequence: u32) {
    write_path_status_available_frame(
        payload,
        PathStatusAvailableFrame::new(
            VarIntField::shortest(path),
            VarIntField::shortest(VarInt::from_u32(sequence)),
        ),
    );
}

impl TwoLinks {
    /// The client's connection handle, to set a path status.
    fn handle(&self) -> ConnectionHandle<Rc<RefCell<Transport<client::ClientDriver>>>> {
        ConnectionHandle::new(Rc::clone(&self.client)).unwrap()
    }

    /// Poll every millisecond for `milliseconds`, and acknowledge each
    /// packet sent on path zero as it goes, so that path zero is neither
    /// full nor stalled, as the peer's own acknowledgments leave it. Returns
    /// the packets sent.
    fn run_acknowledging_path_zero(&mut self, milliseconds: u64) -> Vec<Carried> {
        let from = sent_count();
        let start = common::now();
        for tick in 1..=milliseconds {
            advance_to(start + ms(tick));
            let before = sent_count();
            self.poll();
            if carried_from(before).iter().all(|packet| packet.on_path_one) {
                continue;
            }
            let payload = path_zero_ack(&mut self.client.borrow_mut());
            self.deliver(next_server_packet(), &payload);
        }
        carried_from(from)
    }

    /// Poll every millisecond for `milliseconds`; the packets sent.
    fn run(&self, milliseconds: u64) -> Vec<Carried> {
        let from = sent_count();
        let start = common::now();
        for tick in 1..=milliseconds {
            advance_to(start + ms(tick));
            self.poll();
        }
        carried_from(from)
    }
}
