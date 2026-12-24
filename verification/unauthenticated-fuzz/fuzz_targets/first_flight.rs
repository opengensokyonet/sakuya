//! Reads a client's first flight before the connection exists, from
//! datagrams the fuzzer composes. It chooses the packets of each datagram,
//! their CRYPTO fragments, duplicates, damage, and links, and where the
//! reading is cancelled and started again. The packets are protected with
//! the client's real Initial keys, as anyone who sees or picks a connection
//! ID can.
//!
//! A model applies RFC 9000 / RFC 9369 rules directly as datagrams are
//! consumed—ignoring Initial packets in datagrams smaller than 1200 bytes
//! (RFC 9000 §14.1), filtering coalesced packets whose Source Connection ID
//! differs from the attempt's (§12.2), ignoring Fixed-Bit-0 and wrong-version
//! packets (§17.2), and tracking duplicate packet numbers (§13.2.3). The
//! reading must match the model's CRYPTO stream prefix, error conditions,
//! retained-byte budget, held 0-RTT packets, and every field of
//! [`FirstFlightLayout`].
#![no_main]
#![recursion_limit = "512"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the in-memory routing domain runs on one thread"
)]

use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    ops::Range,
    pin::Pin,
    task::Poll,
};

use bytes::Bytes;
use common::{TestClock, TestLink, TestReceiver};
use kasen_handshake::message::MessageLimits;
use libfuzzer_sys::fuzz_target;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    clock::ConnectionChoices,
    error::ConnectionErrorOf,
    v1::{
        self,
        first_flight::{
            FirstFlightReadState, PacketLayout, ReadFirstFlightError, read_initial_with_for,
        },
        input::HeldInput,
    },
};
use sakuya_connection_handshake::first_flight::read_first_flight_for;
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_packet_protection_v2::{V1OrV2, V1OrV2Recognizer};
use sakuya_recovery_v1::receive_journals::MaxAckRanges;
use sakuya_test_support::tls::ServerEngine;
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    header::{LongHeaderVersion as _, LongPacketHeader},
    packet_number::PacketNumberLength,
};
use unauthenticated_fuzz::{InitialKeys, InitialPacket, Input, opaque_long_packet};

#[path = "../../../crates/sakuya_connection/tests/common/mod.rs"]
#[allow(missing_docs)]
mod common;
#[path = "../../../crates/sakuya_connection/tests/common/handshake_native.rs"]
mod fixtures;

include!("../../../crates/sakuya_connection/tests/common/choices.rs");

choices!(
    ServerChoices,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    common::events::RecordingEvents
);

type Parts = sakuya_wire::parts::List![v1::Part];
type ReadError = ReadFirstFlightError<ConnectionErrorOf<Parts>>;
type Reading<'a> = Pin<Box<dyn Future<Output = Result<(), ReadError>> + 'a>>;

/// Rounds of delivering and polling in one run.
const MAX_ROUNDS: usize = 64;
/// The frames of one packet stop growing here.
const MAX_FRAMES: usize = 4000;
/// No more datagrams are delivered while this many bytes wait, so that the
/// receive area never drops one.
const MAX_WAITING: usize = 16 * 1024;
/// AEAD authentication tag length for QUIC Initial packets (RFC 9001 §5.3).
const INITIAL_TAG_LEN: usize = 16;

const PING: u8 = 0x01;
const CRYPTO: u8 = 0x06;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Initial,
    ZeroRtt,
    Other,
}

/// Pure wire facts of a constructed packet; no model state is mutated until
/// delivery and RFC acceptance checks run.
#[derive(Clone)]
struct Packet {
    kind: Kind,
    scid: ConnectionId,
    /// Packet header version matches the attempt version.
    same_version: bool,
    /// RFC 9000 §17.2 Fixed Bit is set.
    fixed_bit: bool,
    /// Packet number & encoded length (meaningful for Initial).
    number: u32,
    number_length: PacketNumberLength,
    /// Non-zero reserved bits (RFC 9000 §17.2 connection error).
    reserved: u8,
    /// Initial token bytes.
    token: Vec<u8>,
    /// Total wire length of this packet.
    wire_len: usize,
    /// Wire bytes for 0-RTT packets.
    wire: Vec<u8>,
    /// Every CRYPTO frame carried, in frame order, including empty frames.
    crypto_frames: Vec<(usize, usize)>,
    /// Whether the packet carried a PING frame.
    ping: bool,
    /// Whether the packet carried a CONNECTION_CLOSE frame (0x1c).
    closed: bool,
    /// Whether the packet carried an illegal frame or non-zero reserved bits.
    illegal: bool,
    /// Whether the packet carried arbitrary fuzzer-supplied frame bytes.
    foreign: bool,
}

#[derive(Clone)]
struct Datagram {
    bytes: Bytes,
    packets: Vec<Packet>,
    /// Trailing arbitrary bytes appended after packets (may mimic a 0-RTT packet).
    junk: Option<Vec<u8>>,
    /// Changed after it was made.
    damaged: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct ExpectedInitial {
    number: u32,
    number_length: PacketNumberLength,
    length: usize,
    crypto: Vec<Range<u64>>,
    ping: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum ExpectedPacket {
    Initial(ExpectedInitial),
    ZeroRtt(usize),
}

struct ExpectedDatagram {
    size: usize,
    packets: Vec<ExpectedPacket>,
}

/// RFC 9000 Appendix A.3 packet number reconstruction, written directly from
/// the specification to determine whether a replayed 1-byte truncated packet
/// number still decodes back to `pn` once `largest` has advanced.
fn pn_decodes_to(largest: Option<u32>, pn: u32, pn_len: PacketNumberLength) -> bool {
    let expected = largest.map_or(0u64, |l| u64::from(l) + 1);
    let pn_nbits = (pn_len.get() * 8) as u32;
    let pn_win = 1u64 << pn_nbits;
    let pn_hwin = pn_win / 2;
    let pn_mask = pn_win - 1;
    let truncated = u64::from(pn) & pn_mask;
    let mut candidate = (expected & !pn_mask) | truncated;
    if candidate + pn_hwin <= expected && candidate < (1u64 << 62) - pn_win {
        candidate += pn_win;
    } else if candidate > expected + pn_hwin && candidate >= pn_win {
        candidate -= pn_win;
    }
    candidate == u64::from(pn)
}

/// Bounded packet-number receive window (RFC 9000 §13.2.3): retains at most
/// `max_ranges` disjoint inclusive ranges; when full, the oldest range is
/// evicted and the floor rises above its end so older numbers are rejected.
struct PnWindow {
    max_ranges: usize,
    below: u32,
    /// Disjoint inclusive ranges `[start, end]`, sorted ascending by `start`.
    ranges: Vec<(u32, u32)>,
    largest: Option<u32>,
}

impl PnWindow {
    fn new(max_ranges: usize) -> Self {
        Self {
            max_ranges,
            below: 0,
            ranges: Vec::new(),
            largest: None,
        }
    }

    fn admits(&self, pn: u32) -> bool {
        pn >= self.below && !self.ranges.iter().any(|&(s, e)| pn >= s && pn <= e)
    }

    fn record(&mut self, pn: u32) {
        self.largest = Some(self.largest.map_or(pn, |l| l.max(pn)));
        if pn < self.below {
            return;
        }
        let pos = self.ranges.partition_point(|&(s, _)| s < pn);
        let merge_prev = pos > 0 && self.ranges[pos - 1].1 + 1 == pn;
        let merge_next = pos < self.ranges.len() && pn + 1 == self.ranges[pos].0;
        match (merge_prev, merge_next) {
            (true, true) => {
                let next_end = self.ranges.remove(pos).1;
                self.ranges[pos - 1].1 = next_end;
            }
            (true, false) => self.ranges[pos - 1].1 = pn,
            (false, true) => self.ranges[pos].0 = pn,
            (false, false) => self.ranges.insert(pos, (pn, pn)),
        }
        while self.ranges.len() > self.max_ranges {
            let (_, oldest_end) = self.ranges.remove(0);
            self.below = oldest_end.saturating_add(1);
        }
    }
}

/// Independent RFC model of what the server may and must have made of the
/// datagrams actually consumed so far.
struct Model {
    /// The CRYPTO stream at Initial.
    stream: Vec<u8>,
    /// Bytes of `stream` carried by RFC-accepted Initial packets consumed so far.
    received: Vec<bool>,
    /// Upper bound on bytes of `stream` that could have arrived in RFC-accepted
    /// packets (distinct from `received` only after damage/foreign frames).
    sent: Vec<bool>,
    /// Datagrams delivered to `taken` or `routing` but not yet known to be
    /// consumed by `FirstFlightReadState`.
    pending: VecDeque<(Datagram, usize)>,
    /// The link and first-packet Source Connection ID of the attempt.
    attempt: Option<(usize, ConnectionId)>,
    /// A damaged datagram may have started the attempt.
    attempt_unknown: bool,
    /// Exact byte count of attempt datagrams consumed so far (`None` after damage).
    size: Option<usize>,
    /// Bounded packet-number receive window (RFC 9000 §13.2.3 & Appendix A.3).
    pn_window: PnWindow,
    /// Expected held 0-RTT packets, bounded by `(max_held, max_held_bytes)`.
    max_held: usize,
    max_held_bytes: usize,
    expected_held: Vec<Vec<u8>>,
    expected_held_bytes: usize,
    /// All valid-attempt 0-RTT packets observed (fallback check after junk/damage).
    zero_rtt_seen: Vec<Vec<u8>>,
    /// Trailing junk from attempt datagrams (may spell an unauthenticated 0-RTT).
    junk: Vec<Vec<u8>>,
    /// Exact layout expectations when `!any_damaged && !has_junk && !foreign_data`.
    layout_exact: bool,
    expected_token: Option<Vec<u8>>,
    expected_layout: Vec<ExpectedDatagram>,
    /// Strict lower bound on `FirstFlightReadState::retained_bytes`:
    /// with `RecordingEvents::ENABLED`, every opened non-duplicate non-fatal
    /// Initial packet retains at least `wire_len - INITIAL_TAG_LEN` bytes of
    /// plaintext plus fixed metadata.
    min_retained_bytes: usize,
    /// Error causes actually observed in RFC-accepted packets consumed so far.
    may_peer_close: bool,
    may_connection_err: bool,
    must_fail: bool,
    /// Arbitrary fuzzer-supplied frame bytes reached an opened Initial packet.
    foreign_data: bool,
    any_damaged: bool,
    largest_datagram: usize,
}

fn contiguous(bytes: &[bool]) -> usize {
    bytes.iter().take_while(|&&there| there).count()
}

impl Model {
    /// Queues a delivered datagram; its effects are applied only when it is
    /// actually consumed by the reading.
    fn enqueue(&mut self, datagram: Datagram, link: usize) {
        self.largest_datagram = self.largest_datagram.max(datagram.bytes.len());
        self.pending.push_back((datagram, link));
    }

    /// Consumes every queued datagram (valid when `poll` returned `Poll::Pending`).
    fn drain_all_pending(&mut self) {
        while let Some((dg, link)) = self.pending.pop_front() {
            self.apply_datagram(&dg, link);
        }
    }

    /// Consumes the exact prefix of queued datagrams needed to reach
    /// `actual_received` attempt bytes (valid after `Poll::Ready`).
    fn sync_to_received(&mut self, actual_received: usize) {
        while let Some((dg, link)) = self.pending.front() {
            if self.any_damaged {
                // Once damage occurred, byte sums are no longer exact, so we
                // cannot tell which queued datagrams were consumed vs left
                // unread in the receiver.
                break;
            }
            let current = self.size.unwrap();
            if current >= actual_received {
                // Stop before consuming any unread attempt datagram (a leading
                // damaged datagram or unread datagram stays in `pending`).
                if dg.damaged || self.is_attempt_datagram(dg, *link) {
                    break;
                }
                // Non-attempt datagrams contribute 0 bytes; leave or discard
                // makes no difference to model state, so stop cleanly.
                break;
            }
            let (dg, link) = self.pending.pop_front().unwrap();
            self.apply_datagram(&dg, link);
        }
        if !self.any_damaged {
            assert_eq!(
                self.size,
                Some(actual_received),
                "received_bytes does not match any valid prefix of attempt datagrams"
            );
        }
    }

    fn is_attempt_datagram(&self, datagram: &Datagram, link: usize) -> bool {
        let Some(first) = datagram.packets.first() else {
            return false;
        };
        if !first.same_version
            || !first.fixed_bit
            || !matches!(first.kind, Kind::Initial | Kind::ZeroRtt)
        {
            return false;
        }
        match self.attempt {
            Some(attempt) => attempt == (link, first.scid),
            None => true,
        }
    }

    /// Applies RFC 9000 / RFC 9369 first-flight rules directly to one consumed
    /// datagram without invoking any code under test.
    fn apply_datagram(&mut self, datagram: &Datagram, link: usize) {
        if datagram.damaged {
            self.any_damaged = true;
            self.size = None;
            self.layout_exact = false;
            self.attempt_unknown |= self.attempt.is_none();
            return;
        }
        let Some(first) = datagram.packets.first() else {
            return;
        };
        // RFC 9000 §17.2 / §7.2: first packet must be a recognized-version
        // Initial or 0-RTT packet with Fixed Bit = 1.
        if !first.same_version
            || !first.fixed_bit
            || !matches!(first.kind, Kind::Initial | Kind::ZeroRtt)
        {
            return;
        }
        // RFC 9000 §8.1 / §7.2: attempt is bound to the first accepted
        // datagram's (link, source connection ID).
        let attempt = *self.attempt.get_or_insert((link, first.scid));
        if attempt != (link, first.scid) {
            return;
        }
        if let Some(size) = &mut self.size {
            *size += datagram.bytes.len();
        }
        if let Some(junk) = &datagram.junk {
            self.junk.push(junk.clone());
            self.layout_exact = false;
        }

        // RFC 9000 §14.1: server MUST ignore Initial packets in datagrams
        // smaller than 1200 bytes.
        let initial_allowed = datagram.bytes.len() >= MIN_DATAGRAM_SIZE;
        let mut dg_layout = ExpectedDatagram {
            size: datagram.bytes.len(),
            packets: Vec::new(),
        };

        let mut after_foreign = false;
        for packet in &datagram.packets {
            // RFC 9000 §17.2: discard packets with Fixed Bit = 0.
            if !packet.fixed_bit {
                continue;
            }
            // RFC 9000 §12.2: coalesced packets whose Source Connection ID
            // differs from the first packet do not belong to this attempt.
            if packet.scid != first.scid {
                continue;
            }
            match packet.kind {
                Kind::Other => continue,
                Kind::ZeroRtt => {
                    self.zero_rtt_seen.push(packet.wire.clone());
                    if !after_foreign
                        && self.expected_held.len() < self.max_held
                        && packet.wire.len() <= self.max_held_bytes - self.expected_held_bytes
                    {
                        let idx = self.expected_held.len();
                        self.expected_held_bytes += packet.wire.len();
                        self.expected_held.push(packet.wire.clone());
                        dg_layout.packets.push(ExpectedPacket::ZeroRtt(idx));
                    }
                }
                Kind::Initial => {
                    if !initial_allowed || !packet.same_version {
                        continue;
                    }
                    if !pn_decodes_to(self.pn_window.largest, packet.number, packet.number_length) {
                        continue;
                    }
                    // RFC 9000 §17.2: non-zero reserved bits cause a connection
                    // error immediately after header protection removal.
                    if packet.reserved != 0 {
                        self.may_connection_err = true;
                        self.must_fail = true;
                        break;
                    }
                    // RFC 9000 §13.2.3: duplicate or below-floor packet numbers
                    // are dropped.
                    if !self.pn_window.admits(packet.number) {
                        continue;
                    }
                    if packet.foreign {
                        self.pn_window.record(packet.number);
                        self.foreign_data = true;
                        self.may_peer_close = true;
                        self.may_connection_err = true;
                        self.layout_exact = false;
                        // Foreign bytes might be valid frames (e.g. PADDING), in
                        // which case subsequent coalesced packets in this
                        // datagram are still processed; keep scanning to record
                        // any following 0-RTT packets and packet numbers.
                        after_foreign = true;
                        continue;
                    }
                    if packet.illegal {
                        self.may_connection_err = true;
                        self.must_fail = true;
                        break;
                    }
                    if packet.closed {
                        self.may_peer_close = true;
                        self.must_fail = true;
                        break;
                    }
                    self.pn_window.record(packet.number);
                    if after_foreign {
                        continue;
                    }
                    for &(from, to) in &packet.crypto_frames {
                        if from < to {
                            self.sent[from..to].fill(true);
                            self.received[from..to].fill(true);
                        }
                    }
                    self.min_retained_bytes += packet.wire_len.saturating_sub(INITIAL_TAG_LEN);
                    if self.expected_token.is_none() {
                        self.expected_token = Some(packet.token.clone());
                    }
                    dg_layout
                        .packets
                        .push(ExpectedPacket::Initial(ExpectedInitial {
                            number: packet.number,
                            number_length: packet.number_length,
                            length: packet.wire_len,
                            crypto: packet
                                .crypto_frames
                                .iter()
                                .map(|&(from, to)| from as u64..to as u64)
                                .collect(),
                            ping: packet.ping,
                        }));
                }
            }
        }
        self.expected_layout.push(dg_layout);
    }

    /// Checks the bytes the server read so far.
    fn check_read(&self, read: &[u8]) {
        if !self.foreign_data && !self.any_damaged {
            assert!(read.len() <= contiguous(&self.sent), "bytes never sent");
            assert!(self.stream.starts_with(read), "bytes out of place");
        }
    }
}

struct Client {
    keys: InitialKeys,
    dcid: ConnectionId,
    number: u32,
    /// Separate stream-generation progress so `Client` can prefer unsent chunks
    /// without polluting `Model`'s RFC acceptance tracking.
    generated: Vec<bool>,
}

impl Client {
    fn frames(&mut self, input: &mut Input<'_>, stream: &[u8], packet: &mut Packet) -> Vec<u8> {
        let mut frames = Vec::new();
        let crypto = |frames: &mut Vec<u8>, stream: &[u8], from: usize, to: usize| {
            frames.push(CRYPTO);
            for value in [from, to - from] {
                // invariant: the stream is shorter than 2^14 bytes.
                frames.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes());
            }
            frames.extend_from_slice(&stream[from..to]);
        };
        let len = stream.len();
        let shape = input.byte();
        for _ in 0..=shape % 6 {
            if frames.len() >= MAX_FRAMES {
                break;
            }
            let room = MAX_FRAMES - frames.len();
            match input.byte() % 16 {
                // the next bytes that were not generated yet
                0..=3 => {
                    let from = contiguous(&self.generated);
                    let to = len.min(from + 1 + input.below(room));
                    packet.crypto_frames.push((from, to));
                    self.generated[from..to].fill(true);
                    crypto(&mut frames, stream, from, to);
                }
                4..=6 => {
                    let from = input.below(len + 1);
                    let to = len.min(from + input.below(room));
                    packet.crypto_frames.push((from, to));
                    self.generated[from..to].fill(true);
                    crypto(&mut frames, stream, from, to);
                }
                // one byte in every `step`
                7 => {
                    let mut from = input.below(len + 1);
                    let step = 1 + usize::from(input.byte() % 4);
                    for _ in 0..input.below(room / 6) {
                        if from >= len {
                            break;
                        }
                        packet.crypto_frames.push((from, from + 1));
                        self.generated[from] = true;
                        crypto(&mut frames, stream, from, from + 1);
                        from += step;
                    }
                }
                8 => {
                    let offset = input.byte() & 0x3f;
                    for _ in 0..input.below(room / 3) {
                        frames.extend_from_slice(&[CRYPTO, offset, 0]);
                        packet
                            .crypto_frames
                            .push((usize::from(offset), usize::from(offset)));
                    }
                }
                9 => {
                    frames.push(PING);
                    packet.ping = true;
                }
                10 => frames.resize(frames.len() + input.below(room), 0),
                11 => {
                    // CONNECTION_CLOSE, no error, no reason
                    frames.extend_from_slice(&[0x1c, 0, 0, 0]);
                    packet.closed = true;
                }
                12 => {
                    let illegal: &[u8] = match input.byte() % 6 {
                        // CRYPTO beyond the window, and beyond 2^62
                        0 => &[CRYPTO, 0xbf, 0xff, 0xff, 0xff, 1, 0],
                        1 => &[CRYPTO, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 0],
                        // ACK of a packet the server has not sent
                        2 => &[0x02, 0, 0, 0, 0],
                        3 => &[0x1e],
                        // an application's CONNECTION_CLOSE
                        4 => &[0x1d, 0, 0],
                        _ => &[0x3f],
                    };
                    frames.extend_from_slice(illegal);
                    packet.illegal = true;
                }
                13 => {
                    let count = usize::from(input.byte() % 32);
                    let raw = input.bytes(count);
                    if !raw.is_empty() {
                        frames.extend_from_slice(raw);
                        packet.foreign = true;
                    }
                }
                _ => frames.push(0),
            }
        }
        // enough for the header protection sample
        frames.resize(frames.len().max(4), 0);
        frames
    }

    /// Makes a datagram of one to four packets. A datagram with an Initial
    /// packet is padded to 1200 bytes unless the input says otherwise.
    fn datagram(&mut self, input: &mut Input<'_>, stream: &[u8]) -> Datagram {
        let shape = input.byte();
        let version = self.keys.version();
        let other_version = match version {
            V1OrV2::V1 => V1OrV2::V2,
            V1OrV2::V2 => V1OrV2::V1,
        };
        let mut bytes = Vec::new();
        let mut packets = Vec::new();
        let mut trailing_junk = None;
        let count = 1 + usize::from(shape & 0b11);
        for index in 0..count {
            let kind = input.byte();
            let scid = if kind & 0xf0 == 0xf0 {
                fixtures::cid(&fixtures::SERVER_CID)
            } else {
                fixtures::cid(&fixtures::CLIENT_CID)
            };
            let mut packet = Packet {
                kind: Kind::Other,
                scid,
                same_version: true,
                fixed_bit: true,
                number: 0,
                number_length: PacketNumberLength::One,
                reserved: 0,
                token: Vec::new(),
                wire_len: 0,
                wire: Vec::new(),
                crypto_frames: Vec::new(),
                ping: false,
                closed: false,
                illegal: false,
                foreign: false,
            };
            match kind & 0x0f {
                0..=11 => {
                    packet.kind = Kind::Initial;
                    let mut frames = self.frames(input, stream, &mut packet);
                    self.number += 1 + u32::from(input.byte() % 32);
                    let number_length = if self.number < 128 {
                        PacketNumberLength::One
                    } else {
                        PacketNumberLength::Two
                    };
                    let token_buf = [0x70; 40];
                    let token_slice = &token_buf[..usize::from(input.byte() % 41)];
                    packet.number = self.number;
                    packet.number_length = number_length;
                    packet.token = token_slice.to_vec();
                    let mut initial = InitialPacket {
                        dcid: self.dcid,
                        scid,
                        token: token_slice,
                        number: self.number,
                        // One byte is enough while no earlier number is 128
                        // away, two for all the numbers of a run.
                        number_length,
                        reserved: 0,
                        frames: &[],
                    };
                    if kind & 0x0f == 11 {
                        let reserved = 1 + input.byte() % 3;
                        initial.reserved = reserved;
                        packet.reserved = reserved;
                        packet.illegal = true;
                    }
                    if index + 1 == count && shape & 0x1c != 0 {
                        let size = bytes.len() + initial.size(version) + frames.len();
                        frames.resize(frames.len() + MIN_DATAGRAM_SIZE.saturating_sub(size), 0);
                    }
                    initial.frames = &frames;
                    let at = bytes.len();
                    if kind & 0x0f == 10 {
                        let keys = InitialKeys::new(other_version, &self.dcid);
                        bytes.extend_from_slice(&initial.protect(&keys));
                        packet.same_version = false;
                    } else {
                        bytes.extend_from_slice(&initial.protect(&self.keys));
                    }
                    if kind & 0x0f == 9 {
                        // the Fixed Bit
                        bytes[at] &= !0x40;
                        packet.fixed_bit = false;
                    }
                    packet.wire_len = bytes.len() - at;
                }
                12 | 13 => {
                    packet.kind = Kind::ZeroRtt;
                    let body = vec![0x0a; 21 + input.below(1200)];
                    let wire = opaque_long_packet(
                        |number, length| {
                            LongPacketHeader::zero_rtt_for(version, self.dcid, scid, number, length)
                        },
                        &body,
                    );
                    packet.wire_len = wire.len();
                    packet.wire = wire.clone();
                    bytes.extend_from_slice(&wire);
                }
                14 => {
                    let wire = opaque_long_packet(
                        |number, length| {
                            LongPacketHeader::handshake_for(
                                version, self.dcid, scid, number, length,
                            )
                        },
                        &[0x0b; 40],
                    );
                    packet.wire_len = wire.len();
                    bytes.extend_from_slice(&wire);
                }
                _ if index > 0 => {
                    let count = usize::from(input.byte());
                    let junk = input.bytes(count);
                    bytes.extend_from_slice(junk);
                    if !junk.is_empty() {
                        trailing_junk = Some(junk.to_vec());
                    }
                    // Nothing after it is surely found.
                    break;
                }
                _ => {
                    // an unknown version
                    bytes.extend_from_slice(&[0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8]);
                    bytes.extend_from_slice(self.dcid.as_bytes());
                    bytes.push(0);
                    bytes.resize(MIN_DATAGRAM_SIZE, 0);
                    packet.same_version = false;
                    packet.wire_len = bytes.len();
                    packets.push(packet);
                    break;
                }
            }
            packets.push(packet);
        }
        let mut damaged = false;
        if shape & 0xe0 == 0xe0 {
            damaged = true;
            if shape & 0x10 == 0 {
                let at = input.below(bytes.len());
                bytes[at] ^= input.byte().max(1);
            } else {
                bytes.truncate(1 + input.below(bytes.len()));
            }
        }
        Datagram {
            bytes: Bytes::from(bytes),
            packets,
            junk: trailing_junk,
            damaged,
        }
    }
}

/// A ClientHello with an extension of `padding` bytes, four at least, as its
/// extensions take eight.
fn client_hello(padding: usize) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x5a; 32]);
    body.extend_from_slice(&[0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    body.extend_from_slice(&((padding + 4) as u16).to_be_bytes());
    body.extend_from_slice(&[0xfa, 0xfa]);
    body.extend_from_slice(&(padding as u16).to_be_bytes());
    body.resize(body.len() + padding, 0x5b);
    let mut message = (body.len() as u32 | 0x0100_0000).to_be_bytes().to_vec();
    message.extend_from_slice(&body);
    message
}

fn run(input: &mut Input<'_>) {
    let shape = input.byte();
    let version = if shape & 1 == 0 {
        V1OrV2::V1
    } else {
        V1OrV2::V2
    };
    let parses = shape & 2 != 0;
    let mut whole = true;
    let stream = if parses {
        let mut hello = client_hello(4 + input.below(8000));
        if shape & 0x1c == 0x1c {
            let at = input.below(hello.len());
            hello[at] ^= input.byte().max(1);
            whole = false;
        }
        hello
    } else {
        (0..=input.below(12_000))
            .map(|at| (at ^ (at >> 8)) as u8)
            .collect()
    };
    let len = stream.len();
    let (max_held, max_held_bytes) = (usize::from(input.byte() % 5), input.below(4096));
    let mut max_retained = input.below(1 << 15);
    let mut model = Model {
        stream: stream.clone(),
        received: vec![false; len],
        sent: vec![false; len],
        pending: VecDeque::new(),
        attempt: None,
        attempt_unknown: false,
        size: Some(0),
        pn_window: PnWindow::new(MaxAckRanges::DEFAULT.get().get()),
        max_held,
        max_held_bytes,
        expected_held: Vec::new(),
        expected_held_bytes: 0,
        zero_rtt_seen: Vec::new(),
        junk: Vec::new(),
        layout_exact: true,
        expected_token: None,
        expected_layout: Vec::new(),
        min_retained_bytes: 0,
        may_peer_close: false,
        may_connection_err: false,
        must_fail: false,
        foreign_data: false,
        any_damaged: false,
        largest_datagram: 0,
    };
    let dcid = fixtures::cid(&fixtures::CLIENT_DCID);
    let mut client = Client {
        keys: InitialKeys::new(version, &dcid),
        dcid,
        number: 0,
        generated: vec![false; len],
    };
    let mut state = FirstFlightReadState::<ServerChoices, V1OrV2>::new_for(
        version,
        &AwsLcBackend,
        &dcid,
        &fixtures::server_capacities(),
        MaxAckRanges::DEFAULT,
        max_held,
        max_held_bytes,
    );
    let layout = shape & 0x20 != 0;
    if layout {
        state.keep_layout();
    }
    state.set_max_retained_bytes(max_retained);
    let (routing, mut receiver) = fixtures::Routing::with_recognizer(
        &[dcid],
        &[8],
        V1OrV2Recognizer,
        [V1OrV2::V1.version(), V1OrV2::V2.version()],
    );
    let links = [fixtures::link(), fixtures::link()];
    let outer = common::Outer::new();
    let read = RefCell::new(Vec::new());
    let wanted = Cell::new(0);
    let mut history: Vec<Datagram> = Vec::new();
    let mut taken = Vec::new();
    for _ in 0..input.byte() % 3 {
        let datagram = client.datagram(input, &stream);
        taken.push(fixtures::arrived(datagram.bytes.clone(), &links[0]));
        history.push(datagram.clone());
        model.enqueue(datagram, 0);
    }

    let mut rounds = 0;
    let mut waiting = 0;
    let mut client_hello_recorded = false;
    'attempt: while rounds < MAX_ROUNDS {
        let mut reading: Reading<'_> = if parses {
            Box::pin(read_first_flight_for::<_, Parts, _, _, _, _>(
                &mut state,
                V1OrV2Recognizer,
                std::mem::take(&mut taken),
                &mut receiver,
                MessageLimits::default(),
            ))
        } else {
            Box::pin(read_initial_with_for::<_, Parts, _, _, _, _, _>(
                &mut state,
                V1OrV2Recognizer,
                std::mem::take(&mut taken),
                &mut receiver,
                |mut bytes, cx| {
                    let mut read = read.borrow_mut();
                    while read.len() < wanted.get() {
                        let mut chunk = [0; 512];
                        let room = chunk.len().min(wanted.get() - read.len());
                        let Poll::Ready(count) = bytes.poll_read(cx, &mut &mut chunk[..room])
                        else {
                            return Poll::Pending;
                        };
                        read.extend_from_slice(&chunk[..count]);
                    }
                    Poll::Ready(())
                },
            ))
        };
        let result = loop {
            rounds += 1;
            let step = input.byte();
            for _ in 0..step % 4 {
                if waiting >= MAX_WAITING {
                    break;
                }
                let how = input.byte();
                let datagram = if how & 0x0c == 0x0c && !history.is_empty() {
                    history[input.below(history.len())].clone()
                } else {
                    let datagram = client.datagram(input, &stream);
                    history.push(datagram.clone());
                    datagram
                };
                let link = usize::from(how & 0x03 == 0x03);
                waiting += datagram.bytes.len();
                routing.deliver(datagram.bytes.clone(), &links[link]);
                model.enqueue(datagram, link);
            }
            wanted.set(if step & 0x10 == 0 {
                len + 1
            } else {
                input.below(len + 1)
            });
            match outer.poll(&mut reading) {
                Poll::Ready(result) => break Some(result),
                Poll::Pending => {
                    waiting = 0;
                    model.drain_all_pending();
                    if !model.attempt_unknown && !model.any_damaged {
                        assert!(!model.must_fail, "a fatal packet was passed over");
                        if !model.foreign_data {
                            assert!(
                                model.min_retained_bytes <= max_retained,
                                "RetainedBytesExceeded was not reported ({} > {})",
                                model.min_retained_bytes,
                                max_retained
                            );
                            if parses {
                                assert!(
                                    !whole || contiguous(&model.received) < len,
                                    "a whole ClientHello was not read"
                                );
                            } else {
                                assert!(
                                    read.borrow().len() >= contiguous(&model.received),
                                    "bytes were lost"
                                );
                            }
                        }
                    }
                    if input.is_empty() || rounds >= MAX_ROUNDS {
                        break 'attempt;
                    }
                    // The parser's progress would go with the reading.
                    if step & 0x20 != 0
                        && (!parses
                            || (contiguous(&model.received) == 0
                                && !model.foreign_data
                                && !model.any_damaged))
                    {
                        break None;
                    }
                }
            }
        };
        drop(reading);
        match result {
            None => {
                // `drain_all_pending()` already ran on `Poll::Pending`.
                if let Some(size) = model.size {
                    assert_eq!(state.received_bytes(), size);
                }
                model.check_read(&read.borrow());
            }
            Some(Ok(())) if parses => {
                model.sync_to_received(state.received_bytes());
                assert!(
                    model.attempt_unknown || model.any_damaged || !model.must_fail,
                    "a fatal packet was passed over before completing ClientHello"
                );
                let hello = state.first_client_hello().unwrap().encoded().encoded();
                client_hello_recorded = true;
                if !model.foreign_data && !model.any_damaged {
                    assert!(hello.len() <= contiguous(&model.sent), "bytes never sent");
                    assert!(model.stream.starts_with(hello));
                    assert!(!whole || hello.len() == len);
                }
                break;
            }
            Some(Ok(())) => {
                model.sync_to_received(state.received_bytes());
                assert!(
                    model.attempt_unknown || model.any_damaged || !model.must_fail,
                    "a fatal packet was passed over before returning Ok"
                );
                model.check_read(&read.borrow());
                assert!(read.borrow().len() >= wanted.get());
            }
            Some(Err(ReadFirstFlightError::RetainedBytesExceeded {
                retained_bytes,
                max_retained_bytes,
            })) => {
                model.sync_to_received(state.received_bytes());
                model.check_read(&read.borrow());
                assert_eq!(max_retained_bytes, max_retained);
                assert!(retained_bytes > max_retained);
                // Three datagrams at most are read past the limit, the two
                // taken and one more. Each leaves its plaintext, 16 bytes for
                // each CRYPTO frame of three bytes or more, and a record of a
                // fixed size for each packet.
                let bound = 3 * (8 * model.largest_datagram + 2048);
                assert!(retained_bytes <= max_retained + bound, "{retained_bytes}");
                if parses
                    && (contiguous(&model.received) > 0 || model.foreign_data || model.any_damaged)
                {
                    break;
                }
                max_retained += input.below(1 << 14);
                state.set_max_retained_bytes(max_retained);
            }
            Some(Err(ReadFirstFlightError::PeerClosed { .. })) => {
                model.sync_to_received(state.received_bytes());
                model.check_read(&read.borrow());
                assert!(
                    model.may_peer_close || model.any_damaged,
                    "PeerClosed without an RFC-accepted CONNECTION_CLOSE"
                );
                break;
            }
            Some(Err(ReadFirstFlightError::Connection { .. })) => {
                model.sync_to_received(state.received_bytes());
                model.check_read(&read.borrow());
                assert!(
                    model.may_connection_err || model.any_damaged,
                    "Connection error without an RFC-accepted illegal packet"
                );
                break;
            }
            Some(Err(ReadFirstFlightError::ClientHello { .. })) => {
                model.sync_to_received(state.received_bytes());
                assert!(!whole || model.foreign_data || model.any_damaged);
                break;
            }
            Some(Err(ReadFirstFlightError::ExtensionFrame)) => {
                unreachable!("the composition has no extension")
            }
        }
        if input.is_empty() {
            break;
        }
    }

    let received = state.received_bytes();
    let (first_hello, held, kept) = state.into_parts();
    assert_eq!(
        first_hello.is_some(),
        client_hello_recorded,
        "FirstClientHello presence does not match completion state"
    );
    assert_eq!(kept.is_some(), layout);
    assert!(held.len() <= max_held);
    let mut held_bytes = 0;
    let mut actual_held_wires = Vec::with_capacity(held.len());
    for input in &held {
        let HeldInput::Packet(packet) = input else {
            panic!("no candidate is held before the connection")
        };
        let bytes = packet.packet().bytes();
        held_bytes += bytes.len();
        actual_held_wires.push(bytes.to_vec());
        assert!(
            model.any_damaged
                || model.zero_rtt_seen.iter().any(|sent| sent[..] == bytes[..])
                || (model.junk.iter())
                    .any(|junk| junk.windows(bytes.len()).any(|at| at == &bytes[..])),
            "a packet never sent is held"
        );
    }
    assert!(held_bytes <= max_held_bytes);

    if model.layout_exact {
        // Bidirectional check on held 0-RTT packets: none lost and none spurious.
        assert_eq!(
            actual_held_wires, model.expected_held,
            "held 0-RTT packets diverge from RFC model"
        );
    }

    if let Some(kept) = kept {
        let sizes = kept.datagrams().iter().map(|datagram| datagram.size());
        assert_eq!(sizes.sum::<usize>(), received);
        let mut next_held = 0;
        for datagram in kept.datagrams() {
            let mut size = 0;
            for packet in datagram.packets() {
                match packet {
                    PacketLayout::Initial(initial) => size += initial.length(),
                    PacketLayout::ZeroRtt(at) => {
                        assert_eq!(*at, next_held);
                        size += actual_held_wires[*at].len();
                        next_held += 1;
                    }
                }
            }
            assert!(size <= datagram.size());
        }
        assert_eq!(next_held, held.len());

        if model.layout_exact {
            assert_eq!(
                kept.token().map(|b| b.as_ref()),
                model.expected_token.as_deref(),
                "FirstFlightLayout token mismatch"
            );
            assert_eq!(
                kept.datagrams().len(),
                model.expected_layout.len(),
                "FirstFlightLayout datagram count mismatch"
            );
            for (actual_dg, expected_dg) in kept.datagrams().iter().zip(&model.expected_layout) {
                assert_eq!(actual_dg.size(), expected_dg.size);
                assert_eq!(
                    actual_dg.packets().len(),
                    expected_dg.packets.len(),
                    "FirstFlightLayout packet count mismatch"
                );
                for (actual_pkt, expected_pkt) in
                    actual_dg.packets().iter().zip(&expected_dg.packets)
                {
                    match (actual_pkt, expected_pkt) {
                        (PacketLayout::Initial(act), ExpectedPacket::Initial(exp)) => {
                            assert_eq!(act.packet_number().get(), u64::from(exp.number));
                            assert_eq!(act.packet_number_length(), exp.number_length);
                            assert_eq!(act.length(), exp.length);
                            assert_eq!(act.crypto(), exp.crypto.as_slice());
                            assert_eq!(act.ping(), exp.ping);
                        }
                        (PacketLayout::ZeroRtt(act_idx), ExpectedPacket::ZeroRtt(exp_idx)) => {
                            assert_eq!(act_idx, exp_idx);
                        }
                        (act, exp) => {
                            panic!(
                                "FirstFlightLayout packet mismatch: got {act:?}, expected {exp:?}"
                            )
                        }
                    }
                }
            }
        }
    }
}

fuzz_target!(|input: &[u8]| run(&mut Input(input)));
