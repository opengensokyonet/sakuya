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
//! Initial and 0-RTT packets (§17.2, §12.2), and tracking duplicate packet
//! numbers (§13.2.3). The reading is exercised with both `RecordingEvents`
//! and `NoEvents`, with and without `FirstFlightLayout`, and both passthrough
//! (`into_parts`) and connection handoff (`FirstFlight::Read` into
//! `ServerDriver`, checking `handshake_connection_id`, `ReceiveJournals`,
//! `AckObligation`, recorded Initial events, anti-amplification credit, and
//! held 0-RTT packets).
#![no_main]
#![recursion_limit = "512"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the in-memory routing domain runs on one thread"
)]

use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    marker::PhantomData,
    mem::size_of,
    ops::{Range, RangeInclusive},
    pin::Pin,
    task::Poll,
};

use bytes::Bytes;
use hostile_input_fuzz::{InitialKeys, InitialPacket, Input, opaque_long_packet};
use kasen_handshake::message::MessageLimits;
use libfuzzer_sys::fuzz_target;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, structure::KeyAddress};
use nitori_hetero::list;
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionDriver,
    error::ConnectionErrorOf,
    kind::{Connection, LinkEntry, LogicalPath, Open},
    share::SoleLogicalPath,
    v1::{
        self,
        advancing::cancel_driver::HandshakeCancellation,
        amplification::{AddressValidation, AntiAmplification},
        events::{ConnectionEvents, NoEvents},
        first_flight::{
            DatagramLayout, FirstFlight, FirstFlightLayout, FirstFlightReadParts,
            FirstFlightReadState, PacketLayout, ReadFirstFlightError, read_initial_with_for,
        },
        input::{HeldInput, driver::PathInput},
        link::LinkFacts,
        new_token::ServerOnlyStart,
    },
};
use sakuya_connection_handshake::first_flight::read_first_flight_for;
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_packet_protection_v1::{initial::INITIAL_AEAD, version::VersionProtection};
use sakuya_packet_protection_v2::{V1OrV2, V1OrV2Recognizer};
use sakuya_recovery_v1::receive_journals::MaxAckRanges;
use sakuya_test_support::{
    common::{self, TestClock, TestLink, TestReceiver},
    connection_driver::{ServerChoices, ServerDriver},
    tls::ServerConfiguration,
};
use sakuya_wire::parts::get;
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    encryption_level::EncryptionLevel,
    frame::{FrameRun, set::Frames},
    header::{LongHeaderVersion as _, LongPacketHeader, TypeFields, V1, VersionRecognizer},
    packet_number::PacketNumberLength,
    protected_packet::{Packet as WirePacket, ProtectedPacket, into_packets},
    role::Role,
};

#[path = "../../../crates/sakuya_connection/tests/common/handshake_native.rs"]
mod fixtures;

include!("../../../crates/sakuya_connection/tests/common/choices.rs");

choices!(
    ServerNoEventsChoices,
    v1::Server<ServerConfiguration, common::TestNewTokenIssuer>,
    NoEvents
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
    /// Datagrams delivered to `taken` or `routing` but not yet known to be
    /// consumed by `FirstFlightReadState`.
    pending: VecDeque<(Datagram, usize)>,
    /// The link and first-packet Source Connection ID of the attempt.
    attempt: Option<(usize, ConnectionId)>,
    /// Source Connection ID of the first Initial packet that opened (RFC 9000 §7.2).
    expected_handshake_cid: Option<ConnectionId>,
    /// Full packet numbers of admitted Initial packets in arrival order
    /// (for verifying `RecordingEvents` handoff).
    expected_opened_pns: Vec<u64>,
    /// Whether any non-fatal admitted Initial packet carried an ack-eliciting
    /// frame (CRYPTO or PING), creating an immediate Initial ACK obligation
    /// (RFC 9000 §13.2.1).
    expected_ack_eliciting: bool,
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
    /// Whether `RecordingEvents` and `FirstFlightLayout` are enabled for this run.
    record_events: bool,
    keep_layout: bool,
    /// Whether the version recognizer understands the other QUIC version (v2 vs v1)
    /// and can skip past its Length boundary in coalesced datagrams.
    recognizes_other_version: bool,
    /// Strict lower bound on `FirstFlightReadState::retained_bytes`, accounting
    /// for event plaintext (when `record_events`) and layout records, token,
    /// and CRYPTO frame ranges (when `keep_layout`).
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
        while self.pending.front().is_some() {
            if self.any_damaged {
                // Once damage occurred, byte sums are no longer exact, so we
                // cannot tell which queued datagrams were consumed vs left
                // unread in the receiver.
                break;
            }
            if self.size.unwrap() >= actual_received {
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
        if self.keep_layout {
            self.min_retained_bytes += size_of::<DatagramLayout>();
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
            // RFC 9000 §12.2 / §17.2: an unrecognized QUIC version has no
            // known Length boundary, so the rest of the datagram cannot be cut.
            if !packet.same_version && !self.recognizes_other_version {
                break;
            }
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
                    // RFC 9000 §12.2 / RFC 9369: coalesced 0-RTT packets of
                    // another QUIC version do not belong to this attempt.
                    if !packet.same_version {
                        continue;
                    }
                    self.zero_rtt_seen.push(packet.wire.clone());
                    if !after_foreign
                        && self.expected_held.len() < self.max_held
                        && packet.wire.len() <= self.max_held_bytes - self.expected_held_bytes
                    {
                        let idx = self.expected_held.len();
                        self.expected_held_bytes += packet.wire.len();
                        self.expected_held.push(packet.wire.clone());
                        dg_layout.packets.push(ExpectedPacket::ZeroRtt(idx));
                        if self.keep_layout {
                            self.min_retained_bytes += size_of::<PacketLayout>();
                        }
                    }
                }
                Kind::Initial => {
                    if !initial_allowed || !packet.same_version {
                        continue;
                    }
                    if !pn_decodes_to(self.pn_window.largest, packet.number, packet.number_length) {
                        continue;
                    }
                    // RFC 9000 §7.2: the first Initial packet that opens sets
                    // the peer's handshake connection ID.
                    self.expected_handshake_cid.get_or_insert(packet.scid);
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
                    self.expected_opened_pns.push(u64::from(packet.number));
                    if !packet.crypto_frames.is_empty() || packet.ping {
                        self.expected_ack_eliciting = true;
                    }
                    for &(from, to) in &packet.crypto_frames {
                        if from < to {
                            self.received[from..to].fill(true);
                        }
                    }
                    if self.record_events {
                        self.min_retained_bytes += packet.wire_len.saturating_sub(INITIAL_TAG_LEN);
                    }
                    let first_token = self.expected_token.is_none();
                    if first_token {
                        self.expected_token = Some(packet.token.clone());
                    }
                    if self.keep_layout {
                        if first_token {
                            self.min_retained_bytes += packet.token.len();
                        }
                        self.min_retained_bytes += size_of::<PacketLayout>()
                            + packet.crypto_frames.len() * size_of::<Range<u64>>();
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
            assert!(read.len() <= contiguous(&self.received), "bytes never sent");
            assert!(self.stream.starts_with(read), "bytes out of place");
        }
    }
}

struct Client {
    keys: InitialKeys,
    dcid: ConnectionId,
    number: u32,
    /// When true, avoid random byte damage, foreign frame bytes, and trailing
    /// junk so strict end-to-end model checks remain active for the entire run.
    clean_run: bool,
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
                13 if !self.clean_run => {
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
                    let variant = kind >> 4;
                    let pkt_version = if variant & 0x07 == 0x01 {
                        packet.same_version = false;
                        other_version
                    } else {
                        version
                    };
                    let mut wire = opaque_long_packet(
                        |number, length| {
                            LongPacketHeader::zero_rtt_for(
                                pkt_version,
                                self.dcid,
                                scid,
                                number,
                                length,
                            )
                        },
                        &body,
                    );
                    if variant & 0x07 == 0x02 {
                        // RFC 9000 §17.2: Fixed Bit = 0 on 0-RTT packet.
                        wire[0] &= !0x40;
                        packet.fixed_bit = false;
                    }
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
                    if !self.clean_run {
                        let count = usize::from(input.byte());
                        let junk = input.bytes(count);
                        bytes.extend_from_slice(junk);
                        if !junk.is_empty() {
                            trailing_junk = Some(junk.to_vec());
                        }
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
        if !self.clean_run && shape & 0xe0 == 0xe0 {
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

/// A TLS 1.3 ClientHello carrying `supported_versions` (0x0304) and a GREASE
/// extension of `padding` bytes.
fn client_hello(padding: usize) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x5a; 32]);
    body.extend_from_slice(&[0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    let supported_versions: [u8; 7] = [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04];
    body.extend_from_slice(&((supported_versions.len() + padding + 4) as u16).to_be_bytes());
    body.extend_from_slice(&supported_versions);
    body.extend_from_slice(&[0xfa, 0xfa]);
    body.extend_from_slice(&(padding as u16).to_be_bytes());
    body.resize(body.len() + padding, 0x5b);
    let mut message = (body.len() as u32 | 0x0100_0000).to_be_bytes().to_vec();
    message.extend_from_slice(&body);
    message
}

fn check_layout(
    kept: &FirstFlightLayout,
    received: usize,
    actual_held_wires: Option<&[Vec<u8>]>,
    model: &Model,
) {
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
                    if let Some(wires) = actual_held_wires {
                        size += wires[*at].len();
                    }
                    next_held += 1;
                }
            }
        }
        assert!(size <= datagram.size());
    }
    if let Some(wires) = actual_held_wires {
        assert_eq!(next_held, wires.len());
    }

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
            for (actual_pkt, expected_pkt) in actual_dg.packets().iter().zip(&expected_dg.packets) {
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
                        panic!("FirstFlightLayout packet mismatch: got {act:?}, expected {exp:?}")
                    }
                }
            }
        }
    }
}

struct RunOutcome<C: v1::Choices<Crypto = AwsLcBackend>, V: VersionProtection<AwsLcBackend>> {
    state: FirstFlightReadState<C, V>,
    model: Model,
    dcid: ConnectionId,
    links: [common::TestLinkId; 2],
    layout: bool,
    max_held: usize,
    max_held_bytes: usize,
    client_hello_recorded: bool,
    ended_with_error: bool,
}

#[allow(clippy::too_many_arguments)]
fn execute_flight<C, V, R>(
    input: &mut Input<'_>,
    shape: u8,
    mode_byte: u8,
    wire_version: V1OrV2,
    state_version: V,
    recognizer: R,
    routing_versions: Vec<sakuya_wire::version::Version>,
    record_events: bool,
    recognizes_other_version: bool,
) -> RunOutcome<C, V>
where
    C: v1::Choices<
            Crypto = AwsLcBackend,
            Link = TestLink,
            Receiver = TestReceiver,
            Side: v1::ServerSide,
        >,
    v1::CryptoReceiveBufferOf<C>: Unpin,
    v1::EventsOf<C, Parts>: ConnectionEvents<std::time::Duration>,
    V: VersionProtection<AwsLcBackend>,
    R: VersionRecognizer<Version = V> + Copy,
{
    let parses = shape & 2 != 0;
    let clean_run = mode_byte & 1 != 0;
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
    let mut max_retained = if mode_byte & 8 != 0 {
        input.below(1024)
    } else {
        input.below(1 << 15)
    };
    let layout = shape & 0x20 != 0;
    let mut model = Model {
        stream: stream.clone(),
        received: vec![false; len],
        pending: VecDeque::new(),
        attempt: None,
        expected_handshake_cid: None,
        expected_opened_pns: Vec::new(),
        expected_ack_eliciting: false,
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
        record_events,
        keep_layout: layout,
        recognizes_other_version,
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
        keys: InitialKeys::new(wire_version, &dcid),
        dcid,
        number: 0,
        clean_run,
        generated: vec![false; len],
    };
    let mut state = FirstFlightReadState::<C, V>::new_for(
        state_version,
        &AwsLcBackend,
        &dcid,
        &fixtures::server_capacities(),
        MaxAckRanges::DEFAULT,
        max_held,
        max_held_bytes,
    );
    if layout {
        state.keep_layout();
    }
    state.set_max_retained_bytes(max_retained);
    let (routing, mut receiver) =
        fixtures::Routing::with_recognizer(&[dcid], &[8], recognizer, routing_versions);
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

    let initial_taken_count = taken.len();
    let mut budget_checked = initial_taken_count == 0;
    let mut last_exceeded_retained: Option<usize> = None;
    let mut rounds = 0;
    let mut waiting = 0;
    let mut client_hello_recorded = false;
    let mut ended_with_error = false;
    'attempt: while rounds < MAX_ROUNDS {
        let mut reading: Reading<'_> = if parses {
            Box::pin(read_first_flight_for::<_, Parts, _, _, _, _>(
                &mut state,
                recognizer,
                std::mem::take(&mut taken),
                &mut receiver,
                MessageLimits::default(),
            ))
        } else {
            Box::pin(read_initial_with_for::<_, Parts, _, _, _, _, _>(
                &mut state,
                recognizer,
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
                    // Reaching `Poll::Pending` proves `taken` is done and the
                    // `poll_fn` budget check saw `retained_bytes <= max_retained`.
                    budget_checked = true;
                    last_exceeded_retained = None;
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
                    // Break with `None` instead of `break 'attempt` so `reading`
                    // drops and the post-Pending `received_bytes` / `check_read`
                    // assertions still execute before exiting `'attempt`.
                    if input.is_empty() || rounds >= MAX_ROUNDS {
                        break None;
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
                    assert!(
                        hello.len() <= contiguous(&model.received),
                        "bytes never sent"
                    );
                    assert!(model.stream.starts_with(hello));
                    assert!(!whole || hello.len() == len);
                }
                break 'attempt;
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
                assert!(
                    record_events || layout,
                    "RetainedBytesExceeded with neither events nor layout"
                );
                assert_eq!(max_retained_bytes, max_retained);
                assert!(retained_bytes > max_retained);
                if let Some(prev_retained) = last_exceeded_retained {
                    // `state.retained_bytes` was already above `max_retained`
                    // before this call; `poll_fn` must reject without reading
                    // another datagram.
                    assert_eq!(
                        retained_bytes, prev_retained,
                        "retained_bytes grew from {prev_retained} to {retained_bytes} while already above max {max_retained}"
                    );
                } else {
                    // Once `budget_checked` holds, `poll_fn` checks the budget
                    // before reading each datagram, so at most 1 datagram can
                    // cross the limit; only the initial `taken` batch (<= 2)
                    // can cross it in bulk before the first `poll_fn` check.
                    let grace_datagrams = if budget_checked {
                        1
                    } else {
                        initial_taken_count.max(1)
                    };
                    let bound = grace_datagrams * (7 * model.largest_datagram + 512);
                    assert!(
                        retained_bytes <= max_retained + bound,
                        "retained_bytes {retained_bytes} exceeded max {max_retained} + bound {bound} (grace={grace_datagrams}, largest_dg={})",
                        model.largest_datagram
                    );
                }
                if parses
                    && (contiguous(&model.received) > 0 || model.foreign_data || model.any_damaged)
                {
                    break 'attempt;
                }
                max_retained += input.below(1 << 14);
                state.set_max_retained_bytes(max_retained);
                if retained_bytes > max_retained {
                    last_exceeded_retained = Some(retained_bytes);
                } else {
                    last_exceeded_retained = None;
                    budget_checked = true;
                }
            }
            Some(Err(ReadFirstFlightError::PeerClosed { .. })) => {
                model.sync_to_received(state.received_bytes());
                model.check_read(&read.borrow());
                assert!(
                    model.may_peer_close || model.any_damaged,
                    "PeerClosed without an RFC-accepted CONNECTION_CLOSE"
                );
                ended_with_error = true;
                break 'attempt;
            }
            Some(Err(ReadFirstFlightError::Connection { .. })) => {
                model.sync_to_received(state.received_bytes());
                model.check_read(&read.borrow());
                assert!(
                    model.may_connection_err || model.any_damaged,
                    "Connection error without an RFC-accepted illegal packet"
                );
                ended_with_error = true;
                break 'attempt;
            }
            Some(Err(ReadFirstFlightError::ClientHello { .. })) => {
                model.sync_to_received(state.received_bytes());
                assert!(!whole || model.foreign_data || model.any_damaged);
                ended_with_error = true;
                break 'attempt;
            }
            Some(Err(ReadFirstFlightError::ExtensionFrame)) => {
                unreachable!("the composition has no extension")
            }
        }
        if input.is_empty() {
            break 'attempt;
        }
    }

    RunOutcome {
        state,
        model,
        dcid,
        links,
        layout,
        max_held,
        max_held_bytes,
        client_hello_recorded,
        ended_with_error,
    }
}

fn check_into_parts<C, V>(outcome: RunOutcome<C, V>)
where
    C: v1::Choices<Crypto = AwsLcBackend, Link = TestLink, Receiver = TestReceiver>,
    V: VersionProtection<AwsLcBackend>,
{
    let RunOutcome {
        state,
        model,
        layout,
        max_held,
        max_held_bytes,
        client_hello_recorded,
        ..
    } = outcome;
    let received = state.received_bytes();
    let FirstFlightReadParts {
        first_client_hello: first_hello,
        held,
        layout: kept,
    } = state.into_parts();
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
        check_layout(&kept, received, Some(&actual_held_wires), &model);
    }
}

/// Hands a pre-read QUIC v1 first flight into `ServerDriver` via
/// `FirstFlight::Read` to verify the connection-handoff fields that
/// `into_parts()` discards: `handshake_connection_id`, `ReceiveJournals`,
/// `AckObligation` (immediate Initial ACK), `RecordingEvents` plaintext
/// packets, anti-amplification credit, and transferred held 0-RTT inputs.
fn check_driver_handoff(outcome: RunOutcome<ServerChoices, V1>) {
    let RunOutcome {
        state,
        model,
        dcid,
        links,
        layout,
        max_held,
        max_held_bytes,
        client_hello_recorded,
        ..
    } = outcome;
    let received = state.received_bytes();
    assert_eq!(
        state.first_client_hello().is_some(),
        client_hello_recorded,
        "FirstClientHello presence does not match completion state"
    );
    assert_eq!(state.layout().is_some(), layout);
    if let Some(kept) = state.layout() {
        check_layout(kept, received, None, &model);
    }

    common::reset_links();
    common::events::reset();
    let (fresh_routing, fresh_receiver) =
        fixtures::Routing::new(&[dcid, fixtures::cid(&fixtures::SERVER_CID)]);
    let attempt_link = &links[model.attempt.map_or(0, |(idx, _)| idx)];
    let mut args = fixtures::args::<ServerChoices, Parts>(
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        fixtures::server_capacities(),
        FirstFlight::Read(state),
        fresh_receiver,
        &fresh_routing,
        fixtures::first_local(&fixtures::SERVER_CID, 0x5e),
    );
    // An acceptance setting cannot retroactively evict 0-RTT already held.
    args.max_held_inputs = 0;
    let (start, driver_args) = args.into_driver_inputs();
    if !model.any_damaged {
        assert_eq!(
            start.initial_send_side, model.expected_handshake_cid,
            "FirstFlightStart handshake_connection_id mismatch"
        );
    }

    let started = sakuya_connection::connection_driver::Connection::<ServerDriver>::start(
        TestClock,
        list![start],
        list![driver_args, false, ()],
        SoleLogicalPath,
        TestLink(attempt_link.clone()),
    );
    let mut driver = ConnectionDriver::exclusive(started.connection).unwrap();
    let open = Open::<ServerChoices, Parts>::at();
    driver
        .operate(&open, |view| {
            ViewField::<HandshakeCancellation>::field(&view).cancel();
        })
        .unwrap()
        .unwrap();

    let outer = common::Outer::new();
    assert!(outer.poll(&mut driver).is_pending());

    let path = LogicalPath::<ServerChoices, Parts>::at(SoleLogicalPath);
    let (actual_held_len, actual_held_bytes) = driver
        .operate(&path, |view| {
            let input = ViewField::<PathInput<ServerChoices>>::field(&view);
            (input.held_len(), input.held_bytes())
        })
        .unwrap()
        .unwrap();
    assert!(actual_held_len <= max_held);
    assert!(actual_held_bytes <= max_held_bytes);
    if model.layout_exact {
        assert_eq!(actual_held_len, model.expected_held.len());
        assert_eq!(actual_held_bytes, model.expected_held_bytes);
    }

    let sent = common::take_sent();
    let sent_bytes: u64 = sent.iter().map(|(_, bytes)| bytes.len() as u64).sum();
    if !model.any_damaged && !model.foreign_data {
        let recorded_pns: Vec<u64> = common::events::recorded(Role::Server)
            .into_iter()
            .filter_map(|event| match event {
                common::events::Recorded::Received {
                    level: EncryptionLevel::Initial,
                    number,
                    whole: true,
                } => Some(number),
                _ => None,
            })
            .collect();
        assert_eq!(
            recorded_pns, model.expected_opened_pns,
            "FirstFlight recorded Initial packet events mismatch"
        );

        type Root = Connection<ServerChoices, Parts>;
        type Entry = LinkEntry<ServerChoices, Parts>;
        let entry = KeyAddress::<Root, Root>::child::<Entry, _>(attempt_link.clone());
        let remaining = driver
            .operate(&entry, |view| {
                let limit = ViewField::<AntiAmplification>::field(&view);
                let facts = ViewField::<LinkFacts>::field(&view);
                limit.credit(facts.validation)
            })
            .unwrap()
            .unwrap()
            .expect("the link is still unvalidated");
        assert_eq!(
            remaining + sent_bytes,
            3 * received as u64,
            "anti-amplification credit mismatch after first-flight handoff"
        );

        if model.expected_ack_eliciting {
            let expected_scid = model
                .expected_handshake_cid
                .expect("ack-eliciting Initial sets handshake_connection_id");
            assert!(
                !sent.is_empty(),
                "server did not emit immediate Initial ACK after first-flight handoff"
            );
            let secrets = V1.initial_secrets(&AwsLcBackend, &dcid).unwrap();
            let server_packet_key = <V1 as VersionProtection<AwsLcBackend>>::PacketKey::derive(
                &AwsLcBackend,
                INITIAL_AEAD,
                &secrets.server,
            )
            .unwrap();
            let server_header_key = <V1 as VersionProtection<AwsLcBackend>>::HeaderKey::derive(
                &AwsLcBackend,
                INITIAL_AEAD,
                &secrets.server,
            )
            .unwrap();
            let mut ack_ranges_seen = Vec::new();
            for (sent_at, datagram) in sent {
                assert_eq!(
                    sent_at,
                    common::now(),
                    "Initial ACK must be sent immediately"
                );
                for packet in into_packets(datagram, expected_scid.length()) {
                    let WirePacket::Protected(ProtectedPacket::Initial(header, packet)) =
                        packet.unwrap()
                    else {
                        continue;
                    };
                    assert_eq!(
                        *header.dcid(),
                        expected_scid,
                        "server Initial ACK DCID must equal handshake_connection_id"
                    );
                    assert_eq!(header.scid().as_bytes(), fixtures::SERVER_CID);
                    let TypeFields::Initial { bounds, .. } = header.fields() else {
                        panic!("Initial packet must have Initial fields");
                    };
                    let pn_offset = bounds.packet_number_offset();
                    let mut buf = packet.to_vec();
                    let truncated = server_header_key.remove(&mut buf, pn_offset).unwrap();
                    let pn = truncated.decode(None);
                    let payload: &[u8] = server_packet_key
                        .open(pn, &mut buf, pn_offset + truncated.encoded_len().get())
                        .unwrap();
                    for frame in Frames::new(payload, PhantomData::<Parts>) {
                        let frame = frame.unwrap();
                        if let Some(FrameRun::Ack(ack)) = get::<FrameRun<&[u8]>, _, _>(&frame) {
                            ack_ranges_seen.push(
                                ack.packet_ranges()
                                    .map(|r| r.start().get()..=r.end().get())
                                    .collect::<Vec<_>>(),
                            );
                        }
                    }
                }
            }
            let expected_ranges: Vec<RangeInclusive<u64>> = model
                .pn_window
                .ranges
                .iter()
                .rev()
                .map(|&(s, e)| u64::from(s)..=u64::from(e))
                .collect();
            assert_eq!(
                ack_ranges_seen,
                [expected_ranges],
                "Initial ACK ranges must match ReceiveJournals after first-flight handoff"
            );
        } else {
            assert!(
                sent.is_empty(),
                "server emitted unexpected Initial packet without ack-eliciting first flight"
            );
        }
    }
}

fn run(input: &mut Input<'_>) {
    common::advance_to(common::ms(0));
    let shape = input.byte();
    let mode_byte = input.byte();
    let v1_or_v2 = if shape & 1 == 0 {
        V1OrV2::V1
    } else {
        V1OrV2::V2
    };
    let both_versions = vec![V1OrV2::V1.version(), V1OrV2::V2.version()];
    match (mode_byte >> 1) & 3 {
        0 => {
            let outcome = execute_flight::<ServerChoices, V1, V1>(
                input,
                shape,
                mode_byte,
                V1OrV2::V1,
                V1,
                V1,
                vec![V1OrV2::V1.version()],
                true,
                false,
            );
            if !outcome.ended_with_error {
                check_driver_handoff(outcome);
            } else {
                check_into_parts(outcome);
            }
        }
        1 | 3 => {
            let outcome = execute_flight::<ServerNoEventsChoices, V1OrV2, V1OrV2Recognizer>(
                input,
                shape,
                mode_byte,
                v1_or_v2,
                v1_or_v2,
                V1OrV2Recognizer,
                both_versions,
                false,
                true,
            );
            check_into_parts(outcome);
        }
        _ => {
            let outcome = execute_flight::<ServerChoices, V1OrV2, V1OrV2Recognizer>(
                input,
                shape,
                mode_byte,
                v1_or_v2,
                v1_or_v2,
                V1OrV2Recognizer,
                both_versions,
                true,
                true,
            );
            check_into_parts(outcome);
        }
    }
}

fuzz_target!(|input: &[u8]| run(&mut Input(input)));
