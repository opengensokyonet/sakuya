//! What the endpoint sends (R5): its packets, and the limits that it gives the peer.

use core::{marker::PhantomData, time::Duration};
use std::collections::{BTreeMap, BTreeSet};

use nitori_driver::nitori_hetero::sum::Sum4;
use sakuya_wire_multipath::{frame::Frame as MpFrame, path_id::PathId};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    frame::{FrameRun, connection_close::CloseErrorCode, set::Frames},
    role::Role,
    stream_id::Directionality,
    transport_error::TransportErrorCode,
};

use super::super::{
    crypto::OpenedShortPacket,
    harness::{INITIAL_MAX_PATH_ID, Parts, SessionConfig},
};

/// The octets for a packet that the endpoint keeps: its records in the send journal
/// (256) and in loss detection (64), in lists that double. The endpoint keeps 8000
/// packets at most that do not elicit an acknowledgment, which is more than an input
/// can bring about.
const PER_SENT_PACKET: usize = 2 * (256 + 64);
/// The octets for the record of a frame (80), in a list that doubles too.
const PER_SENT_FRAME: usize = 2 * 80;

/// Three probe timeouts of a path without an RTT sample (RFC 9002 §6.2.2), with the
/// delay of an acknowledgment.
const LOST_KEPT_WITHOUT_RTT: Duration = Duration::from_millis(3 * (999 + 25));

/// Per-stream send accounting for R5 (peer-advertised flow-control bounds).
#[derive(Default, Debug, Clone)]
struct SutStreamTrack {
    /// The endpoint sent something on it.
    used: bool,
    highest_end: u64,
    max_stream_data: u64,
}

/// Decoded wire events extracted from a single SUT 1-RTT packet for the hostile
/// peer to react to (ACKs, PATH_CHALLENGEs, newly issued SUT CIDs, etc.).
#[derive(Default, Debug)]
pub struct SutPacketEffects {
    pub path_challenges: Vec<[u8; 8]>,
    pub path_response_count: usize,
    pub new_cids: Vec<(PathId, u64, u64, ConnectionId)>,
    pub retired_cids: Vec<(PathId, u64)>,
    pub acked_peer_pns: Vec<(PathId, u64)>,
    pub acked_peer_ranges: Vec<(PathId, u64, u64)>,
    pub abandoned_paths: Vec<PathId>,
    pub datagrams: Vec<Vec<u8>>,
    pub saw_close: Option<WireClose>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireClose {
    Transport(TransportErrorCode),
    Application(u64),
}

/// The limits that the endpoint sent, whether they reached the peer or not.
///
/// The endpoint holds the peer to them. What the peer may know of them does
/// not matter here: it breaks the rules anyway.
pub struct SentLimits {
    pub max_data: u64,
    stream_default: u64,
    stream: BTreeMap<u64, u64>,
    max_streams_bidi: u64,
    max_streams_uni: u64,
    pub max_path_id: u32,
}

impl SentLimits {
    fn new(cfg: &SessionConfig) -> Self {
        Self {
            max_data: u64::from(cfg.initial_max_data),
            stream_default: u64::from(cfg.initial_max_stream_data),
            stream: BTreeMap::new(),
            max_streams_bidi: u64::from(cfg.initial_max_streams),
            max_streams_uni: u64::from(cfg.initial_max_streams),
            max_path_id: INITIAL_MAX_PATH_ID,
        }
    }

    pub fn stream(&self, stream_id: u64) -> u64 {
        self.stream
            .get(&stream_id)
            .map_or(self.stream_default, |limit| self.stream_default.max(*limit))
    }

    /// How many streams of the kind of `stream_id` the peer may open.
    pub fn streams(&self, stream_id: u64) -> u64 {
        if stream_id & 2 == 0 {
            self.max_streams_bidi
        } else {
            self.max_streams_uni
        }
    }
}

/// Checks each packet of the endpoint, and keeps what later packets depend on.
pub struct SentPackets {
    cfg: SessionConfig,
    /// The peer sent octets whose effect is not known.
    pub tainted: bool,
    pub limits: SentLimits,
    /// The largest packet number sent on each path and link. It increases,
    /// except for a sealed close packet sent again (RFC 9000 §10.2.1). Nothing
    /// orders the packets on different links.
    sut_largest_pn: BTreeMap<(PathId, usize), u64>,
    /// The packet numbers of each path: none is used twice (RFC 9000 §12.3).
    sut_pns: BTreeSet<(PathId, u64)>,
    /// The packets that the peer did not acknowledge, when they were sent, and how
    /// many octets the endpoint keeps for them at most.
    unacknowledged: BTreeMap<(PathId, u64), (Duration, usize)>,
    /// The octets for those that count as lost, and until when the endpoint can keep
    /// them.
    lost: Vec<(Duration, usize)>,
    /// The longest time from a packet to its acknowledgment.
    slowest: Duration,
    most_kept: usize,
    pub now: Duration,
    /// Sealed `CONNECTION_CLOSE` payloads keyed by `(path_id, pn)` (one per closing link path).
    sealed_close_packets: BTreeMap<(PathId, u64), Vec<u8>>,
    /// Paths on which SUT has already sent or received `PATH_ABANDON` and stopped.
    abandoned_paths: BTreeSet<PathId>,
    /// Peer `PATH_CHALLENGE` tokens sent to SUT (for verifying `PATH_RESPONSE` echoes).
    peer_challenges_sent: BTreeSet<[u8; 8]>,
    /// Peer-advertised connection-level `MAX_DATA` limit.
    peer_max_data: u64,
    /// Peer-advertised default stream limits (bidi local/remote, uni).
    peer_init_stream_bidi: u64,
    peer_init_stream_uni: u64,
    /// Per-stream highest offset sent by SUT.
    sut_streams: BTreeMap<u64, SutStreamTrack>,
    /// Observed `CONNECTION_CLOSE` frames sent by SUT on the wire.
    pub observed_wire_closes: Vec<WireClose>,
}

impl SentPackets {
    /// The most octets that the endpoint can have kept for packets at one time.
    pub fn most_kept(&self) -> usize {
        self.most_kept
    }

    /// The peer acknowledged `number` on the path. The packets before it count
    /// as lost soon, and the endpoint keeps those for three probe timeouts more,
    /// in case that an acknowledgment comes late.
    pub fn note_acknowledged(&mut self, path: PathId, number: u64) {
        if let Some((sent, _)) = self.unacknowledged.remove(&(path, number)) {
            self.slowest = self.slowest.max(self.now.saturating_sub(sent));
        }
        let mut lost = 0;
        self.unacknowledged.retain(|&(on, sent), &mut (_, octets)| {
            let kept = on != path || sent > number;
            lost += if kept { 0 } else { octets };
            kept
        });
        if lost > 0 {
            // RFC 9002 §6.1.2, §6.2.1: a probe timeout is at most the smoothed RTT,
            // four times its variation and the delay of an acknowledgment.
            let keep = LOST_KEPT_WITHOUT_RTT + self.slowest * (3 * 5 + 2);
            self.lost.push((self.now + keep, lost));
        }
    }

    /// Whether the endpoint sent anything on the stream, which exists then.
    pub fn used(&self, stream_id: u64) -> bool {
        self.sut_streams
            .get(&stream_id)
            .is_some_and(|stream| stream.used)
    }

    /// Whether the endpoint abandoned the path.
    pub fn is_abandoned(&self, path: PathId) -> bool {
        self.abandoned_paths.contains(&path)
    }

    pub fn new(cfg: SessionConfig, initial_sut_pn_path0: Option<u64>) -> Self {
        Self {
            cfg,
            tainted: false,
            limits: SentLimits::new(&cfg),
            sut_largest_pn: initial_sut_pn_path0
                .into_iter()
                .map(|pn| ((PathId::ZERO, 0), pn))
                .collect(),
            sut_pns: BTreeSet::new(),
            unacknowledged: BTreeMap::new(),
            lost: Vec::new(),
            slowest: Duration::ZERO,
            most_kept: 0,
            now: Duration::ZERO,
            sealed_close_packets: BTreeMap::new(),
            abandoned_paths: BTreeSet::new(),
            peer_challenges_sent: BTreeSet::new(),
            // Helper peer advertises 65536 / 16384 in `harness::make_transport_params`.
            peer_max_data: 65_536,
            peer_init_stream_bidi: 16_384,
            peer_init_stream_uni: 16_384,
            sut_streams: BTreeMap::new(),
            observed_wire_closes: Vec::new(),
        }
    }

    pub fn note_peer_path_challenge(&mut self, token: [u8; 8]) {
        self.peer_challenges_sent.insert(token);
    }

    pub fn note_peer_max_data(&mut self, limit: u64) {
        self.peer_max_data = self.peer_max_data.max(limit);
    }

    pub fn note_peer_max_stream_data(&mut self, stream_id: u64, limit: u64) {
        let default_limit = self.default_peer_stream_limit(stream_id);
        let entry = self.sut_streams.entry(stream_id).or_insert(SutStreamTrack {
            used: false,
            highest_end: 0,
            max_stream_data: default_limit,
        });
        entry.max_stream_data = entry.max_stream_data.max(limit);
    }

    fn default_peer_stream_limit(&self, stream_id: u64) -> u64 {
        let is_uni = (stream_id & 0x02) != 0;
        if is_uni {
            self.peer_init_stream_uni
        } else {
            self.peer_init_stream_bidi
        }
    }

    /// Verifies R5 invariants on a decrypted 1-RTT packet sent by the SUT and
    /// extracts protocol effects needed by the hostile peer.
    pub fn inspect_sut_packet(
        &mut self,
        path_id: PathId,
        link_idx: usize,
        opened: &OpenedShortPacket,
    ) -> SutPacketEffects {
        // Short header Fixed Bit MUST be 1 (RFC 9000 §17.3.1, RFC 9287 not negotiated).
        assert!(
            opened.fixed_bit,
            "R5 violation: SUT sent 1-RTT packet with Fixed Bit = 0 on path {}",
            path_id.get()
        );

        // Short header reserved bits MUST be zero (RFC 9000 §17.3.1).
        assert_eq!(
            opened.reserved_bits,
            0,
            "R5 violation: SUT sent 1-RTT packet with non-zero reserved bits {:#b} on path {}",
            opened.reserved_bits,
            path_id.get()
        );

        // Once a path is confirmed abandoned by SUT, SUT MUST NOT send more packets on it.
        assert!(
            !self.abandoned_paths.contains(&path_id),
            "R5 violation: SUT sent 1-RTT packet PN={} on already-abandoned path {}",
            opened.packet_number,
            path_id.get()
        );

        let mut effects = SutPacketEffects::default();
        let mut frames = 0;

        for item in Frames::new(&opened.payload[..], PhantomData::<Parts>) {
            frames += 1;
            let frame = item.unwrap_or_else(|e| {
                panic!(
                    "R5 violation: SUT emitted malformed 1-RTT frame on path {} PN={}: {e:?}",
                    path_id.get(),
                    opened.packet_number
                )
            });
            if *super::super::TRACE {
                eprintln!("TRACE     {:.150}", format!("{frame:?}"));
            }
            match frame {
                Sum4::V0(v1_frame) => self.inspect_v1_frame(path_id, v1_frame, &mut effects),
                Sum4::V1(mp_frame) => self.inspect_mp_frame(mp_frame, &mut effects),
                Sum4::V2(dg_frame) => {
                    // Must NOT send DATAGRAM when peer did not advertise > 0.
                    let peer_limit = self.cfg.peer_datagram_limit.unwrap_or(0);
                    assert!(
                        peer_limit > 0,
                        "R5 violation: SUT sent DATAGRAM frame to peer that did not advertise max_datagram_frame_size"
                    );
                    let encoded_len = dg_frame.encoded_len();
                    assert!(
                        encoded_len <= usize::from(peer_limit),
                        "R5 violation: SUT sent DATAGRAM of {encoded_len} bytes exceeding peer limit {peer_limit}"
                    );
                    effects.datagrams.push(dg_frame.into_data().to_vec());
                }
                Sum4::V3(reset) => {
                    // Must NOT send RESET_STREAM_AT when peer did not advertise it.
                    assert!(
                        self.cfg.peer_reset_stream_at,
                        "R5 violation: SUT sent RESET_STREAM_AT to peer that did not advertise reset_stream_at"
                    );
                    self.note_reset(
                        reset.stream_id().get().get().get(),
                        reset.final_size().get().get(),
                    );
                }
                Sum4::Next(never) => match never {},
            }
        }

        // Packet numbers on a path MUST strictly increase (RFC 9000 §12.3),
        // except verbatim resends of a link path's sealed Closing packet (§10.2.1).
        let is_sealed_close_resend = effects.saw_close.is_some()
            && self
                .sealed_close_packets
                .get(&(path_id, opened.packet_number))
                .is_some_and(|payload| *payload == opened.payload);
        if !is_sealed_close_resend {
            if self.sealed_close_packets.keys().any(|&(p, _)| p == path_id) {
                assert!(
                    effects.saw_close.is_some(),
                    "R5 violation: SUT sent non-close packet PN={} after sealed close on path {}",
                    opened.packet_number,
                    path_id.get()
                );
            }
            if let Some(&prev) = self.sut_largest_pn.get(&(path_id, link_idx)) {
                assert!(
                    opened.packet_number > prev,
                    "R5 violation: SUT sent non-increasing PN {} after {} on path {}",
                    opened.packet_number,
                    prev,
                    path_id.get()
                );
            }
            assert!(
                self.sut_pns.insert((path_id, opened.packet_number)),
                "R5 violation: SUT used PN {} twice on path {}",
                opened.packet_number,
                path_id.get()
            );
            let octets = PER_SENT_PACKET + frames * PER_SENT_FRAME;
            self.unacknowledged
                .insert((path_id, opened.packet_number), (self.now, octets));
            self.lost.retain(|(until, _)| *until > self.now);
            let of_lost = self.lost.iter().map(|(_, lost)| lost);
            let kept = self.unacknowledged.values().map(|(_, octets)| octets);
            self.most_kept = self.most_kept.max(of_lost.chain(kept).sum());
            self.sut_largest_pn
                .insert((path_id, link_idx), opened.packet_number);
            if effects.saw_close.is_some() {
                self.sealed_close_packets
                    .insert((path_id, opened.packet_number), opened.payload.clone());
            }
        }

        // A 1-RTT packet MUST contain at least one frame (RFC 9000 §12.4).
        assert!(
            frames > 0,
            "R5 violation: SUT emitted empty 1-RTT packet PN={} on path {}",
            opened.packet_number,
            path_id.get()
        );

        // Check connection-level total sent stream data <= peer_max_data.
        let total_sent: u64 = self.sut_streams.values().map(|s| s.highest_end).sum();
        assert!(
            total_sent <= self.peer_max_data,
            "R5 violation: SUT total stream data {total_sent} exceeds peer MAX_DATA {}",
            self.peer_max_data
        );

        effects
    }

    /// The final size counts against the limits of the peer (RFC 9000 §4.5).
    fn note_reset(&mut self, sid: u64, final_size: u64) {
        let default_lim = self.default_peer_stream_limit(sid);
        let track = self.sut_streams.entry(sid).or_insert(SutStreamTrack {
            used: false,
            highest_end: 0,
            max_stream_data: default_lim,
        });
        track.used = true;
        track.highest_end = track.highest_end.max(final_size);
        assert!(
            track.highest_end <= track.max_stream_data,
            "R5 violation: SUT reset of stream {sid} with final size {final_size} exceeds peer limit {}",
            track.max_stream_data
        );
    }

    fn inspect_v1_frame(
        &mut self,
        path_id: PathId,
        frame: FrameRun<&[u8]>,
        effects: &mut SutPacketEffects,
    ) {
        match frame {
            FrameRun::Padding(_) => {}
            FrameRun::Ping(_) => {}
            FrameRun::Ack(ack) => {
                // RFC 10069 §2.3: with multipath, 1-RTT SHOULD use PATH_ACK. sakuya always does.
                assert!(
                    !self.cfg.multipath_negotiated(),
                    "R5 violation: SUT emitted v1 ACK in 1-RTT while multipath is negotiated"
                );
                effects
                    .acked_peer_pns
                    .push((path_id, ack.largest_acknowledged().get().get()));
                for r in ack.packet_ranges() {
                    effects
                        .acked_peer_ranges
                        .push((path_id, r.start().get(), r.end().get()));
                }
            }
            FrameRun::Stream(s) => {
                let sid = s.stream_id().get().get().get();
                let off = s.data_offset().get();
                let end = off.saturating_add(s.data().len() as u64);
                let default_lim = self.default_peer_stream_limit(sid);
                let track = self.sut_streams.entry(sid).or_insert(SutStreamTrack {
                    used: false,
                    highest_end: 0,
                    max_stream_data: default_lim,
                });
                track.used = true;
                if end > track.highest_end {
                    track.highest_end = end;
                }
                assert!(
                    track.highest_end <= track.max_stream_data,
                    "R5 violation: SUT sent STREAM {sid} up to {end} exceeding peer limit {}",
                    track.max_stream_data
                );
            }
            FrameRun::ResetStream(r) => {
                self.note_reset(r.stream_id().get().get().get(), r.final_size().get().get());
            }
            FrameRun::NewConnectionId(nci) => {
                assert!(
                    !self.cfg.multipath_negotiated(),
                    "R5 violation: SUT emitted v1 NEW_CONNECTION_ID while multipath is negotiated"
                );
                effects.new_cids.push((
                    PathId::ZERO,
                    nci.sequence_number().get().get(),
                    nci.retire_prior_to().get().get(),
                    nci.connection_id().get(),
                ));
            }
            FrameRun::RetireConnectionId(rci) => {
                assert!(
                    !self.cfg.multipath_negotiated(),
                    "R5 violation: SUT emitted v1 RETIRE_CONNECTION_ID while multipath is negotiated"
                );
                effects
                    .retired_cids
                    .push((PathId::ZERO, rci.sequence_number().get().get()));
            }
            FrameRun::PathChallenge(pc) => {
                effects.path_challenges.push(pc.data());
            }
            FrameRun::ConnectionClose(cc) => {
                let wc = match cc.error_code() {
                    CloseErrorCode::Transport { code, .. } => WireClose::Transport(code.get()),
                    CloseErrorCode::Application { code } => {
                        WireClose::Application(code.get().get().get())
                    }
                };
                self.observed_wire_closes.push(wc.clone());
                effects.saw_close = Some(wc);
            }
            FrameRun::HandshakeDone(_) => {
                assert_eq!(
                    self.cfg.sut_role,
                    Role::Server,
                    "R5 violation: client SUT emitted HANDSHAKE_DONE"
                );
            }
            FrameRun::NewToken(_) => {
                assert_eq!(
                    self.cfg.sut_role,
                    Role::Server,
                    "R5 violation: client SUT emitted NEW_TOKEN"
                );
            }
            FrameRun::PathResponse(pr) => {
                effects.path_response_count += 1;
                if !self.tainted {
                    let tok = pr.data();
                    assert!(
                        self.peer_challenges_sent.contains(&tok),
                        "R5 violation: SUT emitted PATH_RESPONSE with unissued token {tok:02x?}"
                    );
                }
            }
            FrameRun::MaxStreamData(msd) => {
                let limit = msd.maximum_stream_data().get().get();
                let known = self.limits.stream.entry(msd.stream_id().get().get().get());
                let known = known.or_default();
                *known = limit.max(*known);
            }
            FrameRun::MaxData(frame) => {
                let limit = frame.maximum_data().get().get();
                self.limits.max_data = self.limits.max_data.max(limit);
            }
            FrameRun::MaxStreams(frame) => {
                let limit = frame.maximum_streams().get().get();
                let known = match frame.directionality() {
                    Directionality::Bidirectional => &mut self.limits.max_streams_bidi,
                    Directionality::Unidirectional => &mut self.limits.max_streams_uni,
                };
                *known = limit.max(*known);
            }
            FrameRun::StopSending(_)
            | FrameRun::Crypto(_)
            | FrameRun::DataBlocked(_)
            | FrameRun::StreamDataBlocked(_)
            | FrameRun::StreamsBlocked(_) => {}
        }
    }

    fn inspect_mp_frame(&mut self, frame: MpFrame, effects: &mut SutPacketEffects) {
        assert!(
            self.cfg.multipath_negotiated(),
            "R5 violation: SUT emitted multipath frame {frame:?} when multipath is NOT negotiated"
        );
        match frame {
            MpFrame::PathAck(pa) => {
                let pid = pa.path_id().get();
                effects
                    .acked_peer_pns
                    .push((pid, pa.ack().largest_acknowledged().get().get()));
                for r in pa.ack().packet_ranges() {
                    effects
                        .acked_peer_ranges
                        .push((pid, r.start().get(), r.end().get()));
                }
            }
            MpFrame::PathAbandon(ab) => {
                let pid = ab.path_id().get();
                self.abandoned_paths.insert(pid);
                effects.abandoned_paths.push(pid);
            }
            MpFrame::PathNewConnectionId(nci) => {
                effects.new_cids.push((
                    nci.path_id().get(),
                    nci.sequence_number().get().get(),
                    nci.retire_prior_to().get().get(),
                    nci.connection_id().get(),
                ));
            }
            MpFrame::PathRetireConnectionId(rci) => {
                effects
                    .retired_cids
                    .push((rci.path_id().get(), rci.sequence_number().get().get()));
            }
            MpFrame::MaxPathId(frame) => {
                let limit = frame.maximum_path_id().get().get();
                self.limits.max_path_id = self.limits.max_path_id.max(limit);
            }
            MpFrame::PathStatusBackup(_)
            | MpFrame::PathStatusAvailable(_)
            | MpFrame::PathsBlocked(_)
            | MpFrame::PathCidsBlocked(_) => {}
        }
    }
}
