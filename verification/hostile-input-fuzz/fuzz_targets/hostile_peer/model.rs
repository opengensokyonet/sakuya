//! RFC error-code expectation tracker (R4) and SUT outgoing-packet invariant
//! checker (R5), including the explicit baseline switch for known issue `[M1]`.

use core::marker::PhantomData;
use std::collections::{BTreeMap, BTreeSet};

use nitori_driver::nitori_hetero::sum::Sum4;
use sakuya_wire_multipath::{frame::Frame as MpFrame, path_id::PathId};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    frame::{FrameRun, connection_close::CloseErrorCode, set::Frames},
    role::Role,
    transport_error::TransportErrorCode,
};

use super::{
    crypto::OpenedShortPacket,
    harness::{ObservedClose, Parts, SessionConfig},
};

/// Baseline relaxation switch requested by coordinator for `[M1]`
/// (RFC 10069 §2.5 idle-path key update drop on `64c7f1f6`).
///
/// ONLY relaxes the single case: multipath negotiated + idle path (zero packets
/// received at current generation on that path) + previous generation not yet
/// expired + peer sends next-generation packet on that path. Flip to `false`
/// once the `[M1]` fix lands to verify the fix immediately.
pub const ALLOW_BASELINE_M1_IDLE_PATH_KEY_UPDATE_DROP: bool = true;

/// AES-128-GCM integrity limit (RFC 9001 §6.6).
pub const AES_GCM_INTEGRITY_LIMIT: u64 = 1u64 << 52;

/// Per-stream send accounting for R5 (peer-advertised flow-control bounds).
#[derive(Default, Debug, Clone)]
struct SutStreamTrack {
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
    pub saw_ack_eliciting: bool,
    pub saw_close: Option<WireClose>,
    pub sut_stream_ids: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireClose {
    Transport(TransportErrorCode),
    Application(u64),
}

/// Tracks R4 error expectations and R5 wire invariants across a fuzz run.
pub struct ProtocolModel {
    cfg: SessionConfig,
    /// Transport error codes permitted if the SUT closes with a transport error.
    allowed_errors: BTreeSet<TransportErrorCode>,
    /// Actions that MUST close the connection (with one of the listed codes)
    /// once delivered to the SUT while still open.
    must_close_any: Vec<(&'static str, Vec<TransportErrorCode>)>,
    /// Whether any peer-inducible transport error (EXCEPT `INTERNAL_ERROR`) is
    /// allowed after injecting arbitrary raw frame bytes.
    pub raw_bytes_delivered: bool,
    /// Whether CRYPTO_ERROR (`0x0100..=0x01ff`) is permitted (after 1-RTT CRYPTO).
    allow_crypto_error: bool,
    /// Whether `PeerTransport` / `PeerApplication` close is allowed.
    allow_peer_close: bool,
    /// Whether SUT entered Draining solely from a peer `CONNECTION_CLOSE`
    /// (with no prior local error/close), so outgoing packets must be 0.
    draining_must_be_silent: bool,
    /// Whether `IdleTimeout` is allowed.
    allow_idle_timeout: bool,
    /// Whether `LastPathAbandoned` is allowed.
    allow_last_path_abandoned: bool,
    /// Whether local application initiated a close.
    allow_app_close: bool,
    /// Accumulated AEAD decryption failures on the SUT.
    aead_failures: u64,
    /// Whether `[M1]` idle-path key-update drop was triggered on this run.
    pub m1_idle_path_drop_triggered: bool,

    // ---- R5 outgoing wire invariants ----
    /// Largest 1-RTT packet number observed from SUT per path (strictly increasing
    /// for non-close packets; RFC 9000 §10.2.1 permits re-sending the sealed close
    /// packet with the same PN).
    sut_largest_pn: BTreeMap<PathId, u64>,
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
    /// Highest `MAX_STREAM_DATA` advertised by SUT for any peer-initiated stream.
    pub sut_max_stream_data_seen: u64,
    /// Per-stream highest offset sent by SUT.
    sut_streams: BTreeMap<u64, SutStreamTrack>,
    /// Observed `CONNECTION_CLOSE` frames sent by SUT on the wire.
    pub observed_wire_closes: Vec<WireClose>,
}

impl ProtocolModel {
    pub fn new(cfg: SessionConfig, initial_sut_pn_path0: Option<u64>) -> Self {
        let mut sut_largest_pn = BTreeMap::new();
        if let Some(pn) = initial_sut_pn_path0 {
            sut_largest_pn.insert(PathId::ZERO, pn);
        }
        let aead_failures = if cfg.near_aead_limit {
            AES_GCM_INTEGRITY_LIMIT - 2
        } else {
            0
        };
        Self {
            cfg,
            allowed_errors: BTreeSet::new(),
            must_close_any: Vec::new(),
            raw_bytes_delivered: false,
            allow_crypto_error: false,
            allow_peer_close: false,
            draining_must_be_silent: false,
            allow_idle_timeout: false,
            allow_last_path_abandoned: false,
            allow_app_close: false,
            aead_failures,
            m1_idle_path_drop_triggered: false,
            sut_largest_pn,
            sealed_close_packets: BTreeMap::new(),
            abandoned_paths: BTreeSet::new(),
            peer_challenges_sent: BTreeSet::new(),
            // Helper peer advertises 65536 / 16384 in `harness::make_transport_params`.
            peer_max_data: 65_536,
            peer_init_stream_bidi: 16_384,
            peer_init_stream_uni: 16_384,
            sut_max_stream_data_seen: u64::from(cfg.initial_max_stream_data),
            sut_streams: BTreeMap::new(),
            observed_wire_closes: Vec::new(),
        }
    }

    pub fn allow_error(&mut self, code: TransportErrorCode) {
        debug_assert_ne!(
            code,
            TransportErrorCode::INTERNAL_ERROR,
            "model must never allow INTERNAL_ERROR"
        );
        self.allowed_errors.insert(code);
    }

    pub fn allow_errors(&mut self, codes: &[TransportErrorCode]) {
        for &c in codes {
            self.allow_error(c);
        }
    }

    pub fn require_close(&mut self, reason: &'static str, codes: &[TransportErrorCode]) {
        self.allow_errors(codes);
        self.must_close_any.push((reason, codes.to_vec()));
    }

    pub fn note_raw_bytes_delivered(&mut self) {
        self.raw_bytes_delivered = true;
        self.allow_crypto_error = true;
    }

    pub fn note_crypto_frame_delivered(&mut self) {
        self.allow_crypto_error = true;
        self.allow_errors(&[
            TransportErrorCode::PROTOCOL_VIOLATION,
            TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
            TransportErrorCode::FRAME_ENCODING_ERROR,
        ]);
    }

    pub fn note_peer_close_sent(&mut self, delivered_now: bool) {
        self.allow_peer_close = true;
        if delivered_now
            && self.must_close_any.is_empty()
            && self.allowed_errors.is_empty()
            && !self.raw_bytes_delivered
            && !self.allow_app_close
            && self.observed_wire_closes.is_empty()
        {
            self.draining_must_be_silent = true;
        }
    }

    pub fn draining_must_be_silent(&self) -> bool {
        self.draining_must_be_silent
    }

    pub fn note_peer_path_challenge(&mut self, token: [u8; 8]) {
        self.peer_challenges_sent.insert(token);
    }

    pub fn note_aead_auth_failure(&mut self) {
        self.aead_failures = self.aead_failures.saturating_add(1);
        if self.aead_failures > AES_GCM_INTEGRITY_LIMIT {
            self.require_close(
                "AEAD decryption failures exceeded 2^52 integrity limit",
                &[TransportErrorCode::AEAD_LIMIT_REACHED],
            );
        }
    }

    pub fn note_idle_advance(&mut self) {
        self.allow_idle_timeout = true;
    }

    pub fn note_path_abandon_sent(&mut self, path_id: PathId) {
        if self.cfg.multipath_negotiated() {
            self.allow_last_path_abandoned = true;
            // Only record after path is actually abandoned; SUT may still emit
            // PATH_ABANDON on another path or in-flight packets on this path
            // before processing our frame, so we mark strictly on SUT's own
            // outbound PATH_ABANDON or after SUT processes ours.
            let _ = path_id;
        }
    }

    pub fn note_local_app_close(&mut self) {
        self.allow_app_close = true;
    }

    pub fn note_local_path_abandon(&mut self) {
        if self.cfg.multipath_negotiated() {
            self.allow_last_path_abandoned = true;
        }
    }

    pub fn note_peer_max_data(&mut self, limit: u64) {
        self.peer_max_data = self.peer_max_data.max(limit);
    }

    pub fn note_peer_max_stream_data(&mut self, stream_id: u64, limit: u64) {
        let default_limit = self.default_peer_stream_limit(stream_id);
        let entry = self.sut_streams.entry(stream_id).or_insert(SutStreamTrack {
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

    pub fn has_pending_must_close(&self) -> bool {
        !self.must_close_any.is_empty()
    }

    /// Verifies R5 invariants on a decrypted 1-RTT packet sent by the SUT and
    /// extracts protocol effects needed by the hostile peer.
    pub fn inspect_sut_packet(
        &mut self,
        path_id: PathId,
        opened: &OpenedShortPacket,
    ) -> SutPacketEffects {
        // R5.0: Short header Fixed Bit MUST be 1 (RFC 9000 §17.3.1, RFC 9287 not negotiated).
        assert!(
            opened.fixed_bit,
            "R5 violation: SUT sent 1-RTT packet with Fixed Bit = 0 on path {}",
            path_id.get()
        );

        // R5.1: Short header reserved bits MUST be zero (RFC 9000 §17.3.1).
        assert_eq!(
            opened.reserved_bits,
            0,
            "R5 violation: SUT sent 1-RTT packet with non-zero reserved bits {:#b} on path {}",
            opened.reserved_bits,
            path_id.get()
        );

        // R5.2: Draining after a clean peer CONNECTION_CLOSE must emit zero packets (RFC 9000 §10.2.2).
        assert!(
            !self.draining_must_be_silent,
            "R5 violation: SUT sent 1-RTT packet PN={} on path {} while Draining",
            opened.packet_number,
            path_id.get()
        );

        // R5.3: Once a path is confirmed abandoned by SUT, SUT MUST NOT send more packets on it.
        assert!(
            !self.abandoned_paths.contains(&path_id),
            "R5 violation: SUT sent 1-RTT packet PN={} on already-abandoned path {}",
            opened.packet_number,
            path_id.get()
        );

        let mut effects = SutPacketEffects::default();
        let mut saw_any_frame = false;

        for item in Frames::new(&opened.payload[..], PhantomData::<Parts>) {
            saw_any_frame = true;
            let frame = item.unwrap_or_else(|e| {
                panic!(
                    "R5 violation: SUT emitted malformed 1-RTT frame on path {} PN={}: {e:?}",
                    path_id.get(),
                    opened.packet_number
                )
            });
            match frame {
                Sum4::V0(v1_frame) => self.inspect_v1_frame(path_id, v1_frame, &mut effects),
                Sum4::V1(mp_frame) => self.inspect_mp_frame(mp_frame, &mut effects),
                Sum4::V2(dg_frame) => {
                    effects.saw_ack_eliciting = true;
                    // R5.4: Must NOT send DATAGRAM when peer did not advertise > 0.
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
                }
                Sum4::V3(_rsa_frame) => {
                    effects.saw_ack_eliciting = true;
                    // R5.5: Must NOT send RESET_STREAM_AT when peer did not advertise it.
                    assert!(
                        self.cfg.peer_reset_stream_at,
                        "R5 violation: SUT sent RESET_STREAM_AT to peer that did not advertise reset_stream_at"
                    );
                }
                Sum4::Next(never) => match never {},
            }
        }

        // R5.6: Packet numbers on a path MUST strictly increase (RFC 9000 §12.3),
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
            if let Some(&prev) = self.sut_largest_pn.get(&path_id) {
                assert!(
                    opened.packet_number > prev,
                    "R5 violation: SUT sent non-increasing PN {} after {} on path {}",
                    opened.packet_number,
                    prev,
                    path_id.get()
                );
            }
            self.sut_largest_pn.insert(path_id, opened.packet_number);
            if effects.saw_close.is_some() {
                self.sealed_close_packets
                    .insert((path_id, opened.packet_number), opened.payload.clone());
            }
        }

        // R5.6: A 1-RTT packet MUST contain at least one frame (RFC 9000 §12.4).
        assert!(
            saw_any_frame,
            "R5 violation: SUT emitted empty 1-RTT packet PN={} on path {}",
            opened.packet_number,
            path_id.get()
        );

        // R5.7: Check connection-level total sent stream data <= peer_max_data.
        let total_sent: u64 = self.sut_streams.values().map(|s| s.highest_end).sum();
        assert!(
            total_sent <= self.peer_max_data,
            "R5 violation: SUT total stream data {total_sent} exceeds peer MAX_DATA {}",
            self.peer_max_data
        );

        effects
    }

    fn inspect_v1_frame(
        &mut self,
        path_id: PathId,
        frame: FrameRun<&[u8]>,
        effects: &mut SutPacketEffects,
    ) {
        match frame {
            FrameRun::Padding(_) => {}
            FrameRun::Ping(_) => effects.saw_ack_eliciting = true,
            FrameRun::Ack(ack) => {
                // In multipath mode, 1-RTT MUST use PATH_ACK instead of ACK (RFC 10069 §4.1).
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
                effects.saw_ack_eliciting = true;
                let sid = s.stream_id().get().get().get();
                let off = s.data_offset().get();
                let end = off.saturating_add(s.data().len() as u64);
                effects.sut_stream_ids.push(sid);
                let default_lim = self.default_peer_stream_limit(sid);
                let track = self.sut_streams.entry(sid).or_insert(SutStreamTrack {
                    highest_end: 0,
                    max_stream_data: default_lim,
                });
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
                effects.saw_ack_eliciting = true;
                let sid = r.stream_id().get().get().get();
                let final_size = r.final_size().get().get();
                let default_lim = self.default_peer_stream_limit(sid);
                let track = self.sut_streams.entry(sid).or_insert(SutStreamTrack {
                    highest_end: 0,
                    max_stream_data: default_lim,
                });
                if final_size > track.highest_end {
                    track.highest_end = final_size;
                }
                assert!(
                    track.highest_end <= track.max_stream_data,
                    "R5 violation: SUT RESET_STREAM {sid} final_size {final_size} exceeds peer limit {}",
                    track.max_stream_data
                );
            }
            FrameRun::NewConnectionId(nci) => {
                effects.saw_ack_eliciting = true;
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
                effects.saw_ack_eliciting = true;
                assert!(
                    !self.cfg.multipath_negotiated(),
                    "R5 violation: SUT emitted v1 RETIRE_CONNECTION_ID while multipath is negotiated"
                );
                effects
                    .retired_cids
                    .push((PathId::ZERO, rci.sequence_number().get().get()));
            }
            FrameRun::PathChallenge(pc) => {
                effects.saw_ack_eliciting = true;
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
                effects.saw_ack_eliciting = true;
                assert_eq!(
                    self.cfg.sut_role,
                    Role::Server,
                    "R5 violation: client SUT emitted HANDSHAKE_DONE"
                );
            }
            FrameRun::NewToken(_) => {
                effects.saw_ack_eliciting = true;
                assert_eq!(
                    self.cfg.sut_role,
                    Role::Server,
                    "R5 violation: client SUT emitted NEW_TOKEN"
                );
            }
            FrameRun::PathResponse(pr) => {
                effects.saw_ack_eliciting = true;
                effects.path_response_count += 1;
                if !self.raw_bytes_delivered {
                    let tok = pr.data();
                    assert!(
                        self.peer_challenges_sent.contains(&tok),
                        "R5 violation: SUT emitted PATH_RESPONSE with unissued token {tok:02x?}"
                    );
                }
            }
            FrameRun::MaxStreamData(msd) => {
                effects.saw_ack_eliciting = true;
                self.sut_max_stream_data_seen = self
                    .sut_max_stream_data_seen
                    .max(msd.maximum_stream_data().get().get());
            }
            FrameRun::StopSending(_)
            | FrameRun::Crypto(_)
            | FrameRun::MaxData(_)
            | FrameRun::MaxStreams(_)
            | FrameRun::DataBlocked(_)
            | FrameRun::StreamDataBlocked(_)
            | FrameRun::StreamsBlocked(_) => {
                effects.saw_ack_eliciting = true;
            }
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
                effects.saw_ack_eliciting = true;
                let pid = ab.path_id().get();
                self.abandoned_paths.insert(pid);
                effects.abandoned_paths.push(pid);
            }
            MpFrame::PathNewConnectionId(nci) => {
                effects.saw_ack_eliciting = true;
                effects.new_cids.push((
                    nci.path_id().get(),
                    nci.sequence_number().get().get(),
                    nci.retire_prior_to().get().get(),
                    nci.connection_id().get(),
                ));
            }
            MpFrame::PathRetireConnectionId(rci) => {
                effects.saw_ack_eliciting = true;
                effects
                    .retired_cids
                    .push((rci.path_id().get(), rci.sequence_number().get().get()));
            }
            MpFrame::PathStatusBackup(_)
            | MpFrame::PathStatusAvailable(_)
            | MpFrame::MaxPathId(_)
            | MpFrame::PathsBlocked(_)
            | MpFrame::PathCidsBlocked(_) => {
                effects.saw_ack_eliciting = true;
            }
        }
    }

    /// Validates R4 close semantics once the SUT closes (or fails to close on a
    /// `must_close` violation).
    pub fn verify_close(&self, closed: Option<&ObservedClose>) {
        let Some(reason) = closed else {
            if let Some((why, codes)) = self.must_close_any.first() {
                panic!(
                    "R4 violation: SUT stayed open after mandatory-close violation '{why}' (expected one of {codes:?})"
                );
            }
            return;
        };

        match reason {
            ObservedClose::Transport { code, detail, .. } => {
                // INTERNAL_ERROR is unconditionally forbidden, even after raw bytes.
                assert_ne!(
                    *code,
                    TransportErrorCode::INTERNAL_ERROR,
                    "R4 violation: SUT closed with INTERNAL_ERROR ({detail})"
                );
                let ok_crypto = self.allow_crypto_error && code.crypto_alert().is_some();
                let ok_raw = self.raw_bytes_delivered && is_peer_inducible_transport_error(*code);
                let ok_expected = self.allowed_errors.contains(code);
                assert!(
                    ok_expected || ok_crypto || ok_raw,
                    "R4 violation: unexpected SUT transport close {code} ({detail}); allowed={:?}, allow_crypto={}, raw={}",
                    self.allowed_errors,
                    self.allow_crypto_error,
                    self.raw_bytes_delivered
                );
                // Wire CONNECTION_CLOSE consistency check.
                for wc in &self.observed_wire_closes {
                    match wc {
                        WireClose::Transport(wcode) => {
                            assert_eq!(
                                wcode, code,
                                "R4 violation: wire CONNECTION_CLOSE code {wcode} != reported {code}"
                            );
                        }
                        WireClose::Application(acode) => {
                            panic!(
                                "R4 violation: SUT sent application close {acode} but reported transport close {code}"
                            );
                        }
                    }
                }
            }
            ObservedClose::Application(code) => {
                assert!(
                    self.allow_app_close,
                    "R4 violation: SUT reported local application close({code}) without app close"
                );
                for wc in &self.observed_wire_closes {
                    match wc {
                        WireClose::Application(wcode) => {
                            assert_eq!(
                                wcode, code,
                                "R4 violation: wire app close {wcode} != reported {code}"
                            );
                        }
                        WireClose::Transport(tcode) => {
                            panic!(
                                "R4 violation: SUT sent transport close {tcode} for app close {code}"
                            );
                        }
                    }
                }
            }
            ObservedClose::PeerTransport { .. } | ObservedClose::PeerApplication(_) => {
                assert!(
                    self.allow_peer_close || self.raw_bytes_delivered,
                    "R4 violation: SUT reported peer close ({reason:?}) when peer never sent CONNECTION_CLOSE"
                );
            }
            ObservedClose::IdleTimeout => {
                if let Some((why, codes)) = self.must_close_any.first() {
                    assert!(
                        self.allow_idle_timeout,
                        "R4 violation: SUT hit IdleTimeout instead of mandatory-close violation '{why}' (expected one of {codes:?})"
                    );
                }
                assert!(
                    self.allow_idle_timeout,
                    "R4 violation: SUT hit idle timeout without time advancing past idle threshold"
                );
                assert!(
                    self.observed_wire_closes.is_empty(),
                    "R5 violation: SUT emitted CONNECTION_CLOSE on IdleTimeout (RFC 9000 §10.1)"
                );
            }
            ObservedClose::LastPathAbandoned => {
                assert!(
                    self.allow_last_path_abandoned || self.raw_bytes_delivered,
                    "R4 violation: SUT closed with LastPathAbandoned without PATH_ABANDON"
                );
            }
            ObservedClose::StatelessReset => {
                assert!(
                    self.raw_bytes_delivered,
                    "R4 violation: unexpected StatelessReset"
                );
            }
            ObservedClose::LinkEnded => {
                panic!("R4 violation: unexpected LinkEnded");
            }
            ObservedClose::Aborted(msg) => {
                panic!("R4 violation: SUT aborted unexpectedly: {msg}");
            }
        }
    }
}

/// RFC transport error codes that arbitrary raw peer frame bytes can legitimately
/// trigger (strictly excludes `INTERNAL_ERROR`).
fn is_peer_inducible_transport_error(code: TransportErrorCode) -> bool {
    matches!(
        code,
        TransportErrorCode::FLOW_CONTROL_ERROR
            | TransportErrorCode::STREAM_LIMIT_ERROR
            | TransportErrorCode::STREAM_STATE_ERROR
            | TransportErrorCode::FINAL_SIZE_ERROR
            | TransportErrorCode::FRAME_ENCODING_ERROR
            | TransportErrorCode::CONNECTION_ID_LIMIT_ERROR
            | TransportErrorCode::PROTOCOL_VIOLATION
            | TransportErrorCode::CRYPTO_BUFFER_EXCEEDED
            | TransportErrorCode::KEY_UPDATE_ERROR
            | TransportErrorCode::AEAD_LIMIT_REACHED
    ) || code.crypto_alert().is_some()
}
