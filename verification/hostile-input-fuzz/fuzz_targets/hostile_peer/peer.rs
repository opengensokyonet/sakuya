//! Hostile-peer state machine, packet orchestration, and R3 liveness probe.

pub mod actions;
mod exec_ext;
mod exec_streams;
mod exec_transport;

pub use actions::{Action, decode_action};

use core::time::Duration;
use std::collections::{BTreeMap, VecDeque};

use sakuya_link::Link as _;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::{
    connection_id::ConnectionId, header::KeyPhase, packet_number::PacketNumberLength, role::Role,
};

use super::{
    application::SutApplication,
    frames::FrameBuf,
    harness::{CID_LEN, EstablishedSession, FuzzLink, SessionConfig, client_addr, server_addr},
    model::ProtocolModel,
};

pub const MAX_TOTAL_STEPS: usize = 1024;
const MAX_IN_FLIGHT_DELAYED: usize = 16;

// ---- Hostile-peer wire tracking ----

#[derive(Clone, Debug)]
pub(super) struct PathWireState {
    pub(super) next_pn: u64,
    pub(super) sut_cids: Vec<(u64, ConnectionId)>,
    pub(super) active_sut_cid_idx: usize,
    pub(super) peer_issued_cids: BTreeMap<u64, (ConnectionId, [u8; 16])>,
    pub(super) peer_next_cid_seq: u64,
    pub(super) peer_retire_prior_to: u64,
    pub(super) sut_received_pns: Vec<u64>,
    pub(super) sut_largest_pn: Option<u64>,
    pub(super) peer_largest_acked_by_sut: Option<u64>,
    /// Most recent clean peer PN sent on this path (for duplicate-PN filtering probe).
    pub(super) last_admitted_pn: Option<u64>,
    /// Whether the SUT has received any packet on this path at `current_send_gen`.
    pub(super) sut_seen_current_gen: bool,
    /// Whether the SUT has actually opened this path (always true for Path 0 and
    /// for server SUT; for client SUT, non-zero paths start `Prepared` and only
    /// become open once the client calls `try_open_path` / `open_path`, RFC 10069 §3.1).
    pub(super) sut_opened: bool,
    pub(super) link_idx: usize,
    pub(super) abandoned: bool,
    pub(super) status_seq: u64,
}

impl PathWireState {
    pub(super) fn new(
        initial_sut_cid: ConnectionId,
        initial_peer_cid: ConnectionId,
        link_idx: usize,
    ) -> Self {
        let mut peer_issued_cids = BTreeMap::new();
        peer_issued_cids.insert(0, (initial_peer_cid, [0xaa; 16]));
        Self {
            next_pn: 0,
            sut_cids: vec![(0, initial_sut_cid)],
            active_sut_cid_idx: 0,
            peer_issued_cids,
            peer_next_cid_seq: 1,
            peer_retire_prior_to: 0,
            sut_received_pns: Vec::new(),
            sut_largest_pn: None,
            peer_largest_acked_by_sut: None,
            last_admitted_pn: None,
            sut_seen_current_gen: true,
            sut_opened: true,
            link_idx,
            abandoned: false,
            status_seq: 0,
        }
    }

    /// Creates tracking state for a newly opened multipath non-zero path
    /// (RFC 10069 §3.2: peer issues CIDs starting at sequence 0; SUT CIDs
    /// remain empty until SUT actually emits `PATH_NEW_CONNECTION_ID`).
    pub(super) fn new_for_extra_path(link_idx: usize, sut_opened: bool) -> Self {
        Self {
            next_pn: 0,
            sut_cids: Vec::new(),
            active_sut_cid_idx: 0,
            peer_issued_cids: BTreeMap::new(),
            peer_next_cid_seq: 0,
            peer_retire_prior_to: 0,
            sut_received_pns: Vec::new(),
            sut_largest_pn: None,
            peer_largest_acked_by_sut: None,
            last_admitted_pn: None,
            sut_seen_current_gen: false,
            sut_opened,
            link_idx,
            abandoned: false,
            status_seq: 0,
        }
    }

    pub(super) fn current_sut_cid(&self) -> Option<(u64, ConnectionId)> {
        if self.sut_cids.is_empty() {
            None
        } else {
            Some(self.sut_cids[self.active_sut_cid_idx % self.sut_cids.len()])
        }
    }

    fn alloc_pn(&mut self) -> u64 {
        let pn = self.next_pn;
        self.next_pn = self.next_pn.saturating_add(1);
        pn
    }
}

#[derive(Default, Clone, Debug)]
pub(super) struct PeerStreamState {
    pub(super) highest_end: u64,
    pub(super) final_size: Option<u64>,
    pub(super) reset_code: Option<u64>,
    pub(super) reliable_size: Option<u64>,
}

/// Hostile peer orchestrating wire packets, impairments, key updates, and model checks.
pub struct HostilePeer {
    pub(super) cfg: SessionConfig,
    pub(super) links: Vec<FuzzLink>,
    pub(super) paths: BTreeMap<PathId, PathWireState>,
    pub(super) streams: BTreeMap<u64, PeerStreamState>,
    pub(super) peer_total_stream_bytes: u64,
    pub(super) current_send_gen: usize,
    pub(super) sut_send_gen: usize,
    /// Highest key generation SUT has actually received and promoted into its
    /// receive keys (RFC 9001 §6.1: SUT only derives `g + 1` receive key after
    /// receiving a packet protected with `g`).
    pub(super) sut_recv_gen: usize,
    /// Trigger `(path_id, pn)` of the latest peer-initiated key update and
    /// whether SUT has sent an ACK covering it at `>= current_send_gen` (RFC 9001 §6.2).
    pub(super) peer_gen_trigger_pn: Option<(PathId, u64)>,
    pub(super) peer_gen_acked_by_sut: bool,
    /// Time of last key-generation transition (for `[M1]` previous-key window check).
    pub(super) last_gen_change_at: Option<Duration>,
    /// Delayed packets waiting to be delivered to SUT (`(deliver_at, link_idx, raw_bytes)`).
    pub(super) delayed_to_sut: VecDeque<(Duration, usize, Vec<u8>)>,
    /// Recent outgoing packets for replay / bit-flip tests.
    pub(super) last_sent_raw: Option<(usize, Vec<u8>)>,
    /// Pending `PATH_CHALLENGE` tokens observed from SUT (`(link_idx, token)`).
    pub(super) pending_challenges: Vec<(usize, [u8; 8])>,
    /// Drop the next batch of packets emitted by the SUT.
    pub(super) drop_next_sut_batch: bool,
    /// Delay the next packet emitted by the hostile peer.
    pub(super) delay_next_peer_packet_ms: u64,
    /// ECN counter tracker for `ACK_ECN` / `PATH_ACK_ECN`.
    pub(super) ecn_counts: [u64; 3],
    /// Monotonic counter for deterministic synthetic CIDs.
    pub(super) cid_counter: u32,
    /// Cumulative clock advance since the last valid peer packet reached SUT.
    pub(super) silent_clock_elapsed: Duration,
    /// Whether `M1` idle-path drop occurred on this run.
    pub saw_m1_trigger: bool,
}

impl HostilePeer {
    pub fn new(session: &EstablishedSession) -> Self {
        let cfg = session.cfg;
        let sut_is_server = cfg.sut_role == Role::Server;
        let mut links = Vec::with_capacity(4);
        links.push(session.sut_initial_link.clone());
        // Alternate peer addresses for NAT rebinding (same IP, different port) and migration / extra paths.
        for i in 1u8..=3 {
            let (local, peer) = if sut_is_server {
                let peer_sock = if i == 1 {
                    std::net::SocketAddr::new(client_addr(0).ip(), 45001)
                } else {
                    client_addr(i)
                };
                (server_addr(0), peer_sock)
            } else {
                (client_addr(i), server_addr(if i == 1 { 0 } else { i }))
            };
            links.push(
                session
                    .sut_outbox
                    .make_link(local, peer, &session.sut_binding),
            );
        }

        let mut p0 = PathWireState::new(session.sut_initial_cid, session.peer_initial_cid, 0);
        p0.next_pn = session.helper_last_pn_path0.map_or(0, |p| p + 1);
        p0.last_admitted_pn = session.helper_last_pn_path0;
        p0.sut_largest_pn = session.sut_last_pn_path0;
        if let Some(pn) = session.sut_last_pn_path0 {
            p0.sut_received_pns.push(pn);
        }
        for &(pid, seq, cid) in &session.sut_handshake_cids {
            if pid == PathId::ZERO && !p0.sut_cids.iter().any(|(s, _)| *s == seq) {
                p0.sut_cids.push((seq, cid));
            }
        }
        for &(pid, seq, cid) in &session.helper_handshake_cids {
            if pid == PathId::ZERO {
                p0.peer_issued_cids.insert(seq, (cid, [0xab; 16]));
                p0.peer_next_cid_seq = p0.peer_next_cid_seq.max(seq + 1);
            }
        }

        let mut paths = BTreeMap::new();
        paths.insert(PathId::ZERO, p0);

        // Register any non-zero path CIDs observed during handshake (both SUT and helper peer).
        for &(pid, seq, cid) in &session.sut_handshake_cids {
            if pid != PathId::ZERO {
                let entry = paths.entry(pid).or_insert_with(|| {
                    PathWireState::new_for_extra_path(
                        usize::from((pid.get() as u8).min(3)),
                        sut_is_server,
                    )
                });
                if !entry.sut_cids.iter().any(|(s, _)| *s == seq) {
                    entry.sut_cids.push((seq, cid));
                }
            }
        }
        for &(pid, seq, cid) in &session.helper_handshake_cids {
            if pid != PathId::ZERO {
                let entry = paths.entry(pid).or_insert_with(|| {
                    PathWireState::new_for_extra_path(
                        usize::from((pid.get() as u8).min(3)),
                        sut_is_server,
                    )
                });
                entry.peer_issued_cids.insert(seq, (cid, [0xab; 16]));
                entry.peer_next_cid_seq = entry.peer_next_cid_seq.max(seq + 1);
            }
        }

        Self {
            cfg,
            links,
            paths,
            streams: BTreeMap::new(),
            peer_total_stream_bytes: 0,
            current_send_gen: 0,
            sut_send_gen: 0,
            sut_recv_gen: 0,
            peer_gen_trigger_pn: None,
            peer_gen_acked_by_sut: true,
            last_gen_change_at: None,
            delayed_to_sut: VecDeque::new(),
            last_sent_raw: None,
            pending_challenges: Vec::new(),
            drop_next_sut_batch: false,
            delay_next_peer_packet_ms: 0,
            ecn_counts: [0, 0, 0],
            cid_counter: 10,
            silent_clock_elapsed: Duration::ZERO,
            saw_m1_trigger: false,
        }
    }

    pub fn active_path_count(&self) -> usize {
        self.paths.len()
    }

    pub(super) fn select_path_id(&self, idx: u8) -> PathId {
        if !self.cfg.multipath_negotiated() {
            return PathId::ZERO;
        }
        let ids: Vec<PathId> = self
            .paths
            .iter()
            .filter_map(|(&pid, p)| (!p.sut_cids.is_empty()).then_some(pid))
            .collect();
        if ids.is_empty() {
            PathId::ZERO
        } else {
            ids[usize::from(idx) % ids.len()]
        }
    }

    pub(super) fn peer_initiated_stream_id(&self, sel: u8, dir_mode: u8) -> u64 {
        // RFC 9000 §2.1: bit 0 = 0 client-init, 1 server-init; bit 1 = 0 bidi, 1 uni.
        let peer_bit = u64::from(self.cfg.sut_role == Role::Client);
        let sut_bit = 1 - peer_bit;
        match dir_mode % 6 {
            0 => (u64::from(sel) << 2) | peer_bit, // peer bidi (valid)
            1 => (u64::from(sel) << 2) | 0x02 | peer_bit, // peer uni (valid)
            2 => (u64::from(sel) << 2) | sut_bit,  // SUT bidi (may not exist -> STREAM_STATE_ERROR)
            3 => (u64::from(sel) << 2) | 0x02 | sut_bit, // SUT uni (peer cannot send -> STREAM_STATE_ERROR)
            4 => (u64::from(sel + 16) << 2) | peer_bit, // exceeds initial_max_streams -> STREAM_LIMIT_ERROR
            _ => (u64::from(sel + 16) << 2) | 0x02 | peer_bit,
        }
    }

    /// Checks whether a packet sent on `path_id` at `current_send_gen` will hit
    /// the known `[M1]` baseline idle-path key-update drop on `64c7f1f6`.
    pub(super) fn would_hit_m1_idle_drop(&self, path_id: PathId, now: Duration) -> bool {
        if !super::model::ALLOW_BASELINE_M1_IDLE_PATH_KEY_UPDATE_DROP
            || !self.cfg.multipath_negotiated()
            || self.current_send_gen < 2
        {
            return false;
        }
        let idle_path = self
            .paths
            .get(&path_id)
            .is_some_and(|p| !p.sut_seen_current_gen);
        let prev_not_expired = self
            .last_gen_change_at
            .is_some_and(|t| now.saturating_sub(t) < Duration::from_secs(3));
        idle_path && prev_not_expired
    }

    /// Whether a packet sent on `path_id` right now will actually be delivered
    /// to an open, non-abandoned SUT link path without being delayed or dropped
    /// by `LinkPathNotAdmitted` / `[M1]`.
    pub(super) fn is_path_deliverable_now(&self, path_id: PathId) -> bool {
        let path_ready = self.paths.get(&path_id).is_some_and(|p| {
            !p.abandoned
                && !p.sut_cids.is_empty()
                && (self.cfg.sut_role == Role::Server || p.sut_opened)
        });
        let m1_at_risk = super::model::ALLOW_BASELINE_M1_IDLE_PATH_KEY_UPDATE_DROP
            && self.cfg.multipath_negotiated()
            && self.current_send_gen >= 2
            && self
                .paths
                .get(&path_id)
                .is_some_and(|p| !p.sut_seen_current_gen);
        path_ready && self.delay_next_peer_packet_ms == 0 && !self.saw_m1_trigger && !m1_at_risk
    }

    /// Registers a mandatory-close expectation only when the packet will actually
    /// be delivered to an active, open, non-abandoned, non-draining path.
    pub(super) fn require_or_allow_close(
        &self,
        model: &mut ProtocolModel,
        path_id: PathId,
        reason: &'static str,
        codes: &[sakuya_wire_v1::transport_error::TransportErrorCode],
    ) {
        let deliverable = self.is_path_deliverable_now(path_id) && !model.draining_must_be_silent();
        if deliverable {
            model.require_close(reason, codes);
        } else {
            model.allow_errors(codes);
        }
    }

    /// Generates a globally unique synthetic `(cid, reset_token)` pair so
    /// separate actions never accidentally collide on stateless reset tokens.
    pub(super) fn next_synthetic_cid_and_token(&mut self, len: usize) -> (Vec<u8>, [u8; 16]) {
        self.cid_counter = self.cid_counter.wrapping_add(1);
        let b = self.cid_counter.to_be_bytes();
        let mut cid = vec![0x99u8; len];
        for (dst, src) in cid.iter_mut().zip(b.iter().cycle()) {
            *dst ^= *src;
        }
        let mut token = [0xd5u8; 16];
        token[12..16].copy_from_slice(&b);
        token[0] ^= b[3];
        (cid, token)
    }

    /// Seals a polite 1-RTT probe packet (used for Draining and post-end silence
    /// checks after `HostilePeer` is dropped).
    pub fn build_probe_packet(&mut self, session: &mut EstablishedSession) -> Option<Vec<u8>> {
        let pstate = self.paths.get_mut(&PathId::ZERO)?;
        let (_, dcid) = pstate.current_sut_cid()?;
        let pn = pstate.alloc_pn();
        let mut fb = FrameBuf::new();
        fb.ping();
        fb.path_challenge([0xee; 8]);
        Some(session.peer_send.seal_short(
            dcid,
            PathId::ZERO,
            pn,
            PacketNumberLength::Two,
            self.current_send_gen,
            None,
            0,
            false,
            fb.as_slice(),
            false,
        ))
    }

    /// Seals and sends (or delays) a single 1-RTT packet to SUT, then drives SUT & app.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_packet_and_step(
        &mut self,
        session: &mut EstablishedSession,
        app: &mut SutApplication,
        model: &mut ProtocolModel,
        path_id: PathId,
        link_idx_override: Option<usize>,
        generation: usize,
        key_phase_override: Option<KeyPhase>,
        reserved_bits: u8,
        frames: &[u8],
        corrupt_tag: bool,
    ) {
        self.send_packet_with_opts(
            session,
            app,
            model,
            path_id,
            link_idx_override,
            generation,
            key_phase_override,
            reserved_bits,
            false,
            None,
            frames,
            corrupt_tag,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_packet_with_opts(
        &mut self,
        session: &mut EstablishedSession,
        app: &mut SutApplication,
        model: &mut ProtocolModel,
        path_id: PathId,
        link_idx_override: Option<usize>,
        generation: usize,
        key_phase_override: Option<KeyPhase>,
        reserved_bits: u8,
        clear_fixed_bit: bool,
        pn_override: Option<u64>,
        frames: &[u8],
        corrupt_tag: bool,
    ) {
        if !corrupt_tag
            && !clear_fixed_bit
            && key_phase_override.is_none()
            && self.would_hit_m1_idle_drop(path_id, session.clock.now())
        {
            self.saw_m1_trigger = true;
            model.m1_idle_path_drop_triggered = true;
        }
        let Some(pstate) = self.paths.get_mut(&path_id) else {
            return;
        };
        let Some((_, dcid)) = pstate.current_sut_cid() else {
            return;
        };
        let pn = pn_override.unwrap_or_else(|| pstate.alloc_pn());
        let pn_len = match pn % 4 {
            0 if pn < 64 => PacketNumberLength::One,
            1 => PacketNumberLength::Two,
            2 => PacketNumberLength::Three,
            _ => PacketNumberLength::Four,
        };
        let link_idx = link_idx_override.unwrap_or(pstate.link_idx) % self.links.len();
        let wire = session.peer_send.seal_short(
            dcid,
            path_id,
            pn,
            pn_len,
            generation,
            key_phase_override,
            reserved_bits,
            clear_fixed_bit,
            frames,
            corrupt_tag,
        );
        self.last_sent_raw = Some((link_idx, wire.clone()));

        if !corrupt_tag
            && !clear_fixed_bit
            && key_phase_override.is_none()
            && reserved_bits == 0
            && pn_override.is_none()
            && generation == self.current_send_gen
            && !pstate.abandoned
            && (self.cfg.sut_role == Role::Server || pstate.sut_opened)
            && !self.saw_m1_trigger
            && self.delay_next_peer_packet_ms == 0
        {
            pstate.sut_seen_current_gen = true;
            self.silent_clock_elapsed = Duration::ZERO;
            if generation == self.sut_recv_gen + 1 {
                self.sut_recv_gen = generation;
                // RFC 9001 §6.1: every promotion of SUT's receive generation records
                // this triggering PN; peer MUST NOT initiate a further key update
                // until SUT acknowledges a packet of `generation`.
                self.peer_gen_trigger_pn = Some((path_id, pn));
                self.peer_gen_acked_by_sut = false;
            }
        }

        if self.delay_next_peer_packet_ms > 0 && self.delayed_to_sut.len() < MAX_IN_FLIGHT_DELAYED {
            let deliver_at =
                session.clock.now() + Duration::from_millis(self.delay_next_peer_packet_ms);
            self.delay_next_peer_packet_ms = 0;
            self.delayed_to_sut.push_back((deliver_at, link_idx, wire));
        } else {
            let link = self.links[link_idx].clone();
            session.deliver_to_sut(&wire, &link);
        }
        self.step_and_process(session, app, model);
    }

    pub fn flush_delayed(
        &mut self,
        session: &mut EstablishedSession,
        app: &mut SutApplication,
        model: &mut ProtocolModel,
    ) {
        let now = session.clock.now();
        let mut remaining = VecDeque::new();
        let mut delivered = false;
        while let Some((at, link_idx, wire)) = self.delayed_to_sut.pop_front() {
            if at <= now {
                let link = self.links[link_idx % self.links.len()].clone();
                session.deliver_to_sut(&wire, &link);
                delivered = true;
            } else {
                remaining.push_back((at, link_idx, wire));
            }
        }
        self.delayed_to_sut = remaining;
        if delivered {
            self.step_and_process(session, app, model);
        }
    }

    pub fn step_and_process(
        &mut self,
        session: &mut EstablishedSession,
        app: &mut SutApplication,
        model: &mut ProtocolModel,
    ) {
        let sent = session.drive_sut();
        app.poll_woken();
        // Drive SUT again in case woken application tasks queued new frames/intents.
        let mut more = session.drive_sut();
        let mut all = sent;
        all.append(&mut more);

        if model.draining_must_be_silent() {
            assert!(
                all.is_empty(),
                "R5 violation: SUT emitted {} datagram(s) while Draining after peer CONNECTION_CLOSE",
                all.len()
            );
        }

        if self.drop_next_sut_batch {
            self.drop_next_sut_batch = false;
            return;
        }

        let mut path_responses_per_link = [0usize; 4];

        for dg in &all {
            if dg.bytes.first().is_none_or(|b| b & 0x80 != 0) {
                continue;
            }
            // Identify which path this 1-RTT packet belongs to by matching its DCID
            // (first `CID_LEN` bytes after byte 0) against peer-issued CIDs.
            let target_pid = self.identify_sut_packet_path(&dg.bytes);
            let largest_pn = self.paths.get(&target_pid).and_then(|p| p.sut_largest_pn);
            let Some(opened) = session.peer_recv.open_short(
                &dg.bytes,
                CID_LEN,
                target_pid,
                largest_pn,
                self.sut_send_gen,
            ) else {
                // Could be a packet on an unknown/abandoned path or a stateless reset.
                continue;
            };
            if opened.generation > self.sut_send_gen {
                self.sut_send_gen = opened.generation;
                if opened.generation > self.current_send_gen {
                    self.current_send_gen = opened.generation;
                    self.peer_gen_trigger_pn = None;
                    self.peer_gen_acked_by_sut = true;
                    self.last_gen_change_at = Some(session.clock.now());
                    for p in self.paths.values_mut() {
                        p.sut_seen_current_gen = false;
                    }
                }
            }
            let link_idx = self
                .links
                .iter()
                .position(|l| l.id() == &dg.link)
                .unwrap_or(0);
            let effects = model.inspect_sut_packet(target_pid, &opened);

            if effects.path_response_count > 0 {
                let slot = &mut path_responses_per_link[link_idx % path_responses_per_link.len()];
                *slot += effects.path_response_count;
                assert!(
                    *slot <= 8,
                    "R6 violation: SUT emitted {} PATH_RESPONSE frames on link {link_idx} in one step (KEPT_CHALLENGES limit = 8)",
                    *slot
                );
            }

            if let Some(pstate) = self.paths.get_mut(&target_pid) {
                pstate.sut_largest_pn = Some(
                    pstate
                        .sut_largest_pn
                        .map_or(opened.packet_number, |p| p.max(opened.packet_number)),
                );
                if pstate.sut_received_pns.len() < 64 {
                    pstate.sut_received_pns.push(opened.packet_number);
                } else {
                    pstate.sut_received_pns.remove(0);
                    pstate.sut_received_pns.push(opened.packet_number);
                }
            }

            for token in effects.path_challenges {
                if self.pending_challenges.len() < 16 {
                    self.pending_challenges.push((link_idx, token));
                }
            }
            for (pid, seq, _retire_prior, cid) in effects.new_cids {
                let sut_is_server = self.cfg.sut_role == Role::Server;
                let entry = self.paths.entry(pid).or_insert_with(|| {
                    PathWireState::new_for_extra_path(
                        usize::from((pid.get() as u8).min(3)),
                        sut_is_server,
                    )
                });
                if !entry.sut_cids.iter().any(|(s, _)| *s == seq) {
                    entry.sut_cids.push((seq, cid));
                }
            }
            for (pid, acked_pn) in effects.acked_peer_pns {
                if let Some(pstate) = self.paths.get_mut(&pid) {
                    pstate.peer_largest_acked_by_sut = Some(
                        pstate
                            .peer_largest_acked_by_sut
                            .map_or(acked_pn, |p| p.max(acked_pn)),
                    );
                    pstate.last_admitted_pn = Some(
                        pstate
                            .last_admitted_pn
                            .map_or(acked_pn, |p| p.max(acked_pn)),
                    );
                }
            }
            if let Some((trig_pid, trig_pn)) = self.peer_gen_trigger_pn
                && opened.generation >= self.current_send_gen
                && effects
                    .acked_peer_ranges
                    .iter()
                    .any(|&(pid, lo, hi)| pid == trig_pid && (lo..=hi).contains(&trig_pn))
            {
                self.peer_gen_acked_by_sut = true;
            }
            for pid in effects.abandoned_paths {
                if let Some(pstate) = self.paths.get_mut(&pid) {
                    pstate.abandoned = true;
                }
            }
        }
    }

    fn identify_sut_packet_path(&self, raw: &[u8]) -> PathId {
        if !self.cfg.multipath_negotiated() || raw.len() < 1 + CID_LEN {
            return PathId::ZERO;
        }
        let dcid_slice = &raw[1..1 + CID_LEN];
        for (&pid, pstate) in &self.paths {
            if pstate
                .peer_issued_cids
                .values()
                .any(|(cid, _)| cid.as_bytes() == dcid_slice)
            {
                return pid;
            }
        }
        PathId::ZERO
    }

    pub fn execute_action(
        &mut self,
        action: &Action,
        session: &mut EstablishedSession,
        app: &mut SutApplication,
        model: &mut ProtocolModel,
    ) {
        if session.sut_closed.is_some() {
            return;
        }
        match action {
            Action::SendStream { .. }
            | Action::SendResetStream { .. }
            | Action::SendResetStreamAt { .. }
            | Action::SendStopSending { .. }
            | Action::SendFlowControl { .. } => {
                self.execute_stream_action(action, session, app, model)
            }
            Action::SendNewCid { .. }
            | Action::SendRetireCid { .. }
            | Action::SendPathChallenge { .. }
            | Action::SendPathResponse { .. }
            | Action::MigrateProbe { .. }
            | Action::SendAck { .. }
            | Action::KeyUpdate { .. } => {
                self.execute_transport_action(action, session, app, model)
            }
            _ => self.execute_ext_and_env_action(action, session, app, model),
        }
    }

    /// R3 liveness probe: when the connection is still open and has an active
    /// non-abandoned path, send a polite 1-RTT `PING` (+ ACK / `PATH_RESPONSE`)
    /// and verify the SUT responds without hanging or raising an unexpected error.
    pub fn liveness_probe(
        &mut self,
        session: &mut EstablishedSession,
        app: &mut SutApplication,
        model: &mut ProtocolModel,
    ) {
        if session.sut_closed.is_some()
            || model.has_pending_must_close()
            || model.draining_must_be_silent()
            || self.saw_m1_trigger
        {
            return;
        }
        // Clear impairments and pick an active non-abandoned path.
        self.drop_next_sut_batch = false;
        self.delay_next_peer_packet_ms = 0;
        let Some(&probe_pid) = self
            .paths
            .iter()
            .find_map(|(pid, p)| (!p.abandoned && !p.sut_cids.is_empty()).then_some(pid))
        else {
            return;
        };

        let mut fb = FrameBuf::new();
        fb.ping();
        if let Some((_, tok)) = self.pending_challenges.pop() {
            fb.path_response(tok);
        }
        if let Some(l) = self.paths.get(&probe_pid).and_then(|p| p.sut_largest_pn) {
            if self.cfg.multipath_negotiated() {
                fb.path_ack(u64::from(probe_pid.get()), l, 0, 0, &[], None);
            } else {
                fb.ack(l, 0, 0, &[], None);
            }
        }
        let prev_pn = self.paths.get(&probe_pid).and_then(|p| p.sut_largest_pn);
        self.send_packet_and_step(
            session,
            app,
            model,
            probe_pid,
            None,
            self.current_send_gen,
            None,
            0,
            fb.as_slice(),
            false,
        );
        if session.sut_closed.is_none()
            && self.paths.get(&probe_pid).and_then(|p| p.sut_largest_pn) == prev_pn
        {
            session.advance_time(Duration::from_millis(40));
            self.step_and_process(session, app, model);
        }
        // Verify R4 even if the probe finished a pending close (e.g. delayed error).
        model.verify_close(session.sut_closed.as_ref());
    }
}
