//! Hostile-peer state machine, packet orchestration, and R3 liveness probe.

pub mod actions;
mod delivery;
mod exec_ext;
mod exec_streams;
mod exec_transport;

pub use actions::{Action, decode_action};

use core::{ops::RangeInclusive, time::Duration};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::{
    connection_id::ConnectionId, header::KeyPhase, packet_number::PacketNumberLength, role::Role,
    transport_error::TransportErrorCode,
};

use super::{
    application::SutApplication,
    frames::FrameBuf,
    harness::{CID_LEN, EstablishedSession, FuzzLink, SessionConfig, client_addr, server_addr},
    model::{Effect, Fate, ProtocolModel},
};
use delivery::Packet;

pub const MAX_TOTAL_STEPS: usize = 1024;
const MAX_IN_FLIGHT_DELAYED: usize = 16;
/// An acknowledgment waits for max_ack_delay, 25 ms, at most.
const PROBE_WAIT: Duration = Duration::from_millis(40);
const PROBE_ROUNDS: usize = 3;
/// Enough for the endpoint to send a `PATH_CHALLENGE` again.
const PROBE_ROUNDS_AFTER_LOSS: usize = 75;
const PROBE_PADDING: usize = 1100;
/// How many retirements that the peer did not acknowledge the endpoint keeps for
/// a path before it closes (RFC 9000 §5.1.2), as the harness configures it.
const MAX_RETIREMENTS: usize = 8;
/// How long the endpoint knows a packet at least, while it uses the link that it sent
/// the packet on. After it gave one up, which can be at once, it does so for three
/// probe timeouts, each longer than max_ack_delay.
const KNOWN_PACKET: Duration = Duration::from_millis(75);
/// The most ranges of packet numbers in an acknowledgment of the peer.
const MAX_SENT_ACK_RANGES: usize = 64;

// ---- Hostile-peer wire tracking ----

/// A connection ID of the peer that the endpoint retired in a packet.
#[derive(Clone, Debug)]
pub(super) struct Retirement {
    /// The number of the packet, when it came, and on which link.
    pub(super) packet: u64,
    pub(super) came: Duration,
    pub(super) link_idx: usize,
    /// The path and the sequence number of the ID.
    pub(super) path: PathId,
    pub(super) seq: u64,
}

impl Retirement {
    fn is_of(&self, path: PathId, seq: u64) -> bool {
        (self.path, self.seq) == (path, seq)
    }
}

#[derive(Clone, Debug)]
pub(super) struct PathWireState {
    pub(super) next_pn: u64,
    pub(super) sut_cids: Vec<(u64, ConnectionId)>,
    pub(super) active_sut_cid_idx: usize,
    pub(super) peer_issued_cids: BTreeMap<u64, (ConnectionId, [u8; 16])>,
    pub(super) peer_next_cid_seq: u64,
    /// Those of them that the endpoint can have: the others are lost or still on
    /// the way.
    pub(super) arrived_cids: BTreeSet<u64>,
    pub(super) sut_largest_pn: Option<u64>,
    /// The last ranges that the endpoint acknowledged.
    pub(super) acked: Vec<(u64, u64)>,
    /// The largest packet number of the peer that the endpoint acknowledged.
    pub(super) last_admitted_pn: Option<u64>,
    /// The peer can have acknowledged an ACK for this packet number, after
    /// which the endpoint takes the ones up to it for repeats (RFC 9000
    /// §13.2.3), also one that is late.
    pub(super) forgotten_through: Option<u64>,
    /// The packet numbers that the endpoint processed in any case.
    pub(super) processed: BTreeSet<u64>,
    /// Those that open with no key.
    pub(super) unreadable: BTreeSet<u64>,
    /// The largest packet number that arrived.
    pub(super) last_arrived: Option<u64>,
    /// The links that the endpoint can take for the one the peer uses.
    pub(super) active_links: BTreeSet<usize>,
    /// The links on which packets of the path arrived.
    pub(super) used_links: BTreeSet<usize>,
    /// The links that can have taken a connection ID since the first new one
    /// arrived.
    pub(super) links_with_new_cids: Option<BTreeSet<usize>>,
    /// The endpoint can have no connection ID for the link in use: it retired one,
    /// or, once the peer gave a new one, there was more than one link to use them.
    /// It does not have to keep one for a link that the peer comes to later. Before
    /// the peer gave a new one, another link is no reason: the endpoint keeps the
    /// ID then.
    pub(super) can_lack_cid: bool,
    /// The packet numbers of the endpoint that reached the peer.
    pub(super) received: BTreeSet<u64>,
    /// The retirements in those packets, for this path or another, that the peer
    /// did not acknowledge in time.
    pub(super) retirements: Vec<Retirement>,
    /// The connection IDs of the peer whose retirement it acknowledged in time.
    pub(super) settled_cids: BTreeSet<u64>,
    /// The last key generation of which the endpoint processed a packet here.
    pub(super) received_gen: Option<usize>,
    /// A packet of this generation can have been dropped here, since the path
    /// was idle; the endpoint takes the next.
    pub(super) tried_gen: Option<usize>,
    /// The connection IDs of the endpoint that the peer retired.
    pub(super) retired_sut_cids: BTreeSet<u64>,
    /// Whether the SUT has actually opened this path (always true for Path 0 and
    /// for server SUT; for client SUT, non-zero paths start `Prepared` and only
    /// become open once the client calls `try_open_path` / `open_path`, RFC 10069 §3.1).
    pub(super) sut_opened: bool,
    pub(super) link_idx: usize,
    pub(super) abandoned: bool,
    /// The application of the endpoint abandoned the path.
    pub(super) ending: bool,
    pub(super) status_seq: u64,
}

/// Whether all frames are PADDING, PATH_CHALLENGE or PATH_RESPONSE. The other
/// probing frames count as not known.
fn only_probing(mut frames: &[u8]) -> bool {
    while let [kind, rest @ ..] = frames {
        frames = match kind {
            0 => rest,
            0x1a | 0x1b if rest.len() >= 8 => &rest[8..],
            _ => return false,
        };
    }
    true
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
            arrived_cids: BTreeSet::from([0]),
            sut_largest_pn: None,
            acked: Vec::new(),
            last_admitted_pn: None,
            forgotten_through: None,
            processed: BTreeSet::new(),
            unreadable: BTreeSet::new(),
            last_arrived: None,
            active_links: BTreeSet::from([link_idx]),
            used_links: BTreeSet::from([link_idx]),
            links_with_new_cids: None,
            can_lack_cid: false,
            received: BTreeSet::new(),
            retirements: Vec::new(),
            settled_cids: BTreeSet::new(),
            received_gen: Some(0),
            tried_gen: None,
            retired_sut_cids: BTreeSet::new(),
            sut_opened: true,
            link_idx,
            abandoned: false,
            ending: false,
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
            arrived_cids: BTreeSet::new(),
            sut_largest_pn: None,
            acked: Vec::new(),
            last_admitted_pn: None,
            forgotten_through: None,
            processed: BTreeSet::new(),
            unreadable: BTreeSet::new(),
            last_arrived: None,
            active_links: BTreeSet::new(),
            used_links: BTreeSet::new(),
            links_with_new_cids: None,
            can_lack_cid: false,
            received: BTreeSet::new(),
            retirements: Vec::new(),
            settled_cids: BTreeSet::new(),
            received_gen: None,
            tried_gen: None,
            retired_sut_cids: BTreeSet::new(),
            sut_opened,
            link_idx,
            abandoned: false,
            ending: false,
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

    /// How many packet numbers above `pn` the endpoint may not have processed:
    /// there is one between any two of its ranges.
    fn missing_above(&self, pn: u64) -> usize {
        let sent = usize::try_from(self.next_pn.saturating_sub(pn + 1)).unwrap_or(usize::MAX);
        if sent < delivery::MAX_ACK_RANGES {
            return 0;
        }
        sent - self.processed.range(pn + 1..).count()
    }

    /// The ranges of the packets that reached the peer, the last ones first.
    fn received_ranges(&self) -> Vec<(u64, u64)> {
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for &pn in self.received.iter().rev() {
            if let Some((low, _)) = ranges.last_mut()
                && *low == pn + 1
            {
                *low = pn;
            } else if ranges.len() < MAX_SENT_ACK_RANGES {
                ranges.push((pn, pn));
            } else {
                break;
            }
        }
        ranges
    }

    fn alloc_pn(&mut self) -> u64 {
        let pn = self.next_pn;
        self.next_pn = self.next_pn.saturating_add(1);
        pn
    }
}

/// What the peer sent on a stream, whether it arrived or not.
#[derive(Default, Clone, Debug)]
pub(super) struct PeerStreamState {
    pub(super) highest_end: u64,
    pub(super) reliable_size: Option<u64>,
}

/// Hostile peer orchestrating wire packets, impairments, key updates, and model checks.
pub struct HostilePeer {
    pub(super) cfg: SessionConfig,
    pub(super) links: Vec<FuzzLink>,
    pub(super) paths: BTreeMap<PathId, PathWireState>,
    pub(super) streams: BTreeMap<u64, PeerStreamState>,
    pub(super) current_send_gen: usize,
    pub(super) sut_send_gen: usize,
    /// The highest key generation of which the endpoint processed a packet in any
    /// case, which made it the current one for what it receives.
    pub(super) sut_recv_gen: usize,
    /// The same, if a packet that can have been dropped was not.
    pub(super) sut_recv_gen_max: usize,
    /// Trigger `(path_id, pn)` of the latest peer-initiated key update and
    /// whether SUT has sent an ACK covering it at `>= current_send_gen` (RFC 9001 §6.2).
    pub(super) peer_gen_trigger_pn: Option<(PathId, u64)>,
    pub(super) peer_gen_acked_by_sut: bool,
    /// Another packet can have been the trigger.
    pub(super) peer_gen_doubtful: bool,
    /// Packets on their way to the endpoint, with the time that they arrive.
    delayed_to_sut: VecDeque<(Duration, Packet)>,
    /// The last packet, to repeat it, and what became of it if it arrived.
    last_sent: Option<(Packet, Option<Fate>)>,
    /// What the frames of the packet that is made do.
    pub(super) effects: Vec<Effect>,
    /// When the endpoint last processed a packet in any case.
    pub(super) last_processed: Duration,
    /// Pending `PATH_CHALLENGE` tokens observed from SUT (`(path, link_idx, token)`).
    pub(super) pending_challenges: Vec<(PathId, usize, [u8; 8])>,
    /// The peer lost a `PATH_CHALLENGE`, which comes again after a while.
    pub(super) lost_challenge: bool,
    /// Drop the next batch of packets emitted by the SUT.
    pub(super) drop_next_sut_batch: bool,
    /// Delay the next packet emitted by the hostile peer.
    pub(super) delay_next_peer_packet_ms: u64,
    /// ECN counter tracker for `ACK_ECN` / `PATH_ACK_ECN`.
    pub(super) ecn_counts: [u64; 3],
    /// Monotonic counter for deterministic synthetic CIDs.
    pub(super) cid_counter: u32,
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
        for &(pid, seq, cid) in &session.sut_handshake_cids {
            if pid == PathId::ZERO && !p0.sut_cids.iter().any(|(s, _)| *s == seq) {
                p0.sut_cids.push((seq, cid));
            }
        }
        for &(pid, seq, cid) in &session.helper_handshake_cids {
            if pid == PathId::ZERO {
                p0.peer_issued_cids.insert(seq, (cid, [0xab; 16]));
                p0.arrived_cids.insert(seq);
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
                entry.arrived_cids.insert(seq);
                entry.peer_next_cid_seq = entry.peer_next_cid_seq.max(seq + 1);
            }
        }

        Self {
            cfg,
            links,
            paths,
            streams: BTreeMap::new(),
            current_send_gen: 0,
            sut_send_gen: 0,
            sut_recv_gen: 0,
            sut_recv_gen_max: 0,
            peer_gen_trigger_pn: None,
            peer_gen_acked_by_sut: true,
            peer_gen_doubtful: false,
            delayed_to_sut: VecDeque::new(),
            last_sent: None,
            effects: Vec::new(),
            // The handshake ends with some empty ticks.
            last_processed: session
                .clock
                .now()
                .saturating_sub(Duration::from_millis(100)),
            pending_challenges: Vec::new(),
            lost_challenge: false,
            drop_next_sut_batch: false,
            delay_next_peer_packet_ms: 0,
            ecn_counts: [0, 0, 0],
            cid_counter: 10,
        }
    }

    /// The application opened a path.
    pub(super) fn note_opened(&mut self, path: PathId, link_idx: usize) {
        self.paths
            .entry(path)
            .and_modify(|p| {
                p.link_idx = link_idx;
                p.sut_opened = true;
            })
            .or_insert_with(|| PathWireState::new_for_extra_path(link_idx, true));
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

    /// The packet that is made breaks a rule that ends the connection with one
    /// of `codes`.
    pub(super) fn breaks(&mut self, why: &'static str, codes: &'static [TransportErrorCode]) {
        self.effects.push(Effect::Breaks(why, codes));
    }

    /// The packet that is made can end the connection with one of `codes`.
    pub(super) fn may_break(&mut self, codes: &'static [TransportErrorCode]) {
        self.effects.push(Effect::MayBreak(codes));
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
        let effects = core::mem::take(&mut self.effects);
        let Some(pstate) = self.paths.get_mut(&path_id) else {
            return;
        };
        let Some((cid_seq, dcid)) = pstate.current_sut_cid() else {
            return;
        };
        let pn = pn_override.unwrap_or_else(|| pstate.alloc_pn());
        let pn_len = match pn % 4 {
            0 if pn < 64 => PacketNumberLength::One,
            1 => PacketNumberLength::Two,
            2 => PacketNumberLength::Three,
            _ => PacketNumberLength::Four,
        };
        if corrupt_tag || key_phase_override.is_some() {
            pstate.unreadable.insert(pn);
        }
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
        let repeats = pn_override.is_some();
        let packet = Packet {
            raw: wire,
            link_idx,
            path: path_id,
            pn,
            pn_len,
            cid_seq,
            generation,
            effects,
            probing: only_probing(frames),
            unreadable: corrupt_tag || key_phase_override.is_some(),
            // It is dropped before it is opened, or because it is a repeat.
            doubtful: clear_fixed_bit || repeats,
        };
        if self.delay_next_peer_packet_ms > 0 && self.delayed_to_sut.len() < MAX_IN_FLIGHT_DELAYED {
            let delay = Duration::from_millis(self.delay_next_peer_packet_ms);
            self.delay_next_peer_packet_ms = 0;
            self.last_sent = Some((packet.clone(), None));
            self.delayed_to_sut
                .push_back((session.clock.now() + delay, packet));
        } else {
            let fate = self.arrive(&packet, session, model);
            self.last_sent = Some((packet, Some(fate)));
        }
        self.step_and_process(session, app, model);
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

    /// A path on which the endpoint processes packets in any case.
    fn path_in_use(&self) -> Option<PathId> {
        self.paths.iter().find_map(|(pid, path)| {
            (!path.abandoned
                && (self.cfg.sut_role == Role::Server || path.sut_opened)
                && path
                    .current_sut_cid()
                    .is_some_and(|(seq, _)| !path.retired_sut_cids.contains(&seq)))
            .then_some(*pid)
        })
    }

    /// R3 liveness: the endpoint acknowledges a PING on a path in use.
    ///
    /// Without such a path there is nothing to ask.
    pub fn liveness_probe(
        &mut self,
        session: &mut EstablishedSession,
        app: &mut SutApplication,
        model: &mut ProtocolModel,
    ) {
        if model.is_closing() {
            return;
        }
        self.drop_next_sut_batch = false;
        self.delay_next_peer_packet_ms = 0;
        let answered = self.ask_for_ack(session, app, model);
        if let Some((path, given)) = answered {
            // What the endpoint sends for a new ID can take the acknowledgment
            // along. With that ID it has to acknowledge a PING that comes alone.
            self.acknowledge(session, app, model, path);
            if self.keeps_cid(path, given) {
                let state = self.paths.get_mut(&path).expect("a path in use");
                state.can_lack_cid = false;
                state.links_with_new_cids = Some(state.active_links.clone());
                self.ask_for_ack(session, app, model);
            }
        }
        // The peer keeps to the limits here, so this is no reason not to answer.
        assert!(
            !model.closes_with(TransportErrorCode::CONNECTION_ID_LIMIT_ERROR),
            "R3 violation: SUT closed for the connection IDs that came with the last PINGs"
        );
    }

    /// Gives the path that the PING was acknowledged on and the last connection ID
    /// that the endpoint got for that, if it needed one.
    fn ask_for_ack(
        &mut self,
        session: &mut EstablishedSession,
        app: &mut SutApplication,
        model: &mut ProtocolModel,
    ) -> Option<(PathId, u64)> {
        while let Some(path) = self.path_in_use() {
            // The last new ID that the endpoint got, and whether the last PING had
            // one.
            let (mut given, mut renewed) = (None, false);
            // The endpoint can drop the first of a new generation, and answers no
            // more than three times what an address sent before it is validated.
            for _ in 0..2 {
                if model.is_closing() || model.is_tainted() {
                    return None;
                }
                let new = self.send_ping(session, app, model, path);
                (given, renewed) = (new.or(given), new.is_some());
            }
            let pn = self.paths[&path].next_pn - 1;
            let mut rounds = if self.lost_challenge {
                PROBE_ROUNDS_AFTER_LOSS
            } else {
                PROBE_ROUNDS
            };
            // The path can be abandoned meanwhile.
            while self.path_in_use() == Some(path) {
                if model.is_closing() {
                    return None;
                }
                let acked = &self.paths[&path].acked;
                if acked.iter().any(|(low, high)| (*low..=*high).contains(&pn)) {
                    return given.map(|given| (path, given));
                }
                // The endpoint sends only probes to an address that it did not
                // validate on a path that the peer opened.
                let challenge = self.pending_challenges.iter().position(|c| c.0 == path);
                if let Some(challenge) = challenge {
                    let (_, link, token) = self.pending_challenges.remove(challenge);
                    let mut fb = FrameBuf::new();
                    fb.path_response(token);
                    fb.padding(PROBE_PADDING);
                    self.send_probe(session, app, model, path, Some(link), &fb);
                    continue;
                }
                if rounds == 0
                    && self.paths[&path].can_lack_cid
                    && !renewed
                    && (given.is_none_or(|given| !self.keeps_cid(path, given))
                        || self.probed_elsewhere(path))
                {
                    // It can have none, and the peer must not give more.
                    return None;
                }
                assert!(
                    rounds > 0,
                    "R3 violation: SUT did not acknowledge packet {pn} on path {path:?}"
                );
                rounds -= 1;
                session.advance_time(PROBE_WAIT);
                self.step_and_process(session, app, model);
                if self.paths[&path].can_lack_cid {
                    // The last one can be gone too.
                    let new = self.send_ping(session, app, model, path);
                    (given, renewed) = (new.or(given), new.is_some());
                }
            }
        }
        None
    }

    /// Gives the new connection ID that came with it, if the endpoint has it now.
    fn send_ping(
        &mut self,
        session: &mut EstablishedSession,
        app: &mut SutApplication,
        model: &mut ProtocolModel,
        path: PathId,
    ) -> Option<u64> {
        let mut fb = FrameBuf::new();
        let mut given = None;
        if self.paths[&path].can_lack_cid {
            self.acknowledge(session, app, model, path);
            let state = &self.paths[&path];
            // The new one retires all that the endpoint has.
            let retired = state.arrived_cids.difference(&state.settled_cids).count();
            if retired <= MAX_RETIREMENTS {
                given = Some(self.replace_cids(path, &mut fb));
            }
        }
        fb.ping();
        fb.padding(PROBE_PADDING);
        let pn = self.paths[&path].next_pn;
        self.send_probe(session, app, model, path, None, &fb);
        given.filter(|_| self.paths[&path].processed.contains(&pn))
    }

    /// Acknowledges what the endpoint sent, so that its retirements are over.
    fn acknowledge(
        &mut self,
        session: &mut EstablishedSession,
        app: &mut SutApplication,
        model: &mut ProtocolModel,
        path: PathId,
    ) {
        let mut fb = FrameBuf::new();
        let mut covered = Vec::new();
        for (&id, state) in &self.paths {
            let ranges = state.received_ranges();
            let (false, [(low, high), older @ ..]) = (state.abandoned, &ranges[..]) else {
                continue;
            };
            let mut above = *low;
            let mut extra = Vec::new();
            for (low, high) in older {
                extra.push((above - high - 2, high - low));
                above = *low;
            }
            if self.cfg.multipath_negotiated() {
                fb.path_ack(u64::from(id.get()), *high, 0, high - low, &extra, None);
            } else {
                fb.ack(*high, 0, high - low, &extra, None);
            }
            self.effects.push(Effect::Ack(id, *high));
            covered.push((id, above..=*high));
        }
        if covered.is_empty() {
            return;
        }
        let pn = self.paths[&path].next_pn;
        let now = session.clock.now();
        self.send_probe(session, app, model, path, None, &fb);
        if !self.paths[&path].processed.contains(&pn) {
            return;
        }
        for (id, numbers) in covered {
            self.settle_retirements(id, &numbers, now);
        }
    }

    /// The endpoint processed an acknowledgment for these packets, which it may know
    /// no more.
    fn settle_retirements(&mut self, path: PathId, numbers: &RangeInclusive<u64>, now: Duration) {
        let Some(state) = self.paths.get_mut(&path) else {
            return;
        };
        if state.abandoned || state.ending {
            // It can have forgotten what it sent there.
            return;
        }
        let used_links = &state.used_links;
        let settled: Vec<_> = state
            .retirements
            .extract_if(.., |retired| {
                // The endpoint forgets at once what it sent on a link that it gives up
                // for another.
                numbers.contains(&retired.packet)
                    && now.saturating_sub(retired.came) < KNOWN_PACKET
                    && used_links.iter().all(|link| *link == retired.link_idx)
            })
            .collect();
        for Retirement { path, seq, .. } in settled {
            if let Some(of) = self.paths.get_mut(&path) {
                of.settled_cids.insert(seq);
            }
        }
    }

    /// What the endpoint sent for the retirement of `seq` until now does not end it.
    fn unsettle_retirement(&mut self, path: PathId, seq: u64) {
        for state in self.paths.values_mut() {
            state
                .retirements
                .retain(|retired| !retired.is_of(path, seq));
        }
        if let Some(state) = self.paths.get_mut(&path) {
            state.settled_cids.remove(&seq);
        }
    }

    /// Whether the endpoint still has the connection ID `seq`, which it got, and
    /// no other link than that of the peer to use it for.
    fn keeps_cid(&self, path: PathId, seq: u64) -> bool {
        let state = &self.paths[&path];
        let mut retirements = self.paths.values().flat_map(|state| &state.retirements);
        !state.settled_cids.contains(&seq)
            && retirements.all(|retired| !retired.is_of(path, seq))
            && state.active_links == BTreeSet::from([state.link_idx])
    }

    /// Whether a packet of the path came on another link than that of the peer. The
    /// endpoint challenges that link too, with a connection ID, also for a probe.
    fn probed_elsewhere(&self, path: PathId) -> bool {
        let state = &self.paths[&path];
        state.used_links.iter().any(|link| *link != state.link_idx)
    }

    fn send_probe(
        &mut self,
        session: &mut EstablishedSession,
        app: &mut SutApplication,
        model: &mut ProtocolModel,
        path: PathId,
        link: Option<usize>,
        frames: &FrameBuf,
    ) {
        let generation = self.current_send_gen;
        self.send_packet_and_step(
            session,
            app,
            model,
            path,
            link,
            generation,
            None,
            0,
            frames.as_slice(),
            false,
        );
    }

    /// Gives a new connection ID for the path, and retires all others.
    fn replace_cids(&mut self, path: PathId, fb: &mut FrameBuf) -> u64 {
        let (cid, token) = self.next_synthetic_cid_and_token(CID_LEN);
        let state = self.paths.get_mut(&path).expect("a path in use");
        let seq = state.peer_next_cid_seq;
        state.peer_next_cid_seq += 1;
        let id = ConnectionId::new(&cid).expect("a length in the range");
        state.peer_issued_cids.insert(seq, (id, token));
        if self.cfg.multipath_negotiated() {
            fb.path_new_connection_id(u64::from(path.get()), seq, seq, &cid, token);
        } else {
            fb.new_connection_id(seq, seq, &cid, token);
        }
        self.effects.push(Effect::NewConnectionId {
            path,
            seq,
            retire: seq,
        });
        seq
    }
}
