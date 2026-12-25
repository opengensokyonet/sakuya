//! How the packets of the peer arrive, and what the endpoint sends for them.

use core::time::Duration;
use std::collections::VecDeque;

use sakuya_link::Link as _;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::{
    packet_number::PacketNumberLength, role::Role, transport_error::TransportErrorCode as Code,
};

use super::super::{
    TRACE,
    application::SutApplication,
    harness::{CID_LEN, EstablishedSession},
    model::{Effect, Fate, ProtocolModel},
};
use super::{HostilePeer, PathWireState, Retirement};

/// How many ranges of packet numbers the endpoint keeps. It takes a late packet
/// below them for a repeat (RFC 9000 §13.2.3).
pub(super) const MAX_ACK_RANGES: usize = 32;

/// A sealed packet, and what the model has to know of it when it arrives.
#[derive(Clone, Debug)]
pub(super) struct Packet {
    pub(super) raw: Vec<u8>,
    pub(super) link_idx: usize,
    pub(super) path: PathId,
    pub(super) pn: u64,
    /// How much of the number is in its header, at least.
    pub(super) pn_len: PacketNumberLength,
    /// The sequence number of the connection ID that it is for.
    pub(super) cid_seq: u64,
    pub(super) generation: usize,
    pub(super) effects: Vec<Effect>,
    /// It does not make the endpoint follow the peer to its link (RFC 9000 §9.1).
    pub(super) probing: bool,
    /// It opens with no key.
    pub(super) unreadable: bool,
    /// The endpoint can have a reason to drop it that its path does not show.
    pub(super) doubtful: bool,
}

impl Packet {
    /// Whether the endpoint gets the right number from the header after `largest`. It
    /// takes one that is late by half of what the header can tell apart for a later
    /// one, and cannot open the packet then (RFC 9000 §A.3).
    fn can_be_numbered(&self, largest: Option<u64>) -> bool {
        let half = 1u64 << (8 * self.pn_len.get() - 1);
        largest.is_none_or(|largest| self.pn + half > largest + 1)
    }
}

impl HostilePeer {
    /// Whether the endpoint processes a packet that arrives now.
    fn fate(&mut self, packet: &Packet) -> Fate {
        let multipath = self.cfg.multipath_negotiated();
        let (low, high) = (self.sut_recv_gen, self.sut_recv_gen_max);
        let generation = packet.generation;
        let Some(path) = self.paths.get_mut(&packet.path) else {
            return Fate::Unsure;
        };
        let on_path = !packet.doubtful
            && !path.abandoned
            && packet.link_idx == path.link_idx
            && (self.cfg.sut_role == Role::Server || path.sut_opened)
            && !path.retired_sut_cids.contains(&packet.cid_seq)
            && path.forgotten_through.is_none_or(|pn| pn < packet.pn)
            && path.missing_above(packet.pn) < MAX_ACK_RANGES
            && packet.can_be_numbered(path.last_arrived);
        if !on_path {
            return Fate::Unsure;
        }
        if packet.unreadable {
            return Fate::Unreadable;
        }
        // Below the first packet of the current generation, the other Key Phase is
        // that of the generation before (RFC 9001 §6.5): the endpoint cannot open
        // a late packet number of the next one, which §6.4 forbids to the peer.
        let late = path.last_arrived >= Some(packet.pn);
        if late && generation > low && path.received_gen != Some(generation) {
            return Fate::Unsure;
        }
        let next = generation == low + 1;
        let readable = if !multipath {
            next || generation == low && low == high
        } else if path.received_gen == Some(generation) || path.tried_gen == Some(generation) {
            generation == high && high <= low + 1
        } else if high == 0 && generation == 0 {
            true
        } else {
            next && low == high && path.received_gen == Some(low)
        };
        if readable {
            return Fate::Processed;
        }
        if generation == high || next {
            // The first packet of a generation on a path that was idle when
            // the endpoint took it on: the endpoint can try the key before it,
            // and takes the next packet with the right one.
            path.tried_gen = Some(generation);
        }
        Fate::Unsure
    }

    /// Hands a packet to the endpoint, and judges it.
    pub(super) fn arrive(
        &mut self,
        packet: &Packet,
        session: &mut EstablishedSession,
        model: &mut ProtocolModel,
    ) -> Fate {
        let fate = self.fate(packet);
        let generation = packet.generation;
        let mut effects = packet.effects.clone();
        if !packet.unreadable && generation > self.sut_recv_gen && generation > self.sut_send_gen {
            let certain = !self.peer_gen_doubtful && self.sut_recv_gen == self.sut_recv_gen_max;
            let same_path = self
                .peer_gen_trigger_pn
                .is_some_and(|(path, _)| path == packet.path);
            if certain && self.peer_gen_acked_by_sut {
                // Nothing forbids the update.
            } else if certain && same_path && generation == self.sut_recv_gen + 1 {
                // RFC 9001 §6.2 forbids it to the peer, and lets the endpoint
                // end the connection; sakuya does on the path of the last one.
                effects.push(Effect::Breaks(
                    "a key update before the last one was acknowledged",
                    &[Code::KEY_UPDATE_ERROR],
                ));
            } else {
                effects.push(Effect::MayBreak(&[Code::KEY_UPDATE_ERROR]));
            }
        }
        let acknowledges = |effect: &Effect| matches!(effect, Effect::Ack(..));
        if generation < self.sut_send_gen && effects.iter().any(acknowledges) {
            // It can be about a packet with the newer keys (RFC 9001 §6.2).
            effects.push(Effect::MayBreak(&[Code::KEY_UPDATE_ERROR]));
        }
        if *TRACE {
            eprintln!(
                "TRACE   arrives on path {} and link {}: packet {}, generation {generation}, {} octets, {fate:?}, {effects:?}",
                packet.path.get(),
                packet.link_idx,
                packet.pn,
                packet.raw.len()
            );
        }
        if fate != Fate::Unreadable {
            model.note_link(packet.path, packet.link_idx);
        }
        model.arrives(&effects, fate);
        self.note_link(packet, fate);
        match fate {
            Fate::Processed => {
                self.last_processed = session.clock.now();
                let path = self.paths.get_mut(&packet.path).expect("a path in use");
                path.processed.insert(packet.pn);
                path.received_gen = path.received_gen.max(Some(generation));
                if generation > self.sut_recv_gen {
                    // An earlier packet can have been the first.
                    self.peer_gen_doubtful = self.sut_recv_gen_max >= generation;
                    self.sut_recv_gen = generation;
                    self.sut_recv_gen_max = self.sut_recv_gen_max.max(generation);
                    self.peer_gen_trigger_pn = Some((packet.path, packet.pn));
                    self.peer_gen_acked_by_sut = false;
                }
            }
            Fate::Unsure if !packet.unreadable && generation == self.sut_recv_gen_max + 1 => {
                self.sut_recv_gen_max = generation;
            }
            Fate::Unsure | Fate::Unreadable => {}
        }
        if fate != Fate::Unreadable {
            for effect in &packet.effects {
                match effect {
                    Effect::Retire(path, seq) => {
                        if let Some(path) = self.paths.get_mut(path) {
                            path.retired_sut_cids.insert(*seq);
                        }
                    }
                    Effect::Ack(acked, pn) => {
                        for path in self.paths.values_mut() {
                            path.forgotten_through = path.last_admitted_pn;
                        }
                        if fate == Fate::Processed {
                            self.settle_retirements(*acked, &(*pn..=*pn), session.clock.now());
                        }
                    }
                    Effect::PathAbandon(path) => {
                        if let Some(path) = self.paths.get_mut(path) {
                            path.abandoned = true;
                        }
                    }
                    Effect::NewConnectionId { path, seq, .. } => {
                        // The endpoint retires an old one that comes again once more.
                        self.unsettle_retirement(*path, *seq);
                        if let Some(path) = self.paths.get_mut(path) {
                            path.arrived_cids.insert(*seq);
                            path.can_lack_cid |=
                                path.active_links.iter().any(|link| *link != path.link_idx);
                            path.links_with_new_cids
                                .get_or_insert_with(|| path.active_links.clone());
                        }
                    }
                    _ => {}
                }
            }
        }
        let link = self.links[packet.link_idx].clone();
        session.deliver_to_sut(&packet.raw, &link);
        fate
    }

    /// The endpoint follows the peer to another link when a packet that is not
    /// only probing and has the largest number arrives there (RFC 9000 §9.3).
    fn note_link(&mut self, packet: &Packet, fate: Fate) {
        let Some(path) = self.paths.get_mut(&packet.path) else {
            return;
        };
        let latest = path.last_arrived < Some(packet.pn);
        path.last_arrived = path.last_arrived.max(Some(packet.pn));
        // The peer of a client cannot move.
        if self.cfg.sut_role != Role::Server || fate == Fate::Unreadable {
            return;
        }
        path.used_links.insert(packet.link_idx);
        if path.active_links.is_empty() || !packet.probing {
            // NEW_CONNECTION_ID is a probing frame too.
            let moves = !packet
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::NewConnectionId { .. }));
            // Until it validated a link of a path that the peer opened, none is
            // in use, and each can get the ID.
            if latest
                && moves
                && fate == Fate::Processed
                && !packet.probing
                && packet.path == PathId::ZERO
            {
                path.active_links.clear();
            }
            path.active_links.insert(packet.link_idx);
        }
        if let Some(links) = &mut path.links_with_new_cids {
            links.insert(packet.link_idx);
            path.can_lack_cid |= links.len() > 1;
        }
    }

    /// The last packet arrives once more, or first, before a delayed one.
    pub(super) fn repeat_last(
        &mut self,
        session: &mut EstablishedSession,
        model: &mut ProtocolModel,
    ) {
        let Some((mut packet, arrived)) = self.last_sent.take() else {
            return;
        };
        if let Some(fate) = arrived {
            packet.doubtful = true;
            if fate == Fate::Processed {
                // It must not be processed again.
                packet.effects.clear();
            }
        }
        for (_, delayed) in &mut self.delayed_to_sut {
            delayed.doubtful |= delayed.raw == packet.raw;
        }
        let fate = self.arrive(&packet, session, model);
        self.last_sent = Some((packet, Some(arrived.unwrap_or(fate))));
    }

    pub fn flush_delayed(
        &mut self,
        session: &mut EstablishedSession,
        app: &mut SutApplication,
        model: &mut ProtocolModel,
    ) {
        let now = session.clock.now();
        let (due, waiting): (VecDeque<_>, VecDeque<_>) = core::mem::take(&mut self.delayed_to_sut)
            .into_iter()
            .partition(|(at, _)| *at <= now);
        self.delayed_to_sut = waiting;
        if due.is_empty() {
            return;
        }
        // The timers that expired are first.
        self.step_and_process(session, app, model);
        for (_, packet) in due {
            self.arrive(&packet, session, model);
            // One at a time: each has to answer for itself.
            self.step_and_process(session, app, model);
        }
    }

    /// Runs the endpoint and its application, and judges what they did.
    pub fn step_and_process(
        &mut self,
        session: &mut EstablishedSession,
        app: &mut SutApplication,
        model: &mut ProtocolModel,
    ) {
        model.sent.now = session.clock.now();
        let mut all = session.drive_sut();
        app.poll_woken();
        // Drive SUT again in case woken application tasks queued new frames/intents.
        all.append(&mut session.drive_sut());

        for (path, link_idx) in app.take_opened_paths() {
            self.note_opened(path, link_idx);
        }
        model.let_go(app.take_let_go());
        for (id, offset) in app.take_ended() {
            model.stream_ended(id, offset);
        }

        let silent = session.clock.now().saturating_sub(self.last_processed);
        let idle = silent >= Duration::from_millis(u64::from(self.cfg.max_idle_timeout_ms));
        let had_no_path = model.lost_last_path();
        model.opened = app.opened_streams();
        model.challenge_unanswered = self.lost_challenge || !self.pending_challenges.is_empty();
        model.end_step(session.closing(), idle);
        // The PATH_ABANDON of the endpoint itself goes out with the end of its last path.
        if model.is_draining() && (had_no_path || !model.lost_last_path()) {
            assert!(
                all.is_empty(),
                "R5 violation: SUT emitted {} datagram(s) after the peer closed or the last path ended",
                all.len()
            );
        }

        // What is lost on the way binds the endpoint all the same, but the peer
        // does not react to it.
        let lost = core::mem::take(&mut self.drop_next_sut_batch);
        let mut path_responses_per_link = [0usize; 4];

        // It can update its keys more than once before it sends again.
        let newest = self.sut_recv_gen_max.max(self.sut_send_gen) + 2;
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
                newest,
            ) else {
                assert!(
                    model.is_tainted(),
                    "R5 violation: SUT sent a packet that the peer cannot open"
                );
                app.missed_a_packet();
                continue;
            };
            self.sut_send_gen = self.sut_send_gen.max(opened.generation);
            let link_idx = self
                .links
                .iter()
                .position(|l| l.id() == &dg.link)
                .unwrap_or(0);
            if *TRACE {
                eprintln!(
                    "TRACE   sent on path {} and link {link_idx}: packet {}, generation {}, {} octets",
                    target_pid.get(),
                    opened.packet_number,
                    opened.generation,
                    dg.bytes.len()
                );
            }
            model.note_link(target_pid, link_idx);
            let effects = model.sent.inspect_sut_packet(target_pid, link_idx, &opened);
            for payload in &effects.datagrams {
                app.sent_datagram(payload);
            }

            if effects.path_response_count > 0 {
                let slot = &mut path_responses_per_link[link_idx % path_responses_per_link.len()];
                *slot += effects.path_response_count;
                assert!(
                    *slot <= 8,
                    "R6 violation: SUT emitted {} PATH_RESPONSE frames on link {link_idx} in one step (KEPT_CHALLENGES limit = 8)",
                    *slot
                );
            }
            for &(pid, seq) in &effects.retired_cids {
                model.note_retired(pid, seq);
                // If it comes again, the endpoint can have given up the packet that
                // had it, and forgotten that packet.
                self.unsettle_retirement(pid, seq);
                if let Some(pstate) = self.paths.get_mut(&pid) {
                    pstate.can_lack_cid = true;
                }
            }
            if let Some(pstate) = self.paths.get_mut(&target_pid) {
                pstate.sut_largest_pn = pstate.sut_largest_pn.max(Some(opened.packet_number));
            }
            for (pid, acked_pn) in effects.acked_peer_pns {
                if let Some(pstate) = self.paths.get_mut(&pid) {
                    pstate.last_admitted_pn = pstate.last_admitted_pn.max(Some(acked_pn));
                }
            }
            for &(pid, lo, hi) in &effects.acked_peer_ranges {
                if let Some(pstate) = self.paths.get_mut(&pid) {
                    assert!(
                        hi < pstate.next_pn && pstate.unreadable.range(lo..=hi).next().is_none(),
                        "R5 violation: SUT acknowledged {lo}..={hi} on path {pid:?}, and not all of them were sent or open"
                    );
                    pstate.acked.push((lo, hi));
                    if pstate.acked.len() > 64 {
                        pstate.acked.remove(0);
                    }
                }
            }
            if let Some((trig_pid, trig_pn)) = self.peer_gen_trigger_pn
                && opened.generation >= self.sut_recv_gen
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
            if lost {
                self.lost_challenge |= !effects.path_challenges.is_empty();
                continue;
            }
            if let Some(pstate) = self.paths.get_mut(&target_pid) {
                let number = opened.packet_number;
                pstate.received.insert(number);
                let now = session.clock.now();
                let retired = effects.retired_cids.iter();
                pstate
                    .retirements
                    .extend(retired.map(|&(path, seq)| Retirement {
                        packet: number,
                        came: now,
                        link_idx,
                        path,
                        seq,
                    }));
            }
            if opened.generation > self.current_send_gen {
                self.current_send_gen = opened.generation;
                self.peer_gen_trigger_pn = None;
                self.peer_gen_acked_by_sut = true;
            }
            for token in effects.path_challenges {
                if self.pending_challenges.len() < 16 {
                    self.pending_challenges.push((target_pid, link_idx, token));
                } else {
                    self.lost_challenge = true;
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
        }
        app.check_datagram_tickets();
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
}
