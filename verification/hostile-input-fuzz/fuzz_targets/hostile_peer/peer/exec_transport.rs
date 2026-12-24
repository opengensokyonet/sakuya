//! CID, path validation/migration, ACK, and key-update handlers.

use core::time::Duration;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::{
    connection_id::ConnectionId, header::KeyPhase, role::Role, transport_error::TransportErrorCode,
};

use super::super::{
    application::SutApplication,
    frames::FrameBuf,
    harness::{CID_LEN, EstablishedSession},
    model::{ALLOW_BASELINE_M1_IDLE_PATH_KEY_UPDATE_DROP, ProtocolModel},
};
use super::{Action, HostilePeer, PathWireState};

impl HostilePeer {
    pub(super) fn execute_transport_action(
        &mut self,
        action: &Action,
        session: &mut EstablishedSession,
        app: &mut SutApplication,
        model: &mut ProtocolModel,
    ) {
        match action {
            Action::SendNewCid {
                path_idx,
                use_mp,
                target_path,
                variant,
                tag,
            } => {
                let pid = self.select_path_id(*path_idx);
                let tpid = if *use_mp {
                    PathId::new(u32::from(*target_path % 4))
                } else {
                    PathId::ZERO
                };
                let next_seq = self
                    .paths
                    .get(&tpid)
                    .map_or(u64::from(tpid == PathId::ZERO), |p| p.peer_next_cid_seq);
                let _ = tag;
                let (seq, retire, cid_bytes, token) = match variant % 6 {
                    0 => {
                        // Valid new CID retiring prior
                        let (c, tok) = self.next_synthetic_cid_and_token(CID_LEN);
                        (next_seq, next_seq.saturating_sub(1), c, tok)
                    }
                    1 => {
                        // Valid CID without retiring previous (can exceed active_cid_limit)
                        let (c, tok) = self.next_synthetic_cid_and_token(CID_LEN);
                        (next_seq, 0, c, tok)
                    }
                    2 => {
                        // INVALID: empty CID
                        let (_, tok) = self.next_synthetic_cid_and_token(0);
                        (next_seq, 0, Vec::new(), tok)
                    }
                    3 => {
                        // INVALID: retire_prior_to > seq
                        let (c, tok) = self.next_synthetic_cid_and_token(CID_LEN);
                        (next_seq, next_seq + 1, c, tok)
                    }
                    4 => {
                        // INVALID: duplicate seq 0 with different CID & token
                        let (c, tok) = self.next_synthetic_cid_and_token(CID_LEN);
                        (0, 0, c, tok)
                    }
                    _ => {
                        // Valid CID retiring all prior
                        let (c, tok) = self.next_synthetic_cid_and_token(CID_LEN);
                        (next_seq, next_seq, c, tok)
                    }
                };
                let mut fb = FrameBuf::new();
                if *use_mp {
                    fb.path_new_connection_id(
                        u64::from(tpid.get()),
                        seq,
                        retire,
                        &cid_bytes,
                        token,
                    );
                } else {
                    fb.new_connection_id(seq, retire, &cid_bytes, token);
                }

                // Update peer's known CID table if valid 8-byte CID.
                if cid_bytes.len() == CID_LEN && retire <= seq && seq >= next_seq {
                    let cid = ConnectionId::new(&cid_bytes).unwrap();
                    if self.cfg.multipath_negotiated() && *use_mp {
                        let sut_is_server = self.cfg.sut_role == sakuya_wire_v1::role::Role::Server;
                        let tp = self.paths.entry(tpid).or_insert_with(|| {
                            PathWireState::new_for_extra_path(
                                usize::from((tpid.get() as u8).min(3)),
                                sut_is_server,
                            )
                        });
                        tp.peer_issued_cids.insert(seq, (cid, token));
                        tp.peer_next_cid_seq = seq + 1;
                        tp.peer_retire_prior_to = tp.peer_retire_prior_to.max(retire);
                    } else if let Some(tp) = self.paths.get_mut(&tpid) {
                        tp.peer_issued_cids.insert(seq, (cid, token));
                        tp.peer_next_cid_seq = seq + 1;
                        tp.peer_retire_prior_to = tp.peer_retire_prior_to.max(retire);
                    }
                }

                // RFC error expectations (RFC 10069 §4.4: plain NEW_CONNECTION_ID
                // with multipath negotiated is valid and applies to path zero).
                if *use_mp && !self.cfg.multipath_negotiated() {
                    self.require_or_allow_close(
                        model,
                        pid,
                        "PATH_NEW_CONNECTION_ID without multipath",
                        &[
                            TransportErrorCode::FRAME_ENCODING_ERROR,
                            TransportErrorCode::PROTOCOL_VIOLATION,
                        ],
                    );
                } else if cid_bytes.is_empty() || retire > seq {
                    self.require_or_allow_close(
                        model,
                        pid,
                        "malformed NEW_CONNECTION_ID (empty CID or retire > seq)",
                        &[TransportErrorCode::FRAME_ENCODING_ERROR],
                    );
                } else {
                    model.allow_errors(&[
                        TransportErrorCode::PROTOCOL_VIOLATION,
                        TransportErrorCode::CONNECTION_ID_LIMIT_ERROR,
                        TransportErrorCode::FRAME_ENCODING_ERROR,
                    ]);
                }

                self.send_packet_and_step(
                    session,
                    app,
                    model,
                    pid,
                    None,
                    self.current_send_gen,
                    None,
                    0,
                    fb.as_slice(),
                    false,
                );
            }

            Action::SendRetireCid {
                path_idx,
                use_mp,
                target_path,
                variant,
            } => {
                let pid = self.select_path_id(*path_idx);
                let tpid = if *use_mp {
                    PathId::new(u32::from(*target_path % 4))
                } else {
                    PathId::ZERO
                };
                let cur_active_seq = self
                    .paths
                    .get(&tpid)
                    .and_then(|p| p.current_sut_cid())
                    .map_or(0, |(s, _)| s);
                let seq = match variant % 4 {
                    0 => {
                        // Switch to another SUT CID if available, then retire old one cleanly.
                        if let Some(p) = self.paths.get_mut(&tpid)
                            && p.sut_cids.len() > 1
                        {
                            let old_seq = p.current_sut_cid().map_or(0, |(s, _)| s);
                            p.active_sut_cid_idx = (p.active_sut_cid_idx + 1) % p.sut_cids.len();
                            old_seq
                        } else {
                            cur_active_seq
                        }
                    }
                    1 => cur_active_seq, // INVALID if retiring CID used as packet DCID
                    2 => 999,            // INVALID: never-issued sequence number
                    _ => 0,
                };
                let mut fb = FrameBuf::new();
                if *use_mp {
                    fb.path_retire_connection_id(u64::from(tpid.get()), seq);
                } else {
                    fb.retire_connection_id(seq);
                }
                // RFC 10069 §4.4: plain RETIRE_CONNECTION_ID with multipath applies to path 0.
                if *use_mp && !self.cfg.multipath_negotiated() {
                    self.require_or_allow_close(
                        model,
                        pid,
                        "PATH_RETIRE_CONNECTION_ID without multipath",
                        &[
                            TransportErrorCode::FRAME_ENCODING_ERROR,
                            TransportErrorCode::PROTOCOL_VIOLATION,
                        ],
                    );
                } else if self.cfg.sut_zero_len_cid {
                    self.require_or_allow_close(
                        model,
                        pid,
                        "RETIRE_CONNECTION_ID sent when SUT uses zero-length local CID",
                        &[TransportErrorCode::PROTOCOL_VIOLATION],
                    );
                } else if seq == 999 && self.paths.get(&tpid).is_some_and(|p| !p.abandoned) {
                    self.require_or_allow_close(
                        model,
                        pid,
                        "RETIRE_CONNECTION_ID references never-issued sequence",
                        &[TransportErrorCode::PROTOCOL_VIOLATION],
                    );
                } else {
                    model.allow_error(TransportErrorCode::PROTOCOL_VIOLATION);
                }
                self.send_packet_and_step(
                    session,
                    app,
                    model,
                    pid,
                    None,
                    self.current_send_gen,
                    None,
                    0,
                    fb.as_slice(),
                    false,
                );
            }

            Action::SendPathChallenge {
                path_idx,
                link_sel,
                token,
            } => {
                let pid = self.select_path_id(*path_idx);
                let mut fb = FrameBuf::new();
                if token & 0x80 != 0 {
                    // Flood 12 distinct PATH_CHALLENGE frames in one packet to exercise
                    // the per-link `KEPT_CHALLENGES = 8` queue bound.
                    for i in 0u8..12 {
                        let tok = [*token, i, 0x11, 0x22, 0x33, 0x44, 0x55, i ^ *token];
                        model.note_peer_path_challenge(tok);
                        fb.path_challenge(tok);
                    }
                } else {
                    let tok = [*token; 8];
                    model.note_peer_path_challenge(tok);
                    fb.path_challenge(tok);
                }
                self.send_packet_and_step(
                    session,
                    app,
                    model,
                    pid,
                    Some(usize::from(*link_sel)),
                    self.current_send_gen,
                    None,
                    0,
                    fb.as_slice(),
                    false,
                );
            }

            Action::SendPathResponse {
                path_idx,
                link_sel,
                forge,
            } => {
                let pid = self.select_path_id(*path_idx);
                let (preferred_link, mut data) =
                    if let Some((l, tok)) = self.pending_challenges.pop() {
                        (l, tok)
                    } else {
                        (usize::from(*link_sel), [0x55; 8])
                    };
                if *forge {
                    data[0] ^= 0xff;
                }
                let mut fb = FrameBuf::new();
                fb.path_response(data);
                let use_link = if *forge {
                    usize::from(*link_sel)
                } else {
                    preferred_link
                };
                self.send_packet_and_step(
                    session,
                    app,
                    model,
                    pid,
                    Some(use_link),
                    self.current_send_gen,
                    None,
                    0,
                    fb.as_slice(),
                    false,
                );
            }

            Action::MigrateProbe {
                path_idx,
                link_sel,
                non_probing,
                switch_cid,
            } => {
                let pid = self.select_path_id(*path_idx);
                if *switch_cid
                    && let Some(p) = self.paths.get_mut(&pid)
                    && p.sut_cids.len() > 1
                {
                    p.active_sut_cid_idx = (p.active_sut_cid_idx + 1) % p.sut_cids.len();
                }
                let mut fb = FrameBuf::new();
                if *non_probing {
                    fb.ping();
                } else {
                    model.note_peer_path_challenge([0x77; 8]);
                    fb.path_challenge([0x77; 8]);
                }
                self.send_packet_and_step(
                    session,
                    app,
                    model,
                    pid,
                    Some(usize::from(*link_sel)),
                    self.current_send_gen,
                    None,
                    0,
                    fb.as_slice(),
                    false,
                );
            }

            Action::SendAck {
                path_idx,
                use_mp,
                target_path,
                mode,
                ecn_mode,
            } => {
                let pid = self.select_path_id(*path_idx);
                let tpid = if *use_mp && self.cfg.multipath_negotiated() {
                    PathId::new(u32::from(*target_path % 4))
                } else {
                    PathId::ZERO
                };
                let known_largest = self.paths.get(&tpid).and_then(|p| p.sut_largest_pn);
                let (largest, first_range, extra, guaranteed_unsent) = match mode % 5 {
                    0 => {
                        // Valid ACK of largest known SUT packet (or PN 0 if none observed yet).
                        match known_largest {
                            Some(l) => (l, 0, Vec::new(), false),
                            None => (0, 0, Vec::new(), false),
                        }
                    }
                    1 => {
                        // Valid ACK covering a range of SUT packets.
                        match known_largest {
                            Some(l) => (l, l.min(4), Vec::new(), false),
                            None => (0, 0, Vec::new(), false),
                        }
                    }
                    2 => {
                        // INVALID: ACK a guaranteed-unsent packet number (RFC 9000 §13.1).
                        let bad = known_largest.map_or(1_000_000, |l| l + 1_000_000);
                        (bad, 0, Vec::new(), true)
                    }
                    3 => {
                        // INVALID: first_range > largest (underflow < 0 -> FRAME_ENCODING_ERROR).
                        (2, 5, Vec::new(), false)
                    }
                    _ => {
                        // Valid or gap ACK.
                        match known_largest {
                            Some(l) if l >= 3 => (l, 0, vec![(0, 0)], false),
                            Some(l) => (l, 0, Vec::new(), false),
                            None => (0, 0, Vec::new(), false),
                        }
                    }
                };
                let ecn = match ecn_mode % 4 {
                    0 => None,
                    1 => {
                        self.ecn_counts[0] += 1;
                        Some(self.ecn_counts)
                    }
                    2 => {
                        // Decreasing ECN counts (RFC 9000 §13.4.2.1 fails ECN validation, does not close)
                        Some([self.ecn_counts[0].saturating_sub(1), 0, 0])
                    }
                    _ => {
                        self.ecn_counts[2] += 1;
                        Some(self.ecn_counts)
                    }
                };
                let mut fb = FrameBuf::new();
                // Sends PATH_ACK when `use_mp` is set (invalid if multipath is not
                // negotiated) and plain v1 ACK otherwise (valid for path 0 even with multipath).
                let send_mp_ack = *use_mp;
                if send_mp_ack {
                    fb.path_ack(u64::from(tpid.get()), largest, 10, first_range, &extra, ecn);
                } else {
                    fb.ack(largest, 10, first_range, &extra, ecn);
                }

                // RFC 10069 §2.3: endpoints MUST still process plain ACK for path 0
                // even after multipath is negotiated.
                if send_mp_ack && !self.cfg.multipath_negotiated() {
                    self.require_or_allow_close(
                        model,
                        pid,
                        "PATH_ACK without multipath",
                        &[
                            TransportErrorCode::FRAME_ENCODING_ERROR,
                            TransportErrorCode::PROTOCOL_VIOLATION,
                        ],
                    );
                } else if first_range > largest {
                    self.require_or_allow_close(
                        model,
                        pid,
                        "ACK range underflows packet number 0",
                        &[TransportErrorCode::FRAME_ENCODING_ERROR],
                    );
                } else if guaranteed_unsent {
                    model.allow_error(TransportErrorCode::PROTOCOL_VIOLATION);
                    // Only require_close when target_path is known active & opened.
                    if self.paths.get(&tpid).is_some_and(|p| {
                        !p.abandoned && (self.cfg.sut_role == Role::Server || p.sut_opened)
                    }) {
                        self.require_or_allow_close(
                            model,
                            pid,
                            "ACK for unsent packet number",
                            &[TransportErrorCode::PROTOCOL_VIOLATION],
                        );
                    }
                } else {
                    model.allow_error(TransportErrorCode::PROTOCOL_VIOLATION);
                }

                self.send_packet_and_step(
                    session,
                    app,
                    model,
                    pid,
                    None,
                    self.current_send_gen,
                    None,
                    0,
                    fb.as_slice(),
                    false,
                );
            }

            Action::KeyUpdate { path_idx, mode } => {
                let pid = self.select_path_id(*path_idx);
                let mut fb = FrameBuf::new();
                fb.ping();
                match mode % 5 {
                    0 => {
                        // Initiate a key update (RFC 9001 §6.1-6.2). If SUT already
                        // initiated `current_send_gen` and we haven't sent any packet
                        // at `current_send_gen` yet, answer with `current_send_gen`
                        // first instead of skipping a generation (which would fail AEAD).
                        let next_gen = if self.current_send_gen > self.sut_recv_gen {
                            self.current_send_gen
                        } else {
                            self.current_send_gen + 1
                        };
                        let is_idle_path = self
                            .paths
                            .get(&pid)
                            .is_some_and(|p| !p.sut_seen_current_gen);
                        let prev_not_expired = self.sut_recv_gen >= 1
                            && self.last_gen_change_at.is_some_and(|t| {
                                session.clock.now().saturating_sub(t) < Duration::from_secs(3)
                            });
                        if ALLOW_BASELINE_M1_IDLE_PATH_KEY_UPDATE_DROP
                            && self.cfg.multipath_negotiated()
                            && is_idle_path
                            && prev_not_expired
                            && next_gen > self.sut_recv_gen
                        {
                            self.saw_m1_trigger = true;
                            model.m1_idle_path_drop_triggered = true;
                        }
                        let peer_initiated = next_gen > self.sut_send_gen;
                        if peer_initiated
                            && self.peer_gen_trigger_pn.is_some()
                            && !self.peer_gen_acked_by_sut
                        {
                            self.require_or_allow_close(
                                model,
                                pid,
                                "consecutive peer key update before previous update acknowledged",
                                &[TransportErrorCode::KEY_UPDATE_ERROR],
                            );
                        }
                        let advanced = next_gen > self.current_send_gen;
                        self.current_send_gen = next_gen;
                        if advanced {
                            self.last_gen_change_at = Some(session.clock.now());
                            for p in self.paths.values_mut() {
                                p.sut_seen_current_gen = false;
                            }
                        }
                        self.send_packet_and_step(
                            session,
                            app,
                            model,
                            pid,
                            None,
                            next_gen,
                            None,
                            0,
                            fb.as_slice(),
                            false,
                        );
                    }
                    1 => {
                        // Send a packet sealed with the previous generation (late reordered packet;
                        // after 3*PTO SUT may have dropped previous keys -> AEAD auth failure).
                        let old_gen = self.current_send_gen.saturating_sub(1);
                        if self.current_send_gen > 0 {
                            model.allow_error(TransportErrorCode::AEAD_LIMIT_REACHED);
                        }
                        self.send_packet_and_step(
                            session,
                            app,
                            model,
                            pid,
                            None,
                            old_gen,
                            None,
                            0,
                            fb.as_slice(),
                            false,
                        );
                    }
                    2 => {
                        // Hostile: ACK a new-generation SUT packet using an OLD key (RFC 9001 §6.1 -> KEY_UPDATE_ERROR)
                        if self.current_send_gen > 0
                            && let Some(l) = self.paths.get(&pid).and_then(|p| p.sut_largest_pn)
                        {
                            let mut ack_fb = FrameBuf::new();
                            if self.cfg.multipath_negotiated() {
                                ack_fb.path_ack(u64::from(pid.get()), l, 0, 0, &[], None);
                            } else {
                                ack_fb.ack(l, 0, 0, &[], None);
                            }
                            model.allow_error(TransportErrorCode::KEY_UPDATE_ERROR);
                            model.allow_error(TransportErrorCode::AEAD_LIMIT_REACHED);
                            self.send_packet_and_step(
                                session,
                                app,
                                model,
                                pid,
                                None,
                                self.current_send_gen - 1,
                                None,
                                0,
                                ack_fb.as_slice(),
                                false,
                            );
                        }
                    }
                    3 => {
                        // Hostile: flip key_phase bit without actually advancing key (AEAD auth fail, silent drop)
                        let wrong_phase = if self.current_send_gen & 1 == 0 {
                            KeyPhase::One
                        } else {
                            KeyPhase::Zero
                        };
                        if self.is_path_deliverable_now(pid) {
                            model.note_aead_auth_failure();
                        } else {
                            model.allow_error(TransportErrorCode::AEAD_LIMIT_REACHED);
                        }
                        self.send_packet_and_step(
                            session,
                            app,
                            model,
                            pid,
                            None,
                            self.current_send_gen,
                            Some(wrong_phase),
                            0,
                            fb.as_slice(),
                            false,
                        );
                    }
                    _ => {
                        // Hostile: flip KeyPhase with next-generation key AND corrupt AEAD tag;
                        // SUT MUST drop silently without advancing receive key generation.
                        if self.is_path_deliverable_now(pid) {
                            model.note_aead_auth_failure();
                        } else {
                            model.allow_error(TransportErrorCode::AEAD_LIMIT_REACHED);
                        }
                        self.send_packet_and_step(
                            session,
                            app,
                            model,
                            pid,
                            None,
                            self.current_send_gen + 1,
                            None,
                            0,
                            fb.as_slice(),
                            true,
                        );
                    }
                }
            }

            _ => unreachable!("unexpected action in execute_transport_action"),
        }
    }
}
