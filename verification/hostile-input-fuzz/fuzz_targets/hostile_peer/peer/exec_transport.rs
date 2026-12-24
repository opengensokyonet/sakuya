//! CID, path validation/migration, ACK, and key-update handlers.

use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::{
    connection_id::ConnectionId, header::KeyPhase, role::Role, transport_error::TransportErrorCode,
};

use super::super::{
    application::SutApplication,
    frames::FrameBuf,
    harness::{CID_LEN, EstablishedSession},
    model::{Effect, ProtocolModel},
};
use super::{Action, HostilePeer, PathWireState};

impl HostilePeer {
    /// The packet that is made has a multipath frame without multipath.
    pub(super) fn not_negotiated(&mut self) {
        self.breaks(
            "a multipath frame without multipath",
            &[
                TransportErrorCode::FRAME_ENCODING_ERROR,
                TransportErrorCode::PROTOCOL_VIOLATION,
            ],
        );
    }

    fn is_open(&self, path: &PathWireState) -> bool {
        !path.abandoned && (self.cfg.sut_role == Role::Server || path.sut_opened)
    }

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
                    } else if let Some(tp) = self.paths.get_mut(&tpid) {
                        tp.peer_issued_cids.insert(seq, (cid, token));
                        tp.peer_next_cid_seq = seq + 1;
                    }
                }

                // RFC 10069 §4.4: with multipath NEW_CONNECTION_ID is about path 0.
                if *use_mp && !self.cfg.multipath_negotiated() {
                    self.not_negotiated();
                } else if cid_bytes.is_empty() || retire > seq {
                    self.breaks(
                        "malformed NEW_CONNECTION_ID (empty CID or retire > seq)",
                        &[TransportErrorCode::FRAME_ENCODING_ERROR],
                    );
                } else {
                    let path = tpid;
                    self.effects.push(Effect::PathId(u64::from(path.get())));
                    self.effects
                        .push(Effect::NewConnectionId { path, seq, retire });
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
                // RFC 10069 §4.5: with multipath RETIRE_CONNECTION_ID is about path 0.
                if *use_mp && !self.cfg.multipath_negotiated() {
                    self.not_negotiated();
                } else if self.cfg.sut_zero_len_cid {
                    self.breaks(
                        "RETIRE_CONNECTION_ID for an endpoint with zero-length IDs",
                        &[TransportErrorCode::PROTOCOL_VIOLATION],
                    );
                } else {
                    self.effects.push(Effect::PathId(u64::from(tpid.get())));
                    if seq == 999 {
                        self.effects.push(Effect::BreaksOnPath(
                            tpid,
                            "RETIRE_CONNECTION_ID for an ID that was not issued",
                            &[TransportErrorCode::PROTOCOL_VIOLATION],
                        ));
                    } else {
                        self.effects.push(Effect::Retire(tpid, seq));
                    }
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
                        model.sent.note_peer_path_challenge(tok);
                        fb.path_challenge(tok);
                    }
                } else {
                    let tok = [*token; 8];
                    model.sent.note_peer_path_challenge(tok);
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
                    if let Some((_, l, tok)) = self.pending_challenges.pop() {
                        // This answer can be wrong or get lost.
                        self.lost_challenge = true;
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
                    model.sent.note_peer_path_challenge([0x77; 8]);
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
                        // INVALID: ACK a guaranteed-unsent packet number (RFC 9000 §13.1:
                        // SHOULD be a PROTOCOL_VIOLATION; sakuya always does).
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

                // RFC 10069 §2.3: with multipath ACK is still processed, for path 0.
                if send_mp_ack && !self.cfg.multipath_negotiated() {
                    self.not_negotiated();
                } else if first_range > largest {
                    self.breaks(
                        "ACK range below packet number 0",
                        &[TransportErrorCode::FRAME_ENCODING_ERROR],
                    );
                } else {
                    self.effects.push(Effect::PathId(u64::from(tpid.get())));
                    self.effects.push(Effect::Ack(tpid, largest));
                    let known = self.paths.get(&tpid);
                    if guaranteed_unsent && known.is_some_and(|path| self.is_open(path)) {
                        self.effects.push(Effect::BreaksOnPath(
                            tpid,
                            "ACK for a packet that was not sent",
                            &[TransportErrorCode::PROTOCOL_VIOLATION],
                        ));
                    } else if known_largest.is_none() || mode % 5 != 0 {
                        // The range can have packet numbers that were not sent.
                        self.may_break(&[TransportErrorCode::PROTOCOL_VIOLATION]);
                    }
                    if self.sut_send_gen > self.current_send_gen {
                        // The peer lost the packets with the new keys.
                        self.may_break(&[TransportErrorCode::KEY_UPDATE_ERROR]);
                    }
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
                        self.current_send_gen = next_gen;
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
                        // Hostile: ACK a new-generation SUT packet using an OLD key (RFC 9001 §6.2: MAY be a KEY_UPDATE_ERROR).
                        // An endpoint that has the new keys can drop the packet instead
                        if self.current_send_gen > 0
                            && let Some(l) = self.paths.get(&pid).and_then(|p| p.sut_largest_pn)
                        {
                            let mut ack_fb = FrameBuf::new();
                            if self.cfg.multipath_negotiated() {
                                ack_fb.path_ack(u64::from(pid.get()), l, 0, 0, &[], None);
                            } else {
                                ack_fb.ack(l, 0, 0, &[], None);
                            }
                            self.effects.push(Effect::Ack(pid, l));
                            self.may_break(&[TransportErrorCode::KEY_UPDATE_ERROR]);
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
