//! Multipath control, DATAGRAM, special/raw, network impairment, clock, and app handlers.

use bytes::Bytes;
use core::time::Duration;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::{role::Role, transport_error::TransportErrorCode};

use super::super::{
    application::SutApplication, frames::FrameBuf, harness::EstablishedSession, memory,
    model::ProtocolModel,
};
use super::{Action, HostilePeer, PathWireState};

impl HostilePeer {
    pub(super) fn execute_ext_and_env_action(
        &mut self,
        action: &Action,
        session: &mut EstablishedSession,
        app: &mut SutApplication,
        model: &mut ProtocolModel,
    ) {
        match action {
            Action::SendMultipathControl {
                path_idx,
                kind,
                target_path,
                arg,
            } => {
                let pid = self.select_path_id(*path_idx);
                let raw_tpid: u64 = match target_path % 5 {
                    0 => 0,
                    1 => 1,
                    2 => 2,
                    3 => 10,               // above max_path_id
                    _ => (1u64 << 32) + 1, // > 2^32 - 1 -> PROTOCOL_VIOLATION
                };
                let mut fb = FrameBuf::new();
                match kind % 6 {
                    0 => {
                        fb.path_abandon(raw_tpid, u64::from(*arg));
                        if raw_tpid <= u64::from(u32::MAX) {
                            let tp = PathId::new(raw_tpid as u32);
                            model.note_path_abandon_sent(tp);
                            if let Some(p) = self.paths.get_mut(&tp) {
                                p.abandoned = true;
                            }
                        }
                    }
                    1 => {
                        let seq = self
                            .paths
                            .get(&PathId::new((raw_tpid as u32).min(4)))
                            .map_or(0, |p| p.status_seq);
                        if let Some(p) = self.paths.get_mut(&PathId::new((raw_tpid as u32).min(4)))
                        {
                            p.status_seq = p.status_seq.saturating_add(1);
                        }
                        fb.path_status_backup(raw_tpid, seq);
                    }
                    2 => {
                        let seq = u64::from(*arg % 8);
                        fb.path_status_available(raw_tpid, seq);
                    }
                    3 => fb.max_path_id(raw_tpid),
                    4 => fb.paths_blocked(raw_tpid),
                    _ => fb.path_cids_blocked(raw_tpid, u64::from(*arg)),
                }

                if !self.cfg.multipath_negotiated() {
                    self.require_or_allow_close(
                        model,
                        pid,
                        "multipath control frame without multipath",
                        &[
                            TransportErrorCode::FRAME_ENCODING_ERROR,
                            TransportErrorCode::PROTOCOL_VIOLATION,
                        ],
                    );
                } else if raw_tpid > u64::from(u32::MAX) {
                    self.require_or_allow_close(
                        model,
                        pid,
                        "multipath Path ID > 2^32 - 1",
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

            Action::SendDatagram {
                path_idx,
                with_len,
                size_mode,
                fill,
            } => {
                let pid = self.select_path_id(*path_idx);
                let data_len = match size_mode % 4 {
                    0 => 0,
                    1 => 32,
                    2 => 140, // exceeds 128-byte limit when sut_datagram_limit == Some(128)
                    _ => 1150,
                };
                let mut fb = FrameBuf::new();
                let payload = vec![*fill; data_len];
                fb.datagram(*with_len, &payload);
                let frame_len = fb.len();
                let sut_limit = self.cfg.sut_datagram_limit.unwrap_or(0);
                if sut_limit == 0 || frame_len > usize::from(sut_limit) {
                    self.require_or_allow_close(
                        model,
                        pid,
                        "DATAGRAM sent when not advertised or exceeding limit",
                        &[TransportErrorCode::PROTOCOL_VIOLATION],
                    );
                } else {
                    app.record_valid_datagram(memory::paused(|| Bytes::from(payload)));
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

            Action::SendSpecial {
                path_idx,
                kind,
                arg,
            } => {
                let pid = self.select_path_id(*path_idx);
                let mut fb = FrameBuf::new();
                let mut reserved = 0u8;
                let mut clear_fixed_bit = false;
                let mut pn_override = None;
                match kind % 13 {
                    0 => fb.ping(),
                    1 => {
                        fb.padding(usize::from(*arg % 32) + 1);
                        fb.ping();
                    }
                    2 => {
                        // Non-zero reserved bits in short header (RFC 9000 §17.3.1 -> PROTOCOL_VIOLATION)
                        fb.ping();
                        reserved = 1 + (*arg % 3);
                        self.require_or_allow_close(
                            model,
                            pid,
                            "non-zero short-header reserved bits",
                            &[TransportErrorCode::PROTOCOL_VIOLATION],
                        );
                    }
                    3 => {
                        // Empty 1-RTT payload (RFC 9000 §12.4 -> PROTOCOL_VIOLATION)
                        self.require_or_allow_close(
                            model,
                            pid,
                            "empty 1-RTT packet payload",
                            &[TransportErrorCode::PROTOCOL_VIOLATION],
                        );
                    }
                    4 => {
                        // HANDSHAKE_DONE: forbidden for server SUT (RFC 9000 §19.20)
                        fb.handshake_done();
                        if self.cfg.sut_role == Role::Server {
                            self.require_or_allow_close(
                                model,
                                pid,
                                "HANDSHAKE_DONE sent to server",
                                &[TransportErrorCode::PROTOCOL_VIOLATION],
                            );
                        }
                    }
                    5 => {
                        // NEW_TOKEN: forbidden for server SUT, empty token -> FRAME_ENCODING_ERROR
                        let tok = if *arg & 1 == 0 { &[][..] } else { b"fuzz-tok" };
                        fb.new_token(tok);
                        if tok.is_empty() {
                            self.require_or_allow_close(
                                model,
                                pid,
                                "empty NEW_TOKEN",
                                &[TransportErrorCode::FRAME_ENCODING_ERROR],
                            );
                        } else if self.cfg.sut_role == Role::Server {
                            self.require_or_allow_close(
                                model,
                                pid,
                                "NEW_TOKEN sent to server",
                                &[TransportErrorCode::PROTOCOL_VIOLATION],
                            );
                        }
                    }
                    6 => {
                        // 1-RTT CRYPTO carrying TLS KeyUpdate handshake message (RFC 9001 §6 -> CRYPTO_ERROR 0x010a)
                        fb.crypto(u64::from(*arg % 4) * 5, &[0x18, 0x00, 0x00, 0x01, 0x00]);
                        model.note_crypto_frame_delivered();
                    }
                    7 => {
                        // Peer CONNECTION_CLOSE (transport)
                        fb.connection_close_transport(u64::from(*arg), 0, b"peer-bye");
                        model.note_peer_close_sent(self.is_path_deliverable_now(pid));
                    }
                    8 => {
                        // Peer CONNECTION_CLOSE (application)
                        fb.connection_close_app(u64::from(*arg), b"peer-app-bye");
                        model.note_peer_close_sent(self.is_path_deliverable_now(pid));
                    }
                    9 => {
                        // Short header with Fixed Bit = 0 (RFC 9000 §17.3.1 -> silently ignored).
                        fb.unknown_frame();
                        clear_fixed_bit = true;
                    }
                    10 => {
                        // Non-shortest varint frame type (2-byte PING -> PROTOCOL_VIOLATION).
                        fb.non_shortest_ping();
                        self.require_or_allow_close(
                            model,
                            pid,
                            "non-shortest frame type encoding",
                            &[TransportErrorCode::PROTOCOL_VIOLATION],
                        );
                    }
                    11 => {
                        // Unknown frame type 0x1f -> FRAME_ENCODING_ERROR.
                        fb.unknown_frame();
                        self.require_or_allow_close(
                            model,
                            pid,
                            "unknown frame type 0x1f",
                            &[TransportErrorCode::FRAME_ENCODING_ERROR],
                        );
                    }
                    _ => {
                        // Duplicate PN carrying unknown frame 0x1f: duplicate-packet filter
                        // MUST drop before frame parsing (no error allowed). Only use a PN
                        // confirmed admitted by the SUT, at a synchronized key generation.
                        if self.current_send_gen == self.sut_recv_gen
                            && let Some(dup_pn) =
                                self.paths.get(&pid).and_then(|p| p.last_admitted_pn)
                        {
                            fb.unknown_frame();
                            pn_override = Some(dup_pn);
                        } else {
                            fb.ping();
                        }
                    }
                }
                self.send_packet_with_opts(
                    session,
                    app,
                    model,
                    pid,
                    None,
                    self.current_send_gen,
                    None,
                    reserved,
                    clear_fixed_bit,
                    pn_override,
                    fb.as_slice(),
                    false,
                );
            }

            Action::SendRawBytes {
                path_idx,
                reserved,
                corrupt_tag,
                bytes,
            } => {
                let pid = self.select_path_id(*path_idx);
                let mut fb = FrameBuf::new();
                fb.raw(bytes);
                if *corrupt_tag {
                    if self.is_path_deliverable_now(pid) {
                        model.note_aead_auth_failure();
                    } else {
                        model.allow_error(TransportErrorCode::AEAD_LIMIT_REACHED);
                    }
                } else {
                    model.note_raw_bytes_delivered();
                    app.disable_payload_verification();
                    if *reserved != 0 {
                        self.require_or_allow_close(
                            model,
                            pid,
                            "non-zero reserved bits on raw packet",
                            &[TransportErrorCode::PROTOCOL_VIOLATION],
                        );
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
                    *reserved,
                    fb.as_slice(),
                    *corrupt_tag,
                );
            }

            Action::ImpairNetwork { kind, arg } => match kind % 5 {
                0 => {
                    self.drop_next_sut_batch = true;
                }
                1 => {
                    self.delay_next_peer_packet_ms = 10 + u64::from(*arg % 150);
                }
                2 => {
                    self.flush_delayed(session, app, model);
                }
                3 => {
                    // Duplicate/replay last packet verbatim (SUT must deduplicate silently).
                    if let Some((link_idx, raw)) = self.last_sent_raw.clone() {
                        let link = self.links[link_idx % self.links.len()].clone();
                        session.deliver_to_sut(&raw, &link);
                        self.step_and_process(session, app, model);
                    }
                }
                _ => {
                    // Replay last packet with one flipped ciphertext byte (may fail routing or AEAD).
                    if let Some((link_idx, mut raw)) = self.last_sent_raw.clone()
                        && !raw.is_empty()
                    {
                        let pos = usize::from(*arg) % raw.len();
                        raw[pos] ^= 0x01;
                        model.allow_error(TransportErrorCode::AEAD_LIMIT_REACHED);
                        let link = self.links[link_idx % self.links.len()].clone();
                        session.deliver_to_sut(&raw, &link);
                        self.step_and_process(session, app, model);
                    }
                }
            },

            Action::AdvanceClock { mode, amount } => {
                let delta = match mode % 3 {
                    0 => Duration::from_millis(1 + u64::from(*amount % 50)),
                    1 => Duration::from_millis(100 + u64::from(*amount) * 8),
                    _ => {
                        model.note_idle_advance();
                        Duration::from_millis(u64::from(self.cfg.max_idle_timeout_ms) + 200)
                    }
                };
                session.advance_time(delta);
                self.silent_clock_elapsed = self.silent_clock_elapsed.saturating_add(delta);
                if self.silent_clock_elapsed
                    >= Duration::from_millis(u64::from(self.cfg.max_idle_timeout_ms))
                {
                    model.note_idle_advance();
                }
                self.flush_delayed(session, app, model);
                self.step_and_process(session, app, model);
            }

            Action::AppStream {
                kind,
                idx,
                arg1,
                arg2,
            } => {
                let i = usize::from(*idx);
                match kind % 10 {
                    0 => app.try_open_stream(*arg1 & 1 == 0),
                    1 => app.start_open_stream_wait(*arg1 & 1 == 0),
                    2 => app.cancel_open_stream_wait(*arg1 & 1 == 0),
                    3 => app.write_stream(i, usize::from(*arg1) * 4 + 1, *arg2),
                    4 => app.cancel_write(i),
                    5 => {
                        app.close_or_reset_writer(i, *arg1, u32::from(*arg2), u64::from(*arg2) * 4)
                    }
                    6 => app.drop_writer(i),
                    7 => app.read_stream(i, usize::from(*arg1) * 8 + 16),
                    8 => app.stop_or_abort_reader(i, *arg1 & 1 != 0, u32::from(*arg2)),
                    _ => app.drop_reader(i),
                }
                self.step_and_process(session, app, model);
            }

            Action::AppDatagram { kind, arg } => {
                match kind % 4 {
                    0 => {
                        let len = usize::from(*arg % 128);
                        let payload = memory::paused(|| Bytes::from(vec![*arg; len]));
                        app.send_datagram(payload, *arg & 1 == 0);
                    }
                    1 => app.act_datagram_ticket(usize::from(*arg), true),
                    2 => app.act_datagram_ticket(usize::from(*arg), false),
                    _ => app.recv_datagram(),
                }
                self.step_and_process(session, app, model);
            }

            Action::AppMultipath { kind, path_id, arg } => {
                let pid = PathId::new(u32::from(*path_id % 3));
                match kind % 4 {
                    0 => {
                        let link_idx = 2 + usize::from(*arg & 1);
                        let link = self.links[link_idx % self.links.len()].clone();
                        if let Some(opened_pid) = app.try_open_path(link, *arg & 2 != 0) {
                            self.paths
                                .entry(opened_pid)
                                .and_modify(|p| {
                                    p.link_idx = link_idx;
                                    p.sut_opened = true;
                                })
                                .or_insert_with(|| {
                                    PathWireState::new_for_extra_path(link_idx, true)
                                });
                        }
                    }
                    1 => app.set_path_status(pid, *arg & 1 != 0),
                    2 => {
                        model.note_local_path_abandon();
                        app.abandon_path(pid, u32::from(*arg));
                    }
                    _ => app.await_path_validation(pid),
                }
                self.step_and_process(session, app, model);
            }

            Action::RepeatLast { .. } => {}
            _ => unreachable!("unexpected action in execute_ext_and_env_action"),
        }
    }
}
