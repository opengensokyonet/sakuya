//! Stream, RESET_STREAM_AT, STOP_SENDING, and flow-control handlers.

use sakuya_wire_v1::transport_error::TransportErrorCode;

use super::super::{
    application::SutApplication,
    frames::{FrameBuf, stream_pattern_byte},
    harness::EstablishedSession,
    model::{Effect, ProtocolModel, StreamFrame},
};
use super::{Action, HostilePeer};

impl HostilePeer {
    fn stream_effect(&mut self, id: u64, frame: StreamFrame) {
        self.effects.push(Effect::Stream(id, frame));
    }

    pub(super) fn execute_stream_action(
        &mut self,
        action: &Action,
        session: &mut EstablishedSession,
        app: &mut SutApplication,
        model: &mut ProtocolModel,
    ) {
        match action {
            Action::SendStream {
                path_idx,
                stream_sel,
                dir_mode,
                offset_mode,
                len,
                fin,
                with_len,
            } => {
                let pid = self.select_path_id(*path_idx);
                let sid = self.peer_initiated_stream_id(*stream_sel, *dir_mode);
                let data_len = usize::from(*len % 64);
                let prev_highest = self.streams.get(&sid).map_or(0, |s| s.highest_end);
                let offset = match offset_mode % 6 {
                    0 => prev_highest,                                     // in-order append
                    1 => prev_highest.saturating_add(16),                  // out-of-order gap
                    2 => prev_highest.saturating_sub(8),                   // overlapping retransmit
                    3 => u64::from(self.cfg.initial_max_stream_data) + 64, // stream flow-control breach
                    4 => 0,                                                // start from 0
                    _ => prev_highest.saturating_add(u64::from(self.cfg.initial_max_data)),
                };
                let end = offset.saturating_add(data_len as u64);
                let mut fb = FrameBuf::new();
                let data: Vec<u8> = (0..data_len)
                    .map(|i| stream_pattern_byte(sid, offset.saturating_add(i as u64)))
                    .collect();
                fb.stream(
                    sid,
                    if offset == 0 && offset_mode & 0x08 == 0 {
                        None
                    } else {
                        Some(offset)
                    },
                    *with_len,
                    *fin,
                    &data,
                );
                let (start, fin) = (offset, *fin);
                self.stream_effect(sid, StreamFrame::Stream { start, end, fin });
                let st = self.streams.entry(sid).or_default();
                st.highest_end = st.highest_end.max(end);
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

            Action::SendResetStream {
                path_idx,
                stream_sel,
                dir_mode,
                err_code,
                final_mode,
            } => {
                let pid = self.select_path_id(*path_idx);
                let sid = self.peer_initiated_stream_id(*stream_sel, *dir_mode);
                let st = self.streams.entry(sid).or_default();
                let final_size = match final_mode % 4 {
                    0 => st.highest_end,
                    1 => st.highest_end.saturating_add(32),
                    2 => st.highest_end.saturating_sub(1),
                    _ => u64::from(self.cfg.initial_max_stream_data) + 128,
                };
                let mut fb = FrameBuf::new();
                fb.reset_stream(sid, u64::from(*err_code), final_size);
                self.stream_effect(
                    sid,
                    StreamFrame::Reset {
                        code: u64::from(*err_code),
                        final_size,
                        reliable_size: 0,
                    },
                );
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

            Action::SendResetStreamAt {
                path_idx,
                stream_sel,
                dir_mode,
                err_code,
                final_mode,
                reliable_mode,
            } => {
                let pid = self.select_path_id(*path_idx);
                let sid = self.peer_initiated_stream_id(*stream_sel, *dir_mode);
                let (prev_highest, prev_reliable) = self
                    .streams
                    .get(&sid)
                    .map_or((0, None), |s| (s.highest_end, s.reliable_size));
                let final_size = match final_mode % 4 {
                    0 => prev_highest.max(16),
                    1 => prev_highest,
                    2 => prev_highest.saturating_sub(4),
                    _ => u64::from(self.cfg.initial_max_stream_data) + 64,
                };
                let reliable_size = match reliable_mode % 5 {
                    0 => final_size / 2,                               // valid mid reliable size
                    1 => 0,                                            // lower to 0
                    2 => final_size,                                   // equal to final
                    3 => final_size.saturating_add(8),                 // INVALID: reliable > final
                    _ => prev_reliable.unwrap_or(0).saturating_add(8), // possibly increasing reliable_size
                };
                let mut fb = FrameBuf::new();
                fb.reset_stream_at(sid, u64::from(*err_code), final_size, reliable_size);
                if !self.cfg.sut_reset_stream_at {
                    self.breaks(
                        "RESET_STREAM_AT that the endpoint did not offer",
                        &[TransportErrorCode::FRAME_ENCODING_ERROR],
                    );
                } else if reliable_size > final_size {
                    self.breaks(
                        "RESET_STREAM_AT with a reliable size above the final size",
                        &[TransportErrorCode::FRAME_ENCODING_ERROR],
                    );
                } else {
                    self.stream_effect(
                        sid,
                        StreamFrame::Reset {
                            code: u64::from(*err_code),
                            final_size,
                            reliable_size,
                        },
                    );
                }
                let st = self.streams.entry(sid).or_default();
                st.reliable_size = Some(
                    st.reliable_size
                        .map_or(reliable_size, |r| r.min(reliable_size)),
                );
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

            Action::SendStopSending {
                path_idx,
                stream_sel,
                dir_mode,
                err_code,
            } => {
                let pid = self.select_path_id(*path_idx);
                let sid = self.peer_initiated_stream_id(*stream_sel, *dir_mode);
                let mut fb = FrameBuf::new();
                fb.stop_sending(sid, u64::from(*err_code));
                self.stream_effect(sid, StreamFrame::StopSending);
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

            Action::SendFlowControl {
                path_idx,
                kind,
                stream_sel,
                value_mode,
            } => {
                let pid = self.select_path_id(*path_idx);
                let sid = self.peer_initiated_stream_id(*stream_sel, 0);
                let val = match value_mode % 5 {
                    0 => 65_536 + u64::from(*value_mode) * 1024,
                    1 => 128 * 1024,
                    2 => 16,
                    3 => (1u64 << 60) + 1, // exceeds 2^60 for MAX_STREAMS / STREAMS_BLOCKED
                    _ => 32,
                };
                let mut fb = FrameBuf::new();
                match kind % 6 {
                    0 => {
                        fb.max_data(val);
                        model.sent.note_peer_max_data(val);
                    }
                    1 => {
                        fb.max_stream_data(sid, val);
                        model.sent.note_peer_max_stream_data(sid, val);
                        self.stream_effect(sid, StreamFrame::MaxStreamData);
                    }
                    2 => {
                        let bidi = value_mode & 0x80 == 0;
                        fb.max_streams(bidi, val);
                        if val > (1u64 << 60) {
                            self.breaks(
                                "MAX_STREAMS above 2^60",
                                &[TransportErrorCode::FRAME_ENCODING_ERROR],
                            );
                        }
                    }
                    3 => fb.data_blocked(val),
                    4 => {
                        fb.stream_data_blocked(sid, val);
                        self.stream_effect(sid, StreamFrame::StreamDataBlocked);
                    }
                    _ => {
                        let bidi = value_mode & 0x80 == 0;
                        fb.streams_blocked(bidi, val);
                        if val > (1u64 << 60) {
                            self.breaks(
                                "STREAMS_BLOCKED above 2^60",
                                &[
                                    TransportErrorCode::FRAME_ENCODING_ERROR,
                                    TransportErrorCode::STREAM_LIMIT_ERROR,
                                ],
                            );
                        }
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

            _ => unreachable!("unexpected action in execute_stream_action"),
        }
    }
}
