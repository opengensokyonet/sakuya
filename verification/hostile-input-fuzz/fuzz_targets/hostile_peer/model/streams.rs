//! What the endpoint must and may do about the stream frames of the peer (R4).

use std::collections::{BTreeMap, BTreeSet};

use sakuya_wire_v1::{role::Role, transport_error::TransportErrorCode as Code};

use super::{Step, wire::SentPackets};

/// A frame of the peer that names a stream.
#[derive(Clone, Copy, Debug)]
pub enum StreamFrame {
    Stream {
        start: u64,
        end: u64,
        fin: bool,
    },
    /// RESET_STREAM, which has no reliable size, or RESET_STREAM_AT.
    Reset {
        code: u64,
        final_size: u64,
        reliable_size: u64,
    },
    StopSending,
    MaxStreamData,
    StreamDataBlocked,
}

/// What the peer sent on a stream. Some of it may not have arrived.
#[derive(Default, Debug)]
struct Sent {
    /// The highest offset that arrived in any case.
    least: u64,
    /// The highest offset that can have arrived.
    most: u64,
    /// The final size that arrived in any case.
    ended: Option<u64>,
    /// The final sizes that can have arrived.
    ends: BTreeSet<u64>,
    /// The octets that can have arrived, as ranges that do not touch.
    arrived: Vec<(u64, u64)>,
    /// The smallest reliable size of the resets that can have arrived.
    reset: Option<u64>,
    /// The error code of a reset that arrived in any case.
    code: Option<u64>,
    /// The error codes of the resets that can have arrived.
    codes: BTreeSet<u64>,
}

impl Sent {
    fn add(&mut self, start: u64, end: u64) {
        let (mut start, mut end) = (start, end);
        self.arrived.retain(|&(from, to)| {
            let apart = to < start || end < from;
            if !apart {
                start = start.min(from);
                end = end.max(to);
            }
            apart
        });
        self.arrived.push((start, end));
    }

    /// Whether the endpoint can have forgotten the stream: nothing is missing, or
    /// nobody reads it and its final size is known. It does not have to report
    /// errors on it any more (RFC 9000 §4.5).
    fn can_be_over(&self, let_go: bool) -> bool {
        if let_go && !self.ends.is_empty() {
            return true;
        }
        let complete = |size: u64| {
            size == 0
                || self
                    .arrived
                    .iter()
                    .any(|&(from, to)| from == 0 && to >= size)
        };
        self.reset.is_some_and(complete) || self.ends.iter().copied().any(complete)
    }
}

/// How many streams the application can have opened at most.
#[derive(Clone, Copy, Default, Debug)]
pub struct OpenedStreams {
    pub bidirectional: u64,
    pub unidirectional: u64,
}

pub struct PeerStreams {
    sut_role: Role,
    streams: BTreeMap<u64, Sent>,
    /// The streams that the application stopped reading.
    pub let_go: BTreeSet<u64>,
}

impl PeerStreams {
    pub fn new(sut_role: Role) -> Self {
        Self {
            sut_role,
            streams: BTreeMap::new(),
            let_go: BTreeSet::new(),
        }
    }

    /// The fewest and the most octets that count against the limit of the
    /// connection.
    fn total(&self) -> (u64, u64) {
        self.streams.values().fold((0, 0), |(least, most), stream| {
            (least + stream.least, most.saturating_add(stream.most))
        })
    }

    /// Whether the peer can have ended the stream at `offset`.
    pub fn can_end_at(&self, id: u64, offset: u64) -> bool {
        self.streams
            .get(&id)
            .is_some_and(|stream| stream.ends.contains(&offset))
    }

    pub fn judge(
        &mut self,
        id: u64,
        frame: StreamFrame,
        certain: bool,
        opened: OpenedStreams,
        sent: &SentPackets,
        step: &mut Step,
    ) {
        let own = (id & 1 == 1) == (self.sut_role == Role::Server);
        let one_way = id & 2 != 0;
        let receives = matches!(
            frame,
            StreamFrame::Stream { .. } | StreamFrame::Reset { .. } | StreamFrame::StreamDataBlocked
        );
        // RFC 9000 §19.4, §19.8, §19.13: on a stream that only sends.
        // §19.5, §19.10: on one that only receives.
        if one_way && own == receives {
            let codes: &[Code] = if own {
                &[Code::STREAM_STATE_ERROR]
            } else {
                &[Code::STREAM_STATE_ERROR, Code::STREAM_LIMIT_ERROR]
            };
            step.must("a frame for the other direction", codes);
            return;
        }
        let limits = &sent.limits;
        let index = id >> 2;
        // A stream that the endpoint used exists. Whether the others do is known
        // only when they cannot: then the frame can end the connection, or change
        // nothing where the RFC does not demand that it does.
        let mut doubtful = false;
        if own && one_way {
            if index >= opened.unidirectional {
                // RFC 9000 §19.5, §19.10.
                step.must(
                    "a frame for a stream not yet created",
                    &[Code::STREAM_STATE_ERROR],
                );
            } else if !sent.used(id) {
                step.may(&[Code::STREAM_STATE_ERROR]);
            }
            return;
        } else if own && !sent.used(id) {
            if index < opened.bidirectional {
                step.may(&[Code::STREAM_STATE_ERROR]);
                // RFC 9000 §19.8: STREAM ends the connection if the stream does not
                // exist, and has to keep to the limits if it does.
                doubtful = !matches!(frame, StreamFrame::Stream { .. });
            } else if matches!(
                frame,
                StreamFrame::Reset { .. } | StreamFrame::StreamDataBlocked
            ) {
                step.may(&[Code::STREAM_STATE_ERROR]);
                return;
            } else {
                // RFC 9000 §19.5, §19.8, §19.10.
                step.must(
                    "a frame for a stream not yet created",
                    &[Code::STREAM_STATE_ERROR],
                );
                return;
            }
        } else if !own && index >= limits.streams(id) {
            // RFC 9000 §4.6.
            step.must("a stream above the limit", &[Code::STREAM_LIMIT_ERROR]);
            return;
        }
        let (start, end, fin, reset) = match frame {
            StreamFrame::Stream { start, end, fin } => (start, end, fin, None),
            StreamFrame::Reset {
                code,
                final_size,
                reliable_size,
            } => (final_size, final_size, true, Some((code, reliable_size))),
            _ => return,
        };
        let (least, most) = self.total();
        let stream = self.streams.entry(id).or_default();
        let forgotten = doubtful || stream.can_be_over(self.let_go.contains(&id));
        let contradicts = |size: u64| end > size || fin && end != size;
        let changes = stream.ended.is_some_and(contradicts) || fin && end < stream.least;
        let over = end > limits.stream(id)
            || least.saturating_add(end.saturating_sub(stream.least)) > limits.max_data;
        if most.saturating_add(end.saturating_sub(stream.most)) > limits.max_data {
            step.may(&[Code::FLOW_CONTROL_ERROR]);
        }
        if stream.ends.iter().copied().any(contradicts) || fin && end < stream.most {
            step.may(&[Code::FINAL_SIZE_ERROR]);
        }
        if forgotten {
            step.may(&[
                Code::FLOW_CONTROL_ERROR,
                Code::FINAL_SIZE_ERROR,
                Code::STREAM_STATE_ERROR,
            ]);
        } else if over {
            // RFC 9000 §4.1.
            step.must(
                "more than the flow control allows",
                if changes {
                    &[Code::FLOW_CONTROL_ERROR, Code::FINAL_SIZE_ERROR]
                } else {
                    &[Code::FLOW_CONTROL_ERROR]
                },
            );
        } else if changes {
            // RFC 9000 §4.5: SHOULD. sakuya always does.
            step.must("another final size", &[Code::FINAL_SIZE_ERROR]);
        }
        if let Some((code, _)) = reset {
            // draft-ietf-quic-reliable-stream-reset-11 §5.2.
            if stream.code.is_some_and(|known| known != code) && !forgotten {
                step.must("another code of a reset", &[Code::STREAM_STATE_ERROR]);
            } else if stream.codes.iter().any(|known| *known != code) {
                step.may(&[Code::STREAM_STATE_ERROR]);
            }
        }
        stream.most = stream.most.max(end);
        // A stream that the endpoint forgot counts no further octets.
        if certain && !forgotten {
            stream.least = stream.least.max(end);
        }
        if let Some((code, reliable)) = reset {
            stream.codes.insert(code);
            if certain && !forgotten {
                stream.code.get_or_insert(code);
            }
            stream.reset = Some(stream.reset.map_or(reliable, |known| known.min(reliable)));
        } else {
            stream.add(start, end);
        }
        if fin {
            stream.ends.insert(end);
            if certain && !forgotten {
                stream.ended.get_or_insert(end);
            }
        }
    }
}
