//! The peer of the compared sets, a server: which frames it may still send,
//! and the frames it makes up.

use alloc::collections::BTreeMap;

use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    frame::{
        data_blocked::DataBlockedFrame, max_stream_data::MaxStreamDataFrame,
        reset_stream::ResetStreamFrame, stop_sending::StopSendingFrame, stream::StreamFrame,
    },
    stream_count::StreamCount,
    stream_id::{Directionality, Initiator, StreamId},
};

use super::Random;

pub(super) fn v(value: u32) -> VarInt {
    VarInt::from_u32(value)
}

pub(super) fn count(value: u32) -> StreamCount {
    StreamCount::new(value.into()).expect("a small count")
}

fn id(value: u32) -> StreamId {
    StreamId::from(v(value))
}

/// The bytes of the peer's streams.
static SEVENS: [u8; 64] = [7; 64];

/// What the set grants the peer at first: bytes of each stream the set
/// opens, of each bidirectional and of each unidirectional stream the peer
/// opens, and streams of each directionality.
pub(super) const OPENED_HERE: u32 = 70;
pub(super) const OPENED_BY_PEER: u32 = 100;
pub(super) const UNIDIRECTIONAL: u32 = 60;
pub(super) const STREAMS: u32 = 2;

/// What the peer sent on one stream.
#[derive(Default)]
struct Sent {
    highest: u32,
    final_size: Option<u32>,
}

/// The peer's side of the streams.
pub(super) struct Peer {
    sent: BTreeMap<StreamId, Sent>,
    /// The limits of the streams that MAX_STREAM_DATA raised.
    stream_limits: BTreeMap<StreamId, u32>,
    bidirectional: u32,
    unidirectional: u32,
    /// The bytes the peer may still send on the connection, and the limit it
    /// was given last.
    credit: u32,
    limit: u32,
    /// The streams the set opened.
    opened_here: Vec<StreamId>,
}

impl Peer {
    pub(super) fn new(credit: u32) -> Self {
        Self {
            sent: BTreeMap::new(),
            stream_limits: BTreeMap::new(),
            bidirectional: STREAMS,
            unidirectional: STREAMS,
            credit,
            limit: credit,
            opened_here: Vec::new(),
        }
    }

    /// The set opened `stream`.
    pub(super) fn opened(&mut self, stream: StreamId) {
        self.opened_here.push(stream);
    }

    /// The peer read MAX_STREAM_DATA.
    pub(super) fn stream_limit(&mut self, stream: StreamId, limit: VarInt) {
        let limit = u32::try_from(limit.get()).expect("a small limit");
        self.stream_limits.insert(stream, limit);
    }

    /// The peer read MAX_DATA.
    pub(super) fn connection_limit(&mut self, limit: VarInt) {
        let limit = u32::try_from(limit.get()).expect("a small limit");
        self.credit += limit.saturating_sub(self.limit);
        self.limit = self.limit.max(limit);
    }

    /// The peer read MAX_STREAMS.
    pub(super) fn streams_limit(&mut self, directionality: Directionality, limit: StreamCount) {
        let limit = u32::try_from(limit.get()).expect("a small limit");
        match directionality {
            Directionality::Bidirectional => self.bidirectional = limit,
            Directionality::Unidirectional => self.unidirectional = limit,
        }
    }

    /// A stream the peer may send on, or, rarely, one beyond its limit.
    fn sendable(&self, random: &mut Random) -> StreamId {
        let beyond = u32::from(random.one_in(300));
        let here: Vec<_> = self
            .opened_here
            .iter()
            .filter(|stream| stream.directionality() == Directionality::Bidirectional)
            .collect();
        match random.below(3) {
            0 if !here.is_empty() => *here[random.pick(here.len())],
            1 => id(4 * random.below(self.unidirectional + beyond) + 3),
            _ => id(4 * random.below(self.bidirectional + beyond) + 1),
        }
    }

    /// A stream the set may send on: one it opened, or a bidirectional one
    /// the peer may open.
    pub(super) fn receivable(&self, random: &mut Random) -> StreamId {
        if self.opened_here.is_empty() || random.one_in(3) {
            id(4 * random.below(self.bidirectional) + 1)
        } else {
            self.opened_here[random.pick(self.opened_here.len())]
        }
    }

    /// Any stream either side may have opened.
    pub(super) fn any(&self, random: &mut Random) -> StreamId {
        if random.one_in(2) {
            self.receivable(random)
        } else {
            id(4 * random.below(self.unidirectional) + 3)
        }
    }

    /// How far the peer may send on `stream` now.
    fn end(&self, stream: StreamId) -> u32 {
        let granted = match (stream.initiator(), stream.directionality()) {
            (Initiator::Client, _) => OPENED_HERE,
            (Initiator::Server, Directionality::Bidirectional) => OPENED_BY_PEER,
            (Initiator::Server, Directionality::Unidirectional) => UNIDIRECTIONAL,
        };
        let limit = self.stream_limits.get(&stream).copied().unwrap_or(granted);
        let highest = self.sent.get(&stream).map_or(0, |sent| sent.highest);
        limit.min(highest + self.credit)
    }

    /// The peer sent `stream` up to `end`, its last byte if `last`.
    fn note(&mut self, stream: StreamId, end: u32, last: bool) {
        let sent = self.sent.entry(stream).or_default();
        let more = end.saturating_sub(sent.highest);
        sent.highest += more;
        if last {
            sent.final_size = Some(end);
        }
        self.credit = self.credit.saturating_sub(more);
    }

    /// The next data of a stream, some of it again, or some of it after a
    /// gap; rarely beyond a limit or the end of the stream.
    pub(super) fn data(&mut self, random: &mut Random) -> StreamFrame<&'static [u8]> {
        let stream = self.sendable(random);
        let most = self.end(stream);
        let sent = self.sent.entry(stream).or_default();
        let (highest, final_size) = (sent.highest, sent.final_size);
        let mut offset = match random.below(8) {
            0 => 0,
            1 => random.below(highest + 1),
            2 => highest + random.below(6),
            _ => highest,
        };
        let mut end = offset + random.below(40);
        if !random.one_in(300) {
            end = end.min(final_size.unwrap_or(most).min(most.max(highest)));
            offset = offset.min(end);
        }
        let fin = final_size.map_or_else(|| end >= highest && random.one_in(5), |last| end == last);
        self.note(stream, end, fin);
        let field = (offset > 0).then(|| VarIntField::shortest(v(offset)));
        let len = (end - offset) as usize;
        StreamFrame::new(VarIntField::shortest(stream), field, &SEVENS[..len], fin)
            .expect("a short frame")
            .into_without_length()
            .into()
    }

    pub(super) fn reset(&mut self, random: &mut Random) -> ResetStreamFrame {
        let stream = self.sendable(random);
        let most = self.end(stream);
        let sent = self.sent.entry(stream).or_default();
        let highest = sent.highest;
        let final_size = sent
            .final_size
            .unwrap_or_else(|| (highest + random.below(20)).min(most.max(highest)));
        self.note(stream, final_size, true);
        ResetStreamFrame::new(
            VarIntField::shortest(stream),
            VarIntField::shortest(ApplicationErrorCode::new(v(2))),
            VarIntField::shortest(v(final_size)),
        )
    }

    /// The peer is blocked at its limit, or, now and then, was at a lower one.
    pub(super) fn data_blocked(&self, random: &mut Random) -> DataBlockedFrame {
        let below = if random.one_in(4) { 10 } else { 0 };
        DataBlockedFrame::new(VarIntField::shortest(v(self.limit - below)))
    }

    pub(super) fn stop(&self, random: &mut Random) -> StopSendingFrame {
        StopSendingFrame::new(
            VarIntField::shortest(self.receivable(random)),
            VarIntField::shortest(ApplicationErrorCode::new(v(3))),
        )
    }

    pub(super) fn max_stream_data(&self, random: &mut Random) -> MaxStreamDataFrame {
        MaxStreamDataFrame::new(
            VarIntField::shortest(self.receivable(random)),
            VarIntField::shortest(v(20 + random.below(300))),
        )
    }
}
