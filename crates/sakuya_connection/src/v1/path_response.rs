//! The PATH_RESPONSE frames this side sends to the peer's PATH_CHALLENGE
//! frames (RFC 9000 §8.2.2).
//!
//! An endpoint that receives a PATH_CHALLENGE frame must answer with a
//! PATH_RESPONSE frame that echoes its data, on the network path the
//! challenge arrived on (§8.2.2, MUST); the response is not sent again when
//! it is lost (§13.3), as a new challenge comes instead, and a datagram that
//! carries it is expanded to at least 1200 bytes unless the
//! anti-amplification limit holds it (§8.2.1, §8.2.2).
//!
//! The frame dispatch keeps the data of each challenge in the link path the
//! packet arrived on ([`PendingPathResponse`]), in the order they arrived;
//! the sending call gathers one [`PathResponseIntent`] for each of them for
//! the link path's planner. A peer may send several challenges in a row to
//! guard against loss (§8.2.1), and each is answered, once; the responses
//! that fit share a packet. The responses go in 1-RTT packets only (§12.4,
//! Table 3), whatever the link path's role: a candidate sends them in its
//! probes, a `Settling` link path in its own packets. The frames are written
//! from the [`PendingPathResponse`], which forgets each challenge once its
//! response is written, and nothing is done when one is acknowledged or
//! lost.
//!
//! A link path keeps eight challenges at most, and one more drops the
//! oldest, which is then not answered. Congestion control and the
//! anti-amplification limit can hold the responses back while the peer goes
//! on challenging, and what it can make this side keep has to be bounded. The
//! newest are kept because they are the ones the peer most likely still
//! waits for; it challenges again when no response comes.
//!
//! On the active link path the first response of a packet is followed by a
//! PING, which makes the packet a non-probing one (§9.1): a peer that took a
//! copied packet from elsewhere for a migration and challenges its old path
//! from there switches back once it receives it (§9.3.3, SHOULD).

use alloc::collections::VecDeque;

use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_stream_v1::send_options::destination::Unfulfilled;
use sakuya_wire_v1::frame::write::InFlightClass;
use sakuya_wire_v1::frame::{PATH_DATA_LEN, path_response::PathResponseFrame, ping::PingFrame};

use super::component_events::PathResponsePendingChanged;
use crate::{
    component_event::Happened,
    feedback::InjectSummary,
    frame_source::{FrameSource, FrameSourceKind, IgnoredFeedback},
    send_strategy::{
        MinimumLengths, PathValidationFrame, SendIntent,
        ranked::{RankedIntent, SendPriority, SendRank},
    },
    write::{OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

/// A PATH_RESPONSE frame that echoes `data`, the data of the peer's
/// PATH_CHALLENGE, is to be sent on the link path whose content it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PathResponseIntent {
    data: [u8; PATH_DATA_LEN],
}

impl PathResponseIntent {
    /// The response to a PATH_CHALLENGE frame with `data`.
    pub const fn new(data: [u8; PATH_DATA_LEN]) -> Self {
        Self { data }
    }

    /// The data the response echoes.
    pub const fn data(&self) -> [u8; PATH_DATA_LEN] {
        self.data
    }

    /// The frame of the response.
    pub const fn frame(&self) -> PathResponseFrame {
        PathResponseFrame::new(self.data)
    }
}

impl SendIntent for PathResponseIntent {
    type SourceKey = [u8; PATH_DATA_LEN];
    type Class = InFlightClass;

    fn source_key(&self) -> [u8; PATH_DATA_LEN] {
        self.data()
    }

    fn min_lengths(&self) -> MinimumLengths {
        let len = self.frame().encoded_len();
        MinimumLengths {
            with_length: len,
            as_last: len,
        }
    }

    fn path_validation(&self) -> Option<PathValidationFrame> {
        Some(PathValidationFrame::Response)
    }
}

/// A response ranks with the challenges and holds its place: it must not be
/// delayed unless congestion control holds it back (RFC 9000 §8.2.2).
impl RankedIntent for PathResponseIntent {
    fn rank(&self) -> SendRank {
        SendRank {
            priority: SendPriority::PathValidation,
            holds_place: true,
        }
    }
}

/// What a PATH_RESPONSE frame written into a packet is remembered by:
/// nothing, as nothing is done when it is acknowledged or lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PathResponseSummary;

/// How many challenges a link path keeps awaiting their responses to be
/// written.
const KEPT_CHALLENGES: usize = 8;

/// The data of the PATH_CHALLENGE frames that arrived on a link path and are
/// not answered yet, oldest first, in the link path's node. Writing the
/// response to one forgets it; one more than eight drops the oldest.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PendingPathResponse(VecDeque<[u8; PATH_DATA_LEN]>);

impl PendingPathResponse {
    /// The data each response to send echoes, in the order the challenges
    /// arrived.
    pub fn data(&self) -> impl Iterator<Item = [u8; PATH_DATA_LEN]> + '_ {
        self.0.iter().copied()
    }

    /// A PATH_CHALLENGE with `data` arrived: its response is to be sent,
    /// after those of the challenges before it. What happened.
    pub(super) fn challenged(
        &mut self,
        data: [u8; PATH_DATA_LEN],
    ) -> Happened<PathResponsePendingChanged> {
        if self.0.len() == KEPT_CHALLENGES {
            self.0.pop_front();
        }
        self.0.push_back(data);
        Happened::new()
    }
}

/// The responses to send of a link path, as the frame source that writes
/// one of them, with a PING after it if asked for.
#[derive(Debug)]
pub(crate) struct PathResponseSource<'l> {
    pending: &'l mut PendingPathResponse,
    /// Whether a PING follows the response.
    ping: bool,
}

impl<'l> PathResponseSource<'l> {
    pub(super) fn new(pending: &'l mut PendingPathResponse, ping: bool) -> Self {
        Self { pending, ping }
    }
}

/// The frame is written when a challenge with the item's data waits, and the
/// oldest such one then no longer does; a lost one is not sent again (RFC
/// 9000 §13.3). A PING that does not fit after it is left out.
impl FrameSource for PathResponseSource<'_> {
    type Summary = PathResponseSummary;
    type Class = InFlightClass;
    type Item<'a> = [u8; PATH_DATA_LEN];

    fn supply<W, P, Idx>(
        &mut self,
        data: [u8; PATH_DATA_LEN],
        mut packet: OpenPacket<W, InFlightClass, P>,
    ) -> Supplied<W, InFlightClass, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<PathResponseSummary, Idx>,
        P: PacketPosition,
    {
        if let Some(waiting) = self.pending.0.iter().position(|waiting| *waiting == data)
            && packet
                .write_frame(
                    PathResponseFrame::new(data),
                    <SummaryOf<W>>::inject_summary(PathResponseSummary),
                )
                .is_ok()
        {
            self.pending.0.remove(waiting);
            if self.ping {
                // remembered by nothing either
                let _ = packet.write_frame(
                    PingFrame,
                    <SummaryOf<W>>::inject_summary(PathResponseSummary),
                );
            }
        }
        Supplied::Open(packet)
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, _: PathResponseSummary) {}

    fn lost(&mut self, _: PacketNumberSpaceKind, _: &PathResponseSummary) {}

    /// The response is the driver's content, which no strategy ends.
    fn unfulfilled(&mut self, _: [u8; PATH_DATA_LEN], _: Unfulfilled) {}
}

/// The PATH_RESPONSE frames, as a kind of frame source.
#[derive(Debug)]
pub enum PathResponseFrames {}

impl FrameSourceKind for PathResponseFrames {
    type Item<'a> = [u8; PATH_DATA_LEN];
    type Summary<I> = PathResponseSummary;
    /// Nothing is done when a frame comes back, and the source is found
    /// only in the link path's lineage.
    type Feedback = IgnoredFeedback<Self>;
}
