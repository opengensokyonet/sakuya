//! What QUIC version 1 sends through the send strategy: acknowledgments of
//! each packet number space, PING requests and timeout probes, the retirement of
//! the peer's connection IDs, the CRYPTO data of each encryption level, a
//! server's HANDSHAKE_DONE, the frames of the streams, the disclosure of
//! this side's connection IDs, the response to the peer's PATH_CHALLENGE,
//! the datagram size probe, this side's PATH_CHALLENGE and a server's
//! NEW_TOKEN, as send intents,
//! the items a packet of each kind may carry, and the frame sources that
//! write them.

use crate::v1::state_choices::StateChoices;
use core::{cell::Cell, fmt, marker::PhantomData, time::Duration};
use sakuya_wire_v1::frame::write::{AckOnlyClass, DelimitedFrame, FlightClass, InFlightClass};

use kasen_handshake::crypto_stream::CryptoLevel;
use nitori_hetero::{
    list::List,
    sum::{Sum, Sum4, Sum6, Sum7},
};
use sakuya_recovery_v1::{
    ack_obligation::AckDue,
    packet_number_space::PacketNumberSpaceKind,
    pto::{ProbeCount, SecondProbe},
    receive_journals::{ReceiveJournals, ReceivedEcnCounts},
};
use sakuya_stream_v1::send_options::{destination::Unfulfilled, urgency::Urgency};
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use sakuya_wire_v1::connection_id::{ConnectionId, StatelessResetToken};
use sakuya_wire_v1::frame::{
    ack::{AckFrame, EcnCounts},
    handshake_done::HandshakeDoneFrame,
    ping::PingFrame,
    retire_connection_id::RetireConnectionIdFrame,
};
use sakuya_wire_v1::packet_number::PacketNumber;

use super::{
    CloseCauseOf, Part,
    component_events::ProbePingsChanged,
    crypto::send::{CryptoSendBuffer, CryptoSender},
    feedback::{AckSummary, CryptoSummary, HandshakeDoneSummary, ProbePingSummary},
    new_token::{NewTokenIntent, NewTokenSummary},
    path_response::{PathResponseFrames, PathResponseIntent},
    path_validation::{PathChallengeFrames, PathChallengeIntent},
    pmtu_probe::{PmtuProbeFrames, PmtuProbeIntent},
    streams::send::{
        DataBlockedFrames, MaxDataFrames, MaxStreamDataFrames, MaxStreamsFrames, ResetStreamFrames,
        StopSendingFrames, StreamDataBlockedFrames, StreamFrames, StreamIntent, StreamIntentKey,
        StreamsBlockedFrames,
    },
};
use crate::{
    component_event::Happened,
    connection_id::local::{NewConnectionIdIntent, NewConnectionIdSummary},
    error::ConnectionErrorsOf,
    feedback::InjectSummary,
    frame_source::{
        FrameSource, FrameSourceItemsOf, FrameSourceKind, FrameSourcePart, HandshakePacket,
        IgnoredFeedback, InitialPacket, OneRttPacket, OneRttProbePacket, PacketKind,
        PartsFrameSources, SettlingProbePacket, ZeroRttPacket,
    },
    send_strategy::{
        FrameSourceSet, MinimumLengths, PathValidationFrame, PlannedPacketKind, SendIntent,
        SendIntentPart, SendIntentsOf, SendStrategyTypes,
        ranked::{RankedIntent, SendPriority, SendRank},
    },
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    write::{OpenPacket, PacketPosition, PacketWriting, PaddingFrames, SummaryOf, Supplied},
};

mod longer_ack;
#[doc(hidden)]
pub mod pending_driver;

/// The exponent the ACK Delay of this endpoint's ACK frames is encoded
/// with: the default, as this endpoint does not send the
/// `ack_delay_exponent` transport parameter (RFC 9000 §18.2).
const ACK_DELAY_EXPONENT: u32 = 3;

/// Names for the frame sources used in send tests.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum FrameSourceId {
    /// The ACK frames of a packet number space.
    Ack(PacketNumberSpaceKind),
    /// The PING that a probe timeout of a packet number space sends.
    ProbePing(PacketNumberSpaceKind),
    /// The RETIRE_CONNECTION_ID frames of the destination connection ID
    /// strategy.
    RetireConnectionId,
    /// The CRYPTO frames of an encryption level.
    Crypto(CryptoLevel),
    /// A server's HANDSHAKE_DONE frame.
    HandshakeDone,
    /// The STREAM frames of the streams.
    Stream,
    /// The RESET_STREAM frames of the streams.
    ResetStream,
    /// The STOP_SENDING frames of the streams.
    StopSending,
    /// The MAX_DATA frames of the connection.
    MaxData,
    /// The MAX_STREAM_DATA frames of the streams.
    MaxStreamData,
    /// The MAX_STREAMS frames of the peer's streams.
    MaxStreams,
    /// The DATA_BLOCKED frames of the connection.
    DataBlocked,
    /// The STREAM_DATA_BLOCKED frames of the streams.
    StreamDataBlocked,
    /// The STREAMS_BLOCKED frames of this side's streams.
    StreamsBlocked,
    /// The NEW_CONNECTION_ID frames of the local connection ID strategy.
    NewConnectionId,
    /// The PATH_RESPONSE frames to the peer's challenges.
    PathResponse,
    /// The PING of a link path's datagram size probe.
    PmtuProbe,
    /// The PATH_CHALLENGE frames of a link path's path validation.
    PathChallenge,
    /// A server's NEW_TOKEN frames.
    NewToken,
}

/// An ACK frame is due in a packet number space, or wanted in a packet of
/// it sent anyway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AckIntent {
    space: PacketNumberSpaceKind,
    shortest: usize,
    piggyback: bool,
}

impl AckIntent {
    /// An ACK frame is due in `space`, and the shortest one the receive
    /// journals of the space give is `shortest` bytes.
    pub fn new(space: PacketNumberSpaceKind, shortest: usize) -> Self {
        Self {
            space,
            shortest,
            piggyback: false,
        }
    }

    /// An ACK frame is wanted in a packet of `space` sent anyway, but not
    /// due: it only rides along ([`SendIntent::only_piggybacks`]). The
    /// shortest one is `shortest` bytes.
    pub fn piggyback(space: PacketNumberSpaceKind, shortest: usize) -> Self {
        Self {
            space,
            shortest,
            piggyback: true,
        }
    }

    /// The packet number space.
    pub fn space(&self) -> PacketNumberSpaceKind {
        self.space
    }
}

impl SendIntent for AckIntent {
    type SourceKey = PacketNumberSpaceKind;
    type Class = AckOnlyClass;

    fn source_key(&self) -> PacketNumberSpaceKind {
        self.space
    }

    fn min_lengths(&self) -> MinimumLengths {
        MinimumLengths {
            with_length: self.shortest,
            as_last: self.shortest,
        }
    }

    fn only_piggybacks(&self) -> bool {
        self.piggyback
    }
}

/// The shortest ACK frame `journals` give: the first range only, with no
/// ACK Delay, and the ECN counts unless they are all zero; `None` when
/// nothing was received.
///
/// The ACK frame source writes no more than this when the packet has room
/// for nothing longer, so an intent that needs this much is never planned
/// for a packet its frame does not fit.
pub fn shortest_ack_frame<I: Copy>(journals: &ReceiveJournals<I>) -> Option<usize> {
    let first = journals.ranges().first()?;
    let largest = first.end().to_var_int();
    let smallest = first.start().to_var_int();
    // Frame Type (ACK or ACK_ECN), a zero ACK Delay and a zero ACK Range
    // Count occupy one byte each.
    let ecn = ecn_counts(journals).map_or(0, |counts| {
        counts.ect0.encoded_len() + counts.ect1.encoded_len() + counts.ce.encoded_len()
    });
    Some(
        3 + VarIntWidth::shortest(largest).encoded_len()
            + VarIntWidth::shortest(largest.saturating_sub(smallest)).encoded_len()
            + ecn,
    )
}

/// The ECN counts an ACK frame carries: none until a packet arrived with
/// an ECN codepoint other than Not-ECT.
///
/// Counts that are all zero report no marking: a peer that marked a packet
/// the frame newly acknowledges fails ECN validation whether they are zero
/// or absent (RFC 9000 §13.4.2.1). nginx (as of 1.29.4) closes the
/// connection on an ACK frame with ECN counts, so they are left out until
/// they tell the peer something. The counts only grow, so once an ACK frame
/// of a packet number space carried them, every later one does.
fn ecn_counts<I: Copy>(journals: &ReceiveJournals<I>) -> Option<EcnCounts> {
    journals
        .ecn_counts()
        .filter(|counts| **counts != ReceivedEcnCounts::default())
        .map(|counts| EcnCounts {
            ect0: var_int(counts.ect0),
            ect1: var_int(counts.ect1),
            ce: var_int(counts.ce),
        })
}

pub(in crate::v1) fn shortest_frame<I: Copy>(journals: &ReceiveJournals<I>) -> Option<AckFrame> {
    let first = journals.ranges().first()?.clone();
    AckFrame::from_packet_ranges([first], var_int(0), ecn_counts(journals)).ok()
}

/// A due ACK frame holds its place; one that rides along does not, as no
/// datagram waits for it.
impl RankedIntent for AckIntent {
    fn rank(&self) -> SendRank {
        SendRank {
            priority: SendPriority::Acknowledgment,
            holds_place: !self.piggyback,
        }
    }
}

/// A PING for a probe timeout (RFC 9002 §6.2.4) or a component's
/// request on the active link path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProbePingIntent {
    space: PacketNumberSpaceKind,
    one_rtt_only: bool,
}

impl ProbePingIntent {
    /// A timeout probe of `space`.
    pub fn new(space: PacketNumberSpaceKind) -> Self {
        Self {
            space,
            one_rtt_only: false,
        }
    }

    /// The packet number space.
    pub fn space(&self) -> PacketNumberSpaceKind {
        self.space
    }
}

impl SendIntent for ProbePingIntent {
    type SourceKey = PacketNumberSpaceKind;
    type Class = InFlightClass;

    fn source_key(&self) -> PacketNumberSpaceKind {
        self.space
    }

    fn min_lengths(&self) -> MinimumLengths {
        MinimumLengths {
            with_length: 1,
            as_last: 1,
        }
    }
}

impl RankedIntent for ProbePingIntent {
    fn rank(&self) -> SendRank {
        SendRank {
            priority: SendPriority::Control,
            holds_place: true,
        }
    }
}

/// A connection ID the peer issued is retired: a RETIRE_CONNECTION_ID
/// frame with its sequence number is to be sent (RFC 9000 §19.16), and sent
/// again with the same sequence number while its packets are lost
/// (RFC 9000 §13.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RetireConnectionIdIntent {
    sequence: u64,
}

impl RetireConnectionIdIntent {
    /// The connection ID numbered `sequence` is retired.
    pub fn new(sequence: u64) -> Self {
        Self { sequence }
    }

    /// The sequence number of the connection ID retired.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The frame that retires the connection ID.
    pub fn frame(&self) -> RetireConnectionIdFrame {
        RetireConnectionIdFrame::new(var_int(self.sequence))
    }
}

impl SendIntent for RetireConnectionIdIntent {
    type SourceKey = u64;
    type Class = InFlightClass;

    fn source_key(&self) -> u64 {
        self.sequence()
    }

    fn min_lengths(&self) -> MinimumLengths {
        let len = self.frame().encoded_len();
        MinimumLengths {
            with_length: len,
            as_last: len,
        }
    }
}

impl RankedIntent for RetireConnectionIdIntent {
    fn rank(&self) -> SendRank {
        SendRank {
            priority: SendPriority::Control,
            holds_place: true,
        }
    }
}

impl SendIntent for NewConnectionIdIntent {
    type SourceKey = u64;
    type Class = InFlightClass;

    fn source_key(&self) -> u64 {
        self.sequence()
    }

    /// The frame with the longest connection ID there is: the intent does
    /// not say how long the connection ID is.
    fn min_lengths(&self) -> MinimumLengths {
        let len = longest_new_connection_id_frame(self.sequence());
        MinimumLengths {
            with_length: len,
            as_last: len,
        }
    }
}

/// The length of the NEW_CONNECTION_ID frame numbered `sequence` with
/// Retire Prior To 0 and a connection ID of the largest length version 1
/// allows (RFC 9000 §19.15): no frame of it is longer.
fn longest_new_connection_id_frame(sequence: u64) -> usize {
    1 + VarIntWidth::shortest(var_int(sequence).get()).encoded_len()
        + 1
        + 1
        + ConnectionId::MAX_LEN
        + StatelessResetToken::LEN
}

/// The rank is provisional.
impl RankedIntent for NewConnectionIdIntent {
    fn rank(&self) -> SendRank {
        SendRank {
            priority: SendPriority::Control,
            holds_place: true,
        }
    }
}

/// CRYPTO data of an encryption level is unsent (RFC 9000 §19.6), and the
/// shortest CRYPTO frame of it, one byte at its first unsent offset, is
/// `shortest` bytes long.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CryptoIntent {
    level: CryptoLevel,
    shortest: usize,
}

impl CryptoIntent {
    /// CRYPTO data of `level` is unsent from `first_unsent` on.
    pub fn new(level: CryptoLevel, first_unsent: VarInt) -> Self {
        Self {
            level,
            shortest: shortest_crypto_frame(first_unsent),
        }
    }

    /// The encryption level.
    pub fn level(&self) -> CryptoLevel {
        self.level
    }

    /// How long the shortest CRYPTO frame of the unsent data is.
    pub fn shortest(&self) -> usize {
        self.shortest
    }
}

/// The length of a CRYPTO frame with one byte at `offset`: the Frame
/// Type, the Offset and Length fields at their shortest, and the byte. A
/// packet with at least this much room takes some of the data.
pub fn shortest_crypto_frame(offset: VarInt) -> usize {
    1 + VarIntWidth::shortest(offset).encoded_len() + 1 + 1
}

impl SendIntent for CryptoIntent {
    type SourceKey = CryptoLevel;
    type Class = InFlightClass;

    fn source_key(&self) -> CryptoLevel {
        self.level
    }

    fn min_lengths(&self) -> MinimumLengths {
        MinimumLengths {
            with_length: self.shortest,
            as_last: self.shortest,
        }
    }
}

/// The rank is provisional.
impl RankedIntent for CryptoIntent {
    fn rank(&self) -> SendRank {
        SendRank {
            priority: SendPriority::Handshake,
            holds_place: true,
        }
    }
}

/// The handshake is complete: a server's HANDSHAKE_DONE frame is to be
/// sent (RFC 9000 §19.20), and sent again while its packets are lost (RFC
/// 9000 §13.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HandshakeDoneIntent;

impl SendIntent for HandshakeDoneIntent {
    type SourceKey = ();
    type Class = InFlightClass;

    fn source_key(&self) {}

    fn min_lengths(&self) -> MinimumLengths {
        let len = HandshakeDoneFrame.encoded_len();
        MinimumLengths {
            with_length: len,
            as_last: len,
        }
    }
}

/// The rank is provisional.
impl RankedIntent for HandshakeDoneIntent {
    fn rank(&self) -> SendRank {
        SendRank {
            priority: SendPriority::Handshake,
            holds_place: true,
        }
    }
}

/// The summary of a RETIRE_CONNECTION_ID frame written into a packet: the
/// sequence number it retires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RetireConnectionIdSummary {
    /// The sequence number of the connection ID retired.
    pub sequence: u64,
}

/// Version 1's intents.
///
/// The intents of the streams are those of the default send parameters,
/// [`Urgency`]: the list of parts does not depend on the choices, so a
/// composition whose [`SendParameters`](super::streams::StreamSetFamily::SendParameters) are
/// others has no place for its stream intents yet.
pub type SendIntents = Sum![
    AckIntent,
    ProbePingIntent,
    RetireConnectionIdIntent,
    HandshakeDoneIntent,
    CryptoIntent,
    StreamIntent<Urgency>,
    NewConnectionIdIntent,
    PathResponseIntent,
    PmtuProbeIntent,
    PathChallengeIntent,
    NewTokenIntent,
];

/// The kinds of version 1's frame sources: PADDING, which the packet
/// writer writes, the ACK frames of each packet number space, PINGs for
/// timeouts and requests, the RETIRE_CONNECTION_ID frames of the destination
/// connection ID strategy, a server's HANDSHAKE_DONE, the CRYPTO frames
/// of each encryption level, the nine frames of the streams
/// ([`streams::send`](super::streams::send)), the NEW_CONNECTION_ID
/// frames of the local connection ID strategy, the PATH_RESPONSE frames
/// ([`path_response`](super::path_response)), the PING of a datagram
/// size probe ([`pmtu_probe`](super::pmtu_probe)), the PATH_CHALLENGE
/// frames ([`path_validation`](super::path_validation)) and a server's
/// NEW_TOKEN frames ([`new_token`](super::new_token)).
pub type FrameSources = List![
    PaddingFrames,
    AckFrames,
    ProbePingFrames,
    RetireConnectionIdFrames,
    HandshakeDoneFrames,
    CryptoFrames,
    StreamFrames,
    ResetStreamFrames,
    StopSendingFrames,
    MaxDataFrames,
    MaxStreamDataFrames,
    MaxStreamsFrames,
    DataBlockedFrames,
    StreamDataBlockedFrames,
    StreamsBlockedFrames,
    NewConnectionIdFrames,
    PathResponseFrames,
    PmtuProbeFrames,
    PathChallengeFrames,
    NewTokenFrames
];

/// One planned item of version 1: an item of one of [`FrameSources`].
/// PADDING is never planned. ACK frames, probe timeout PINGs and requested
/// PINGs are planned for a packet number space.
pub type SendItem = FrameSourceItemsOf<'static, Part>;

/// The level of the CRYPTO frames a packet of `kind` carries: those of its
/// own encryption level; 0-RTT packets carry none (RFC 9000 §12.4), and
/// neither do a candidate's nor a settling link path's.
fn crypto_level(kind: PlannedPacketKind) -> Option<CryptoLevel> {
    match kind {
        PlannedPacketKind::Initial => Some(CryptoLevel::Initial),
        PlannedPacketKind::Handshake => Some(CryptoLevel::Handshake),
        PlannedPacketKind::OneRtt => Some(CryptoLevel::OneRtt),
        PlannedPacketKind::ZeroRtt
        | PlannedPacketKind::OneRttProbe
        | PlannedPacketKind::SettlingProbe => None,
    }
}

/// Whether a packet of `kind` carries content of `space` from a source of
/// `ack`: ACK frames are not allowed in 0-RTT packets (RFC 9000 §12.4); a
/// candidate's and a settling link path's packets carry neither.
/// RETIRE_CONNECTION_ID, HANDSHAKE_DONE and NEW_TOKEN frames go in 1-RTT
/// packets of an active link path only (RFC 9000 §12.4, §12.5), and so does
/// the PING of a
/// datagram size probe, which needs the 1-RTT keys of a confirmed
/// handshake; NEW_CONNECTION_ID frames, as the frames of the
/// streams, in 0-RTT and 1-RTT packets ([`carries_streams`]); PATH_RESPONSE
/// and PATH_CHALLENGE frames in any 1-RTT packet ([`carries_path_frames`]).
fn carries(kind: PlannedPacketKind, space: PacketNumberSpaceKind, ack: bool) -> bool {
    match kind {
        PlannedPacketKind::Initial => space == PacketNumberSpaceKind::Initial,
        PlannedPacketKind::Handshake => space == PacketNumberSpaceKind::Handshake,
        PlannedPacketKind::OneRtt => space == PacketNumberSpaceKind::ApplicationData,
        PlannedPacketKind::ZeroRtt => !ack && space == PacketNumberSpaceKind::ApplicationData,
        PlannedPacketKind::OneRttProbe | PlannedPacketKind::SettlingProbe => false,
    }
}

/// Whether a packet of `kind` carries the frames of the streams, or
/// NEW_CONNECTION_ID: 0-RTT and 1-RTT packets of an active link path only
/// (RFC 9000 §12.4, Table 3).
fn carries_streams(kind: PlannedPacketKind) -> bool {
    matches!(kind, PlannedPacketKind::ZeroRtt | PlannedPacketKind::OneRtt)
}

/// Whether a packet of `kind` carries PATH_RESPONSE and PATH_CHALLENGE
/// frames: every 1-RTT packet (RFC 9000 §12.4, Table 3), a candidate's probe
/// and a settling link path's packet among them, as these are what such a
/// link path sends (RFC 9000 §9.3.3, §9.6.3).
fn carries_path_frames(kind: PlannedPacketKind) -> bool {
    matches!(
        kind,
        PlannedPacketKind::OneRtt
            | PlannedPacketKind::OneRttProbe
            | PlannedPacketKind::SettlingProbe
    )
}

/// The item of [`FrameSources`] for the intent of the streams.
fn stream_item(intent: &StreamIntent<Urgency>) -> SendItem {
    match intent.key() {
        StreamIntentKey::Stream(id) => Sum6::Next(Sum7::V0((id, intent.urgency()))),
        StreamIntentKey::ResetStream(id) => Sum6::Next(Sum7::V1(id)),
        StreamIntentKey::StopSending(id) => Sum6::Next(Sum7::V2(id)),
        StreamIntentKey::MaxData => Sum6::Next(Sum7::V3(())),
        StreamIntentKey::MaxStreamData(id) => Sum6::Next(Sum7::V4(id)),
        StreamIntentKey::MaxStreams(directionality) => Sum6::Next(Sum7::V5(directionality)),
        StreamIntentKey::DataBlocked => Sum6::Next(Sum7::V6(())),
        StreamIntentKey::StreamDataBlocked(id) => Sum6::Next(Sum7::Next(Sum7::V0(id))),
        StreamIntentKey::StreamsBlocked(directionality) => {
            Sum6::Next(Sum7::Next(Sum7::V1(directionality)))
        }
    }
}

impl SendIntentPart for Part {
    type SendIntents = SendIntents;
    type FrameSources = FrameSources;

    fn intent_item(intent: &SendIntents) -> SendItem {
        match intent {
            Sum4::V0(ack) => Sum6::V1(ack.space),
            Sum4::V1(ping) => Sum6::V2(ping.space),
            Sum4::V2(retire) => Sum6::V3(retire.sequence),
            Sum4::V3(HandshakeDoneIntent) => Sum6::V4(()),
            Sum4::Next(Sum7::V0(crypto)) => Sum6::V5(crypto.level),
            Sum4::Next(Sum7::V1(stream)) => stream_item(stream),
            Sum4::Next(Sum7::V2(new)) => Sum6::Next(Sum7::Next(Sum7::V2(new.sequence()))),
            Sum4::Next(Sum7::V3(response)) => Sum6::Next(Sum7::Next(Sum7::V3(response.data()))),
            Sum4::Next(Sum7::V4(probe)) => Sum6::Next(Sum7::Next(Sum7::V4(probe.size()))),
            Sum4::Next(Sum7::V5(PathChallengeIntent)) => Sum6::Next(Sum7::Next(Sum7::V5(()))),
            Sum4::Next(Sum7::V6(_)) => Sum6::Next(Sum7::Next(Sum7::V6(()))),
            Sum4::Next(Sum7::Next(never)) => match *never {},
        }
    }
}

impl<K: PacketKind> FrameSourcePart<K> for Part {
    fn item(intent: &SendIntents) -> Option<SendItem> {
        let carried = match intent {
            Sum4::V0(ack) => carries(K::KIND, ack.space, true),
            Sum4::V1(ping) if ping.one_rtt_only => K::KIND == PlannedPacketKind::OneRtt,
            Sum4::V1(ping) => carries(K::KIND, ping.space, false),
            Sum4::V2(_) | Sum4::V3(HandshakeDoneIntent) => K::KIND == PlannedPacketKind::OneRtt,
            Sum4::Next(Sum7::V0(crypto)) => crypto_level(K::KIND) == Some(crypto.level),
            Sum4::Next(Sum7::V1(_)) | Sum4::Next(Sum7::V2(_)) => carries_streams(K::KIND),
            Sum4::Next(Sum7::V3(_)) | Sum4::Next(Sum7::V5(_)) => carries_path_frames(K::KIND),
            Sum4::Next(Sum7::V4(_)) | Sum4::Next(Sum7::V6(_)) => {
                K::KIND == PlannedPacketKind::OneRtt
            }
            Sum4::Next(Sum7::Next(never)) => match *never {},
        };
        carried.then(|| <Self as SendIntentPart>::intent_item(intent))
    }
}

#[cfg(test)]
pub(crate) fn test_frame_source(item: &SendItem) -> FrameSourceId {
    match item {
        Sum6::V0(never) => match *never {},
        Sum6::V1(space) => FrameSourceId::Ack(*space),
        Sum6::V2(space) => FrameSourceId::ProbePing(*space),
        Sum6::V3(_) => FrameSourceId::RetireConnectionId,
        Sum6::V4(()) => FrameSourceId::HandshakeDone,
        Sum6::V5(level) => FrameSourceId::Crypto(*level),
        Sum6::Next(Sum7::V0(_)) => FrameSourceId::Stream,
        Sum6::Next(Sum7::V1(_)) => FrameSourceId::ResetStream,
        Sum6::Next(Sum7::V2(_)) => FrameSourceId::StopSending,
        Sum6::Next(Sum7::V3(())) => FrameSourceId::MaxData,
        Sum6::Next(Sum7::V4(_)) => FrameSourceId::MaxStreamData,
        Sum6::Next(Sum7::V5(_)) => FrameSourceId::MaxStreams,
        Sum6::Next(Sum7::V6(())) => FrameSourceId::DataBlocked,
        Sum6::Next(Sum7::Next(Sum7::V0(_))) => FrameSourceId::StreamDataBlocked,
        Sum6::Next(Sum7::Next(Sum7::V1(_))) => FrameSourceId::StreamsBlocked,
        Sum6::Next(Sum7::Next(Sum7::V2(_))) => FrameSourceId::NewConnectionId,
        Sum6::Next(Sum7::Next(Sum7::V3(_))) => FrameSourceId::PathResponse,
        Sum6::Next(Sum7::Next(Sum7::V4(_))) => FrameSourceId::PmtuProbe,
        Sum6::Next(Sum7::Next(Sum7::V5(()))) => FrameSourceId::PathChallenge,
        Sum6::Next(Sum7::Next(Sum7::V6(()))) => FrameSourceId::NewToken,
        Sum6::Next(Sum7::Next(Sum7::Next(never))) => match *never {},
    }
}

// ---- the frame sources ----

/// What the ACK frames of a logical path are made from: the receive
/// journals of its packet number spaces, and what writing one, and its
/// being delivered or lost, does to them and to the space's ACK
/// obligation.
pub trait AckFrameState<I> {
    /// The receive journals of `space`, if the space is still there.
    fn journals(&self, space: PacketNumberSpaceKind) -> Option<&ReceiveJournals<I>>;

    /// An ACK frame whose Largest Acknowledged is `largest` was written in
    /// `space`, with the first `ranges` of the
    /// [ranges](ReceiveJournals::ranges) of its journals: the journals and
    /// the obligation learn it. Returns what the obligation owed before.
    fn ack_written(
        &mut self,
        space: PacketNumberSpaceKind,
        largest: PacketNumber,
        ranges: usize,
    ) -> AckDue<I>;

    /// An ACK frame of `space` whose Largest Acknowledged is `largest` was
    /// delivered: the journals stop reporting what lies below it (RFC 9000
    /// §13.2.4). A space that is gone takes nothing.
    fn ack_delivered(&mut self, space: PacketNumberSpaceKind, largest: PacketNumber);

    /// An ACK frame of `space`, written when the obligation owed `before`,
    /// was lost: the obligation owes it again (RFC 9000 §13.2.1), and the
    /// space's ACK intent is gathered again while an ACK frame is due. A
    /// space that is gone takes nothing.
    fn ack_lost(&mut self, space: PacketNumberSpaceKind, before: AckDue<I>);
}

/// The ACK frames of a logical path's packet number spaces: what was
/// received, from the receive journals, as far as the packet has room;
/// writing one meets what the space's ACK obligation owed.
#[derive(Debug)]
pub struct AckFrameSource<A, I> {
    state: A,
    now: I,
}

impl<A, I> AckFrameSource<A, I> {
    /// The ACK frames of `state` at `now`.
    pub fn new(state: A, now: I) -> Self {
        Self { state, now }
    }
}

/// How 1-RTT application acknowledgments of a composition are formatted and
/// tracked, starting from RFC 9000's ([`Rfc9000ApplicationAck`]).
pub trait ApplicationAckSpec: 'static {
    /// What the peer's transport parameters allow beyond RFC 9000's ACK
    /// frames. The default is what a peer with unknown transport parameters
    /// allows.
    type PeerSupport: Copy + Default + fmt::Debug + Send + Sync + 'static;
}

/// The baseline RFC 9000 1-RTT application acknowledgment specification.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rfc9000ApplicationAck;

impl ApplicationAckSpec for Rfc9000ApplicationAck {
    type PeerSupport = ();
}

/// An ACK frame built to fit a packet's remaining room, with the largest
/// packet number it acknowledges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltAck<F> {
    /// The largest packet number acknowledged by `frame`.
    pub largest: PacketNumber,
    /// The built ACK frame.
    pub frame: F,
}

/// Computes the ACK Delay, trims packet ranges from oldest to newest so the
/// frame built by `build` fits in `room`, and falls back to the single largest
/// range with zero delay if even the first range with delay exceeds `room`.
///
/// Returns `None` when `journals` has recorded no packets or no ACK frame fits
/// in `room`.
pub fn build_ack_for_room<I, F>(
    journals: &ReceiveJournals<I>,
    now: I,
    room: usize,
    mut build: impl FnMut(AckFrame) -> F,
) -> Option<BuiltAck<F>>
where
    I: Copy + Ord + core::ops::Sub<Output = Duration>,
    F: DelimitedFrame<Class = AckOnlyClass>,
{
    let (largest, arrived) = journals.largest()?;
    // The ACK Delay runs from the arrival of the packet with the largest
    // packet number, in every packet number space: it includes the time
    // a packet waited for its keys (RFC 9000 §13.2.5, SHOULD), which
    // Handshake packets in particular do, and the peer may ignore it in
    // the Initial space (RFC 9002 §5.3). `arrived` is not after `now`.
    let delay = if now > arrived {
        let micros = u64::try_from((now - arrived).as_micros()).unwrap_or(u64::MAX);
        micros >> ACK_DELAY_EXPONENT
    } else {
        0
    };
    let ecn = ecn_counts(journals);
    // An ACK frame that cannot hold every range leaves out the last
    // ones (the smallest packet numbers); one that cannot hold even the
    // first with its ACK Delay reports no delay, which the peer reads
    // as a longer round trip, never a shorter one.
    let ranges = journals.ranges();
    let frame = (1..=ranges.len())
        .rev()
        .find_map(|count| {
            AckFrame::from_packet_ranges(ranges[..count].iter().cloned(), var_int(delay), ecn)
                .ok()
                .map(&mut build)
                .filter(|frame| frame.encoded_len() <= room)
        })
        .or_else(|| {
            shortest_frame(journals)
                .map(&mut build)
                .filter(|frame| frame.encoded_len() <= room)
        })?;
    Some(BuiltAck { largest, frame })
}

/// Builds an ACK frame for `space` at `now` from `state` using `build` and
/// writes it into `packet` with the summary produced by `summarize` if it fits.
///
/// When the packet would need PADDING after the frame, the frame takes
/// longer encodings instead ([`PacketWriting::padding_shortfall`]): with
/// PADDING the packet would count in flight, and as nothing makes the peer
/// acknowledge it, such packets could fill the congestion window. Frames
/// written after this one could have filled the packet too, but it is not
/// known yet whether there are any: the few bytes are then spent for nothing.
pub fn supply_ack_with<A, I, F, W, P, S, Idx>(
    state: &mut A,
    now: I,
    space: PacketNumberSpaceKind,
    mut packet: OpenPacket<W, AckOnlyClass, P>,
    mut build: impl FnMut(AckFrame) -> F,
    summarize: impl FnOnce(PacketNumber, AckDue<I>) -> S,
) -> Supplied<W, AckOnlyClass, P>
where
    A: AckFrameState<I>,
    I: Copy + Ord + core::ops::Sub<Output = Duration>,
    F: DelimitedFrame<Class = AckOnlyClass>,
    W: PacketWriting,
    SummaryOf<W>: InjectSummary<S, Idx>,
    P: PacketPosition,
{
    let Some(journals) = state.journals(space) else {
        return Supplied::Open(packet);
    };
    let room = packet.remaining();
    // how many ranges the frame built last has
    let built_ranges = Cell::new(0);
    let mut build = |ack: AckFrame| {
        built_ranges.set(1 + ack.ranges().len());
        build(ack)
    };
    let Some(mut built) = build_ack_for_room(journals, now, room, &mut build) else {
        return Supplied::Open(packet);
    };
    let mut ranges = built_ranges.get();
    let extra = packet
        .padding_shortfall()
        .saturating_sub(built.frame.encoded_len());
    if extra > 0
        && let Some(longer) = build_ack_for_room(journals, now, room, |ack| {
            build(longer_ack::lengthened(&ack, extra))
        })
    {
        built = longer;
        ranges = built_ranges.get();
    }
    let BuiltAck { largest, frame } = built;
    let before = state.ack_written(space, largest, ranges);
    let written = packet.write_frame(
        frame,
        <SummaryOf<W>>::inject_summary(summarize(largest, before)),
    );
    debug_assert!(written.is_ok(), "the frame was measured against the room");
    Supplied::Open(packet)
}

fn var_int(value: u64) -> VarIntField<VarInt> {
    VarIntField::shortest(VarInt::try_from(value).unwrap_or(VarInt::MAX))
}

impl<A, I> FrameSource for AckFrameSource<A, I>
where
    A: AckFrameState<I>,
    I: Copy + Ord + core::ops::Sub<Output = Duration>,
{
    type Summary = AckSummary<I>;
    type Class = AckOnlyClass;
    type Item<'b> = PacketNumberSpaceKind;

    fn supply<W, P, Idx>(
        &mut self,
        space: PacketNumberSpaceKind,
        packet: OpenPacket<W, AckOnlyClass, P>,
    ) -> Supplied<W, AckOnlyClass, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<AckSummary<I>, Idx>,
        P: PacketPosition,
    {
        supply_ack_with(
            &mut self.state,
            self.now,
            space,
            packet,
            |ack| ack,
            |largest, before| AckSummary { largest, before },
        )
    }

    fn delivered(&mut self, space: PacketNumberSpaceKind, ack: AckSummary<I>) {
        self.state.ack_delivered(space, ack.largest);
    }

    /// A lost ACK frame is not sent again as it was: the space's ACK
    /// intent is gathered again from the obligation, as any other time an
    /// ACK frame is due.
    fn lost(&mut self, space: PacketNumberSpaceKind, ack: &AckSummary<I>) {
        self.state.ack_lost(space, ack.before);
    }

    /// An ACK intent is the driver's content, which no strategy ends.
    fn unfulfilled(&mut self, _: PacketNumberSpaceKind, _: Unfulfilled) {}
}

/// The probe datagrams a link path's last probe timeout wants sent, by
/// packet number space, in the link path's node (`PendingProbePings`):
/// each is to carry an ack-eliciting packet of its space, and a PING makes
/// it one when nothing else does. The expiry gives each of its spaces one
/// for each probe datagram it permits (RFC 9002 §6.2.4); the next expiry
/// replaces them all. A datagram sealed with an ack-eliciting packet of a
/// space counts one of that space off, whether a PING or other content
/// made the packet ack-eliciting, so that a probe carrying CRYPTO without
/// a PING is no reason for another datagram. When the expiry permits two
/// datagrams, it also keeps what the policy says the second one carries
/// ([`SecondProbe`]), for the sending call to read.
///
/// The count is not lowered when an ACK takes the permits back: one probe
/// datagram more than the permits left can then go, ack-eliciting as any
/// probe and within the window, until the next expiry.
///
/// A component can also request one 1-RTT PING. Repeated requests
/// coalesce independently of the timeout counts. Only a sealed 1-RTT
/// PING from this source answers the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PendingProbePings {
    requested: bool,
    spaces: [u8; 3],
    second: Option<SecondProbe>,
}

fn ping_space_index(space: PacketNumberSpaceKind) -> usize {
    match space {
        PacketNumberSpaceKind::Initial => 0,
        PacketNumberSpaceKind::Handshake => 1,
        PacketNumberSpaceKind::ApplicationData => 2,
    }
}

impl PendingProbePings {
    /// Whether a PING of `space` is to be sent.
    pub fn is_pending(&self, space: PacketNumberSpaceKind) -> bool {
        self.pending(space) > 0
            || (self.requested && space == PacketNumberSpaceKind::ApplicationData)
    }

    pub(crate) fn set_requested(&mut self, requested: bool) -> Option<Happened<ProbePingsChanged>> {
        (core::mem::replace(&mut self.requested, requested) != requested).then(Happened::new)
    }

    fn intents(&self) -> impl Iterator<Item = ProbePingIntent> + '_ {
        // A timeout can still probe in 0-RTT. Such a packet leaves a
        // component's request for 1-RTT pending.
        self.spaces().map(|space| ProbePingIntent {
            space,
            one_rtt_only: self.pending(space) == 0,
        })
    }

    /// How many probe datagrams of `space` are still to be sent.
    pub(crate) fn pending(&self, space: PacketNumberSpaceKind) -> u8 {
        self.spaces[ping_space_index(space)]
    }

    /// What the second probe datagram carries, when the last expiry
    /// permitted two.
    pub(crate) fn second(&self) -> Option<SecondProbe> {
        self.second
    }

    /// A datagram was sealed with an ack-eliciting packet of each of
    /// `spaces`. Each counts one probe datagram of its space off. Only a
    /// 1-RTT PING written by this source also answers a component request.
    pub(crate) fn sealed(
        &mut self,
        spaces: impl IntoIterator<Item = PacketNumberSpaceKind>,
        one_rtt_ping: bool,
    ) -> Option<Happened<ProbePingsChanged>> {
        let mut changed = false;
        for space in spaces {
            if space == PacketNumberSpaceKind::ApplicationData && one_rtt_ping {
                changed |= core::mem::take(&mut self.requested);
            }
            let count = &mut self.spaces[ping_space_index(space)];
            changed |= *count > 0;
            *count = count.saturating_sub(1);
        }
        changed.then(Happened::new)
    }

    /// The spaces a PING is to be sent in, in their order.
    pub fn spaces(&self) -> impl Iterator<Item = PacketNumberSpaceKind> + '_ {
        PacketNumberSpaceKind::ALL
            .into_iter()
            .filter(|&space| self.is_pending(space))
    }

    /// A probe timeout expired, permitting `datagrams` probe datagrams: as
    /// many PINGs are to be sent in each of `spaces`, one in each datagram,
    /// and none in another space. What happened.
    pub(crate) fn probe(
        &mut self,
        spaces: impl IntoIterator<Item = PacketNumberSpaceKind>,
        datagrams: ProbeCount,
    ) -> Happened<ProbePingsChanged> {
        // invariant: at most two (RFC 9002 §6.2.4)
        let count = u8::try_from(datagrams.get()).unwrap_or(u8::MAX);
        self.second = match datagrams {
            ProbeCount::One => None,
            ProbeCount::Two { second } => Some(second),
        };
        self.spaces = [0; 3];
        for space in spaces {
            self.spaces[ping_space_index(space)] = count;
        }
        Happened::new()
    }
}

/// Write a pending PING. The datagram's report accounts for it after
/// sealing. Acknowledgment and loss leave the pending state alone.
impl FrameSource for PendingProbePings {
    type Summary = ProbePingSummary;
    type Class = InFlightClass;
    type Item<'b> = PacketNumberSpaceKind;

    fn supply<W, P, Idx>(
        &mut self,
        space: PacketNumberSpaceKind,
        mut packet: OpenPacket<W, InFlightClass, P>,
    ) -> Supplied<W, InFlightClass, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<ProbePingSummary, Idx>,
        P: PacketPosition,
    {
        // A PING that does not fit leaves the packet as it is.
        if self.is_pending(space) {
            let _ = packet.write_frame(PingFrame, <SummaryOf<W>>::inject_summary(ProbePingSummary));
        }
        Supplied::Open(packet)
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, _: ProbePingSummary) {}

    fn lost(&mut self, _: PacketNumberSpaceKind, _: &ProbePingSummary) {}

    /// The driver's pending PINGs outlive an unfulfilled plan.
    fn unfulfilled(&mut self, _: PacketNumberSpaceKind, _: Unfulfilled) {}
}

// ---- where the frame sources are ----

/// The ACK frames of a logical path's packet number spaces, as a kind of
/// frame source.
#[derive(Debug)]
pub enum AckFrames {}

impl FrameSourceKind for AckFrames {
    type Item<'a> = PacketNumberSpaceKind;
    type Summary<I> = AckSummary<I>;
}

/// Timeout and component-requested PINGs, as a kind of frame source.
#[derive(Debug)]
pub enum ProbePingFrames {}

impl FrameSourceKind for ProbePingFrames {
    type Item<'a> = PacketNumberSpaceKind;
    type Summary<I> = ProbePingSummary;
    /// Nothing is done when a frame comes back, and the source is found
    /// only in the link path's lineage.
    type Feedback = IgnoredFeedback<Self>;
}

/// The RETIRE_CONNECTION_ID frames of the destination connection ID
/// strategy, as a kind of frame source: the strategy writes them.
#[derive(Debug)]
pub enum RetireConnectionIdFrames {}

impl FrameSourceKind for RetireConnectionIdFrames {
    type Item<'a> = u64;
    type Summary<I> = RetireConnectionIdSummary;
}

/// The NEW_CONNECTION_ID frames of the local connection ID strategy, as a
/// kind of frame source: the strategy writes them.
#[derive(Debug)]
pub enum NewConnectionIdFrames {}

impl FrameSourceKind for NewConnectionIdFrames {
    type Item<'a> = u64;
    type Summary<I> = NewConnectionIdSummary;
}

/// The CRYPTO frames of the encryption levels, as a kind of frame source.
#[derive(Debug)]
pub enum CryptoFrames {}

impl FrameSourceKind for CryptoFrames {
    type Item<'a> = CryptoLevel;
    type Summary<I> = CryptoSummary;
}

impl<B: CryptoSendBuffer> FrameSource for CryptoSender<B> {
    type Summary = CryptoSummary;
    type Class = InFlightClass;
    type Item<'a> = CryptoLevel;

    fn supply<W, P, Idx>(
        &mut self,
        level: CryptoLevel,
        mut packet: OpenPacket<W, InFlightClass, P>,
    ) -> Supplied<W, InFlightClass, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<CryptoSummary, Idx>,
        P: PacketPosition,
    {
        self.write_frames::<W, P, Idx>(level, &mut packet);
        Supplied::Open(packet)
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, summary: CryptoSummary) {
        self.acknowledged(summary.level, summary.offset, summary.len);
    }

    fn lost(&mut self, _: PacketNumberSpaceKind, summary: &CryptoSummary) {
        self.lost(summary.level, summary.offset, summary.len);
    }

    fn unfulfilled(&mut self, _: CryptoLevel, _: Unfulfilled) {}
}

/// A server's HANDSHAKE_DONE frame, as a kind of frame source.
#[derive(Debug)]
pub enum HandshakeDoneFrames {}

impl FrameSourceKind for HandshakeDoneFrames {
    type Item<'a> = ();
    type Summary<I> = HandshakeDoneSummary;
}

/// A server's NEW_TOKEN frames, as a kind of frame source.
#[derive(Debug)]
pub enum NewTokenFrames {}

impl FrameSourceKind for NewTokenFrames {
    type Item<'a> = ();
    type Summary<I> = NewTokenSummary;
}

// ---- what the driver's components of version 1 have to send ----

/// The types a composition of version 1 gives its send strategy: the
/// parts' intents and frame sources, version 1's link path identifier and
/// close cause, and the parts' frame sources for each kind of packet.
pub struct SendTypes<T, L>(PhantomData<fn() -> (T, L)>);

impl<T, L> core::fmt::Debug for SendTypes<T, L> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SendTypes")
    }
}

impl<T, L> SendStrategyTypes for SendTypes<T, L>
where
    T: StateChoices,
    L: SendIntentsOf + LogicalPathKeys + ConnectionErrorsOf,
    L::SendIntents: 'static,
    PartsFrameSources<InitialPacket, L>: FrameSourceSet<Intents = L::SendIntents>,
    PartsFrameSources<HandshakePacket, L>: FrameSourceSet<Intents = L::SendIntents>,
    PartsFrameSources<ZeroRttPacket, L>: FrameSourceSet<Intents = L::SendIntents>,
    PartsFrameSources<OneRttPacket, L>: FrameSourceSet<Intents = L::SendIntents>,
    PartsFrameSources<OneRttProbePacket, L>: FrameSourceSet<Intents = L::SendIntents>,
    PartsFrameSources<SettlingProbePacket, L>: FrameSourceSet<Intents = L::SendIntents>,
{
    type SendIntents = L::SendIntents;
    type FrameSourceId = L::FrameSourceIds;
    type LinkPathIdentifier = LinkPathIdentifierOf<T, L>;
    type CloseCause = CloseCauseOf<T, L>;
    type InitialFrameSources = PartsFrameSources<InitialPacket, L>;
    type HandshakeFrameSources = PartsFrameSources<HandshakePacket, L>;
    type ZeroRttFrameSources = PartsFrameSources<ZeroRttPacket, L>;
    type OneRttFrameSources = PartsFrameSources<OneRttPacket, L>;
    type ProbeFrameSources = PartsFrameSources<OneRttProbePacket, L>;
    type SettlingFrameSources = PartsFrameSources<SettlingProbePacket, L>;

    fn frame_source(intent: &L::SendIntents) -> L::FrameSourceIds {
        L::frame_source(intent)
    }

    fn min_lengths(intent: &L::SendIntents) -> MinimumLengths {
        L::min_lengths(intent)
    }

    fn flight_class(intent: &L::SendIntents) -> FlightClass {
        L::flight_class(intent)
    }

    fn leads_probe(intent: &L::SendIntents) -> bool {
        L::leads_probe(intent)
    }

    fn only_piggybacks(intent: &L::SendIntents) -> bool {
        L::only_piggybacks(intent)
    }

    fn path_validation(intent: &L::SendIntents) -> Option<PathValidationFrame> {
        L::path_validation(intent)
    }
}

pub(super) mod writer_driver;
#[doc(hidden)]
pub use writer_driver::{
    ExtensionFrameWriterBranch, ExtensionWriterLoan, GatherPaths, LogicalPathColumns,
    LogicalPathReading, OtherLogicalPaths, OtherPaths, OtherSendSides, PathAckState, PathReading,
    SendPaths, SendingPath, V1FrameWriterLoan, WantedAck, settle_retirement,
};

#[cfg(test)]
mod tests;
