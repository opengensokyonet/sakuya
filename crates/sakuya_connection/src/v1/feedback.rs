//! Summaries of frames written by the QUIC version 1 part.
//! The connection gives them back to the contributing frame sources when
//! the send journal settles a packet.
pub(super) mod driver;
pub use driver::EarlyFrameFeedback;
#[doc(hidden)]
pub use driver::{
    __nitori_Capability_ReturnSurvivingFeedback, __nitori_Contribute_ReturnEarlyFrameFeedback,
    __nitori_Contribute_ReturnFrameFeedback, ReturnEarlyFrameFeedback, ReturnFrameFeedback,
    ReturnSurvivingFeedback,
};
#[doc(hidden)]
pub use driver::{
    FeedbackAction, SurvivingFeedback, V1FeedbackFields, is_stream_feedback, restore_ack_fields,
    return_stream_feedback_fields,
};

use kasen_handshake::engine::CryptoLevel;
use sakuya_recovery_v1::ack_obligation::AckDue;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::packet_number::PacketNumber;

#[cfg(doc)]
use super::send::FrameSources;
use super::{
    new_token::NewTokenSummary,
    path_response::PathResponseSummary,
    path_validation::PathChallengeSummary,
    pmtu_probe::PmtuProbeSummary,
    send::RetireConnectionIdSummary,
    streams::send::{
        DataBlockedSummary, MaxDataSummary, MaxStreamDataSummary, MaxStreamsSummary,
        ResetStreamSummary, StopSendingSummary, StreamDataBlockedSummary, StreamSummary,
        StreamsBlockedSummary,
    },
};
use crate::{connection_id::local::NewConnectionIdSummary, write::PaddingSummary};

/// The summary a frame of version 1 leaves in the record of a sent packet:
/// the sum of the summaries of [`FrameSources`], in their order.
///
/// `I` is the type of instants.
pub type FeedbackSummary<I> = nitori_hetero::Sum![
    PaddingSummary,
    AckSummary<I>,
    ProbePingSummary,
    RetireConnectionIdSummary,
    HandshakeDoneSummary,
    CryptoSummary,
    StreamSummary,
    ResetStreamSummary,
    StopSendingSummary,
    MaxDataSummary,
    MaxStreamDataSummary,
    MaxStreamsSummary,
    DataBlockedSummary,
    StreamDataBlockedSummary,
    StreamsBlockedSummary,
    NewConnectionIdSummary,
    PathResponseSummary,
    PmtuProbeSummary,
    PathChallengeSummary,
    NewTokenSummary,
];

/// The summary of a CRYPTO frame written into a packet: which bytes of
/// which level it carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CryptoSummary {
    /// The encryption level of the data.
    pub level: CryptoLevel,
    /// The offset of the data in the level's stream.
    pub offset: VarInt,
    /// The length of the data.
    pub len: usize,
}

/// The summary of a HANDSHAKE_DONE frame written into a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct HandshakeDoneSummary;

/// The summary of the PING of a probe timeout: nothing is done when it is
/// acknowledged or lost; the probe timeout sends a new probe when it
/// expires again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ProbePingSummary;

/// The summary of an ACK frame written into a packet.
///
/// `I` is the type of instants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AckSummary<I> {
    /// The frame's Largest Acknowledged.
    pub largest: PacketNumber,
    /// What the ACK obligation of the space owed before the frame was
    /// written, as
    /// [`AckObligation::ack_written`](sakuya_recovery_v1::ack_obligation::AckObligation::ack_written)
    /// gives it.
    pub before: AckDue<I>,
}

// ---- feedback in a lineage ----
