//! Validate an ACK against the sent packets and their key generations.

use core::ops::RangeInclusive;

use frunk_core::{HList, hlist_pat};
use nitori_driver::need::{Mut, Pos, Ref, View};
use sakuya_recovery_v1::send_journals::SendJournals;
use sakuya_wire_v1::{frame::ack::AckFrame, packet_number::PacketNumber};
use snafu::ResultExt as _;

use crate::{
    clock::InstantOf,
    dispatch::DispatchFacts,
    feedback::FeedbackSummariesOf,
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    v1::{
        Choices,
        key_phase::KeyPhaseNumbers,
        key_update::ack_confirms_send,
        keys::OneRttKeys,
        spaces::{send_journals_driver::PathSendJournalsOf, space_of},
        state_choices::StateMakerChoices,
        zero_rtt_rejection::ZeroRttRejection,
    },
};

use super::{AckError, check_acknowledged_ranges, error::AckWithOldKeysSnafu};

/// The journals, early-data boundary and key phase of the acknowledging path.
pub type ValidateAckNeeds<T, P> = HList![
    Ref<PathSendJournalsOf<T, P>>,
    Ref<ZeroRttRejection>,
    Ref<KeyPhaseNumbers>,
    Mut<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
];

/// Check all ranges before settling any packets and confirm the current
/// sending generation when appropriate. A retired space has no ranges.
pub fn validate_ack<T, P, I>(
    hlist_pat![journals, rejected, phases, keys]: View<'_, ValidateAckNeeds<T, P>, I>,
    frame: &AckFrame,
    packet: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
) -> Result<Option<Vec<RangeInclusive<PacketNumber>>>, AckError>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    I: Pos,
{
    let space = space_of(packet.level());
    let Some(next) = journals.0.get(space).map(SendJournals::next_packet_number) else {
        return Ok(None);
    };
    let ranges: Vec<_> = frame.packet_ranges().collect();
    check_acknowledged_ranges(frame, space, next, &ranges, || rejected)?;
    if let Some(opened_with) = packet.key_generation()
        && ack_confirms_send(
            keys,
            phases,
            opened_with,
            frame.largest_acknowledged().get(),
        )
        .context(AckWithOldKeysSnafu)?
        && let OneRttKeys::Live(keys) = keys
    {
        keys.send_confirmed(packet.at());
    }
    Ok(Some(ranges))
}
