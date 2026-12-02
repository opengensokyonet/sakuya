//! Settle an ACK through the logical path and its recovery layers.

use core::ops::RangeInclusive;

use nitori_driver::need::{EmptyPos, Mut, Pos, Ref, View};
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    factory::LendCongestion,
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaceState},
    rtt::effective_ack_delay,
    send_journals::SendJournals,
};
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::{
    frame::ack::AckFrame,
    packet_number::PacketNumber,
    parameters::ParametersOf,
    role::Role,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace, integer::AckDelayExponent,
    },
};
use snafu::ResultExt as _;

use crate::{
    clock::InstantOf,
    dispatch::DispatchFacts,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, FrameFeedback, SummaryFeedback},
    part::position::ParameterPosition,
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    v1::{
        Choices, EventsOf, Part,
        common_choices::CommonSide,
        confirmation::HandshakeConfirmation,
        events::ConnectionEvents,
        key_phase::KeyPhaseNumbers,
        key_update::ack_confirms_send,
        keys::OneRttKeys,
        parameters::PeerTransportParameters,
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf,
            feedback_driver::{FeedbackPlans, LossRecords, LostPacketContents, PacketLossReport},
            timeout_driver::RecoveryPeerLimits,
        },
        spaces::{
            DEFAULT_MAX_ACK_DELAY, driver::PacketNumbers, send_journals_driver::PathSendJournalsOf,
            space_of,
        },
        state_choices::StateMakerChoices,
        streams::native_set::AckDelayExponentOffset,
        zero_rtt_rejection::ZeroRttRejection,
    },
};

use super::{
    AckError, ack_delay, check_acknowledged_ranges,
    congestion::AckCongestionFacts,
    error::AckWithOldKeysSnafu,
    packets::AcknowledgedPackets,
    peer_ack_delay_exponent,
    recovery_driver::{AckRecoveryPhases, RecoveryFacts, settle_recovery},
};

/// The journals, early-data boundary and key phase of the acknowledging path.
pub type ValidateAckNeeds<T, P> = ::nitori_driver::nitori_hetero::List![
    Ref<PathSendJournalsOf<T, P>>,
    Ref<ZeroRttRejection>,
    Ref<KeyPhaseNumbers>,
    Mut<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
];

/// Check all ranges before settling any packets and confirm the current
/// sending generation when appropriate. A retired space has no ranges.
pub fn validate_ack<T, P, I>(
    ::nitori_driver::nitori_hetero::list_pat![journals, rejected, phases, keys]: View<
        '_,
        ValidateAckNeeds<T, P>,
        I,
    >,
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

/// The ACK delay exponent's slot in the composed transport parameters.
#[doc(hidden)]
pub type AckDelayExponentIndex<P> = <P as ParameterPosition<Part, AckDelayExponentOffset>>::Index;

type Journals<T, P> = Mut<PathSendJournalsOf<T, P>>;
#[doc(hidden)]
pub type AckFeedback<T, P, Q> = <Q as FeedbackPlans<FrameFeedback, T, P>>::Needs;

#[doc(hidden)]
pub type AckRecords<T, P> = ::nitori_hetero::List![Journals<T, P>, Mut<PacketNumbers>];
#[doc(hidden)]
pub type AckPeer<P> = ::nitori_hetero::List![
    Ref<HandshakeConfirmation>,
    Ref<RecoveryPeerLimits>,
    Ref<PacketNumbers>,
    Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
];

/// Short loans for validating, applying and completing an ACK.
#[doc(hidden)]
pub trait AckPhases<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ParametersOf<TransportParameterSpace> + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    EventsOf<T, P>: 'static,
    Q: FeedbackPlans<FrameFeedback, T, P> + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Recovery<'a>: AckRecoveryPhases<T, P>;
    fn with_validation<R>(
        &mut self,
        use_fields: impl for<'a> FnOnce(View<'a, ValidateAckNeeds<T, P>, EmptyPos>) -> R,
    ) -> R;
    fn with_records<R>(
        &mut self,
        use_fields: impl for<'a> FnOnce(View<'a, AckRecords<T, P>, EmptyPos>) -> R,
    ) -> R;
    fn with_peer<R>(
        &mut self,
        use_fields: impl for<'a> FnOnce(View<'a, AckPeer<P>, EmptyPos>) -> R,
    ) -> R;
    fn recoveries(&mut self, visit: impl for<'a> FnMut(Self::Recovery<'a>));
    fn with_delivered<R>(
        &mut self,
        report: impl for<'a> FnOnce(View<'a, AckFeedback<T, P, Q>, EmptyPos>) -> R,
    ) -> R;
    fn lost(&mut self) -> LossRecords<'_, T, P, impl PacketLossReport<T, P> + '_>;
    fn settle_lost_sizes(
        &mut self,
        identifier: &LinkPathIdentifierOf<T, P>,
        space: PacketNumberSpaceKind,
        marked: u64,
        acked: Vec<usize>,
        lost: Vec<usize>,
        at: InstantOf<T>,
    );
}

/// Acknowledge what was sent on this logical path. Every recovery settles its
/// state before a delivered frame is returned, followed by the frames lost.
pub fn receive_ack<T, P, Q, S, Ls, Ide>(
    needs: &mut impl AckPhases<T, P, Q>,
    frame: &AckFrame,
    packet: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
) -> Result<(), AckError>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ParametersOf<TransportParameterSpace> + 'static,
    TransportParameterSlots<P>: Lookup<Option<AckDelayExponent>, Ide> + 'static,
    EventsOf<T, P>: 'static,
    FeedbackSummaryOf<T, P>: 'static,
    Q: FeedbackPlans<FrameFeedback, T, P> + 'static,
    S: 'static,
    Ls: Clone + 'static,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
{
    let Some(ranges) =
        needs.with_validation(|fields| validate_ack::<T, P, EmptyPos>(fields, frame, packet))?
    else {
        return Ok(());
    };
    let at = packet.at();
    let space = space_of(packet.level());
    let packets = needs.with_records(
        |::nitori_driver::nitori_hetero::list_pat![journals, numbers]| {
            let journal = journals
                .0
                .get_mut(space)
                .expect("the validated ACK's space is live");
            AcknowledgedPackets::take(journal, numbers.0.get_mut(space), frame, &ranges, at)
        },
    );
    let (peer, ack_delay, backoff_resets) = needs.with_peer(
        |::nitori_driver::nitori_hetero::list_pat![confirmation, peer, numbers, parameters]| {
            let confirmed = *confirmation == HandshakeConfirmation::Confirmed;
            let reported = ack_delay(frame, peer_ack_delay_exponent::<P, Ide>(parameters));
            let delay = effective_ack_delay(
                space,
                reported,
                confirmed,
                peer.max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY),
            );
            let backoff_resets = <T::Side as CommonSide>::ROLE == Role::Server
                || confirmed
                || numbers
                    .0
                    .handshake
                    .as_ref()
                    .and_then(PacketNumberSpaceState::largest_acked)
                    .is_some();
            (*peer, delay, backoff_resets)
        },
    );
    let facts = RecoveryFacts {
        packet,
        ack: AckCongestionFacts {
            space,
            largest: frame.largest_acknowledged().get(),
            largest_sent_at: packets.largest_sent_at,
            any_newly: packets.any_newly,
            numbers: packets.numbers,
            report_metrics: <EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED,
        },
        packets: &packets,
        ranges: &ranges,
        ack_delay,
        peer,
        backoff_resets,
    };
    let mut deferred = Vec::new();
    let mut ecn_attributed = false;
    needs.recoveries(|mut recovery| {
        if let Some(loss) =
            settle_recovery::<T, P, _, S, Ls>(&mut recovery, &facts, &mut ecn_attributed)
        {
            deferred.push(loss);
        }
    });
    let acknowledged = packets.acknowledged;
    needs.with_delivered(|mut feedback| {
        for record in acknowledged {
            for summary in record.summaries {
                Q::dispatch::<EmptyPos>(
                    &mut feedback,
                    SummaryFeedback::Delivered(summary).into_run(),
                    (at, space),
                );
            }
        }
    });
    for loss in deferred {
        let (lost_sizes, marked) = {
            let LossRecords {
                journals,
                mut report,
            } = needs.lost();

            let journal = journals
                .0
                .get_mut(space)
                .expect("an ACK keeps its space through frame feedback");
            let mut lost_sizes = Vec::new();
            let mut marked = 0;
            for number in loss.batch.numbers {
                let Some(record) = journal.declare_lost(number, loss.batch.retain_until) else {
                    continue;
                };
                marked += u64::from(record.ecn != EcnMarking::NotEct);
                if !record.pmtu_probe {
                    lost_sizes.push(record.bytes);
                }
                if !record.content_handed_back {
                    report.report(LostPacketContents {
                        at,
                        space,
                        summaries: &record.summaries,
                    });
                }
            }
            (lost_sizes, marked)
        };
        needs.settle_lost_sizes(
            &loss.identifier,
            space,
            marked,
            loss.acked_sizes,
            lost_sizes,
            at,
        );
    }
    Ok(())
}
