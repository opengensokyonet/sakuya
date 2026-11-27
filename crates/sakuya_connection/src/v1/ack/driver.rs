//! Settle an ACK through the logical path and its recovery layers.

use core::ops::RangeInclusive;

use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    capability::{Contributed, DispatchSum, PieceList, PiecesOf},
    need::{At, Cap, EmptyPos, Mut, OneAtATime, OwnKey, Plus, Pos, Ref, Under, View},
};
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    factory::LendCongestion, packet_number_space::PacketNumberSpaceState, pmtu::PmtuPolicy,
    rtt::effective_ack_delay, send_journals::SendJournals,
};
use sakuya_wire::parts::Selector;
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
    clock::{InstantOf, LinkIdOf},
    dispatch::DispatchFacts,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, FrameFeedback, SummaryFeedback},
    part::ProtocolContributions,
    role::LinkPathRole,
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    v1::{
        Choices, EventsOf,
        common_choices::CommonSide,
        component_events::PmtuConcluded,
        confirmation::HandshakeConfirmation,
        ecn::LinkPathEcnState,
        events::ConnectionEvents,
        key_phase::KeyPhaseNumbers,
        key_update::ack_confirms_send,
        keys::OneRttKeys,
        parameters::PeerTransportParameters,
        recovery::{
            CongestionPartOf, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
            driver::RecoveryRtt,
            pmtu_driver::{PmtuDeadlineChanged, RecoveryPmtu},
            timeout_driver::RecoveryPeerLimits,
        },
        spaces::{
            DEFAULT_MAX_ACK_DELAY, driver::PacketNumbers, send_journals_driver::PathSendJournalsOf,
            space_of,
        },
        state_choices::StateMakerChoices,
        zero_rtt_rejection::ZeroRttRejection,
    },
};

use super::{
    AckError, ack_delay, check_acknowledged_ranges,
    congestion::AckCongestionFacts,
    error::AckWithOldKeysSnafu,
    packets::AcknowledgedPackets,
    peer_ack_delay_exponent,
    recovery_driver::{Apply, RecoveryFacts, settle_recovery},
};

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

type Journals<T, P> = Mut<PathSendJournalsOf<T, P>>;
type Feedback<Q> = Contributed<FrameFeedback, Q>;
type TakeRecords<T, P> = HList![Journals<T, P>, Mut<PacketNumbers>];
type ReadPeer<P> = HList![
    Ref<HandshakeConfirmation>,
    Ref<RecoveryPeerLimits>,
    Ref<PacketNumbers>,
    Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
];
type AllRecoveries<T, P, N> = Under<PacketNumbers, OneAtATime<At<RecoveryRtt<RttOf<T, P>>, N>>>;
type ReturnLosses<T, P, Q> = HList![Journals<T, P>, Feedback<Q>];
type UpdatePmtu<T, P> = HList![
    At<PacketNumbers, OwnKey<PathKey<P>>>,
    At<LinkPathRole<InstantOf<T>>, OwnKey<LinkIdOf<T>>>,
    Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
    Mut<LinkPathEcnState<InstantOf<T>>>,
];
type AfterLoss<T, P> = Plus<HList![UpdatePmtu<T, P>, Cap<PmtuDeadlineChanged>, Cap<PmtuConcluded>]>;

/// Successive borrows for ACK validation, packet settlement, and feedback.
pub type ReceiveAck<T, P, Q> = Plus<
    HList![
        ValidateAckNeeds<T, P>,
        TakeRecords<T, P>,
        ReadPeer<P>,
        AllRecoveries<T, P, Apply<T, P>>,
        Feedback<Q>,
        ReturnLosses<T, P, Q>,
        AllRecoveries<T, P, AfterLoss<T, P>>,
    ],
>;

/// Acknowledge what was sent on this logical path. Every recovery settles its
/// state before a delivered frame is returned, followed by the frames lost.
pub fn receive_ack<T, P, Q, S, Ls, Ide, I: Pos>(
    mut needs: View<'_, ReceiveAck<T, P, Q>, I>,
    frame: &AckFrame,
    packet: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
) -> Result<(), AckError>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ParametersOf<TransportParameterSpace> + 'static,
    TransportParameterSlots<P>: Selector<Option<AckDelayExponent>, Ide> + 'static,
    EventsOf<T, P>: 'static,
    FeedbackSummaryOf<T, P>: 'static,
    Q: PieceList<FrameFeedback> + 'static,
    S: 'static,
    Ls: Clone + 'static,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
    for<'t, 's> PiecesOf<'t, Q, FrameFeedback>: ProtocolContributions<
            P,
            Protocol: DispatchSum<
                FrameFeedback,
                SummaryFeedback<'s, FeedbackSummaryOf<T, P>>,
                (
                    InstantOf<T>,
                    sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
                ),
                (),
            >,
        >,
{
    let Some(ranges) =
        validate_ack::<T, P, EmptyPos>(needs.take::<ValidateAckNeeds<T, P>, _>(), frame, packet)?
    else {
        return Ok(());
    };
    let at = packet.at();
    let space = space_of(packet.level());
    let packets = {
        let hlist_pat![journals, numbers] = needs.take::<TakeRecords<T, P>, _>();
        let journal = journals
            .0
            .get_mut(space)
            .expect("the validated ACK's space is live");
        AcknowledgedPackets::take(journal, numbers.0.get_mut(space), frame, &ranges, at)
    };
    let (peer, ack_delay, backoff_resets) = {
        let hlist_pat![confirmation, peer, numbers, parameters] = needs.take::<ReadPeer<P>, _>();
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
    };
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
    needs
        .take::<AllRecoveries<T, P, Apply<T, P>>, _>()
        .for_each_mut(|_, recovery| {
            if let Some(loss) =
                settle_recovery::<T, P, _, S, Ls, _>(recovery, &facts, &mut ecn_attributed)
            {
                deferred.push(loss);
            }
        });
    {
        let mut feedback =
            <_ as ProtocolContributions<P>>::into_protocol(needs.take::<Feedback<Q>, _>());
        for record in packets.acknowledged {
            for summary in record.summaries {
                feedback.dispatch_sum(SummaryFeedback::Delivered(summary), (at, space));
            }
        }
    }
    for loss in deferred {
        let (lost_sizes, marked) = {
            let hlist_pat![journals, feedback] = needs.take::<ReturnLosses<T, P, Q>, _>();
            let mut feedback = <_ as ProtocolContributions<P>>::into_protocol(feedback);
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
                    for summary in &record.summaries {
                        feedback.dispatch_sum(SummaryFeedback::Lost(summary), (at, space));
                    }
                }
            }
            (lost_sizes, marked)
        };
        let mut sizes = Some((loss.acked_sizes, lost_sizes));
        needs
            .take::<AllRecoveries<T, P, AfterLoss<T, P>>, _>()
            .for_each_mut(|_, mut recovery| {
                let hlist_pat![path, link, pmtu, ecn] = recovery.take::<UpdatePmtu<T, P>, _>();
                if P::link_path_identifier(&path, &link) == loss.identifier
                    && let Some((acked, lost)) = sizes.take()
                {
                    ecn.on_lost(space, marked);
                    if pmtu
                        .policy
                        .on_packets(acked.into_iter(), lost.into_iter(), at)
                    {
                        recovery.take::<Cap<PmtuDeadlineChanged>, _>().fire(());
                        recovery.take::<Cap<PmtuConcluded>, _>().fire(());
                    }
                }
            });
    }
    Ok(())
}
