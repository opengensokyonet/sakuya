//! Settle an ACK through the logical path and its recovery layers.

use core::ops::RangeInclusive;

use nitori_driver::need::{Cap, EmptyPos, Mut, Pos, Ref, View};
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    factory::LendCongestion,
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaceState},
    rtt::effective_ack_delay,
    send_journals::{SendJournals, SentPacketRecord, SentPacketState},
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
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    part::BaseTransportParameterPosition,
    protocol::{OneRttKeyOf, ProtocolList, VersionOf},
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    v1::{
        Choices, EventsOf,
        common_choices::CommonSide,
        confirmation::HandshakeConfirmation,
        ecn::can_be_counted,
        events::ConnectionEvents,
        key_phase::KeyPhaseNumbers,
        key_update::ack_confirms_send,
        keys::OneRttKeys,
        parameters::PeerTransportParameters,
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf,
            feedback_driver::{
                LostPacketContents, PacketLossLoans, PacketLossReport, hands_back_content,
            },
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
    recovery_driver::{
        AckRecoveryPhases, EcnCountsTaken, RecoveryFacts, SettledRecovery, settle_recovery,
    },
    reported_counts,
};

/// The journals, early-data boundary and key phase of the acknowledging path.
pub type ValidateAckNeeds<T, P> = ::nitori_driver::nitori_hetero::List![
    Ref<PathSendJournalsOf<T, P>>,
    Ref<ZeroRttRejection>,
    Ref<KeyPhaseNumbers>,
    Mut<
        OneRttKeys<
            <T as StateMakerChoices>::Crypto,
            InstantOf<T>,
            VersionOf<P>,
            OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>,
        >,
    >,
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
    P: ProtocolList + LogicalPathKeys + FeedbackSummariesOf + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    I: Pos,
{
    let space = space_of(packet.level());
    let Some(next) = journals
        .spaces
        .get(space)
        .map(SendJournals::next_packet_number)
    else {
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
pub type AckDelayExponentIndex<P> = <P as BaseTransportParameterPosition<AckDelayExponent>>::Index;

type Journals<T, P> = Mut<PathSendJournalsOf<T, P>>;

#[doc(hidden)]
pub type AckRecords<T, P> = ::nitori_hetero::List![Journals<T, P>, Mut<PacketNumbers>];
#[doc(hidden)]
pub type AckPeer<P> = ::nitori_hetero::List![
    Ref<HandshakeConfirmation>,
    Ref<RecoveryPeerLimits>,
    Ref<PeerTransportParameters<TransportParameterSlots<P>>>,
];

/// A packet whose summaries are being handed back after delivery.
#[doc(hidden)]
pub type DeliveredPacket<T, P> =
    SentPacketRecord<InstantOf<T>, FeedbackSummaryOf<T, P>, LinkPathIdentifierOf<T, P>>;

/// Short loans for validating, applying and completing an ACK.
#[doc(hidden)]
pub trait AckPhases<T, P, Q>: PacketLossLoans<T, P>
where
    T: Choices,
    P: crate::protocol::ProtocolList
        + LogicalPathKeys
        + FeedbackSummariesOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    crate::protocol::VersionOf<P>:
        sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    crate::protocol::OneRttKeyOf<T::Crypto, P>: super::super::keys::OneRttProtection<
            T::Crypto,
            crate::protocol::VersionOf<P>,
            crate::share::PathKey<P>,
        >,
    EventsOf<T, P>: 'static,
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
    /// The peer inputs for ACK processing, available only on an open connection.
    fn with_peer<R>(
        &mut self,
        use_fields: impl for<'a> FnOnce(View<'a, AckPeer<P>, EmptyPos>) -> R,
    ) -> Option<R>;
    fn recoveries(&mut self, visit: impl for<'a> FnMut(Self::Recovery<'a>));
    /// Record new acknowledgments on the active sending link paths of this
    /// logical path, and return the active one.
    fn record_new_acks_on_active_link(
        &mut self,
        packets: &[DeliveredPacket<T, P>],
        is_new: impl Fn(&DeliveredPacket<T, P>) -> bool,
        at: InstantOf<T>,
    ) -> Option<LinkPathIdentifierOf<T, P>>;
    /// Tell the path validations of this logical path's link paths which of
    /// their packets were acknowledged.
    fn tell_path_validations(&mut self, packets: &[DeliveredPacket<T, P>]);
    fn report_delivered(
        &mut self,
        packets: Vec<DeliveredPacket<T, P>>,
        at: InstantOf<T>,
        space: PacketNumberSpaceKind,
    );
    fn settle_lost_sizes(
        &mut self,
        identifier: &LinkPathIdentifierOf<T, P>,
        space: PacketNumberSpaceKind,
        marked: u64,
        acked: Vec<usize>,
        lost: Vec<usize>,
        at: InstantOf<T>,
    );
    /// Asks the send strategy how many bytes of stream data may be in flight
    /// for any active link path, from the congestion window and the role of
    /// every link path with a recovery layer, on every logical path, each
    /// window read once every recovery has settled the ACK. `None` when the
    /// strategy can give no answer, or is gone, as when the connection is
    /// draining.
    fn stream_congestion_window(&mut self) -> Option<usize>;
    /// Hands the stream set of the established layer, if there is one, the
    /// bytes of stream data that may be in flight.
    fn update_congestion_window(&mut self, window: usize);
}

/// Acknowledge what was sent on this logical path. Every recovery settles its
/// state first; the stream set then hears how many bytes of stream data may
/// be in flight, before a delivered frame is returned, followed by the frames
/// lost. Writers woken by the delivered frames thus see the limit that
/// window sets.
///
/// That number is the send strategy's answer for any active link path from
/// the congestion window and the role of every link path with a recovery
/// layer, on every logical path, each window read once all the recoveries
/// have settled. It does not depend on which link path the ACK settled.
/// With one active link path, the answer of the default strategy is its
/// window. When the strategy gives no answer the stream set keeps what it
/// has. A window that changes off an ACK, such
/// as after a loss timer or a PMTU conclusion, reaches the stream set with
/// the next ACK.
pub fn receive_ack<T, P, Q, S, Ls, Ide>(
    needs: &mut impl AckPhases<T, P, Q>,
    frame: &AckFrame,
    packet: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
) -> Result<(), AckError>
where
    T: Choices,
    P: crate::protocol::ProtocolList
        + LogicalPathKeys
        + FeedbackSummariesOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
    TransportParameterSlots<P>: Lookup<Option<AckDelayExponent>, Ide> + 'static,
    EventsOf<T, P>: 'static,
    FeedbackSummaryOf<T, P>: 'static,
    crate::protocol::VersionOf<P>:
        sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    crate::protocol::OneRttKeyOf<T::Crypto, P>: super::super::keys::OneRttProtection<
            T::Crypto,
            crate::protocol::VersionOf<P>,
            crate::share::PathKey<P>,
        >,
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
    // Closing paths search only for CONNECTION_CLOSE. Check the open node
    // before validation can update the keys or consume any send records.
    let space = space_of(packet.level());
    let Some((peer, ack_delay, confirmed)) = needs.with_peer(
        |::nitori_driver::nitori_hetero::list_pat![confirmation, peer, parameters]| {
            let confirmed = *confirmation == HandshakeConfirmation::Confirmed;
            let reported = ack_delay(frame, peer_ack_delay_exponent::<P, Ide>(parameters));
            let delay = effective_ack_delay(
                space,
                reported,
                confirmed,
                peer.max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY),
            );
            (*peer, delay, confirmed)
        },
    ) else {
        return Ok(());
    };
    let Some(ranges) =
        needs.with_validation(|fields| validate_ack::<T, P, EmptyPos>(fields, frame, packet))?
    else {
        return Ok(());
    };
    let at = packet.at();
    let (packets, backoff_resets) = needs.with_records(
        |::nitori_driver::nitori_hetero::list_pat![journals, numbers]| {
            journals.early.remember(space, &ranges, at);
            let journal = journals
                .spaces
                .get_mut(space)
                .expect("the validated ACK's space is live");
            let packets =
                AcknowledgedPackets::take(journal, numbers.0.get_mut(space), frame, &ranges, at);
            (packets, ack_resets_backoff::<T>(confirmed, numbers))
        },
    );
    let active = needs.record_new_acks_on_active_link(
        &packets.acknowledged,
        |record| matches!(record.state, SentPacketState::Sent(_)),
        at,
    );
    needs.tell_path_validations(&packets.acknowledged);
    let facts = RecoveryFacts {
        packet,
        active,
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
    let mut ecn_taken = EcnCountsTaken::default();
    needs.recoveries(|mut recovery| {
        if let Some(SettledRecovery { deferred: loss }) =
            settle_recovery::<T, P, _, S, Ls>(&mut recovery, &facts, &mut ecn_taken)
        {
            deferred.extend(loss);
        }
    });
    if (ecn_taken.validated || ecn_taken.before_active)
        && let Some(counts) = frame.ecn_counts()
    {
        let counts = reported_counts(counts);
        let taken = needs.with_records(
            |::nitori_driver::nitori_hetero::list_pat![journals, numbers]| {
                if let Some(journal) = journals.spaces.get(space)
                    && can_be_counted(counts, journal.next_packet_number())
                    && let Some(numbers) = numbers.0.get_mut(space)
                {
                    let _increase = numbers.on_ecn_counts(counts);
                    true
                } else {
                    false
                }
            },
        );
        if taken && ecn_taken.late_elsewhere {
            needs.recoveries(|mut recovery| {
                recovery.with_settle(|settle| settle.ecn.on_counts_taken(space));
            });
        }
    }
    if let Some(window) = needs.stream_congestion_window() {
        needs.update_congestion_window(window);
    }
    needs.report_delivered(packets.acknowledged, at, space);
    for loss in deferred {
        let (lost_sizes, marked) = needs.with_loss_records(|journals, mut report| {
            let journal = journals
                .spaces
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
                if hands_back_content(record) {
                    report.report(LostPacketContents {
                        at,
                        space,
                        summaries: &record.summaries,
                    });
                }
            }
            (lost_sizes, marked)
        });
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

/// Whether an ACK that newly acknowledges a packet clears the probe timeout's
/// backoff. At a client it does not until the peer is known to have validated
/// its address (RFC 9002 §6.2.1).
fn ack_resets_backoff<T: Choices>(confirmed: bool, numbers: &PacketNumbers) -> bool {
    <T::Side as CommonSide>::ROLE == Role::Server
        || confirmed
        || numbers
            .0
            .handshake
            .as_ref()
            .and_then(PacketNumberSpaceState::largest_acked)
            .is_some()
}

/// The sender settled packets that were acknowledged during handover.
#[doc(hidden)]
#[derive(nitori_driver::id::Numbered)]
pub struct EarlyAcksReady;

impl nitori_driver::react::ReactionPoint for EarlyAcksReady {
    type Payload<'a> = ();
}

type DeliveryTypes<T, P, Ack> = fn() -> (T, P, Ack);

/// Reuse the logical path's ACK loans after the send loans have ended.
#[doc(hidden)]
pub struct ReportEarlyAcks<T, P, Ack>(core::marker::PhantomData<DeliveryTypes<T, P, Ack>>);

#[nitori_driver::export_needs(export)]
impl<T, P, Ack> nitori_driver::react::Reaction<EarlyAcksReady> for ReportEarlyAcks<T, P, Ack>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    Ack: crate::v1::dispatch::frames_driver::ReceiveAck<T, P>,
{
    type Needs = Cap<Ack>;

    fn run<I: Pos>(loan: View<'_, Self::Needs, I>, _: ()) {
        Ack::deliver_early::<I::Inner>(loan);
    }
}

mod declared;
pub use declared::DeclaredAck;
#[nitori_driver::reexport_declarations(Capability)]
pub use declared::V1AckCapability;
