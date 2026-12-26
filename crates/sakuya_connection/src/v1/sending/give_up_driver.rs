//! Return the packet contents when outgoing datagrams cannot be sent.

use nitori_driver::need::{Pos, Ref, View};
use sakuya_recovery_v1::{
    pmtu::{PmtuPolicy, PmtuProbeFailure},
    rtt::RttEstimate,
};

use crate::{
    clock::InstantOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    protocol::{InitialKeysOf, OneRttKeyOf, ProtocolList, VersionOf},
    share::LogicalPathKeys,
    v1::{
        Choices, OwnZeroRttKeysOf, Part,
        datagram_batch::BatchedDatagram,
        keys::{HandshakeKeys, InitialKeySlot, OneRttKeys},
        pto::driver::RecoveryThresholds,
        recovery::{
            LinkPathCongestionState, PmtuOf,
            feedback_driver::{LostPacketContents, PacketLossReport, lost_record_retention},
            pmtu_driver::RecoveryPmtu,
            timeout_driver::RecoveryPeerLimits,
        },
        send_planning::SendKeyLevels,
        spaces::send_journals_driver::PathSendJournalsOf,
        state_choices::{StateMakerChoices, StateSide},
        zero_rtt_rejection::ZeroRttRejection,
    },
};

use super::{DatagramBatchOf, SealedPacketOf, discard_before_handover, give_up::give_up_records};

/// A sealed datagram that still has its packet records and flight charges.
pub type PendingDatagram<T, P, S> =
    BatchedDatagram<SealedPacketOf<T, P>, SealedPacketOf<T, P>, SealedPacketOf<T, P>, S>;

/// The current send keys used for pruning a batch before handing it over.
pub type HandoverKeys<T, P = ::nitori_driver::nitori_hetero::List![Part]> = ::nitori_driver::nitori_hetero::List![
    Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
    Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
    Ref<OwnZeroRttKeysOf<T, P>>,
    Ref<
        OneRttKeys<
            <T as StateMakerChoices>::Crypto,
            InstantOf<T>,
            VersionOf<P>,
            OneRttKeyOf<<T as StateMakerChoices>::Crypto, P>,
        >,
    >,
];

/// Remove the unsendable datagrams from the batch. The caller settles them
/// as unaccepted before sending the remaining datagrams.
pub fn prune_datagrams<T, P, S, I: Pos>(
    ::nitori_driver::nitori_hetero::list_pat![initial, handshake, early, one_rtt]: View<
        '_,
        HandoverKeys<T, P>,
        I,
    >,
    batch: &mut DatagramBatchOf<T, P, S>,
) -> impl Iterator<Item = PendingDatagram<T, P, S>> + use<T, P, S, I>
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys + FeedbackSummariesOf,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
{
    discard_before_handover(
        batch,
        SendKeyLevels {
            initial: initial.send_keys().is_some(),
            handshake: handshake.send().is_some(),
            zero_rtt: <T::Side as StateSide>::zero_rtt_send_keys(early).is_some(),
            one_rtt: one_rtt.send().is_some(),
        },
    )
}

pub struct GiveUpDatagrams<'a, T: Choices, P: LogicalPathKeys + FeedbackSummariesOf, Report>
where
    FeedbackSummaryOf<T, P>: 'static,
{
    pub rejection: &'a ZeroRttRejection,
    pub peer: RecoveryPeerLimits,
    pub thresholds: &'a RecoveryThresholds,
    /// The RTT estimate of that recovery layer, unless it is gone.
    pub rtt: Option<RttEstimate>,
    pub journals: &'a mut PathSendJournalsOf<T, P>,
    pub feedback: Report,
}

pub struct UnsentDatagrams<S> {
    pub removed: Vec<sakuya_recovery_v1::loss_detection::InFlightCharge<S>>,
    pub probes: Vec<usize>,
    pub peer: RecoveryPeerLimits,
}

/// Retain the records of unaccepted packets, sealed under one recovery
/// layer, and return each summary in packet order through its protocol
/// part's static feedback branch.
pub fn give_up_datagrams<T, P, Report, S>(
    mut fields: GiveUpDatagrams<'_, T, P, Report>,
    datagrams: impl IntoIterator<Item = PendingDatagram<T, P, S>>,
    now: InstantOf<T>,
) -> UnsentDatagrams<S>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    Report: PacketLossReport<T, P>,
{
    let peer = fields.peer;
    let estimate = fields.rtt;
    let thresholds = fields.thresholds;
    let retain_until = |space| {
        estimate.map_or(now, |estimate| {
            now + lost_record_retention(&estimate, thresholds, peer, space)
        })
    };
    let unaccepted = give_up_records(
        &mut fields.journals.spaces,
        datagrams,
        now,
        retain_until,
        fields.rejection.is_rejected(),
        |space, summaries| {
            fields.feedback.report(LostPacketContents {
                at: now,
                space,
                summaries,
            })
        },
    );
    UnsentDatagrams {
        removed: unaccepted.removed,
        probes: unaccepted.unsent_probes,
        peer,
    }
}

/// Settle unsent probes before removing congestion charges. A policy change
/// wakes the PMTU deadline and then announces the new conclusion.
pub fn settle_unsent_probes<T: Choices, P: LogicalPathKeys>(
    state: &mut LinkPathCongestionState<InstantOf<T>>,
    pmtu: &mut RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>,
    probes: Vec<usize>,
    now: InstantOf<T>,
) -> bool {
    let mut changed = false;
    for size in probes {
        state.on_pmtu_probe_settled();
        changed |= pmtu
            .policy
            .on_probe_failed(size, PmtuProbeFailure::Unsent, now);
    }
    changed
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_give_up_datagrams {
    (@settle $phases:expr, $layer:expr, $unsent:expr, $now:expr, $ceiling:expr) => {{
        let phases = $phases;
        let unsent = $unsent;
        // Notify recovery only when it was present for settlement in this batch.
        if !unsent.probes.is_empty()
            && phases.recovery_layer($layer, |recovery| {
                recovery.settle_probes(unsent.probes, $now)
            }) == Some(true)
        {
            phases.notify_layer_pmtu_update($layer);
        }
        if !unsent.removed.is_empty()
            && phases
                .recovery_layer($layer, |recovery| {
                    recovery.remove_retired(
                        unsent.removed,
                        $now,
                        unsent.peer.max_udp_payload,
                        $ceiling,
                    )
                })
                .is_some()
        {
            phases.notify_congestion_update($layer);
        }
    }};
}
