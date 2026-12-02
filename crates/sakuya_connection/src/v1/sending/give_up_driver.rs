//! Return the packet contents when outgoing datagrams cannot be sent.

use nitori_driver::need::{Pos, Ref, View};
use sakuya_recovery_v1::{
    pmtu::{PmtuPolicy, PmtuProbeFailure},
    pto::probe_timeout,
    rtt::RttEstimator,
};

use crate::{
    clock::InstantOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, FrameFeedback, SummaryFeedback},
    share::LogicalPathKeys,
    v1::{
        Choices, OwnZeroRttKeysOf,
        datagram_batch::BatchedDatagram,
        keys::{HandshakeKeys, InitialKeys, OneRttKeys},
        pto::driver::RecoveryThresholds,
        recovery::{
            LinkPathCongestionState, PmtuOf, RttOf, driver::RecoveryRtt,
            feedback_driver::FeedbackPlans, pmtu_driver::RecoveryPmtu,
            timeout_driver::RecoveryPeerLimits,
        },
        send_planning::SendKeyLevels,
        spaces::{DEFAULT_MAX_ACK_DELAY, send_journals_driver::PathSendJournalsOf},
        state_choices::{StateMakerChoices, StateSide},
        zero_rtt_rejection::ZeroRttRejection,
    },
};

use super::{DatagramBatchOf, SealedPacketOf, discard_before_handover, give_up::give_up_records};

/// A sealed datagram that still has its packet records and flight charges.
pub type PendingDatagram<T, P, S> =
    BatchedDatagram<SealedPacketOf<T, P>, SealedPacketOf<T, P>, SealedPacketOf<T, P>, S>;

/// The current send keys used for pruning a batch before handing it over.
pub type HandoverKeys<T> = ::nitori_driver::nitori_hetero::List![
    Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>,
    Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
    Ref<OwnZeroRttKeysOf<T>>,
    Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
];

/// Remove the unsendable datagrams from the batch. The caller settles them
/// as unaccepted before sending the remaining datagrams.
pub fn prune_datagrams<T, P, S, I: Pos>(
    ::nitori_driver::nitori_hetero::list_pat![initial, handshake, early, one_rtt]: View<
        '_,
        HandoverKeys<T>,
        I,
    >,
    batch: &mut DatagramBatchOf<T, P, S>,
) -> impl Iterator<Item = PendingDatagram<T, P, S>> + use<T, P, S, I>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf,
{
    discard_before_handover(
        batch,
        SendKeyLevels {
            initial: initial.send().is_some(),
            handshake: handshake.send().is_some(),
            zero_rtt: <T::Side as StateSide>::zero_rtt_send_keys(early).is_some(),
            one_rtt: one_rtt.send().is_some(),
        },
    )
}

pub struct GiveUpDatagrams<'a, T: Choices, P: LogicalPathKeys + FeedbackSummariesOf, Q, I: Pos>
where
    Q: FeedbackPlans<FrameFeedback, T, P>,
    FeedbackSummaryOf<T, P>: 'static,
{
    pub rejection: &'a ZeroRttRejection,
    pub peer: RecoveryPeerLimits,
    pub thresholds: &'a RecoveryThresholds,
    pub rtt: Option<&'a RecoveryRtt<RttOf<T, P>>>,
    pub journals: &'a mut PathSendJournalsOf<T, P>,
    pub feedback: View<'a, <Q as FeedbackPlans<FrameFeedback, T, P>>::Needs, I>,
}

pub struct UnsentDatagrams<S> {
    pub removed: Vec<sakuya_recovery_v1::congestion::RemovedPacket<S>>,
    pub probes: Vec<usize>,
    pub peer: RecoveryPeerLimits,
}

/// Retain the records of unaccepted packets and return each summary in
/// packet order through its protocol part's static feedback branch.
pub fn give_up_datagrams<T, P, Q, S, I: Pos>(
    mut fields: GiveUpDatagrams<'_, T, P, Q, I>,
    datagrams: impl IntoIterator<Item = PendingDatagram<T, P, S>>,
    now: InstantOf<T>,
) -> UnsentDatagrams<S>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    Q: FeedbackPlans<FrameFeedback, T, P>,
    FeedbackSummaryOf<T, P>: 'static,
{
    let peer = fields.peer;
    let estimate = fields.rtt.map(|rtt| rtt.0.estimate());
    let granularity = fields.thresholds.0.granularity();
    let delay = peer.max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY);
    let retain_until = |space| {
        estimate.map_or(now, |estimate| {
            now + probe_timeout(&estimate, granularity, space, delay, 0).saturating_mul(3)
        })
    };
    let unaccepted = give_up_records(
        &mut fields.journals.0,
        datagrams,
        retain_until,
        fields.rejection.is_rejected(),
        |space, summaries| {
            for summary in summaries {
                Q::dispatch::<I>(
                    &mut fields.feedback,
                    SummaryFeedback::Lost(summary).into_run(),
                    (now, space),
                );
            }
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
    ($phases:expr,$datagrams:expr,$now:expr,$ceiling:expr,$choices:ty,$parts:ty,$q:ty,$sent:ty) => {{
        let phases = &mut *$phases;
        // The active send batch retains the link path's logical parent.
        let unsent = phases
            .give_up_fields(|fields| {
                $crate::v1::sending::give_up_driver::give_up_datagrams::<
                    $choices,
                    $parts,
                    $q,
                    $sent,
                    ::nitori_driver::need::EmptyPos,
                >(fields, $datagrams, $now)
            })
            .expect("the live send path must lend the unsent datagrams loan");
        // Notify recovery only when it was present for settlement in this batch.
        if !unsent.probes.is_empty()
            && phases
                .send_recovery(|recovery| {
                    recovery.map(|recovery| recovery.settle_probes(unsent.probes, $now))
                })
                .expect("the live send path must lend its optional recovery fields")
                == Some(true)
        {
            phases
                .pmtu_deadline_changed(|mut r| r.fire(()))
                .flatten()
                .expect("the live node must lend its pmtu_deadline_changed reaction");
            phases
                .pmtu_concluded(|mut r| r.fire(()))
                .flatten()
                .expect("the live node must lend its pmtu_concluded reaction");
        }
        if !unsent.removed.is_empty()
            && phases
                .send_recovery(|recovery| {
                    recovery.map(|recovery| {
                        recovery.remove_retired(
                            unsent.removed,
                            $now,
                            unsent.peer.max_udp_payload,
                            $ceiling,
                        )
                    })
                })
                .expect("the live send path must lend its optional recovery fields")
                .is_some()
        {
            phases
                .congestion_deadline_changed(|mut r| r.fire(unsent.peer.max_udp_payload))
                .flatten()
                .expect("the live node must lend its congestion_deadline_changed reaction");
            phases
                .congestion_changed(|mut r| r.fire(()))
                .flatten()
                .expect("the live node must lend its congestion_changed reaction");
        }
    }};
}
