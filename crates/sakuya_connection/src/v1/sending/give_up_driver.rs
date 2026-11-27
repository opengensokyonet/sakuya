//! Return the packet contents when outgoing datagrams cannot be sent.

use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    capability::{Contributed, DispatchSum, PieceList, PiecesOf},
    need::{At, Cap, Members, Mut, OneAtATime, Plus, Pos, Ref, Under, View},
};
use sakuya_recovery_v1::{
    factory::LendCongestion,
    packet_number_space::PacketNumberSpaceKind,
    pmtu::{PmtuPolicy, PmtuProbeFailure},
    pto::probe_timeout,
    rtt::RttEstimator,
};

use crate::{
    clock::InstantOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, FrameFeedback, SummaryFeedback},
    part::ProtocolContributions,
    role::LinkPathRole,
    share::LogicalPathKeys,
    v1::{
        Choices, OwnZeroRttKeysOf,
        component_events::PmtuConcluded,
        datagram_batch::BatchedDatagram,
        keys::{HandshakeKeys, InitialKeys, OneRttKeys},
        pto::driver::RecoveryThresholds,
        recovery::{
            CongestionPartOf, LinkPathCongestionState, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
            driver::RecoveryRtt,
            pmtu_driver::{PmtuDeadlineChanged, RecoveryPmtu},
            timeout_driver::RecoveryPeerLimits,
        },
        send_planning::SendKeyLevels,
        spaces::{DEFAULT_MAX_ACK_DELAY, send_journals_driver::PathSendJournalsOf},
        state_choices::{StateMakerChoices, StateSide},
        zero_rtt_rejection::ZeroRttRejection,
    },
};

use super::{
    DatagramBatchOf, SealedPacketOf,
    accepted_driver::{Retire, remove_retired},
    discard_before_handover,
    give_up::give_up_records,
};

type Recovery<T, P, N> =
    Under<LinkPathRole<InstantOf<T>>, OneAtATime<At<RecoveryRtt<RttOf<T, P>>, N>>>;
type ReadRetention<T, P> = HList![
    Ref<ZeroRttRejection>,
    Ref<RecoveryPeerLimits>,
    Ref<RecoveryThresholds>,
    Under<LinkPathRole<InstantOf<T>>, Ref<RecoveryRtt<RttOf<T, P>>>>,
];
type LossContent<T, P, Q> = HList![Mut<PathSendJournalsOf<T, P>>, Contributed<FrameFeedback, Q>];
type UnsentProbe<T, P> = HList![
    Mut<LinkPathCongestionState<InstantOf<T>>>,
    Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
];
type SettleRecovery<T, P> = Plus<
    HList![
        UnsentProbe<T, P>, Cap<PmtuDeadlineChanged>, Cap<PmtuConcluded>, Plus<Retire<T, P>>,
    ],
>;

/// Successive borrows for giving up datagrams sealed on this link path.
pub type GiveUpDatagrams<T, P, Q> = Plus<
    HList![
        ReadRetention<T, P>, LossContent<T, P, Q>, Recovery<T, P, SettleRecovery<T, P>>,
    ],
>;

/// A sealed datagram that still has its packet records and flight charges.
pub type PendingDatagram<T, P, S> =
    BatchedDatagram<SealedPacketOf<T, P>, SealedPacketOf<T, P>, SealedPacketOf<T, P>, S>;

/// The current send keys used for pruning a batch before handing it over.
pub type HandoverKeys<T> = HList![
    Ref<InitialKeys<<T as StateMakerChoices>::Crypto>>,
    Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
    Ref<OwnZeroRttKeysOf<T>>,
    Ref<OneRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>>>,
];

/// Remove the unsendable datagrams from the batch. The caller settles them
/// as unaccepted before sending the remaining datagrams.
pub fn prune_datagrams<T, P, S, I: Pos>(
    hlist_pat![initial, handshake, early, one_rtt]: View<'_, HandoverKeys<T>, I>,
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

/// Retain a link's unaccepted packet records for possible late feedback.
/// Return their contents as lost and release their flight charges.
pub fn give_up_datagrams<T, P, Q, S, I: Pos>(
    mut needs: View<'_, GiveUpDatagrams<T, P, Q>, I>,
    datagrams: impl IntoIterator<Item = PendingDatagram<T, P, S>>,
    now: InstantOf<T>,
    link_ceiling: Option<usize>,
) where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    S: 'static,
    Q: PieceList<FrameFeedback> + 'static,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
        >,
    for<'t, 's> PiecesOf<'t, Q, FrameFeedback>: ProtocolContributions<
            P,
            Protocol: DispatchSum<
                FrameFeedback,
                SummaryFeedback<'s, FeedbackSummaryOf<T, P>>,
                (InstantOf<T>, PacketNumberSpaceKind),
                (),
            >,
        >,
{
    let (rejected, peer, granularity, estimate) = {
        let hlist_pat![rejected, peer, thresholds, rtt] = needs.take::<ReadRetention<T, P>, _>();
        (
            rejected.is_rejected(),
            *peer,
            thresholds.0.granularity(),
            rtt.iter().next().map(|(_, rtt)| rtt.0.estimate()),
        )
    };
    let delay = peer.max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY);
    let retain_until = |space| {
        estimate.map_or(now, |estimate| {
            let pto = probe_timeout(&estimate, granularity, space, delay, 0);
            now + pto.saturating_mul(3)
        })
    };
    let unaccepted = {
        let hlist_pat![journals, feedback] = needs.take::<LossContent<T, P, Q>, _>();
        let mut feedback = <_ as ProtocolContributions<P>>::into_protocol(feedback);
        give_up_records(
            &mut journals.0,
            datagrams,
            retain_until,
            rejected,
            |space, summaries| {
                for summary in summaries {
                    feedback.dispatch_sum(SummaryFeedback::Lost(summary), (now, space));
                }
            },
        )
    };
    let mut unaccepted = Some(unaccepted);
    needs
        .take::<Recovery<T, P, SettleRecovery<T, P>>, _>()
        .for_each_mut(|_, mut needs| {
            let Some(unaccepted) = unaccepted.take() else {
                return;
            };
            let mut pmtu_changed = false;
            if !unaccepted.unsent_probes.is_empty() {
                let hlist_pat![state, pmtu] = needs.take::<UnsentProbe<T, P>, _>();
                for size in unaccepted.unsent_probes {
                    state.on_pmtu_probe_settled();
                    pmtu_changed |=
                        pmtu.policy
                            .on_probe_failed(size, PmtuProbeFailure::Unsent, now);
                }
            }
            if pmtu_changed {
                needs.take::<Cap<PmtuDeadlineChanged>, _>().fire(());
                needs.take::<Cap<PmtuConcluded>, _>().fire(());
            }
            if !unaccepted.removed.is_empty() {
                remove_retired::<T, P, S, _>(
                    needs.take::<Plus<Retire<T, P>>, _>(),
                    unaccepted.removed,
                    now,
                    peer.max_udp_payload,
                    link_ceiling,
                );
            }
        });
}
