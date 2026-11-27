//! Settle an accepted datagram batch through the native link path.

use frunk_core::{HList, hlist_pat};
use nitori_driver::need::{At, Cap, Mut, OneAtATime, Plus, PlusView, Pos, Ref, Under, View};
use sakuya_link::SendAcceptance;
use sakuya_recovery_v1::{
    congestion::{CongestionContext, CongestionController, RemovedPacket},
    factory::LendCongestion,
    pmtu::PmtuPolicy,
    rtt::RttEstimator,
};

use crate::{
    clock::InstantOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    role::LinkPathRole,
    share::LogicalPathKeys,
    v1::{
        Choices,
        close_request::DatagramAcceptance,
        component_events::CongestionChanged,
        ecn::LinkPathEcnState,
        idle::{IdleTimeout, driver::IdleDeadlineChanged},
        loss_detection::driver::RecoveryLossDetection,
        path_validation::{PathValidationOf, driver::ValidationTimingChanged},
        pto::driver::ProbeTimeoutInputsChanged,
        recovery::{
            CongestionPartOf, LinkPathCongestionState, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
            congestion_driver::{CongestionNeeds, lend_congestion},
            driver::RecoveryRtt,
            max_datagram_size_in_use,
            pacing_driver::CongestionDeadlineChanged,
            pmtu_driver::RecoveryPmtu,
            timeout_driver::RecoveryPeerLimits,
        },
        spaces::{driver::PacketNumbers, send_journals_driver::PathSendJournalsOf},
        zero_rtt_rejection::ZeroRttRejection,
    },
};

use super::{DatagramBatchOf, accepted::accept_records};

type Recoveries<T, P, N> =
    Under<LinkPathRole<InstantOf<T>>, OneAtATime<At<RecoveryRtt<RttOf<T, P>>, N>>>;
type ForRecords<T, P> = HList![
    Mut<RecoveryLossDetection<T, P>>,
    Mut<LinkPathEcnState<InstantOf<T>>>
];
type RecordNeeds<T, P> = HList![Mut<PathSendJournalsOf<T, P>>, Recoveries<T, P, ForRecords<T, P>>];
type RemoveNeeds<T, P> = HList![
    CongestionNeeds<T, P>,
    Mut<LinkPathCongestionState<InstantOf<T>>>,
    Ref<RecoveryRtt<RttOf<T, P>>>,
    Ref<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
];
pub(super) type Retire<T, P> =
    HList![RemoveNeeds<T, P>, Cap<CongestionDeadlineChanged>, Cap<CongestionChanged>];
type NoteAccepted<T> = HList![
    Mut<DatagramAcceptance>,
    Mut<PacketNumbers>,
    Mut<PathValidationOf<T>>
];
type SettleDeadlines<T, P> =
    Recoveries<T, P, Plus<HList![Cap<ProbeTimeoutInputsChanged>, Plus<Retire<T, P>>]>>;

/// Borrows used to settle a send receipt and refresh the associated timers.
pub type AcceptDatagrams<T, P> = Plus<
    HList![
        HList![Ref<ZeroRttRejection>, Ref<RecoveryPeerLimits>],
        RecordNeeds<T, P>,
        NoteAccepted<T>,
        Mut<IdleTimeout<InstantOf<T>>>,
        Cap<IdleDeadlineChanged>,
        Cap<ValidationTimingChanged>,
        SettleDeadlines<T, P>,
    ],
>;

/// Consume just the prefix accepted by the link. A packet whose space was
/// retired after sealing releases its flight charge without signalling loss.
pub fn accept_datagrams<T, P, S, Ls, I: Pos>(
    mut needs: View<'_, AcceptDatagrams<T, P>, I>,
    batch: &mut DatagramBatchOf<T, P, S>,
    acceptance: SendAcceptance<InstantOf<T>>,
    now: InstantOf<T>,
    link_ceiling: Option<usize>,
) where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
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
    let hlist_pat![rejection, peer] =
        needs.take::<HList![Ref<ZeroRttRejection>, Ref<RecoveryPeerLimits>], _>();
    let rejected = rejection.is_rejected();
    let peer = *peer;
    let at = acceptance.at;
    let accepted = {
        let hlist_pat![journals, mut recoveries] = needs.take::<RecordNeeds<T, P>, _>();
        let mut datagrams = Some(batch.take_accepted(acceptance.count.get()));
        let mut accepted = None;
        recoveries.for_each_mut(|_, hlist_pat![detections, ecn]| {
            if let Some(datagrams) = datagrams.take() {
                accepted = Some(accept_records(
                    &mut journals.0,
                    Some(&mut detections.0),
                    Some(ecn),
                    datagrams,
                    at,
                    rejected,
                ));
            }
        });
        accepted.unwrap_or_else(|| {
            accept_records::<_, _, _, _, S, Ls>(
                &mut journals.0,
                None,
                None,
                datagrams.expect("without a recovery the flight is still here"),
                at,
                rejected,
            )
        })
    };
    {
        let hlist_pat![first, numbers, validation] = needs.take::<NoteAccepted<T>, _>();
        *first = DatagramAcceptance::Accepted;
        accepted.mark_numbers(&mut numbers.0);
        validation.accepted(at);
    }
    if accepted.ack_eliciting {
        needs
            .take::<Mut<IdleTimeout<InstantOf<T>>>, _>()
            .ack_eliciting_sent(at);
        needs.take::<Cap<IdleDeadlineChanged>, _>().fire(());
    }
    needs
        .take::<Cap<ValidationTimingChanged>, _>()
        .fire(peer.max_ack_delay);
    let mut retired = Some(accepted.retired);
    needs
        .take::<SettleDeadlines<T, P>, _>()
        .for_each_mut(|_, mut recovery| {
            if let Some(retired) = retired.take()
                && !retired.is_empty()
            {
                remove_retired::<T, P, S, _>(
                    recovery.take::<Plus<Retire<T, P>>, _>(),
                    retired,
                    now,
                    peer.max_udp_payload,
                    link_ceiling,
                );
            }
            recovery
                .take::<Cap<ProbeTimeoutInputsChanged>, _>()
                .fire(peer);
        });
}

pub(super) fn remove_retired<T, P, S, I: Pos>(
    mut needs: PlusView<'_, Retire<T, P>, I>,
    removed: Vec<RemovedPacket<S>>,
    now: InstantOf<T>,
    peer: Option<usize>,
    ceiling: Option<usize>,
) where
    T: Choices,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
        >,
{
    {
        let hlist_pat![
            hlist_pat![factory, path, link, mut others],
            state,
            rtt,
            pmtu
        ] = needs.take::<RemoveNeeds<T, P>, _>();
        for packet in &removed {
            state.remove_in_flight(packet.bytes);
        }
        let context = CongestionContext {
            now,
            bytes_in_flight: state.bytes_in_flight(),
            rtt: rtt.0.estimate(),
            rtt_sampled: false,
            max_datagram_size: max_datagram_size_in_use(pmtu.policy.conclusion(), peer, ceiling),
        };
        lend_congestion::<T, P, _>(factory, &path, &link, &mut others, |mut access| {
            access.on_removed(removed.into_iter(), &context);
        });
    }
    needs.take::<Cap<CongestionDeadlineChanged>, _>().fire(peer);
    needs.take::<Cap<CongestionChanged>, _>().fire(());
}
