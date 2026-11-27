//! Remove a discarded packet space from a link's recovery.

use core::marker::PhantomData;

use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    id::Numbered,
    need::{At, Cap, Clock, Members, Mut, OwnKey, Plus, Pos, Ref, Under, View},
    react::{Reaction, ReactionPoint},
};
use sakuya_link::Link;
use sakuya_recovery_v1::{
    congestion::{CongestionContext, CongestionController, RemovedPacket},
    factory::LendCongestion,
    pmtu::PmtuPolicy,
    rtt::RttEstimator,
};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    share::LogicalPathKeys,
    v1::{
        Choices,
        component_events::CongestionChanged,
        confirmation::HandshakeConfirmation,
        ecn::LinkPathEcnState,
        link::LinkClone,
        loss_detection::{driver::RecoveryLossDetection, timer::LossTimeChanged},
        pto::{ProbeTimeout, driver::ProbeTimeoutInputsChanged},
        spaces::retirement_driver::RetiringSpace,
    },
};

use super::{
    CongestionPartOf, LinkPathCongestionState, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
    congestion_driver::{CongestionNeeds, lend_congestion},
    driver::RecoveryRtt,
    max_datagram_size_in_use,
    pacing_driver::CongestionDeadlineChanged,
    pmtu_driver::RecoveryPmtu,
    timeout_driver::RecoveryPeerLimits,
};

#[derive(Numbered)]
pub struct RetireRecoverySpace;

impl ReactionPoint for RetireRecoverySpace {
    type Payload<'a> = (RetiringSpace, RecoveryPeerLimits);
}

#[derive(Numbered)]
pub struct RemoveRejectedEarlyData;

impl ReactionPoint for RemoveRejectedEarlyData {
    type Payload<'a> = RecoveryPeerLimits;
}

pub struct RemoveRecoverySpace<T, P, S, Ls> {
    choices: PhantomData<fn() -> (T, P)>,
    packet_states: PhantomData<fn() -> (S, Ls)>,
}

type Remove<T, P> = HList![
    Mut<RecoveryLossDetection<T, P>>,
    Mut<LinkPathCongestionState<InstantOf<T>>>,
    Mut<ProbeTimeout<InstantOf<T>>>,
    Mut<LinkPathEcnState<InstantOf<T>>>,
    Ref<RecoveryRtt<RttOf<T, P>>>,
    Ref<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
    CongestionNeeds<T, P>,
    Clock<<T as ConnectionChoices>::Clock>,
    At<HandshakeConfirmation, Under<HandshakeConfirmation, HList![
        OwnKey<LinkIdOf<T>>,
        Ref<LinkClone<<T as ConnectionChoices>::Link>>
    ]>>,
];

type RemovePackets<T, P> = Plus<
    HList![
        Remove<T, P>, Cap<LossTimeChanged>, Cap<CongestionDeadlineChanged>, Cap<CongestionChanged>,
    ],
>;

enum Removal {
    Retired(RetiringSpace),
    RejectedEarlyData,
}

impl<T, P, S, Ls> Reaction<RetireRecoverySpace> for RemoveRecoverySpace<T, P, S, Ls>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    S: 'static,
    Ls: 'static,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
{
    type Needs = RemovePackets<T, P>;

    fn run<I: Pos>(
        needs: View<'_, Self::Needs, I>,
        (space, peer): (RetiringSpace, RecoveryPeerLimits),
    ) {
        Self::remove(needs, Removal::Retired(space), peer);
    }
}

impl<T, P, S, Ls> Reaction<RemoveRejectedEarlyData> for RemoveRecoverySpace<T, P, S, Ls>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    S: 'static,
    Ls: 'static,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
{
    type Needs = Plus<HList![RemovePackets<T, P>, Cap<ProbeTimeoutInputsChanged>]>;

    fn run<I: Pos>(mut needs: View<'_, Self::Needs, I>, peer: RecoveryPeerLimits) {
        Self::remove(
            needs.take::<RemovePackets<T, P>, _>(),
            Removal::RejectedEarlyData,
            peer,
        );
        needs.take::<Cap<ProbeTimeoutInputsChanged>, _>().fire(peer);
    }
}

impl<T, P, S, Ls> RemoveRecoverySpace<T, P, S, Ls>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    S: 'static,
    Ls: 'static,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
{
    fn remove<I: Pos>(
        mut needs: View<'_, RemovePackets<T, P>, I>,
        cause: Removal,
        peer: RecoveryPeerLimits,
    ) {
        let changed = {
            let hlist_pat![
                losses,
                state,
                pto,
                ecn,
                rtt,
                pmtu,
                hlist_pat![factory, path, link, mut members],
                clock,
                links
            ] = needs.take::<Remove<T, P>, _>();
            let mut retired;
            let detection = match cause {
                Removal::Retired(space) => {
                    let Some(detection) = space.take(&mut losses.0) else {
                        return;
                    };
                    pto.reset_backoff();
                    ecn.on_space_retired(space.kind());
                    retired = detection;
                    &mut retired
                }
                Removal::RejectedEarlyData => {
                    ecn.on_zero_rtt_rejected();
                    &mut losses.0.application_data
                }
            };
            let removed: Vec<_> = detection
                .take_all()
                .filter_map(|packet| {
                    let charge = packet.in_flight?;
                    state.remove_in_flight(charge.bytes);
                    Some(RemovedPacket {
                        bytes: charge.bytes,
                        sent_state: charge.sent_state,
                    })
                })
                .collect();
            if removed.is_empty() {
                false
            } else {
                let (_, hlist_pat![_, over]) = links
                    .iter()
                    .find(|(_, hlist_pat![id, _])| id == &link)
                    .expect("the parent link path has a link entry");
                let context = CongestionContext {
                    now: clock.now(),
                    bytes_in_flight: state.bytes_in_flight(),
                    rtt: rtt.0.estimate(),
                    rtt_sampled: false,
                    max_datagram_size: max_datagram_size_in_use(
                        pmtu.policy.conclusion(),
                        peer.max_udp_payload,
                        over.0.max_datagram_size().ok(),
                    ),
                };
                lend_congestion::<T, P, _>(factory, &path, &link, &mut members, |mut access| {
                    access.on_removed(removed.into_iter(), &context);
                });
                true
            }
        };
        needs.take::<Cap<LossTimeChanged>, _>().fire(peer);
        if changed {
            needs
                .take::<Cap<CongestionDeadlineChanged>, _>()
                .fire(peer.max_udp_payload);
            needs.take::<Cap<CongestionChanged>, _>().fire(());
        }
    }
}
