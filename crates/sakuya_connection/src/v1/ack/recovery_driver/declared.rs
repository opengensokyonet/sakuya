//! Declared short loans used by one recovery's ACK settlement.

use core::marker::PhantomData;

use nitori_driver::{
    capability::Capability,
    need::{
        At, EachChild, EmptyPos, Fire, Members, Mut, OwnKey, Pos, Ref, SequentialNeeds, Under, View,
    },
};
use nitori_hetero::{List, list_pat};
use sakuya_link::Link;
use sakuya_recovery_v1::{factory::LendCongestion, packet_number_space::PacketNumberSpaceKind};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    role::LinkPathRole,
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    v1::{
        Choices, EventsOf,
        component_events::{CongestionChanged, PmtuConcluded},
        confirmation::HandshakeConfirmation,
        ecn::LinkPathEcnState,
        events::ConnectionEventSink,
        link::LinkClone,
        loss_detection::{driver::RecoveryLossDetection, timer::LossTimeChanged},
        pto::{
            ProbeTimeout,
            driver::{ProbeTimeoutInputsChanged, RecoveryThresholds},
        },
        recovery::{
            CongestionPartOf, LinkPathCongestionState, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
            congestion_driver::{CongestionPeer, SelectedCongestion},
            driver::{ConnectionRecoveryFactory, RecoveryCongestion, RecoveryRtt},
            pacing_driver::CongestionDeadlineChanged,
            pmtu_driver::{PmtuDeadlineChanged, RecoveryPmtu},
            timeout_driver::RecoveryPeerLimits,
        },
        spaces::driver::PacketNumbers,
    },
};

use super::{
    AckRecoveryConclude, AckRecoveryPhases, AckRecoverySample, AckRecoverySettle, settle_lost_pmtu,
};

/// Lend the state and notifications for one selected recovery.
#[doc(hidden)]
pub struct SettleAckRecovery<T, P>(PhantomData<fn() -> (T, P)>);

macro_rules! ack_recovery_branches {
    (where [$($bounds:tt)+]; $($method:ident => [$($needs:tt)+];)+) => {
        #[nitori_driver::export_needs(export)]
        impl<T, P> Capability for SettleAckRecovery<T, P>
        where
            $($bounds)+
        {
            type Needs = SequentialNeeds<List![$($($needs)+),+]>;
            type Object<'a, I: Pos> = impl AckRecoveryPhases<T, P>;

            fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
                AckRecoverySteps::<T, P, I> { steps }
            }
        }

        struct AckRecoverySteps<'a, T, P, I: Pos>
        where
            $($bounds)+
        {
            steps: View<'a, <SettleAckRecovery<T, P> as Capability>::Needs, I>,
        }

        crate::__v1_receive_branches! {
            @access [impl<T, P, I: Pos> AckRecoverySteps<'_, T, P, I>
                where $($bounds)+
            ] [<I as Pos>::Inner] [];
            $($method => [$($needs)+];)+
        }
    };
}

ack_recovery_branches! {
    where [
        T: Choices,
        P: LogicalPathKeys + 'static,
        EventsOf<T, P>: 'static,
        RecoveryFactoryOf<T, P>:
            LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
    ];
    detection => [Mut<RecoveryLossDetection<T, P>>];
    sample_fields => [List![
        At<PacketNumbers, OwnKey<PathKey<P>>>,
        At<LinkPathRole<InstantOf<T>>, OwnKey<LinkIdOf<T>>>,
        Under<HandshakeConfirmation, List![
            OwnKey<LinkIdOf<T>>, Ref<LinkClone<<T as ConnectionChoices>::Link>>,
        ]>,
        Ref<RecoveryThresholds>,
        Mut<RecoveryRtt<RttOf<T, P>>>,
        Mut<LinkPathCongestionState<InstantOf<T>>>,
        Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
    ]];
    settle_fields => [List![
        Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>,
        At<PacketNumbers, OwnKey<PathKey<P>>>,
        At<LinkPathRole<InstantOf<T>>, OwnKey<LinkIdOf<T>>>,
        Under<HandshakeConfirmation, List![
            At<PacketNumbers, OwnKey<PathKey<P>>>,
            At<LinkPathRole<InstantOf<T>>, OwnKey<LinkIdOf<T>>>,
            Mut<RecoveryCongestion<CongestionPartOf<T, P>>>,
            Ref<RecoveryRtt<RttOf<T, P>>>,
            Mut<LinkPathCongestionState<InstantOf<T>>>,
            Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
            Mut<LinkPathEcnState<InstantOf<T>>>,
            Mut<RecoveryLossDetection<T, P>>,
        ]>,
    ]];
    conclude_fields => [List![
        Mut<RecoveryRtt<RttOf<T, P>>>,
        Mut<LinkPathCongestionState<InstantOf<T>>>,
        Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
        Mut<ProbeTimeout<InstantOf<T>>>,
    ]];
    loss_time_notice => [Fire<LossTimeChanged>];
    probe_timeout_notice => [Fire<ProbeTimeoutInputsChanged>];
    congestion_deadline_notice => [Fire<CongestionDeadlineChanged>];
    congestion_notice => [Fire<CongestionChanged>];
    pmtu_deadline_notice => [Fire<PmtuDeadlineChanged>];
    pmtu_conclusion_notice => [Fire<PmtuConcluded>];
    events => [Mut<ConnectionEventSink<EventsOf<T, P>>>];
}

impl<T, P, I: Pos> AckRecoveryPhases<T, P> for AckRecoverySteps<'_, T, P, I>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    EventsOf<T, P>: 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    fn with_loss_detection<R>(
        &mut self,
        use_detection: impl FnOnce(&mut RecoveryLossDetection<T, P>) -> R,
    ) -> R {
        self.detection(use_detection)
    }

    fn with_sample<R>(
        &mut self,
        sample: impl for<'a> FnOnce(AckRecoverySample<'a, T, P>) -> R,
    ) -> R {
        self.sample_fields(
            |list_pat![path, link, entries, thresholds, rtt, state, pmtu]| {
                let link_limit = entries
                    .iter()
                    .find_map(|(_, list_pat![id, entry])| (id == &link).then_some(entry))
                    .and_then(|entry| entry.0.max_datagram_size().ok());
                sample(AckRecoverySample {
                    path,
                    link,
                    link_limit,
                    thresholds,
                    rtt,
                    state,
                    pmtu,
                })
            },
        )
    }

    fn with_settle<R>(
        &mut self,
        settle: impl for<'a> FnOnce(AckRecoverySettle<'a, T, P>) -> R,
    ) -> R {
        self.settle_fields(|list_pat![factory, own_path, own_link, mut recoveries]| {
            let mut own = None;
            let mut peers = Vec::new();
            for (_, list_pat![path, link, part, rtt, state, pmtu, ecn, detection]) in
                recoveries.iter_mut()
            {
                if *path == own_path && *link == own_link {
                    own = Some((
                        &mut **part,
                        &mut **state,
                        &mut **pmtu,
                        &mut **ecn,
                        &mut **detection,
                    ));
                } else {
                    peers.push(CongestionPeer {
                        path: path.clone(),
                        link: link.clone(),
                        part,
                        rtt,
                    });
                }
            }
            let (current, state, pmtu, ecn, detection) =
                own.expect("the ACK recovery has its congestion parts");
            settle(AckRecoverySettle {
                congestion: SelectedCongestion {
                    factory,
                    current,
                    peers,
                },
                state,
                pmtu,
                ecn,
                detection,
            })
        })
    }

    fn with_conclude<R>(
        &mut self,
        conclude: impl for<'a> FnOnce(View<'a, AckRecoveryConclude<T, P>, EmptyPos>) -> R,
    ) -> R {
        self.conclude_fields(conclude)
    }

    fn loss_time_changed(&mut self, peer: RecoveryPeerLimits) {
        self.loss_time_notice(|mut notice| notice.fire(peer));
    }

    fn probe_timeout_inputs_changed(&mut self, peer: RecoveryPeerLimits) {
        self.probe_timeout_notice(|mut notice| notice.fire(peer));
    }

    fn congestion_deadline_changed(&mut self, limit: Option<usize>) {
        self.congestion_deadline_notice(|mut notice| notice.fire(limit));
    }

    fn congestion_changed(&mut self) {
        self.congestion_notice(|mut notice| notice.fire(()));
    }

    fn pmtu_deadline_changed(&mut self) {
        self.pmtu_deadline_notice(|mut notice| notice.fire(()));
    }

    fn pmtu_concluded(&mut self) {
        self.pmtu_conclusion_notice(|mut notice| notice.fire(()));
    }

    fn with_events<R>(
        &mut self,
        report: impl FnOnce(&mut ConnectionEventSink<EventsOf<T, P>>) -> R,
    ) -> R {
        self.events(report)
    }
}

/// Apply deferred ECN and PMTU accounting to the matching live recovery.
#[doc(hidden)]
pub struct SettleAckSizes<T, P>(PhantomData<fn() -> (T, P)>);

/// The deferred packet-size observations of one logical path's ACK.
#[doc(hidden)]
pub trait ApplyAckSizes<T: Choices, P: LogicalPathKeys> {
    fn apply(
        self,
        identifier: &LinkPathIdentifierOf<T, P>,
        space: PacketNumberSpaceKind,
        marked: u64,
        acked: Vec<usize>,
        lost: Vec<usize>,
        at: InstantOf<T>,
    );
}

#[nitori_driver::export_needs(export)]
impl<T, P> Capability for SettleAckSizes<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    type Needs = SequentialNeeds<
        List![
            OwnKey<PathKey<P>>,
            EachChild<PacketNumbers, LinkPathRole<InstantOf<T>>, SequentialNeeds<List![
                OwnKey<LinkIdOf<T>>,
                EachChild<LinkPathRole<InstantOf<T>>, RecoveryRtt<RttOf<T, P>>, SequentialNeeds<List![
                    List![Mut<LinkPathEcnState<InstantOf<T>>>, Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>],
                    Fire<PmtuDeadlineChanged>,
                    Fire<PmtuConcluded>,
                ]>>,
            ]>>,
        ],
    >;
    type Object<'a, I: Pos> = impl ApplyAckSizes<T, P>;

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        AckSizeSteps::<T, P, I> { steps }
    }
}

struct AckSizeSteps<'a, T: Choices, P: LogicalPathKeys + 'static, I: Pos> {
    steps: View<'a, <SettleAckSizes<T, P> as Capability>::Needs, I>,
}

impl<T, P, I: Pos> ApplyAckSizes<T, P> for AckSizeSteps<'_, T, P, I>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    fn apply(
        self,
        identifier: &LinkPathIdentifierOf<T, P>,
        space: PacketNumberSpaceKind,
        marked: u64,
        acked: Vec<usize>,
        lost: Vec<usize>,
        at: InstantOf<T>,
    ) {
        let mut sizes = Some((acked, lost));
        let (path, steps) = self.steps.next(core::convert::identity);
        steps.next(|mut links| {
            links.for_each_mut(|_, link| {
                let (matches, recovery) =
                    link.next(|link| &P::link_path_identifier(&path, &link) == identifier);
                if matches {
                    recovery.next(|mut recoveries| {
                        recoveries.for_each_mut(|_, steps| {
                            let Some((acked, lost)) = sizes.take() else {
                                return;
                            };
                            let (changed, deadline) = steps.next(|list_pat![ecn, pmtu]| {
                                settle_lost_pmtu::<T, P>(ecn, pmtu, space, marked, acked, lost, at)
                            });
                            if changed {
                                let ((), conclusion) = deadline.next(|mut notice| notice.fire(()));
                                conclusion.next(|mut notice| notice.fire(()));
                            }
                        })
                    });
                }
            })
        });
    }
}
