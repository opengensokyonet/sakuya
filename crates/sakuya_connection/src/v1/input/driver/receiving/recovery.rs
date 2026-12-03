//! Reborrow keys and recovery during an opened packet or accepted Retry.

use core::{marker::PhantomData, time::Duration};

use nitori_driver::{
    capability::Capability,
    need::{
        Clock, EachChild, Fire, Members, Mut, OwnKey, Pos, Ref, SequentialNeeds, Under, View,
        WakerOf,
    },
    nitori_hetero::{List, list, list_pat},
};
use nitori_driver_timer::TimerTable;
use sakuya_recovery_v1::{factory::LendCongestion, rtt::RttEstimator};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    kind::ConnectionPriority,
    role::LinkPathRole,
    share::LogicalPathKeys,
    v1::{
        Choices,
        component_events::{CongestionChanged, PmtuConcluded},
        confirmation::HandshakeConfirmation,
        ecn::LinkPathEcnState,
        idle::IdleTimeout,
        keys::{RetireEarlyKeys, timer::retirement_delay},
        link::LinkClone,
        loss_detection::{driver::RecoveryLossDetection, timer::LossTimeChanged},
        pto::{
            ProbeTimeout,
            driver::{ProbeTimeoutInputsChanged, RecoveryThresholds},
        },
        recovery::{
            CongestionPartOf, LinkPathCongestionState, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
            driver::{ConnectionRecoveryFactory, RecoveryCongestion, RecoveryRtt},
            pacing_driver::CongestionDeadlineChanged,
            pmtu_driver::{PmtuDeadlineChanged, RecoveryPmtu},
            timeout_driver::RecoveryPeerLimits,
        },
        spaces::driver::PacketNumbers,
    },
};

/// Start the side-specific retirement period after a 1-RTT arrival.
#[doc(hidden)]
#[allow(
    clippy::type_complexity,
    reason = "the marker names the components and choices of the declared loan"
)]
pub struct ReceiveEarlyRetirement<T, P, Keys>(PhantomData<fn() -> (T, P, Keys)>);

#[nitori_driver::export_needs(export)]
impl<T, P, Keys> Capability for ReceiveEarlyRetirement<T, P, Keys>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    Keys: RetireEarlyKeys<InstantOf<T>> + 'static,
{
    type Needs = List![
        Mut<Keys>, Ref<RecoveryThresholds>, Ref<RecoveryPeerLimits>, Ref<IdleTimeout<InstantOf<T>>>,
        Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<T, P>>>>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>, WakerOf<Keys>,
        Clock<<T as ConnectionChoices>::Clock>,
    ];
    type Object<'a, I: Pos> = impl FnOnce();

    fn assemble<'a, I: Pos>(
        list_pat![keys, thresholds, peer, idle, rtts, table, waker, clock]: View<
            'a,
            Self::Needs,
            I,
        >,
    ) -> Self::Object<'a, I> {
        move || {
            let deadline = keys.begin_retirement(|| {
                let now = clock.now();
                let delay = retirement_delay(
                    rtts.iter().map(|(_, rtt)| rtt.0.estimate()),
                    thresholds.0.granularity(),
                    peer.max_ack_delay,
                    idle.probe_timeout(),
                );
                clock.checked_add(now, delay).unwrap_or(now)
            });
            if let Some(at) = deadline {
                table.set(at, &waker, ConnectionPriority::Timer);
            }
        }
    }
}

/// Reset recovery on the selected link, then refresh its timers and planner.
#[doc(hidden)]
pub struct ReceiveRetryRecovery<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Capability for ReceiveRetryRecovery<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Ref<RecoveryPeerLimits>,
                Under<HandshakeConfirmation, List![OwnKey<LinkIdOf<T>>, Ref<LinkClone<<T as ConnectionChoices>::Link>>]>,
            ],
            EachChild<PacketNumbers, LinkPathRole<InstantOf<T>>, SequentialNeeds<List![
                OwnKey<LinkIdOf<T>>,
                EachChild<LinkPathRole<InstantOf<T>>, RecoveryRtt<RttOf<T, P>>, SequentialNeeds<List![
                    List![
                        Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>,
                        Mut<RecoveryRtt<RttOf<T, P>>>, Mut<RecoveryCongestion<CongestionPartOf<T, P>>>,
                        Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>, Mut<LinkPathCongestionState<InstantOf<T>>>,
                        Mut<RecoveryLossDetection<T, P>>, Mut<ProbeTimeout<InstantOf<T>>>, Mut<LinkPathEcnState<InstantOf<T>>>,
                    ],
                    Fire<LossTimeChanged>, Fire<ProbeTimeoutInputsChanged>, Fire<PmtuDeadlineChanged>,
                    Fire<CongestionDeadlineChanged>, Fire<PmtuConcluded>, Fire<CongestionChanged>,
                ]>>,
            ]>>,
        ],
    >;

    type Object<'a, I: Pos> = impl FnOnce(&LinkIdOf<T>, Option<Duration>);

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        move |over, delay| {
            let ((peer, link), steps) = steps.next(|list_pat![peer, entries]| {
                let link = entries
                    .iter()
                    .find_map(|(_, list_pat![key, entry])| (key == over).then(|| entry.0.clone()));
                (*peer, link)
            });
            let Some(link) = link else { return };
            steps.next(|mut links| {
                links.for_each_mut(|_, steps| {
                    let (key, steps) = steps.next(|key| key);
                    if &key != over {
                        return;
                    }
                    steps.next(|mut recoveries| {
                        recoveries.for_each_mut(|_, steps| {
                            let (_, steps) = steps.next(
                                |list_pat![
                                    factory, rtt, congestion, pmtu, flight, detections, pto, ecn
                                ]| {
                                    crate::v1::recovery::retry_driver::reset_recovery_state::<T, P>(
                                        list![
                                            factory, rtt, congestion, pmtu, flight, detections,
                                            pto, ecn
                                        ],
                                        &link,
                                        delay,
                                    );
                                },
                            );
                            let (_, steps) = steps.next(|mut fire| fire.fire(peer));
                            let (_, steps) = steps.next(|mut fire| fire.fire(peer));
                            let (_, steps) = steps.next(|mut fire| fire.fire(()));
                            let (_, steps) = steps.next(|mut fire| fire.fire(peer.max_udp_payload));
                            let (_, steps) = steps.next(|mut fire| fire.fire(()));
                            steps.next(|mut fire| fire.fire(()));
                        })
                    });
                })
            });
        }
    }
}
