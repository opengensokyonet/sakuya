//! Reborrow keys and recovery during an opened packet or accepted Retry.

use core::{any::Any, marker::PhantomData, time::Duration};

use nitori_driver::{
    capability::Capability,
    need::{
        Clock, Defer, EachChild, Fire, Members, Mut, OwnKey, Pos, Ref, SequentialNeeds, Under,
        View, WakerOf,
    },
    nitori_hetero::{List, list, list_pat},
};
use nitori_driver_timer::TimerTable;
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::factory::LendCongestion;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    kind::ConnectionPriority,
    protocol::{ProtocolList, VersionOf},
    share::LogicalPathKeys,
    v1::send::PendingProbePings,
    v1::{
        Choices,
        close_request::DatagramAcceptance,
        component_events::{CongestionChanged, PmtuConcluded},
        ecn::LinkPathEcnState,
        idle::IdleTimeout,
        keys::{RetireEarlyKeys, ZeroRttReceiving, begin_key_retirement},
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
        state_choices::StateMakerChoices,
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
    P: ProtocolList + LogicalPathKeys + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    Keys: RetireEarlyKeys<InstantOf<T>> + 'static,
{
    type Needs = SequentialNeeds<
        List![
            Ref<Keys>,
            List![
                Mut<Keys>, Ref<RecoveryThresholds>, Ref<RecoveryPeerLimits>,
                Under<DatagramAcceptance, Ref<IdleTimeout<InstantOf<T>>>>,
                Under<DatagramAcceptance, Ref<RecoveryRtt<RttOf<T, P>>>>,
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>, WakerOf<Keys>,
                Clock<<T as ConnectionChoices>::Clock>,
            ],
        ],
    >;
    type Object<'a, I: Pos> = impl FnOnce();

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        move || {
            let (pending, steps) = steps.next(|keys| {
                (keys as &dyn Any)
                        .downcast_ref::<ZeroRttReceiving<
                            <T as StateMakerChoices>::Crypto,
                            InstantOf<T>,
                            VersionOf<P>,
                        >>()
                        .is_none_or(|keys| matches!(keys, ZeroRttReceiving::Open(_)))
            });
            if pending {
                steps.next(|fields| {
                    begin_key_retirement::<T, P, Keys, <<I::Inner as Pos>::Tail as Pos>::Head>(
                        fields,
                    )
                });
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
            Under<DatagramAcceptance, List![OwnKey<LinkIdOf<T>>, Ref<LinkClone<<T as ConnectionChoices>::Link>>]>,
            EachChild<PacketNumbers, PendingProbePings, SequentialNeeds<List![
                OwnKey<LinkIdOf<T>>,
                EachChild<PendingProbePings, RecoveryRtt<RttOf<T, P>>, SequentialNeeds<List![
                    List![
                        Under<DatagramAcceptance, Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>>,
                        Mut<RecoveryRtt<RttOf<T, P>>>, Mut<RecoveryCongestion<CongestionPartOf<T, P>>>,
                        Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>, Mut<LinkPathCongestionState<InstantOf<T>>>,
                        Mut<RecoveryLossDetection<T, P>>, Mut<ProbeTimeout<InstantOf<T>>>, Mut<LinkPathEcnState<InstantOf<T>>>,
                        Defer<LossTimeChanged>, Defer<ProbeTimeoutInputsChanged>,
                        Defer<CongestionDeadlineChanged>, Defer<CongestionChanged>,
                    ],
                    Fire<PmtuDeadlineChanged>, Fire<PmtuConcluded>,
                ]>>,
            ]>>,
        ],
    >;

    type Object<'a, I: Pos> = impl FnOnce(&LinkIdOf<T>, Option<Duration>);

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        move |over, delay| {
            let (link, steps) = steps.next(|entries| {
                entries
                    .iter()
                    .find_map(|(_, list_pat![key, entry])| (key == over).then(|| entry.0.clone()))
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
                            let (reset, steps) = steps.next(
                                |list_pat![
                                    mut factories,
                                    rtt,
                                    congestion,
                                    pmtu,
                                    flight,
                                    detections,
                                    pto,
                                    ecn,
                                    loss_time,
                                    probe_timeout_inputs,
                                    congestion_deadline,
                                    congestion_changed
                                ]| {
                                    let (_, factory) = factories.iter_mut().next()?;
                                    crate::v1::recovery::retry_driver::reset_recovery_state::<T, P>(
                                        list![
                                            *factory, rtt, congestion, pmtu, flight, detections,
                                            pto, ecn
                                        ],
                                        &link,
                                        delay,
                                    );
                                    loss_time.defer();
                                    probe_timeout_inputs.defer();
                                    congestion_deadline.defer();
                                    congestion_changed.defer();
                                    Some(())
                                },
                            );
                            if reset.is_none() {
                                return;
                            }
                            let (_, steps) = steps.next(|mut fire| fire.fire(()));
                            steps.next(|mut fire| fire.fire(()));
                        })
                    });
                })
            });
        }
    }
}
