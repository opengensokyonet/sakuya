//! Release what the datagrams of an ending link path count at the recovery
//! layers that moved away from it.

use core::marker::PhantomData;

use nitori_driver::{
    need::{
        At, Clock, Defer, EachChild, Fire, Members, Mut, OwnKey, Pos, Ref, SequentialNeeds, Under,
        View,
    },
    react::{NodeEnding, Reaction},
};
use nitori_hetero::{List, list_pat};
use sakuya_link::Link;
use sakuya_recovery_v1::factory::LendCongestion;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    kind::{self, PathEntryKey},
    share::{LogicalPathKeys, PathKey},
    v1::{
        Choices,
        close_request::DatagramAcceptance,
        component_events::{CongestionChanged, PmtuConcluded},
        ecn::LinkPathEcnState,
        link::LinkClone,
        loss_detection::driver::RecoveryLossDetection,
        pto::ProbeTimeout,
        send::PendingProbePings,
        sending::conditions_driver::{SendRecoveryFields, SendRecoveryState},
        spaces::driver::PacketNumbers,
    },
};

use super::{
    CongestionPartOf, LinkPathCongestionState, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
    congestion_driver::select_congestion,
    driver::{ConnectionRecoveryFactory, RecoveryCongestion, RecoveryRtt},
    pacing_driver::CongestionDeadlineChanged,
    pmtu_driver::{PmtuDeadlineChanged, RecoveryPmtu},
    timeout_driver::RecoveryPeerLimits,
};

/// The sending call of an ending link path goes with the datagrams its link
/// has not accepted. A recovery layer they were sealed under that is on
/// another link path by then counts them no longer: their bytes leave the
/// bytes in flight without a signal, and a datagram size probe among them was
/// not sent.
#[allow(clippy::type_complexity)]
#[doc(hidden)]
pub struct ReleaseEndingLinkCharges<T, P, S>(PhantomData<fn() -> (T, P, S)>);

struct ReleasedAt<Id> {
    link: Id,
    congestion_changed: bool,
    pmtu_changed: bool,
}

#[nitori_driver::export_needs(export)]
impl<T, P, S> Reaction<NodeEnding<kind::LinkPath<T, P>>> for ReleaseEndingLinkCharges<T, P, S>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    S: 'static,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
        >,
{
    type Needs = SequentialNeeds<
        List![
            List![
                At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
                OwnKey<LinkIdOf<T>>,
                Under<DatagramAcceptance, Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>>,
                Under<
                    DatagramAcceptance,
                    List![
                        OwnKey<LinkIdOf<T>>,
                        Ref<LinkClone<<T as ConnectionChoices>::Link>>,
                    ],
                >,
                Under<
                    DatagramAcceptance,
                    List![
                        At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
                        At<PendingProbePings, OwnKey<LinkIdOf<T>>>,
                        Mut<RecoveryCongestion<CongestionPartOf<T, P>>>,
                        Ref<RecoveryRtt<RttOf<T, P>>>,
                        Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
                        Mut<LinkPathCongestionState<InstantOf<T>>>,
                        Mut<LinkPathEcnState<InstantOf<T>>>,
                        Ref<ProbeTimeout<InstantOf<T>>>,
                        Mut<RecoveryLossDetection<T, P>>,
                    ],
                >,
                Ref<RecoveryPeerLimits>,
                Clock<<T as ConnectionChoices>::Clock>,
            ],
            EachChild<
                PacketNumbers,
                PendingProbePings,
                SequentialNeeds<
                    List![
                        OwnKey<LinkIdOf<T>>,
                        EachChild<
                            PendingProbePings,
                            RecoveryRtt<RttOf<T, P>>,
                            SequentialNeeds<
                                List![
                                    List![
                                        Defer<CongestionDeadlineChanged>,
                                        Defer<CongestionChanged>,
                                    ],
                                    Fire<PmtuDeadlineChanged>,
                                    Fire<PmtuConcluded>,
                                ],
                            >,
                        >,
                    ],
                >,
            >,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        let (released, notices) = steps.next(
            |list_pat![
                path,
                ending,
                mut factories,
                entries,
                mut members,
                peer,
                clock
            ]| {
                let held: Vec<_> = members
                    .iter_mut()
                    .filter_map(|(_, list_pat![on, link, _, _, _, _, _, _, losses])| {
                        if *on != path {
                            return None;
                        }
                        let datagrams = losses.1.release(&ending);
                        (!datagrams.is_empty()).then(|| (link.clone(), datagrams))
                    })
                    .collect();
                // Without the open node, nothing more is sent by these layers.
                let Some((_, factory)) = factories.iter_mut().next() else {
                    return Vec::new();
                };
                let now = clock.now();
                held.into_iter()
                    .map(|(link, datagrams)| {
                        let ceiling = entries
                            .iter()
                            .find_map(|(_, list_pat![id, entry])| (*id == link).then_some(entry))
                            .and_then(|entry| entry.0.max_datagram_size().ok());
                        let (congestion, state) = select_congestion::<T, P, _, _, _>(
                            factory,
                            &path,
                            &link,
                            members.iter_mut(),
                            |list_pat![path, link, _, _, _, _, _, _, _]| (path, link),
                            |list_pat![_, _, part, rtt, pmtu, flight, ecn, pto, _]| {
                                (
                                    &mut **part,
                                    SendRecoveryState {
                                        rtt: &**rtt,
                                        pmtu: &mut **pmtu,
                                        flight: &mut **flight,
                                        ecn: &mut **ecn,
                                        pto: &**pto,
                                    },
                                )
                            },
                            |list_pat![_, _, part, rtt, _, _, _, _, _]| (&**part, &**rtt),
                        )
                        .expect("the layer just released its charges");
                        let mut layer = SendRecoveryFields { congestion, state };
                        let probes = datagrams.iter().filter_map(|d| d.pmtu_probe).collect();
                        let removed: Vec<_> = datagrams
                            .into_iter()
                            .flat_map(|datagram| datagram.in_flight)
                            .flatten()
                            .collect();
                        let pmtu_changed = layer.reborrow().settle_probes(probes, now);
                        let congestion_changed = !removed.is_empty();
                        if congestion_changed {
                            layer.remove_retired(removed, now, peer.max_udp_payload, ceiling);
                        }
                        ReleasedAt {
                            link,
                            congestion_changed,
                            pmtu_changed,
                        }
                    })
                    .collect()
            },
        );
        if released.is_empty() {
            return;
        }
        notices.next(|mut links| {
            links.for_each_mut(|_, link| {
                let (released, layers) =
                    link.next(|link| released.iter().find(|released| released.link == link));
                let Some(released) = released else {
                    return;
                };
                layers.next(|mut layers| {
                    layers.for_each_mut(|_, steps| {
                        let ((), steps) = steps.next(|list_pat![deadline, congestion]| {
                            if released.congestion_changed {
                                deadline.defer();
                                congestion.defer();
                            }
                        });
                        if released.pmtu_changed {
                            let ((), conclusion) = steps.next(|mut notice| notice.fire(()));
                            conclusion.next(|mut notice| notice.fire(()));
                        }
                    });
                });
            });
        });
    }
}
