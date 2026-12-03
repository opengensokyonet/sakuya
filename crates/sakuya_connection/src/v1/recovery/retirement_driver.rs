//! Remove a discarded packet space from a link's recovery.

use core::marker::PhantomData;

use nitori_driver::{
    id::Numbered,
    need::{
        At, Clock, Fire, LentClock, Members, Mut, OwnKey, Pos, Ref, SequentialNeeds, Under, View,
    },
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
    role::LinkPathRole,
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices,
        component_events::CongestionChanged,
        confirmation::HandshakeConfirmation,
        ecn::LinkPathEcnState,
        link::LinkClone,
        loss_detection::{driver::RecoveryLossDetection, timer::LossTimeChanged},
        pto::{ProbeTimeout, driver::ProbeTimeoutInputsChanged},
        spaces::{driver::PacketNumbers, retirement_driver::RetiringSpace},
    },
};

use super::{
    CongestionPartOf, LinkPathCongestionState, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
    congestion_driver::{CongestionPeer, SelectedCongestion},
    driver::{ConnectionRecoveryFactory, RecoveryCongestion, RecoveryRtt},
    max_datagram_size_in_use,
    pacing_driver::CongestionDeadlineChanged,
    pmtu_driver::RecoveryPmtu,
    timeout_driver::RecoveryPeerLimits,
};

/// Retire an Initial or Handshake packet number space from this recovery.
#[derive(Numbered)]
pub struct RetireRecoverySpace;

impl ReactionPoint for RetireRecoverySpace {
    type Payload<'a> = (RetiringSpace, RecoveryPeerLimits);
}

/// Remove rejected 0-RTT packets from this recovery's application data space.
#[derive(Numbered)]
pub struct RemoveRejectedEarlyData;

impl ReactionPoint for RemoveRejectedEarlyData {
    type Payload<'a> = RecoveryPeerLimits;
}

type RetirementTypes<T, P, Lk> = fn() -> (T, P, Lk);

/// Retire a packet number space and release its outstanding bytes in flight.
pub struct RemoveRetiredRecoverySpace<T, P, S, Ls, Lk> {
    choices: PhantomData<RetirementTypes<T, P, Lk>>,
    packet_states: PhantomData<fn() -> (S, Ls)>,
}

/// Remove rejected 0-RTT packets and recompute the probe timer.
pub struct RemoveRejectedRecoveryPackets<T, P, S, Ls, Lk> {
    choices: PhantomData<RetirementTypes<T, P, Lk>>,
    packet_states: PhantomData<fn() -> (S, Ls)>,
}

struct Remove<'a, T: Choices, P: LogicalPathKeys>
where
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    losses: &'a mut RecoveryLossDetection<T, P>,
    state: &'a mut LinkPathCongestionState<InstantOf<T>>,
    pto: &'a mut ProbeTimeout<InstantOf<T>>,
    ecn: &'a mut LinkPathEcnState<InstantOf<T>>,
    rtt: &'a RecoveryRtt<RttOf<T, P>>,
    pmtu: &'a RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>,
    congestion: SelectedCongestion<'a, T, P>,
    clock: &'a LentClock<T::Clock>,
    link: &'a LinkClone<T::Link>,
}

enum Removal {
    Retired(RetiringSpace),
    RejectedEarlyData,
}

#[nitori_driver::export_needs(export)]
impl<T, P, S, Ls, Lk> Reaction<RetireRecoverySpace> for RemoveRetiredRecoverySpace<T, P, S, Ls, Lk>
where
    T: Choices<Clock: 'static, Link = Lk>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Lk: Link<Instant = InstantOf<T>> + 'static,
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
    type Needs = SequentialNeeds<
        nitori_driver::nitori_hetero::List![
            nitori_driver::nitori_hetero::List![
                Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>,
                At<PacketNumbers, OwnKey<PathKey<P>>>,
                At<LinkPathRole<InstantOf<T>>, OwnKey<LinkIdOf<T>>>,
                Under<HandshakeConfirmation, nitori_driver::nitori_hetero::List![
                    At<PacketNumbers, OwnKey<PathKey<P>>>,
                    At<LinkPathRole<InstantOf<T>>, OwnKey<LinkIdOf<T>>>,
                    Mut<RecoveryCongestion<CongestionPartOf<T, P>>>,
                    Ref<RecoveryRtt<RttOf<T, P>>>,
                    Mut<LinkPathCongestionState<InstantOf<T>>>,
                    Mut<RecoveryLossDetection<T, P>>,
                    Mut<ProbeTimeout<InstantOf<T>>>,
                    Mut<LinkPathEcnState<InstantOf<T>>>,
                    Ref<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
                ]>,
                At<LinkClone<Lk>, Ref<LinkClone<Lk>>>,
                Clock<<T as ConnectionChoices>::Clock>,
            ],
            Fire<LossTimeChanged>,
            Fire<CongestionDeadlineChanged>,
            Fire<CongestionChanged>,
        ],
    >;

    fn run<I: Pos>(
        steps: View<'_, Self::Needs, I>,
        (space, peer): (RetiringSpace, RecoveryPeerLimits),
    ) {
        let (changed, steps) = steps.next(|fields| {
            remove_from_recovery::<T, P, S, Ls, Lk, <I::Inner as Pos>::Head>(
                fields,
                Removal::Retired(space),
                peer,
            )
        });
        let Some(changed) = changed else {
            return;
        };
        let ((), steps) = steps.next(|mut firing| firing.fire(peer));
        if changed {
            let ((), steps) = steps.next(|mut firing| firing.fire(peer.max_udp_payload));
            steps.next(|mut firing| firing.fire(()));
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, S, Ls, Lk> Reaction<RemoveRejectedEarlyData>
    for RemoveRejectedRecoveryPackets<T, P, S, Ls, Lk>
where
    T: Choices<Clock: 'static, Link = Lk>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Lk: Link<Instant = InstantOf<T>> + 'static,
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
    type Needs = SequentialNeeds<
        nitori_driver::nitori_hetero::List![
            nitori_driver::nitori_hetero::List![
                Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>,
                At<PacketNumbers, OwnKey<PathKey<P>>>,
                At<LinkPathRole<InstantOf<T>>, OwnKey<LinkIdOf<T>>>,
                Under<HandshakeConfirmation, nitori_driver::nitori_hetero::List![
                    At<PacketNumbers, OwnKey<PathKey<P>>>,
                    At<LinkPathRole<InstantOf<T>>, OwnKey<LinkIdOf<T>>>,
                    Mut<RecoveryCongestion<CongestionPartOf<T, P>>>,
                    Ref<RecoveryRtt<RttOf<T, P>>>,
                    Mut<LinkPathCongestionState<InstantOf<T>>>,
                    Mut<RecoveryLossDetection<T, P>>,
                    Mut<ProbeTimeout<InstantOf<T>>>,
                    Mut<LinkPathEcnState<InstantOf<T>>>,
                    Ref<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
                ]>,
                At<LinkClone<Lk>, Ref<LinkClone<Lk>>>,
                Clock<<T as ConnectionChoices>::Clock>,
            ],
            Fire<LossTimeChanged>,
            Fire<CongestionDeadlineChanged>,
            Fire<CongestionChanged>,
            Fire<ProbeTimeoutInputsChanged>,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, peer: RecoveryPeerLimits) {
        let (changed, steps) = steps.next(|fields| {
            remove_from_recovery::<T, P, S, Ls, Lk, <I::Inner as Pos>::Head>(
                fields,
                Removal::RejectedEarlyData,
                peer,
            )
        });
        let steps = if let Some(changed) = changed {
            let ((), steps) = steps.next(|mut firing| firing.fire(peer));
            if changed {
                let ((), steps) = steps.next(|mut firing| firing.fire(peer.max_udp_payload));
                steps.next(|mut firing| firing.fire(())).1
            } else {
                steps.skip().skip()
            }
        } else {
            steps.skip().skip().skip()
        };
        steps.next(|mut firing| firing.fire(peer));
    }
}

type RemoveFields<T, P, Lk> = nitori_driver::nitori_hetero::List![
    Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>,
    At<PacketNumbers, OwnKey<PathKey<P>>>,
    At<LinkPathRole<InstantOf<T>>, OwnKey<LinkIdOf<T>>>,
    Under<HandshakeConfirmation, nitori_driver::nitori_hetero::List![
        At<PacketNumbers, OwnKey<PathKey<P>>>,
        At<LinkPathRole<InstantOf<T>>, OwnKey<LinkIdOf<T>>>,
        Mut<RecoveryCongestion<CongestionPartOf<T, P>>>,
        Ref<RecoveryRtt<RttOf<T, P>>>,
        Mut<LinkPathCongestionState<InstantOf<T>>>,
        Mut<RecoveryLossDetection<T, P>>,
        Mut<ProbeTimeout<InstantOf<T>>>,
        Mut<LinkPathEcnState<InstantOf<T>>>,
        Ref<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
    ]>,
    At<LinkClone<Lk>, Ref<LinkClone<Lk>>>,
    Clock<<T as ConnectionChoices>::Clock>,
];

fn remove_from_recovery<T, P, S, Ls, Lk, I>(
    fields: View<'_, RemoveFields<T, P, Lk>, I>,
    cause: Removal,
    peer: RecoveryPeerLimits,
) -> Option<bool>
where
    T: Choices<Clock: 'static, Link = Lk>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Lk: Link<Instant = InstantOf<T>> + 'static,
    S: 'static,
    Ls: 'static,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
    I: Pos,
{
    use nitori_driver::nitori_hetero::list_pat;
    let list_pat![factory, own_path, own_link, mut members, link, clock] = fields;
    let mut own = None;
    let mut peers = Vec::new();
    for (_, list_pat![path, link, part, rtt, state, losses, pto, ecn, pmtu]) in members.iter_mut() {
        if *path == own_path && *link == own_link {
            own = Some((
                &mut **part,
                &**rtt,
                &mut **state,
                &mut **losses,
                &mut **pto,
                &mut **ecn,
                &**pmtu,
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
    let (current, rtt, state, losses, pto, ecn, pmtu) = own.expect("the live recovery is a member");
    let fields = Remove {
        congestion: SelectedCongestion {
            factory,
            current,
            peers,
        },
        losses,
        state,
        pto,
        ecn,
        rtt,
        pmtu,
        clock,
        link,
    };
    remove::<T, P, S, Ls>(fields, cause, peer)
}

fn remove<T, P, S, Ls>(
    fields: Remove<'_, T, P>,
    cause: Removal,
    peer: RecoveryPeerLimits,
) -> Option<bool>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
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
    let Remove {
        losses,
        state,
        pto,
        ecn,
        rtt,
        pmtu,
        mut congestion,
        clock,
        link,
    } = fields;
    let mut retired;
    let detection = match cause {
        Removal::Retired(space) => {
            let detection = space.take(&mut losses.0)?;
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
        Some(false)
    } else {
        let context = CongestionContext {
            now: clock.now(),
            bytes_in_flight: state.bytes_in_flight(),
            rtt: rtt.0.estimate(),
            rtt_sampled: false,
            max_datagram_size: max_datagram_size_in_use(
                pmtu.policy.conclusion(),
                peer.max_udp_payload,
                link.0.max_datagram_size().ok(),
            ),
        };
        congestion.lend(|mut access| {
            access.on_removed(removed.into_iter(), &context);
        });
        Some(true)
    }
}
