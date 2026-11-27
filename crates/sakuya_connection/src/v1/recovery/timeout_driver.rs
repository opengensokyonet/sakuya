//! The recovery actions of a time threshold or probe timeout.

use core::{marker::PhantomData, time::Duration};

use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{At, Cap, Members, Mut, OneAtATime, OwnKey, Plus, Pos, Ref, Under, View},
    react::{Reaction, ReactionPoint},
};
use sakuya_link::Link;
use sakuya_recovery_v1::{
    factory::LendCongestion,
    loss::loss_delay,
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaceSet, PacketNumberSpaceState},
    pmtu::{PmtuPolicy, PmtuProbeFailure},
    pto::{ProbeCount, PtoAction, PtoExpiry, PtoPolicy},
    rtt::RttEstimator,
};
#[cfg(feature = "test-util")]
use sakuya_wire::parts::Selector;
use sakuya_wire_v1::packet_number::PacketNumber;
#[cfg(feature = "test-util")]
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace,
        integer::{MaxAckDelay, MaxUdpPayloadSize},
    },
};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, DriverConnectionArgs, Part,
        component_events::{CongestionChanged, PeerTransportParametersKnown, PmtuConcluded},
        confirmation::HandshakeConfirmation,
        link::LinkClone,
        loss_detection::{
            DeclaredBatch, LossFacts, declare_lost, driver::RecoveryLossDetection,
            timer::LossTimeChanged,
        },
        pto::driver::{ProbeTimeoutExpired, ProbeTimeoutInputsChanged, RecoveryThresholds},
        spaces::driver::PacketNumbers,
    },
};

use super::{
    CongestionPartOf, LinkPathCongestionState, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
    congestion_driver::{CongestionNeeds, lend_congestion},
    datagram_size_limits,
    driver::RecoveryRtt,
    pacing_driver::CongestionDeadlineChanged,
    pmtu_driver::{PmtuDeadlineChanged, RecoveryPmtu},
};

#[cfg(feature = "test-util")]
use super::peer_max_udp_payload_size;
#[cfg(feature = "test-util")]
use crate::v1::{parameters::PeerTransportParameters, spaces::peer_max_ack_delay};

/// The peer limits used by recovery, once its transport parameters are known.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Numbered)]
pub struct RecoveryPeerLimits {
    /// The peer's maximum acknowledgment delay, if known.
    pub max_ack_delay: Option<Duration>,
    /// The peer's maximum UDP payload size, if known.
    pub max_udp_payload: Option<usize>,
}

#[cfg(feature = "test-util")]
impl RecoveryPeerLimits {
    pub(in crate::v1) fn read<P, Iu, Ia>(
        peer: &PeerTransportParameters<TransportParameterSlots<P>>,
    ) -> Self
    where
        P: ParametersOf<TransportParameterSpace>,
        TransportParameterSlots<P>:
            Selector<Option<MaxUdpPayloadSize>, Iu> + Selector<Option<MaxAckDelay>, Ia>,
    {
        Self {
            max_ack_delay: peer_max_ack_delay::<P, Ia>(peer),
            max_udp_payload: peer_max_udp_payload_size::<P, Iu>(peer),
        }
    }
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for RecoveryPeerLimits
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::default()
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for RecoveryPeerLimits
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

/// Reapply the actual peer limits to the live recovery timers.
pub struct RefreshTimersFromPeer<T, P>(PhantomData<fn() -> (T, P)>);

type RefreshFromPeer = HList![
    Cap<LossTimeChanged>,
    Cap<ProbeTimeoutInputsChanged>,
    Cap<CongestionDeadlineChanged>
];
type LiveRecoveries<T, P> =
    Under<HandshakeConfirmation, OneAtATime<At<RecoveryRtt<RttOf<T, P>>, Plus<RefreshFromPeer>>>>;

impl<T: Choices, P: LogicalPathKeys + 'static> Reaction<PeerTransportParametersKnown>
    for RefreshTimersFromPeer<T, P>
{
    type Needs = HList![Ref<RecoveryPeerLimits>, LiveRecoveries<T, P>];

    fn run<I: Pos>(hlist_pat![peer, mut recoveries]: View<'_, Self::Needs, I>, _: ()) {
        recoveries.for_each_mut(|_, mut needs| {
            needs.take::<Cap<LossTimeChanged>, _>().fire(*peer);
            needs
                .take::<Cap<ProbeTimeoutInputsChanged>, _>()
                .fire(*peer);
            needs
                .take::<Cap<CongestionDeadlineChanged>, _>()
                .fire(peer.max_udp_payload);
        });
    }
}

/// A time threshold still due on a recovery layer.
pub struct LossTimeExpired<I>(PhantomData<fn() -> I>);

/// Packets declared lost by a recovery timer, before returning
/// their summaries and releasing the sender's pending content.
pub struct TimedPacketsLost<I>(PhantomData<fn() -> I>);

/// Packets to hand back to the frame sources to fill probe datagrams.
pub struct ProbeRequested<I>(PhantomData<fn() -> I>);

#[derive(Clone, Copy)]
pub struct ProbePlan<I> {
    pub at: I,
    pub spaces: PacketNumberSpaceSet,
    pub datagrams: ProbeCount,
}

#[derive(Clone, Copy)]
pub struct ProbeExpiry<I> {
    pub expiry: PtoExpiry<I>,
    pub peer: RecoveryPeerLimits,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct LossTimeExpired;
    #[derive(nitori_driver::id::Numbered)]
    pub struct TimedPacketsLost;
    #[derive(nitori_driver::id::Numbered)]
    pub struct ProbeRequested;
}

impl<I> Numbered for LossTimeExpired<I> {
    type Number = <number::LossTimeExpired as Numbered>::Number;
}
impl<I: Copy + 'static> ReactionPoint for LossTimeExpired<I> {
    type Payload<'a> = LossExpiry<I>;
}

impl<I> Numbered for TimedPacketsLost<I> {
    type Number = <number::TimedPacketsLost as Numbered>::Number;
}
impl<I: Copy + 'static> ReactionPoint for TimedPacketsLost<I> {
    type Payload<'a> = TimedLosses<'a, I>;
}

impl<I> Numbered for ProbeRequested<I> {
    type Number = <number::ProbeRequested as Numbered>::Number;
}
impl<I: Copy + 'static> ReactionPoint for ProbeRequested<I> {
    type Payload<'a> = ProbePlan<I>;
}

#[derive(Clone, Copy)]
pub struct LossExpiry<I> {
    pub at: I,
    pub peer: RecoveryPeerLimits,
}

#[derive(Clone, Copy)]
pub struct TimedLosses<'a, I> {
    pub at: I,
    pub(in crate::v1) batches: &'a [(PacketNumberSpaceKind, DeclaredBatch<I>)],
}

/// The synchronous changes made at a recovery's timeout.
pub struct RecoverTimedOutPath<T, P, S, Ls> {
    choices: PhantomData<fn() -> (T, P)>,
    packet_states: PhantomData<fn() -> (S, Ls)>,
}

type Apply<T, P> = HList![
    CongestionNeeds<T, P>,
    Mut<RecoveryLossDetection<T, P>>,
    Mut<LinkPathCongestionState<InstantOf<T>>>,
    Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
    Ref<RecoveryThresholds>,
    Ref<RecoveryRtt<RttOf<T, P>>>,
    Ref<PacketNumbers>,
    At<HandshakeConfirmation, Under<HandshakeConfirmation, HList![
        OwnKey<LinkIdOf<T>>,
        Ref<LinkClone<<T as ConnectionChoices>::Link>>
    ]>>
];
type ReportLoss<T> = Cap<TimedPacketsLost<InstantOf<T>>>;
type RttState<T, P> = Mut<RecoveryRtt<RttOf<T, P>>>;

impl<T, P, S, Ls> Reaction<LossTimeExpired<InstantOf<T>>> for RecoverTimedOutPath<T, P, S, Ls>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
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
    type Needs = TimeoutNeeds<T, P>;

    fn run<I: Pos>(
        needs: View<'_, Self::Needs, I>,
        LossExpiry { at, peer }: LossExpiry<InstantOf<T>>,
    ) {
        apply_timeout::<T, P, S, Ls, I>(needs, at, peer, None);
    }
}

impl<T, P, S, Ls> Reaction<ProbeTimeoutExpired<InstantOf<T>>> for RecoverTimedOutPath<T, P, S, Ls>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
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
    type Needs = TimeoutNeeds<T, P>;

    fn run<I: Pos>(
        needs: View<'_, Self::Needs, I>,
        ProbeExpiry { expiry, peer }: ProbeExpiry<InstantOf<T>>,
    ) {
        apply_timeout::<T, P, S, Ls, I>(needs, expiry.at, peer, Some(expiry));
    }
}

type TimeoutNeeds<T, P> = Plus<
    HList![
        Apply<T, P>,
        RttState<T, P>,
        ReportLoss<T>,
        Cap<ProbeRequested<InstantOf<T>>>,
        Cap<CongestionChanged>,
        Cap<CongestionDeadlineChanged>,
        Cap<PmtuConcluded>,
        Cap<PmtuDeadlineChanged>,
    ],
>;

fn apply_timeout<T, P, S, Ls, I: Pos>(
    mut needs: View<'_, TimeoutNeeds<T, P>, I>,
    at: InstantOf<T>,
    peer: RecoveryPeerLimits,
    probe_expiry: Option<PtoExpiry<InstantOf<T>>>,
) where
    T: Choices,
    P: LogicalPathKeys + 'static,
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
    let (batches, probe, pmtu_changed) = {
        let hlist_pat![
            hlist_pat![factory, path, link, mut members],
            detection,
            state,
            pmtu,
            thresholds,
            rtt,
            numbers,
            links
        ] = needs.take::<Apply<T, P>, _>();
        let (_, hlist_pat![_, link_value]) = links
            .iter()
            .find(|(_, hlist_pat![id, _])| id == &link)
            .expect("the parent link path has a link entry");
        let facts = LossFacts {
            now: at,
            rtt: rtt.0.estimate(),
            thresholds: thresholds.0,
            peer_max_ack_delay: peer.max_ack_delay,
            limits: datagram_size_limits(
                pmtu.policy.conclusion(),
                peer.max_udp_payload,
                link_value.0.max_datagram_size().ok(),
            ),
            rtt_sampled: false,
        };
        let mut pmtu_changed = false;
        let mut probe = None;
        let batches =
            lend_congestion::<T, P, _>(factory, &path, &link, &mut members, |mut access| {
                if let Some(expiry) = probe_expiry
                    && facts.limits.supports_minimum()
                    && let PtoAction::Probe { datagrams, spaces } = access.on_pto_expired(&expiry)
                {
                    state.grant_probe_permits(datagrams);
                    probe = Some(ProbePlan {
                        at,
                        spaces: spaces.with(expiry.expired_space),
                        datagrams,
                    });
                    return Vec::new();
                }
                let delay = loss_delay(&facts.rtt, &facts.thresholds);
                let threshold = facts.thresholds.packet_threshold();
                let mut batches = Vec::new();
                for (space, detection) in detection.0.iter_mut() {
                    if probe_expiry.is_none()
                        && detection.loss_time().is_none_or(|at_due| at_due > at)
                    {
                        continue;
                    }
                    let numbers = numbers.0.get(space);
                    let largest = numbers
                        .and_then(PacketNumberSpaceState::largest_acked)
                        .unwrap_or(PacketNumber::ZERO);
                    detection.discard_expired(at);
                    let lost = if probe_expiry.is_some() {
                        detection.take_all()
                    } else {
                        detection.detect_lost(at, largest, delay, threshold)
                    };
                    let batch =
                        declare_lost(space, lost, numbers, state, &mut access, &facts, |size| {
                            pmtu_changed |=
                                pmtu.policy
                                    .on_probe_failed(size, PmtuProbeFailure::Lost, at);
                        });
                    batches.push((space, batch));
                }
                batches
            });
        (batches, probe, pmtu_changed)
    };
    if let Some(plan) = probe {
        needs
            .take::<Cap<ProbeRequested<InstantOf<T>>>, _>()
            .fire(plan);
    }
    for (_, batch) in &batches {
        if batch.persistent {
            needs
                .take::<RttState<T, P>, _>()
                .0
                .on_persistent_congestion();
        }
    }
    if batches.iter().any(|(_, batch)| !batch.numbers.is_empty()) {
        needs.take::<ReportLoss<T>, _>().fire(TimedLosses {
            at,
            batches: &batches,
        });
    }
    needs
        .take::<Cap<CongestionDeadlineChanged>, _>()
        .fire(peer.max_udp_payload);
    needs.take::<Cap<CongestionChanged>, _>().fire(());
    if pmtu_changed {
        needs.take::<Cap<PmtuDeadlineChanged>, _>().fire(());
        needs.take::<Cap<PmtuConcluded>, _>().fire(());
    }
}
