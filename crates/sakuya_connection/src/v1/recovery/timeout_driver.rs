//! The recovery actions of a time threshold or probe timeout.

use core::{marker::PhantomData, time::Duration};

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{At, EachChild, Fire, Members, Mut, OwnKey, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{List, list_pat},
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
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::packet_number::PacketNumber;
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
    role::LinkPathRole,
    share::{LogicalPathKeys, PathKey},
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
    congestion_driver::{CongestionPeer, SelectedCongestion},
    datagram_size_limits,
    driver::{ConnectionRecoveryFactory, RecoveryCongestion, RecoveryRtt},
    pacing_driver::CongestionDeadlineChanged,
    pmtu_driver::{PmtuDeadlineChanged, RecoveryPmtu},
    projection::{RecoveryNeeds, RecoveryProjection, RecoveryView},
};

use super::peer_max_udp_payload_size;
use crate::v1::{parameters::PeerTransportParameters, spaces::peer_max_ack_delay};

/// The peer limits used by recovery, once its transport parameters are known.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Numbered)]
pub struct RecoveryPeerLimits {
    /// The peer's maximum acknowledgment delay, if known.
    pub max_ack_delay: Option<Duration>,
    /// The peer's maximum UDP payload size, if known.
    pub max_udp_payload: Option<usize>,
}

impl RecoveryPeerLimits {
    pub(in crate::v1) fn read<P, Iu, Ia>(
        peer: &PeerTransportParameters<TransportParameterSlots<P>>,
    ) -> Self
    where
        P: ParametersOf<TransportParameterSpace>,
        TransportParameterSlots<P>:
            Lookup<Option<MaxUdpPayloadSize>, Iu> + Lookup<Option<MaxAckDelay>, Ia>,
    {
        Self {
            max_ack_delay: peer_max_ack_delay::<P, Ia>(peer),
            max_udp_payload: peer_max_udp_payload_size::<P, Iu>(peer),
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for RecoveryPeerLimits
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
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

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for RecoveryPeerLimits
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

type TimerComposition<T, P, Q> = fn() -> (T, P, Q);

/// Reapply the actual peer limits to the live recovery timers.
pub struct RefreshTimersFromPeer<T, P>(PhantomData<fn() -> (T, P)>);

// Expand the shared needs directly into the impl. `export_needs` reads the
// literal needs list before Rust resolves type aliases.
macro_rules! refresh_timers_from_peer {
    ([$($needs:tt)+]) => {
        #[nitori_driver::export_needs(export)]
        impl<T, P> Reaction<PeerTransportParametersKnown> for RefreshTimersFromPeer<T, P>
        where
            T: Choices,
            P: LogicalPathKeys + PartStarts<T, P> + 'static,
            RecoveryFactoryOf<T, P>:
                LendCongestion<
                    InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>,
                >,
        {
            type Needs = $($needs)+;

            fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
                let (peer, steps) = steps.next(|peer| *peer);
                steps.next(|mut paths| {
                    paths.for_each_mut(|_, mut links| {
                        links.for_each_mut(|_, mut recoveries| {
                            recoveries.for_each_mut(|_, steps| {
                                let (_, steps) = steps.next(|mut firing| firing.fire(peer));
                                let (_, steps) = steps.next(|mut firing| firing.fire(peer));
                                steps.next(|mut firing| firing.fire(peer.max_udp_payload));
                            });
                        });
                    });
                });
            }
        }
    };
}

// Match the point names in the formal part declaration.
crate::__v1_bind_peer_recovery_timers! {
    @needs [T, P];
    points [[LossTimeChanged], [ProbeTimeoutInputsChanged], [CongestionDeadlineChanged]];
    [refresh_timers_from_peer] ()
}

/// A time threshold still due on a recovery layer.
pub struct LossTimeExpired<I>(PhantomData<fn() -> I>);

/// Packets declared lost by a recovery timer, before returning
/// their summaries and releasing the sender's pending content.
pub struct TimedPacketsLost<I>(PhantomData<fn() -> I>);

/// Packets to hand back to the frame sources to fill probe datagrams.
pub struct ProbeRequested<I>(PhantomData<fn() -> I>);

/// The probe datagrams requested for one PTO expiry on a recovery layer.
#[derive(Clone, Copy)]
pub struct ProbePlan<I> {
    /// The time at which the probe timeout expired.
    pub at: I,
    /// The packet number spaces whose outstanding contents may be used for probes.
    pub spaces: PacketNumberSpaceSet,
    /// The number of probe datagrams the congestion controller permitted.
    pub datagrams: ProbeCount,
}

/// A probe timeout delivered to recovery with the peer limits used to arm it.
#[derive(Clone, Copy)]
pub struct ProbeExpiry<I> {
    /// The expired space, firing time, RTT and backoff observed at expiry.
    pub expiry: PtoExpiry<I>,
    /// The peer limits in effect when this timeout was armed.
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

/// A time-threshold expiry delivered to loss detection on one recovery.
#[derive(Clone, Copy)]
pub struct LossExpiry<I> {
    /// The clock reading used to evaluate which loss times are due.
    pub at: I,
    /// The peer limits used to evaluate ACK delay and datagram size.
    pub peer: RecoveryPeerLimits,
}

/// Packets declared lost at one timer expiry, grouped by packet number space.
#[derive(Clone, Copy)]
pub struct TimedLosses<'a, I> {
    /// The time at which the packets were declared lost.
    pub at: I,
    pub(in crate::v1) batches: &'a [(PacketNumberSpaceKind, DeclaredBatch<I>)],
}

/// Declares losses and refreshes recovery after its loss timer expires.
pub struct RecoverAfterLossExpiry<T, P, S, Ls, Q> {
    choices: PhantomData<TimerComposition<T, P, Q>>,
    packet_states: PhantomData<fn() -> (S, Ls)>,
}

/// Applies probe expiry and any due losses to a recovery.
pub struct RecoverAfterProbeExpiry<T, P, S, Ls, Q> {
    choices: PhantomData<TimerComposition<T, P, Q>>,
    packet_states: PhantomData<fn() -> (S, Ls)>,
}

/// The congestion, packet-space and link fields needed to apply a recovery timeout.
#[doc(hidden)]
pub struct Apply<'a, T: Choices, P: LogicalPathKeys>
where
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    /// Congestion state selected for the timeout.
    pub congestion: SelectedCongestion<'a, T, P>,
    /// The packet-space loss detection state.
    pub detection: &'a mut RecoveryLossDetection<T, P>,
    /// The selected recovery's bytes in flight and probe permits.
    pub state: &'a mut LinkPathCongestionState<InstantOf<T>>,
    /// The selected recovery's path MTU policy.
    pub pmtu: &'a mut RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>,
    /// The connection's recovery thresholds.
    pub thresholds: &'a RecoveryThresholds,
    /// The selected recovery's RTT estimator.
    pub rtt: &'a RecoveryRtt<RttOf<T, P>>,
    /// Packet numbering of the selected logical path.
    pub numbers: &'a PacketNumbers,
    /// The transport link underneath this recovery.
    pub link: &'a LinkClone<T::Link>,
}

/// Reborrows each field after the preceding timeout action has finished.
pub trait TimeoutPhases<T: Choices, P: LogicalPathKeys + 'static>
where
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    /// Borrows the fields used to grant probes or declare losses at this timeout.
    fn apply<R>(&mut self, use_fields: impl for<'a> FnOnce(Apply<'a, T, P>) -> R) -> Option<R>;
    /// Borrows the RTT estimator to record persistent congestion after loss detection.
    fn rtt<R>(&mut self, use_rtt: impl FnOnce(&mut RecoveryRtt<RttOf<T, P>>) -> R) -> Option<R>;
    /// Asks frame sources to prepare the datagrams granted by the PTO policy.
    fn probe(&mut self, plan: ProbePlan<InstantOf<T>>);
    /// Reports newly lost packets so their frame contents can be returned.
    fn timed_losses(&mut self, losses: TimedLosses<'_, InstantOf<T>>);
    /// Refreshes the congestion deadline with the peer's limit, then reports the change.
    fn congestion_updated(&mut self, limit: Option<usize>);
    /// Refreshes the PMTU deadline when the policy reports a change from a lost size probe.
    fn pmtu_deadline(&mut self);
    /// Reports the PMTU policy's updated conclusion.
    fn pmtu_concluded(&mut self);
}

impl<T, P, S, Ls, Q> Reaction<LossTimeExpired<InstantOf<T>>>
    for RecoverAfterLossExpiry<T, P, S, Ls, Q>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    S: 'static,
    Ls: Clone + 'static,
    Q: RecoveryProjection<kind::Recovery<T, P>, Self>,
    for<'a> RecoveryView<'a, Q, kind::Recovery<T, P>, Self>: TimeoutPhases<T, P>,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
{
    type Needs = RecoveryNeeds<Q, kind::Recovery<T, P>, Self>;

    fn run<I: Pos>(
        needs: View<'_, Self::Needs, I>,
        LossExpiry { at, peer }: LossExpiry<InstantOf<T>>,
    ) {
        apply_timeout::<T, P, S, Ls>(needs, at, peer, None);
    }
}

impl<T, P, S, Ls, Q> Reaction<ProbeTimeoutExpired<InstantOf<T>>>
    for RecoverAfterProbeExpiry<T, P, S, Ls, Q>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    S: 'static,
    Ls: Clone + 'static,
    Q: RecoveryProjection<kind::Recovery<T, P>, Self>,
    for<'a> RecoveryView<'a, Q, kind::Recovery<T, P>, Self>: TimeoutPhases<T, P>,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
{
    type Needs = RecoveryNeeds<Q, kind::Recovery<T, P>, Self>;

    fn run<I: Pos>(
        needs: View<'_, Self::Needs, I>,
        ProbeExpiry { expiry, peer }: ProbeExpiry<InstantOf<T>>,
    ) {
        apply_timeout::<T, P, S, Ls>(needs, expiry.at, peer, Some(expiry));
    }
}

fn apply_timeout<T, P, S, Ls>(
    mut phases: impl TimeoutPhases<T, P>,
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
    let Some(TimeoutOutcome {
        batches,
        probe,
        pmtu_changed,
    }) = phases.apply(|fields| apply_timeout_fields::<T, P, S, Ls>(fields, at, peer, probe_expiry))
    else {
        return;
    };
    if let Some(plan) = probe {
        phases.probe(plan);
    }
    for (_, batch) in &batches {
        if batch.persistent {
            phases.rtt(|rtt| rtt.0.on_persistent_congestion());
        }
    }
    if batches.iter().any(|(_, batch)| !batch.numbers.is_empty()) {
        phases.timed_losses(TimedLosses {
            at,
            batches: &batches,
        });
    }
    phases.congestion_updated(peer.max_udp_payload);
    if pmtu_changed {
        phases.pmtu_deadline();
        phases.pmtu_concluded();
    }
}

struct TimeoutOutcome<I> {
    batches: Vec<(PacketNumberSpaceKind, DeclaredBatch<I>)>,
    probe: Option<ProbePlan<I>>,
    pmtu_changed: bool,
}

fn apply_timeout_fields<T, P, S, Ls>(
    fields: Apply<'_, T, P>,
    at: InstantOf<T>,
    peer: RecoveryPeerLimits,
    probe_expiry: Option<PtoExpiry<InstantOf<T>>>,
) -> TimeoutOutcome<InstantOf<T>>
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
    let Apply {
        mut congestion,
        detection,
        state,
        pmtu,
        thresholds,
        rtt,
        numbers,
        link,
    } = fields;
    let facts = LossFacts {
        now: at,
        rtt: rtt.0.estimate(),
        thresholds: thresholds.0,
        peer_max_ack_delay: peer.max_ack_delay,
        limits: datagram_size_limits(
            pmtu.policy.conclusion(),
            peer.max_udp_payload,
            link.0.max_datagram_size().ok(),
        ),
        rtt_sampled: false,
    };
    let mut pmtu_changed = false;
    let mut probe = None;
    let batches = congestion.lend(|mut access| {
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
            if probe_expiry.is_none() && detection.loss_time().is_none_or(|at_due| at_due > at) {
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
            let batch = declare_lost(space, lost, numbers, state, &mut access, &facts, |size| {
                pmtu_changed |= pmtu
                    .policy
                    .on_probe_failed(size, PmtuProbeFailure::Lost, at);
            });
            batches.push((space, batch));
        }
        batches
    });
    TimeoutOutcome {
        batches,
        probe,
        pmtu_changed,
    }
}

type TimeoutPacketStates<T, P, S, Ls> = fn() -> (T, P, S, Ls);

/// Applies a loss timer expiry to its recovery using the declared fields.
#[doc(hidden)]
pub struct HandleLossExpiry<T, P, S, Ls>(PhantomData<TimeoutPacketStates<T, P, S, Ls>>);

/// Applies a probe timeout to its recovery using the declared fields.
#[doc(hidden)]
pub struct HandleProbeExpiry<T, P, S, Ls>(PhantomData<TimeoutPacketStates<T, P, S, Ls>>);

macro_rules! timeout_reaction {
    ([$reaction:ident, $point:ident, $payload:ident]; [$($needs:tt)+];
        $event:pat => ($at:expr, $peer:expr, $probe:expr)) => {
        #[nitori_driver::export_needs(export)]
        impl<T, P, S, Ls> Reaction<$point<InstantOf<T>>> for $reaction<T, P, S, Ls>
        where
            T: Choices,
            P: LogicalPathKeys + 'static,
            S: 'static,
            Ls: Clone + 'static,
            RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
                InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>,
                SentState = S, LossState = Ls,
            >,
        {
            type Needs = $($needs)+;

            fn run<I: Pos>(steps: View<'_, Self::Needs, I>, $event: $payload<InstantOf<T>>) {
                apply_declared_timeout::<T, P, S, Ls, I>(steps, $at, $peer, $probe);
            }
        }
    };
}

macro_rules! timeout_branches {
    (where [$($bounds:tt)+]; $($method:ident => [$($needs:tt)+];)+) => {
        type TimeoutNeeds<T, P> = SequentialNeeds<List![$($($needs)+),+]>;

        timeout_reaction! {
            [HandleLossExpiry, LossTimeExpired, LossExpiry];
            [SequentialNeeds<List![$($($needs)+),+]>];
            LossExpiry { at, peer } => (at, peer, None)
        }
        timeout_reaction! {
            [HandleProbeExpiry, ProbeTimeoutExpired, ProbeExpiry];
            [SequentialNeeds<List![$($($needs)+),+]>];
            ProbeExpiry { expiry, peer } => (expiry.at, peer, Some(expiry))
        }

        struct TimeoutSteps<'a, T, P, I: Pos>
        where
            $($bounds)+
        {
            steps: View<'a, TimeoutNeeds<T, P>, I>,
        }

        crate::__v1_receive_branches! {
            @access [impl<T, P, I: Pos> TimeoutSteps<'_, T, P, I>
                where $($bounds)+
            ] [<I as Pos>::Inner] [];
            $($method => [$($needs)+];)+
        }
    };
}

timeout_branches! {
    where [
        T: Choices,
        P: LogicalPathKeys + 'static,
        RecoveryFactoryOf<T, P>:
            LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
    ];
    recovery_fields => [List![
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
            Mut<RecoveryLossDetection<T, P>>,
        ]>,
        At<LinkClone<<T as ConnectionChoices>::Link>, Ref<LinkClone<<T as ConnectionChoices>::Link>>>,
        Ref<RecoveryThresholds>,
        Ref<PacketNumbers>,
    ]];
    probe_requested => [Fire<ProbeRequested<InstantOf<T>>>];
    recovery_rtt => [Mut<RecoveryRtt<RttOf<T, P>>>];
    packets_lost => [Fire<TimedPacketsLost<InstantOf<T>>>];
    congestion_deadline_changed => [Fire<CongestionDeadlineChanged>];
    congestion_changed => [Fire<CongestionChanged>];
    pmtu_deadline_changed => [Fire<PmtuDeadlineChanged>];
    pmtu_concluded => [Fire<PmtuConcluded>];
}

fn apply_declared_timeout<T, P, S, Ls, I>(
    steps: View<'_, TimeoutNeeds<T, P>, I>,
    at: InstantOf<T>,
    peer: RecoveryPeerLimits,
    probe_expiry: Option<PtoExpiry<InstantOf<T>>>,
) where
    T: Choices,
    P: LogicalPathKeys + 'static,
    S: 'static,
    Ls: Clone + 'static,
    I: Pos,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
{
    let mut loan = TimeoutSteps::<T, P, I> { steps };
    let TimeoutOutcome {
        batches,
        probe,
        pmtu_changed,
    } = loan.recovery_fields(
        |list_pat![
            factory,
            own_path,
            own_link,
            mut members,
            link,
            thresholds,
            numbers
        ]| {
            let mut own = None;
            let mut peers = Vec::new();
            for (_, list_pat![path, over, part, rtt, state, pmtu, detection]) in members.iter_mut()
            {
                if *path == own_path && *over == own_link {
                    own = Some((
                        &mut **part,
                        &**rtt,
                        &mut **state,
                        &mut **pmtu,
                        &mut **detection,
                    ));
                } else {
                    peers.push(CongestionPeer {
                        path: path.clone(),
                        link: over.clone(),
                        part,
                        rtt,
                    });
                }
            }
            let (current, rtt, state, pmtu, detection) =
                own.expect("the live recovery is a member");
            apply_timeout_fields::<T, P, S, Ls>(
                Apply {
                    congestion: SelectedCongestion {
                        factory,
                        current,
                        peers,
                    },
                    detection,
                    state,
                    pmtu,
                    thresholds,
                    rtt,
                    numbers,
                    link,
                },
                at,
                peer,
                probe_expiry,
            )
        },
    );
    if let Some(probe) = probe {
        loan.probe_requested(|mut firing| firing.fire(probe));
    }
    for (_, batch) in &batches {
        if batch.persistent {
            loan.recovery_rtt(|rtt| rtt.0.on_persistent_congestion());
        }
    }
    if batches.iter().any(|(_, batch)| !batch.numbers.is_empty()) {
        loan.packets_lost(|mut firing| {
            firing.fire(TimedLosses {
                at,
                batches: &batches,
            })
        });
    }
    loan.congestion_deadline_changed(|mut firing| firing.fire(peer.max_udp_payload));
    loan.congestion_changed(|mut firing| firing.fire(()));
    if pmtu_changed {
        loan.pmtu_deadline_changed(|mut firing| firing.fire(()));
        loan.pmtu_concluded(|mut firing| firing.fire(()));
    }
}

/// Binds the peer refresh across all live recoveries in tree order.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_peer_recovery_timers {
    ($vis:vis $q:ty, $choices:ty, $parts:ty, $plan:ident $(,)?) => {
        $crate::__v1_bind_peer_recovery_timers! { @needs [Choices, Protocol];
            points [
                [$crate::v1::operations::LossTimeChanged],
                [$crate::v1::recovery::projection::ProbeTimeoutInputsChanged],
                [$crate::v1::recovery::projection::CongestionDeadlineChanged],
            ];
            [$crate::__v1_bind_peer_recovery_timers] (@bind $vis $q, $choices, $parts, $plan;)
        }
    };
    (
        @needs [$choices:ident, $parts:ident];
        points [[$($loss:tt)+], [$($pto:tt)+], [$($pacing:tt)+] $(,)?];
        [$($emit:tt)+] ($($args:tt)*)
    ) => {
        $($emit)+! {
            $($args)*
            [SequentialNeeds<List![
                Ref<RecoveryPeerLimits>,
                EachChild<HandshakeConfirmation, PacketNumbers,
                    EachChild<PacketNumbers, LinkPathRole<InstantOf<$choices>>,
                        EachChild<LinkPathRole<InstantOf<$choices>>, RecoveryLossDetection<$choices, $parts>,
                            SequentialNeeds<List![
                                Fire<$($loss)+>,
                                Fire<$($pto)+>,
                                Fire<$($pacing)+>,
                            ]>,
                        >,
                    >,
                >,
            ]>]
        }
    };
    (@bind $vis:vis $q:ty, $choices:ty, $parts:ty, $plan:ident; [$($needs:tt)+]) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            reactions [V1Owner: [
                Recovery: [
                    $crate::v1::operations::LossTimeChanged =>
                        $crate::v1::operations::RefreshLossTimer<Choices, Protocol, Q>,
                    $crate::v1::recovery::projection::ProbeTimeoutInputsChanged =>
                        $crate::v1::recovery::projection::RefreshProbeTimeout<Choices, Protocol, Q, Transport>,
                    $crate::v1::recovery::projection::CongestionDeadlineChanged =>
                        $crate::v1::recovery::projection::RefreshCongestionTimer<Choices, Protocol,
                        $crate::v1::recovery::projection::CongestionDeadlineChanged, Q>,
                ],
            ]];
            checks [
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Recovery, $crate::v1::operations::LossTimeChanged,
                    List![$crate::v1::operations::RefreshLossTimer<Choices, Protocol, Q>],
                >;
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Recovery, $crate::v1::recovery::projection::ProbeTimeoutInputsChanged,
                    List![$crate::v1::recovery::projection::RefreshProbeTimeout<Choices, Protocol, Q, Transport>],
                >;
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Recovery, $crate::v1::recovery::projection::CongestionDeadlineChanged,
                    List![
                        $crate::v1::recovery::projection::RefreshCongestionTimer<Choices, Protocol,
                        $crate::v1::recovery::projection::CongestionDeadlineChanged, Q>,
                    ],
                >;
            ];
            $vis $plan on Root: [$($needs)+];
        }
    };
}
