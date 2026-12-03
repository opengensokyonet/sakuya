//! The recovery actions of a time threshold or probe timeout.

use core::{marker::PhantomData, time::Duration};

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Pos, View},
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
    clock::InstantOf,
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, DriverConnectionArgs, Part,
        component_events::PeerTransportParametersKnown,
        link::LinkClone,
        loss_detection::{DeclaredBatch, LossFacts, declare_lost, driver::RecoveryLossDetection},
        pto::driver::{ProbeTimeoutExpired, RecoveryThresholds},
        spaces::driver::PacketNumbers,
    },
};

use super::{
    CongestionPartOf, LinkPathCongestionState, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
    congestion_driver::SelectedCongestion,
    datagram_size_limits,
    driver::RecoveryRtt,
    pmtu_driver::RecoveryPmtu,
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

type TimerComposition<T, P, Q> = fn() -> (T, P, Q);

/// Reapply the actual peer limits to the live recovery timers.
pub struct RefreshTimersFromPeer<T, P, Q>(PhantomData<TimerComposition<T, P, Q>>);

/// Visits live recoveries in tree order and refreshes each timer in turn.
pub trait PeerTimerPhases {
    /// Identifies a live recovery layer for the successive timer updates.
    type Recovery;
    /// Reads the peer limits that apply to all recoveries in this update.
    fn peer(&mut self) -> RecoveryPeerLimits;
    /// Collects the live recovery addresses in tree order before the first update.
    fn recoveries(&mut self) -> Vec<Self::Recovery>;
    /// Rearms the selected recovery's loss timer from its earliest loss time.
    fn loss_time(&mut self, at: &Self::Recovery, peer: RecoveryPeerLimits);
    /// Refreshes the selected recovery's probe timeout using the peer's ACK delay limit.
    fn probe_timeout(&mut self, at: &Self::Recovery, peer: RecoveryPeerLimits);
    /// Refreshes the congestion deadline using the peer's maximum UDP payload size.
    fn congestion_deadline(&mut self, at: &Self::Recovery, limit: Option<usize>);
}

impl<T, P, Q> Reaction<PeerTransportParametersKnown> for RefreshTimersFromPeer<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    Q: RecoveryProjection<kind::Connection<T, P>, Self>,
    for<'a> RecoveryView<'a, Q, kind::Connection<T, P>, Self>: PeerTimerPhases,
{
    type Needs = RecoveryNeeds<Q, kind::Connection<T, P>, Self>;

    fn run<I: Pos>(mut phases: View<'_, Self::Needs, I>, _: ()) {
        let peer = phases.peer();
        for at in phases.recoveries() {
            phases.loss_time(&at, peer);
            phases.probe_timeout(&at, peer);
            phases.congestion_deadline(&at, peer.max_udp_payload);
        }
    }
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
    /// Refreshes the congestion deadline with the peer's maximum UDP payload size.
    fn congestion_deadline(&mut self, limit: Option<usize>);
    /// Reports the updated congestion state after its deadline has been refreshed.
    fn congestion_changed(&mut self);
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
    let Some((batches, probe, pmtu_changed)) = phases.apply(|fields| {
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
                if probe_expiry.is_none() && detection.loss_time().is_none_or(|at_due| at_due > at)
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
    }) else {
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
    phases.congestion_deadline(peer.max_udp_payload);
    phases.congestion_changed();
    if pmtu_changed {
        phases.pmtu_deadline();
        phases.pmtu_concluded();
    }
}

/// Selects the existing recovery timer runners when the root learns the peer's
/// limits. Addresses are collected before the first callback.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_peer_recovery_timers {
    ([$vis:vis] $q:ty,$choices:ty,$parts:ty, $plan:ident,$loan:ident,
        loss_time [$loss:ty], probe_timeout [$pto:ty], congestion_deadline [$deadline:ty]) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            ReadPeerTimerLimits on Root: [Ref<RecoveryPeerLimits>];
            ReadPeerTimerRecoveries on Root: [Under<HandshakeConfirmation, List![
                Ref<RecoveryRtt<RttOf<Choices, Protocol>>>, OwnAddress<KeyAddress<Root, Recovery>>,
            ]>];
        }
        $vis struct $plan;
        $vis struct $loan<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
            context: &'a mut ::nitori_driver::call::ContextOf<$q>,
        }
        impl ::nitori_driver::driver::ScopedOperation<$q,$crate::kind::Connection<$choices,$parts>> for $plan {
            type View<'a> = $loan<'a>;
            fn lend<R>(root: ::nitori_driver::call::RootMut<'_, $q>,
                _: &::nitori_driver::structure::KeyAddress<::nitori_driver::call::RootOf<$q>,$crate::kind::Connection<$choices,$parts>>,
                context: &mut ::nitori_driver::call::ContextOf<$q>, f: impl for<'a> FnOnce($loan<'a>)->R)->Option<R> {
                Some(f($loan { root,context }))
            }
        }
        impl ::nitori_driver::driver::PlanDepth<$q,$crate::kind::Connection<$choices,$parts>> for $plan {
            const DEPTH: usize = {
                type K = $crate::kind::Recovery<$choices,$parts>;
                let l = <$loss as ::nitori_driver::driver::PlanDepth<$q,K>>::DEPTH;
                let p = <$pto as ::nitori_driver::driver::PlanDepth<$q,K>>::DEPTH;
                let d = <$deadline as ::nitori_driver::driver::PlanDepth<$q,K>>::DEPTH;
                let m = if l > p { l } else { p };
                1 + if m > d { m } else { d }
            };
        }
        impl $crate::v1::recovery::projection::RecoveryProjection<$crate::kind::Connection<$choices,$parts>,
            $crate::v1::recovery::projection::RefreshTimersFromPeer<$choices,$parts,$q>> for $q {
            type Plan = $plan;
        }
        impl $crate::v1::recovery::projection::PeerTimerPhases for $loan<'_> {
            type Recovery = ::nitori_driver::structure::KeyAddress<$crate::kind::Connection<$choices,$parts>,
                $crate::kind::Recovery<$choices,$parts>>;
            fn peer(&mut self) -> $crate::v1::recovery::projection::RecoveryPeerLimits {
                use ::nitori_driver::{driver::ScopedOperation, structure::KeyAddress};
                type Root = $crate::kind::Connection<$choices, $parts>;
                <ReadPeerTimerLimits as ScopedOperation<$q, Root>>::lend(
                    self.root.reborrow(), &KeyAddress::here(), self.context, |peer| *peer,
                ).expect("the root stays live during peer timer refresh")
            }

            fn recoveries(&mut self) -> Vec<Self::Recovery> {
                use ::nitori_driver::{
                    driver::ScopedOperation, nitori_hetero::list_pat, structure::KeyAddress,
                };
                type Root = $crate::kind::Connection<$choices, $parts>;
                <ReadPeerTimerRecoveries as ScopedOperation<$q, Root>>::lend(
                    self.root.reborrow(), &KeyAddress::here(), self.context, |rows| {
                        rows.iter().map(|(_, list_pat![_, address])| address.clone()).collect()
                    },
                ).expect("the root stays live during peer timer refresh")
            }

            $crate::__v1_bind_peer_recovery_timers!(@fire $q,$choices,$parts,loss_time,$loss,$crate::v1::recovery::projection::RecoveryPeerLimits);
            $crate::__v1_bind_peer_recovery_timers!(@fire $q,$choices,$parts,probe_timeout,$pto,$crate::v1::recovery::projection::RecoveryPeerLimits);
            $crate::__v1_bind_peer_recovery_timers!(@fire $q,$choices,$parts,congestion_deadline,$deadline,Option<usize>);
        }
    };
    ($q:ty,$choices:ty,$parts:ty, $plan:ident,$loan:ident,
        loss_time [$loss:ty], probe_timeout [$pto:ty], congestion_deadline [$deadline:ty]) => {
        $crate::__v1_bind_peer_recovery_timers!(
            [pub] $q, $choices, $parts, $plan, $loan,
            loss_time [$loss], probe_timeout [$pto], congestion_deadline [$deadline]
        );
    };
    (@fire $q:ty,$choices:ty,$parts:ty,$method:ident,$runner:ty,$payload:ty) => {
        fn $method(&mut self, at: &Self::Recovery, payload: $payload) {
            // The root scoped batch captured this address from the live recovery store.
            <$runner as ::nitori_driver::driver::ScopedOperation<$q,$crate::kind::Recovery<$choices,$parts>>>::lend(
                self.root.reborrow(),at,self.context,|mut run| run.fire(payload),
            ).flatten().expect(concat!("the live recovery must lend its ", stringify!($method), " reaction"));
        }
    };
}
