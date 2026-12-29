//! The recovery actions of a time threshold or probe timeout.

use crate::kind::PathEntryKey;
use core::{marker::PhantomData, time::Duration};

use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{
        At, Defer, EachChild, Fire, Members, Mut, OwnKey, Pos, Ref, SequentialNeeds, Under, View,
    },
    nitori_hetero::{List, list_pat},
    react::{Reaction, ReactionPoint},
};
use sakuya_link::Link;
use sakuya_recovery_v1::{
    congestion::CongestionController,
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
    share::{LogicalPathKeys, PathKey},
    start::{ConnectionStartOf, PartStarts},
    v1::send::PendingProbePings,
    v1::{
        Choices, DriverConnectionArgs, EventsOf, Part,
        close_request::DatagramAcceptance,
        component_events::{CongestionChanged, PeerTransportParametersKnown, PmtuConcluded},
        events::{ConnectionEventSink, ConnectionEvents, LossTrigger, LostPacket, RecoveryMetrics},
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
    congestion_driver::{SelectedCongestion, select_congestion},
    datagram_size_limits,
    driver::{ConnectionRecoveryFactory, RecoveryCongestion, RecoveryRtt},
    pacing_driver::CongestionDeadlineChanged,
    pmtu_driver::{PmtuDeadlineChanged, RecoveryPmtu},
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

/// Reapply the actual peer limits to the live recovery timers.
pub struct RefreshTimersFromPeer<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<PeerTransportParametersKnown> for RefreshTimersFromPeer<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs = EachChild<
        DatagramAcceptance,
        PathEntryKey<P>,
        EachChild<
            PathEntryKey<P>,
            PacketNumbers,
            EachChild<
                PacketNumbers,
                PendingProbePings,
                EachChild<
                    PendingProbePings,
                    RecoveryLossDetection<T, P>,
                    List![
                        Defer<LossTimeChanged>,
                        Defer<ProbeTimeoutInputsChanged>,
                        Defer<CongestionDeadlineChanged>,
                    ],
                >,
            >,
        >,
    >;

    fn run<I: Pos>(mut paths: View<'_, Self::Needs, I>, _: ()) {
        paths.for_each_mut(|_, mut children| {
            children.for_each_mut(|_, mut links| {
                links.for_each_mut(|_, mut recoveries| {
                    recoveries.for_each_mut(
                        |_, list_pat![loss_time, probe_timeout, congestion_deadline]| {
                            loss_time.defer();
                            probe_timeout.defer();
                            congestion_deadline.defer();
                        },
                    );
                });
            })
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

/// The probe datagrams requested for one PTO expiry on a recovery layer.
#[derive(Clone, Copy)]
pub struct ProbePlan<I> {
    /// The time at which the probe timeout expired.
    pub at: I,
    /// The packet number spaces whose outstanding contents may be used for probes.
    pub spaces: PacketNumberSpaceSet,
    /// The number of probe datagrams the congestion controller permitted.
    pub datagrams: ProbeCount,
    /// How many times in a row the probe timeout expired without a new
    /// acknowledgment, this expiry included.
    pub backoff: u32,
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

struct TimeoutOutcome<I> {
    batches: Vec<(PacketNumberSpaceKind, DeclaredBatch<I>)>,
    metrics: Option<RecoveryMetrics>,
    probe: Option<ProbePlan<I>>,
    pmtu_changed: bool,
}

fn probe_plan<I: Copy>(
    policy: &mut impl PtoPolicy<I>,
    expiry: PtoExpiry<I>,
) -> Option<ProbePlan<I>> {
    let (datagrams, spaces) = match policy.on_pto_expired(&expiry) {
        PtoAction::Probe { datagrams, spaces } => (datagrams, spaces),
        PtoAction::MarkInFlightLost if expiry.in_flight_spaces.contains(expiry.expired_space) => {
            return None;
        }
        // RFC 9002 §6.2.2.1: declaring losses cannot unblock the server
        // when the client has only 0-RTT or no packets outstanding.
        PtoAction::MarkInFlightLost => (ProbeCount::One, PacketNumberSpaceSet::EMPTY),
    };
    Some(ProbePlan {
        at: expiry.at,
        spaces: spaces.with(expiry.expired_space),
        datagrams,
        backoff: expiry.backoff,
    })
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
    let (batches, window) = congestion.lend(|mut access| {
        let window = |access: &_| {
            <EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED
                .then(|| CongestionController::window(access))
        };
        if let Some(expiry) = probe_expiry
            && facts.limits.supports_minimum()
            && let Some(plan) = probe_plan(&mut access, expiry)
        {
            state.ensure_probe_permits(plan.datagrams);
            probe = Some(plan);
            return (Vec::new(), window(&access));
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
        (batches, window(&access))
    });
    let metrics = window.map(|congestion_window| RecoveryMetrics {
        min_rtt: facts.rtt.min,
        smoothed_rtt: facts.rtt.smoothed,
        latest_rtt: facts.rtt.latest,
        rtt_variance: facts.rtt.variation,
        congestion_window,
        bytes_in_flight: state.bytes_in_flight(),
    });
    TimeoutOutcome {
        batches,
        metrics,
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
            EventsOf<T, P>: 'static,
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
        Under<DatagramAcceptance, Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<T, P>>>>,
        At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
        At<PendingProbePings, OwnKey<LinkIdOf<T>>>,
        Under<DatagramAcceptance, List![
            At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
            At<PendingProbePings, OwnKey<LinkIdOf<T>>>,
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
    events => [Mut<ConnectionEventSink<EventsOf<T, P>>>];
    probe_requested => [Fire<ProbeRequested<InstantOf<T>>>];
    recovery_rtt => [Mut<RecoveryRtt<RttOf<T, P>>>];
    packets_lost => [Fire<TimedPacketsLost<InstantOf<T>>>];
    congestion_deadline_changed => [Defer<CongestionDeadlineChanged>];
    congestion_changed => [Defer<CongestionChanged>];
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
    EventsOf<T, P>: 'static,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
{
    let mut loan = TimeoutSteps::<T, P, I> { steps };
    let Some(TimeoutOutcome {
        batches,
        metrics,
        probe,
        pmtu_changed,
    }) = loan.recovery_fields(
        |list_pat![
            mut factories,
            own_path,
            own_link,
            mut members,
            link,
            thresholds,
            numbers
        ]| {
            let (_, factory) = factories.iter_mut().next()?;
            let (congestion, (rtt, state, pmtu, detection)) = select_congestion::<T, P, _, _, _>(
                factory,
                &own_path,
                &own_link,
                members.iter_mut(),
                |list_pat![path, over, _, _, _, _, _]| (path, over),
                |list_pat![_, _, part, rtt, state, pmtu, detection]| {
                    (
                        &mut **part,
                        (&**rtt, &mut **state, &mut **pmtu, &mut **detection),
                    )
                },
                |list_pat![_, _, part, rtt, _, _, _]| (&**part, &**rtt),
            )
            .expect("the live recovery is a member");
            Some(apply_timeout_fields::<T, P, S, Ls>(
                Apply {
                    congestion,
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
            ))
        },
    )
    else {
        return;
    };
    if let Some(metrics) = metrics {
        loan.events(|sink| {
            if let Some(events) = sink.active() {
                let trigger = if probe_expiry.is_some() {
                    LossTrigger::ProbeTimeout
                } else {
                    LossTrigger::TimeThreshold
                };
                for (space, batch) in &batches {
                    for number in &batch.numbers {
                        events.packet_lost(
                            at,
                            &LostPacket {
                                space: *space,
                                number: number.get(),
                                trigger: Some(trigger),
                            },
                        );
                    }
                }
                events.recovery_metrics(at, &metrics);
            }
        });
    }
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
    loan.congestion_deadline_changed(|firing| firing.defer());
    loan.congestion_changed(|firing| firing.defer());
    if pmtu_changed {
        loan.pmtu_deadline_changed(|mut firing| firing.fire(()));
        loan.pmtu_concluded(|mut firing| firing.fire(()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use PacketNumberSpaceKind::{ApplicationData, Handshake, Initial};
    use sakuya_recovery_v1::rtt::RttEstimate;

    struct DeclareLoss;
    impl PtoPolicy<Duration> for DeclareLoss {
        fn on_pto_expired(&mut self, _: &PtoExpiry<Duration>) -> PtoAction {
            PtoAction::MarkInFlightLost
        }
        fn on_duplicate_initial_crypto(&mut self) -> bool {
            false
        }
    }

    #[test]
    fn declaring_loss_cannot_replace_an_anti_deadlock_probe() {
        for expired_space in [Initial, Handshake] {
            for in_flight_spaces in [
                PacketNumberSpaceSet::EMPTY,
                PacketNumberSpaceSet::EMPTY.with(ApplicationData),
            ] {
                let mut expiry = PtoExpiry {
                    at: Duration::from_secs(1),
                    expired_space,
                    in_flight_spaces,
                    backoff: 1,
                    rtt: RttEstimate::initial(Duration::from_millis(333)),
                };
                let plan = probe_plan(&mut DeclareLoss, expiry).unwrap();
                assert_eq!(plan.datagrams, ProbeCount::One);
                assert_eq!(plan.spaces, PacketNumberSpaceSet::EMPTY.with(expired_space));
                expiry.in_flight_spaces.insert(expired_space);
                assert!(probe_plan(&mut DeclareLoss, expiry).is_none());
            }
        }
    }
}
