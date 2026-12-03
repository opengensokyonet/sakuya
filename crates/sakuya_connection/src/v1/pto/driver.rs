//! The recovery layer's probe timeout in the connection driver.

use crate::clock::ConnectionChoices;
use nitori_driver::need::{Fire, SequentialNeeds};

use core::{marker::PhantomData, time::Duration};

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{At, Clock, EmptyPos, Mut, Pos, Ref, View, WakerOf},
    react::{NodeStarted, Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::list::List0;
use sakuya_link::Link;
use sakuya_recovery_v1::{
    factory::LendCongestion, loss::LossThresholds, packet_number_space::PacketNumberSpaceKind,
    pto::PtoExpiry,
};

use crate::{
    clock::InstantOf,
    kind::{self, ConnectionPriority},
    part::{DriverComposition, DriverPart},
    role::LinkPathRole,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, DriverConnectionArgs, Part,
        amplification::AntiAmplification,
        confirmation::HandshakeConfirmation,
        keys::HandshakeKeys,
        link::{LinkClone, LinkFacts},
        loss_detection::driver::RecoveryLossDetection,
        recovery::timeout_driver::{ProbeExpiry, RecoveryPeerLimits},
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf, RttOf,
            driver::RecoveryRtt,
            projection::{RecoveryNeeds, RecoveryProjection, RecoveryView},
        },
        spaces::{DEFAULT_MAX_ACK_DELAY, driver::PacketNumbers},
        state_choices::{StateMakerChoices, StateSide},
    },
};

use super::{ProbeTimeout, in_flight_spaces};

struct ProbeRearm<I> {
    now: I,
    peer: RecoveryPeerLimits,
    expired: Option<ProbeExpiry<I>>,
}

/// Selects the timer's wake and end loan for a concrete composition.
#[doc(hidden)]
pub struct ProbeTimerWakePlan;

/// The probe timer's short state loan and legacy expiry reaction.
#[doc(hidden)]
pub trait ProbeWakePhases<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    fn timer<R>(
        &mut self,
        f: impl for<'a> FnOnce(View<'a, RefreshNeeds<T, P>, EmptyPos>) -> R,
    ) -> R;

    fn expiry(&mut self, expiry: ProbeExpiry<InstantOf<T>>);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ArmedProbeTimeout<I> {
    at: I,
    peer: RecoveryPeerLimits,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ProbeTimeout;

    #[derive(nitori_driver::id::Numbered)]
    pub struct ProbeTimeoutExpired;

    #[derive(nitori_driver::id::Numbered)]
    pub struct ProbeTimeoutInputsChanged;
}

impl<I> Numbered for ProbeTimeout<I> {
    type Number = <number::ProbeTimeout as Numbered>::Number;
}

/// A recovery layer's current PTO expired.
pub struct ProbeTimeoutExpired<I>(PhantomData<fn() -> I>);

impl<I> Numbered for ProbeTimeoutExpired<I> {
    type Number = <number::ProbeTimeoutExpired as Numbered>::Number;
}

impl<I: Copy + 'static> ReactionPoint for ProbeTimeoutExpired<I> {
    type Payload<'a> = ProbeExpiry<I>;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Recovery<T, P>>
    for ProbeTimeout<InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut kind::RecoveryBuildStart<T::Link>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::new()
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Recovery<T, P>>
    for ProbeTimeout<InstantOf<T>>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    L: PartList<L>
        + DriverComposition<Composition: RecoveryProjection<kind::Recovery<T, P>, ProbeTimerWakePlan>>,
    for<'a> RecoveryView<'a, L::Composition, kind::Recovery<T, P>, ProbeTimerWakePlan>:
        ProbeWakePhases<T, P>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs = RecoveryNeeds<L::Composition, kind::Recovery<T, P>, ProbeTimerWakePlan>;

    fn wake<I: Pos>(mut view: View<'_, Self::Needs, I>) {
        use nitori_hetero::list_pat;
        let rearm = view.timer(|list_pat![timeout, timer, inputs]| {
            let armed = timeout.armed?;
            let list_pat![timers, waker, clock] = timer;
            if timers.get(&waker).is_some() {
                // A stale wake for a timer that has already been rearmed.
                return None;
            }
            // A timer can end before the clock's reading reaches its instant.
            let now = clock.now().max(armed.at);
            let delay = armed.peer.max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY);
            let expired = deadline::<T, P>(timeout, inputs, now, delay)
                .filter(|due| due.at <= now)
                .map(|mut expiry| {
                    timeout.expired(now);
                    expiry.at = now;
                    expiry.backoff = timeout.backoff();
                    ProbeExpiry {
                        expiry,
                        peer: armed.peer,
                    }
                });
            Some(ProbeRearm {
                now,
                peer: armed.peer,
                expired,
            })
        });
        if let Some(rearm) = rearm {
            if let Some(expiry) = rearm.expired {
                view.expiry(expiry);
            }
            view.timer(|fields| rearm_probe::<T, P>(fields, rearm.now, rearm.peer));
        }
    }

    fn end<I: Pos>(mut view: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        use nitori_hetero::list_pat;
        view.timer(|list_pat![_, list_pat![table, waker, _], _]| table.clear(&waker));
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Q, Own, Tokens, EarlyKeys, H, R, S, Ack, Gather, Mode>
    Component<
        DriverPart<
            Part,
            T,
            P,
            crate::v1::driver_declarations::FormalLayout<
                Q,
                Own,
                Tokens,
                EarlyKeys,
                H,
                R,
                S,
                Ack,
                Gather,
                Mode,
            >,
        >,
        L,
        kind::Recovery<T, P>,
    > for ProbeTimeout<InstantOf<T>>
where
    Q: 'static,
    Own: 'static,
    Tokens: 'static,
    EarlyKeys: 'static,
    H: 'static,
    R: 'static,
    S: 'static,
    Ack: 'static,
    Gather: 'static,
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<
        Part,
        T,
        P,
        crate::v1::driver_declarations::FormalLayout<
            Q,
            Own,
            Tokens,
            EarlyKeys,
            H,
            R,
            S,
            Ack,
            Gather,
            Mode,
        >,
    >: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs = SequentialNeeds<
        ::nitori_hetero::List![
            ::nitori_hetero::List![
                Mut<Self>,
                ::nitori_hetero::List![
                    Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                    WakerOf<Self>,
                    Clock<<T as ConnectionChoices>::Clock>
                ],
                ::nitori_hetero::List![
                    Clock<<T as ConnectionChoices>::Clock>,
                    Ref<RecoveryLossDetection<T, P>>,
                    Ref<RecoveryRtt<RttOf<T, P>>>,
                    Ref<RecoveryThresholds>,
                    Ref<HandshakeConfirmation>,
                    Ref<PacketNumbers>,
                    Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
                    Ref<LinkPathRole<InstantOf<T>>>,
                    At<
                        LinkClone<<T as ConnectionChoices>::Link>,
                        ::nitori_hetero::List![Ref<AntiAmplification>, Ref<LinkFacts>],
                    >,
                ],
            ],
            Fire<ProbeTimeoutExpired<InstantOf<T>>>,
        ],
    >;
    fn wake<I: Pos>(mut steps: View<'_, Self::Needs, I>) {
        use nitori_hetero::{list, list_pat};
        let (rearm, next) = steps.reborrow().next(
            |list_pat![
                timeout,
                timer,
                list_pat![
                    c,
                    detection,
                    rtt,
                    thresholds,
                    confirmation,
                    pn,
                    hs,
                    role,
                    list_pat![credit, facts]
                ]
            ]| {
                let inputs = list![
                    c,
                    detection,
                    rtt,
                    thresholds,
                    confirmation,
                    pn,
                    hs,
                    role,
                    credit,
                    facts
                ];
                let armed = timeout.armed?;
                let list_pat![timers, waker, clock] = timer;
                if timers.get(&waker).is_some() {
                    // A stale wake for a timer that has already been rearmed.
                    return None;
                }
                // A timer can end before the clock's reading reaches its instant.
                let now = clock.now().max(armed.at);
                let delay = armed.peer.max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY);
                let expired = deadline::<T, P>(timeout, inputs, now, delay)
                    .filter(|due| due.at <= now)
                    .map(|mut expiry| {
                        timeout.expired(now);
                        expiry.at = now;
                        expiry.backoff = timeout.backoff();
                        ProbeExpiry {
                            expiry,
                            peer: armed.peer,
                        }
                    });
                Some(ProbeRearm {
                    now,
                    peer: armed.peer,
                    expired,
                })
            },
        );
        let Some(rearm) = rearm else {
            return;
        };
        if let Some(expiry) = rearm.expired {
            next.next(|mut firing| firing.fire(expiry));
        } else {
            drop(next);
        }
        steps.next(
            |list_pat![
                timeout,
                timer,
                list_pat![
                    c,
                    detection,
                    rtt,
                    thresholds,
                    confirmation,
                    pn,
                    hs,
                    role,
                    list_pat![credit, facts]
                ]
            ]| {
                let inputs = list![
                    c,
                    detection,
                    rtt,
                    thresholds,
                    confirmation,
                    pn,
                    hs,
                    role,
                    credit,
                    facts
                ];
                rearm_probe::<T, P>(list![timeout, timer, inputs], rearm.now, rearm.peer);
            },
        );
    }
    fn end<I: Pos>(steps: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        use nitori_hetero::list_pat;
        steps.next(|list_pat![_, list_pat![table, waker, _], _]| table.clear(&waker));
    }
}

/// The configured thresholds of all the connection's recoveries.
#[derive(Numbered)]
pub struct RecoveryThresholds(pub LossThresholds);

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for RecoveryThresholds
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        args: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self(args.state.loss_thresholds)
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for RecoveryThresholds
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

/// A recovery update changed inputs to the probe timeout. Its payload is
/// the peer's current limits when its transport parameters are known.
pub struct ProbeTimeoutInputsChanged;

impl Numbered for ProbeTimeoutInputsChanged {
    type Number = <number::ProbeTimeoutInputsChanged as Numbered>::Number;
}

impl ReactionPoint for ProbeTimeoutInputsChanged {
    type Payload<'a> = RecoveryPeerLimits;
}

/// Arm a new recovery's probe timeout using the connection's current peer limits.
pub struct StartProbeTimeout<T, P>(PhantomData<fn() -> (T, P)>);

/// Recompute the probe timeout after its inputs change.
pub struct RefreshProbeTimeout<T, P, Q, K>(PhantomData<ProbeRefreshTypes<T, P, Q, K>>);

type ProbeRefreshTypes<T, P, Q, K> = fn() -> (T, P, Q, K);

/// The connection timer table, this recovery's timer waker, and the driver clock.
pub type TimerNeeds<T> = ::nitori_driver::nitori_hetero::List![
    Mut<TimerTable<<T as crate::clock::ConnectionChoices>::Clock, ConnectionPriority>>,
    WakerOf<ProbeTimeout<InstantOf<T>>>,
    Clock<<T as crate::clock::ConnectionChoices>::Clock>,
];

/// The recovery, handshake, and link state used to select the earliest probe deadline.
pub type DeadlineReads<T, P> = ::nitori_driver::nitori_hetero::List![
    Clock<<T as crate::clock::ConnectionChoices>::Clock>,
    Ref<RecoveryLossDetection<T, P>>,
    Ref<RecoveryRtt<RttOf<T, P>>>,
    Ref<RecoveryThresholds>,
    Ref<HandshakeConfirmation>,
    Ref<PacketNumbers>,
    Ref<HandshakeKeys<<T as crate::v1::state_choices::StateMakerChoices>::Crypto>>,
    Ref<LinkPathRole<InstantOf<T>>>,
    Ref<AntiAmplification>,
    Ref<LinkFacts>,
];

/// The timer and recovery fields used to recompute the probe deadline.
pub type RefreshNeeds<T, P> = ::nitori_driver::nitori_hetero::List![Mut<ProbeTimeout<InstantOf<T>>>, TimerNeeds<T>, DeadlineReads<T, P>];

impl<T, P> Reaction<NodeStarted<kind::Recovery<T, P>>> for StartProbeTimeout<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs = ::nitori_driver::nitori_hetero::List![RefreshNeeds<T, P>, Ref<RecoveryPeerLimits>];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![needs, peer]: View<'_, Self::Needs, I>,
        (): (),
    ) {
        refresh::<T, P>(needs, *peer);
    }
}

/// Arm a declared recovery's probe timeout with the credit of its link entry.
#[doc(hidden)]
pub struct StartProbeTimeoutWithNeeds<T, P, Q, K>(PhantomData<ProbeRefreshTypes<T, P, Q, K>>);

// Keep the refresh and start reaction inputs equal. The macro passes the
// literal fields to export_needs so the composition can bind the relocated loan.
macro_rules! probe_refresh_needs {
    ([$($field:tt)+]) => {
        type ProbeRefreshNeeds<T, P, Q, K> = ::nitori_driver::nitori_hetero::List![$($field)+];

        #[nitori_driver::export_needs(export)]
        impl<T, P, Q, K> Reaction<ProbeTimeoutInputsChanged> for RefreshProbeTimeout<T, P, Q, K>
        where
            T: Choices<Clock: 'static, Link = K>,
            P: LogicalPathKeys + 'static,
            Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
            K: Link + 'static,
            RecoveryFactoryOf<T, P>: LendCongestion<
                InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>,
            >,
        {
            type Needs = ::nitori_driver::nitori_hetero::List![$($field)+];

            fn run<I: Pos>(view: View<'_, Self::Needs, I>, peer: RecoveryPeerLimits) {
                refresh_with_entry::<T, P, Q, K, I>(view, peer);
            }
        }

        #[nitori_driver::export_needs(export)]
        impl<T, P, Q, K> Reaction<NodeStarted<kind::Recovery<T, P>>>
            for StartProbeTimeoutWithNeeds<T, P, Q, K>
        where
            T: Choices<Clock: 'static, Link = K>,
            P: LogicalPathKeys + 'static,
            Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
            K: Link + 'static,
            RecoveryFactoryOf<T, P>: LendCongestion<
                InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>,
            >,
        {
            type Needs = ::nitori_driver::nitori_hetero::List![
                ::nitori_driver::nitori_hetero::List![$($field)+],
                Ref<RecoveryPeerLimits>,
            ];

            fn run<I: Pos>(
                ::nitori_driver::nitori_hetero::list_pat![view, peer]: View<'_, Self::Needs, I>,
                _: (),
            ) {
                refresh_with_entry::<T, P, Q, K, I::Head>(view, *peer);
            }
        }
    };
}

probe_refresh_needs! { [
        Mut<ProbeTimeout<InstantOf<T>>>,
        ::nitori_driver::nitori_hetero::List![
            Mut<
                nitori_driver_timer::TimerTable<
                    nitori_driver::call::ClockOf<Q>,
                    nitori_driver::call::PriorityOf<Q>
                >,
            >,
            WakerOf<ProbeTimeout<InstantOf<T>>>,
            Clock<nitori_driver::call::ClockOf<Q>>,
        ],
        ::nitori_driver::nitori_hetero::List![
            Clock<nitori_driver::call::ClockOf<Q>>,
            Ref<RecoveryLossDetection<T, P>>,
            Ref<RecoveryRtt<RttOf<T, P>>>,
            Ref<RecoveryThresholds>,
            Ref<HandshakeConfirmation>,
            Ref<PacketNumbers>,
            Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto>>,
            Ref<LinkPathRole<InstantOf<T>>>,
            At<
                LinkClone<K>,
                ::nitori_driver::nitori_hetero::List![Ref<AntiAmplification>, Ref<LinkFacts>],
            >,
        ],
] }

fn refresh_with_entry<T, P, Q, K, I: Pos>(
    view: View<'_, ProbeRefreshNeeds<T, P, Q, K>, I>,
    peer: RecoveryPeerLimits,
) where
    T: Choices<Clock: 'static, Link = K>,
    P: LogicalPathKeys + 'static,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    K: Link + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    use nitori_hetero::{list, list_pat};
    let list_pat![
        timeout,
        timer,
        list_pat![
            clock,
            detection,
            rtt,
            thresholds,
            confirmation,
            numbers,
            keys,
            role,
            list_pat![credit, facts]
        ],
    ] = view;
    refresh::<T, P>(
        list![
            timeout,
            timer,
            list![
                clock,
                detection,
                rtt,
                thresholds,
                confirmation,
                numbers,
                keys,
                role,
                credit,
                facts
            ],
        ],
        peer,
    );
}

fn refresh<T, P>(view: View<'_, RefreshNeeds<T, P>, EmptyPos>, peer: RecoveryPeerLimits)
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    let now = view.2.0.now();
    rearm_probe::<T, P>(view, now, peer);
}

/// Computes the next deadline from the fields after the expiry reactions.
fn rearm_probe<T, P>(
    view: View<'_, RefreshNeeds<T, P>, EmptyPos>,
    now: InstantOf<T>,
    peer: RecoveryPeerLimits,
) where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    let nitori_hetero::list_pat![timeout, timer, inputs] = view;
    let delay = peer.max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY);
    let expiry = deadline::<T, P>(timeout, inputs, now, delay);
    update_timer::<T>(timeout, timer, expiry, peer);
}

fn update_timer<T: Choices<Clock: 'static>>(
    timeout: &mut ProbeTimeout<InstantOf<T>>,
    ::nitori_driver::nitori_hetero::list_pat![timers, waker, _]: View<
        '_,
        TimerNeeds<T>,
        nitori_driver::need::EmptyPos,
    >,
    expiry: Option<PtoExpiry<InstantOf<T>>>,
    peer: RecoveryPeerLimits,
) {
    timeout.armed = expiry.map(|expiry| ArmedProbeTimeout {
        at: expiry.at,
        peer,
    });
    if let Some(armed) = timeout.armed {
        timers.set(armed.at, &waker, ConnectionPriority::Timer);
    } else {
        timers.clear(&waker);
    }
}

fn deadline<T, P>(
    timeout: &mut ProbeTimeout<InstantOf<T>>,
    view: View<'_, DeadlineReads<T, P>, EmptyPos>,
    now: InstantOf<T>,
    peer_max_ack_delay: Duration,
) -> Option<PtoExpiry<InstantOf<T>>>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    let ::nitori_driver::nitori_hetero::list_pat![
        clock,
        detection,
        rtt,
        thresholds,
        confirmation,
        numbers,
        handshake_keys,
        role,
        amplification,
        facts
    ] = view;
    let in_flight_spaces = in_flight_spaces(&detection.0);
    let unacknowledged_handshake = numbers
        .0
        .handshake
        .as_ref()
        .is_none_or(|handshake| handshake.largest_acked().is_none());
    let anti_deadlock = !<T::Side as StateSide>::peer_validates_address_implicitly()
        && *confirmation != HandshakeConfirmation::Confirmed
        && unacknowledged_handshake
        && in_flight_spaces.iter().next().is_none();
    let since = anti_deadlock.then(|| timeout.anti_deadlock_since().unwrap_or(now));
    timeout.set_anti_deadlock_since(since);

    if *role != LinkPathRole::Active || amplification.credit(facts.validation) == Some(0) {
        return None;
    }
    let rtt = sakuya_recovery_v1::rtt::RttEstimator::estimate(&rtt.0);
    let anti_deadlock_space = if handshake_keys.send().is_some() {
        PacketNumberSpaceKind::Handshake
    } else {
        PacketNumberSpaceKind::Initial
    };
    let (at, expired_space) = timeout.earliest_with(
        &detection.0,
        &rtt,
        thresholds.0.granularity(),
        peer_max_ack_delay,
        *confirmation,
        anti_deadlock_space,
        |at, by| clock.checked_add(at, by),
    )?;
    Some(PtoExpiry {
        at,
        expired_space,
        in_flight_spaces,
        backoff: timeout.backoff(),
        rtt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakuya_recovery_v1::{
        loss::PacketThreshold, loss_detection::LossDetectionState,
        packet_number_space::PacketNumberSpaces, rtt::RttEstimate,
    };
    use sakuya_wire_v1::packet_number::PacketNumber;

    #[test]
    fn a_loss_time_in_any_space_disarms_the_probe_timeout() {
        let mut spaces = PacketNumberSpaces {
            initial: Some(LossDetectionState::<Duration, (), ()>::new()),
            handshake: None,
            application_data: LossDetectionState::new(),
        };
        let now = Duration::from_millis(5);
        let first = PacketNumber::new(0).unwrap();
        let second = PacketNumber::new(1).unwrap();
        let initial = spaces.initial.as_mut().unwrap();
        initial.accept(first, Duration::ZERO, true, false, None);
        initial.accept(second, now, true, false, None);
        let timeout = ProbeTimeout::new();
        let rtt = RttEstimate::initial(Duration::from_millis(10));
        let earliest = |spaces: &_| {
            timeout.earliest_with(
                spaces,
                &rtt,
                Duration::from_millis(1),
                DEFAULT_MAX_ACK_DELAY,
                HandshakeConfirmation::NotConfirmed,
                PacketNumberSpaceKind::Initial,
                Duration::checked_add,
            )
        };
        assert_eq!(
            earliest(&spaces),
            Some((Duration::from_millis(35), PacketNumberSpaceKind::Initial))
        );

        let initial = spaces.initial.as_mut().unwrap();
        initial.take_acknowledged(&(second..=second)).for_each(drop);
        let delay = Duration::from_millis(10);
        let lost = initial.detect_lost(now, second, delay, PacketThreshold::RECOMMENDED);
        assert_eq!(lost.packets().len(), 0);
        drop(lost);
        assert_eq!(initial.loss_time(), Some(delay));
        assert_eq!(earliest(&spaces), None);
    }
}
