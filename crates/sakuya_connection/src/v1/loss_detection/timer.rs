//! Schedule the earliest pending time threshold in the recovery layer.

use crate::v1::{
    pto::driver::ProbeTimeoutInputsChanged, recovery::timeout_driver::LossTimeExpired,
};
use nitori_driver::need::{Fire, SequentialNeeds};

use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{Clock, EmptyPos, Mut, Pos, Ref, View, WakerOf},
    react::{Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::{list, list::List0, list_pat};
use sakuya_recovery_v1::factory::LendCongestion;

use crate::{
    clock::{ConnectionChoices, InstantOf},
    kind::{self, ConnectionPriority},
    part::{DriverComposition, DriverPart},
    share::LogicalPathKeys,
    v1::{
        Choices, DriverConnectionArgs, Part,
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf,
            projection::{RecoveryNeeds, RecoveryProjection, RecoveryView},
            timeout_driver::{LossExpiry, RecoveryPeerLimits},
        },
    },
};

use super::driver::RecoveryLossDetection;

/// The earliest armed time-threshold loss deadline of a recovery.
pub struct LossTimer<I> {
    armed: Option<Armed<I>>,
}

#[derive(Clone, Copy)]
struct Armed<I> {
    at: I,
    peer: RecoveryPeerLimits,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct LossTimer;
    #[derive(nitori_driver::id::Numbered)]
    pub struct LossTimeChanged;
}

impl<I> Numbered for LossTimer<I> {
    type Number = <number::LossTimer as Numbered>::Number;
}

/// The earliest loss deadline may have changed.
pub struct LossTimeChanged;

impl Numbered for LossTimeChanged {
    type Number = <number::LossTimeChanged as Numbered>::Number;
}

impl ReactionPoint for LossTimeChanged {
    type Payload<'a> = RecoveryPeerLimits;
}

type Update<T, P> = ::nitori_driver::nitori_hetero::List![
    Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
    WakerOf<LossTimer<InstantOf<T>>>,
    Clock<<T as ConnectionChoices>::Clock>,
    Ref<RecoveryLossDetection<T, P>>
];
/// The timer fields borrowed before and after loss expiry.
#[doc(hidden)]
pub type LossWakeFields<T, P> = nitori_hetero::List![
    Mut<LossTimer<InstantOf<T>>>,
    Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
    WakerOf<LossTimer<InstantOf<T>>>,
    Clock<<T as ConnectionChoices>::Clock>,
    Ref<RecoveryLossDetection<T, P>>,
];

/// Selects the timer's wake and end loan for a concrete composition.
#[doc(hidden)]
pub struct LossTimerWakePlan;

/// The loss timer's short state loan and legacy recovery notifications.
#[doc(hidden)]
pub trait LossWakePhases<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    fn timer<R>(
        &mut self,
        f: impl for<'a> FnOnce(View<'a, LossWakeFields<T, P>, EmptyPos>) -> R,
    ) -> R;

    fn expiry(&mut self, expiry: LossExpiry<InstantOf<T>>);
    fn probe_inputs_changed(&mut self, peer: RecoveryPeerLimits);
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Recovery<T, P>>
    for LossTimer<InstantOf<T>>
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
        Self { armed: None }
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Recovery<T, P>> for LossTimer<InstantOf<T>>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    L: PartList<L>
        + DriverComposition<Composition: RecoveryProjection<kind::Recovery<T, P>, LossTimerWakePlan>>,
    for<'a> RecoveryView<'a, L::Composition, kind::Recovery<T, P>, LossTimerWakePlan>:
        LossWakePhases<T, P>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs = RecoveryNeeds<L::Composition, kind::Recovery<T, P>, LossTimerWakePlan>;

    fn wake<I: Pos>(mut view: View<'_, Self::Needs, I>) {
        let wake = view.timer(|list_pat![timer, table, waker, clock, losses]| {
            let armed = timer.armed?;
            if table.get(&waker).is_some() {
                return None;
            }
            let at = clock.now().max(armed.at);
            let expiry = deadline::<T, P>(losses)
                .filter(|due| *due <= at)
                .map(|_| LossExpiry {
                    at,
                    peer: armed.peer,
                });
            Some((armed.peer, expiry))
        });
        if let Some((peer, expiry)) = wake {
            if let Some(expiry) = expiry {
                view.expiry(expiry);
                view.probe_inputs_changed(peer);
            }
            view.timer(|list_pat![timer, table, waker, clock, losses]| {
                update::<T, P>(timer, list![table, waker, clock, losses], peer);
            });
        }
    }

    fn end<I: Pos>(mut view: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        view.timer(|list_pat![_, table, waker, _, _]| table.clear(&waker));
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
    > for LossTimer<InstantOf<T>>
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
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                WakerOf<Self>,
                Clock<<T as ConnectionChoices>::Clock>,
                Ref<RecoveryLossDetection<T, P>>
            ],
            Fire<LossTimeExpired<InstantOf<T>>>,
            Fire<ProbeTimeoutInputsChanged>,
        ],
    >;
    fn wake<I: Pos>(mut steps: View<'_, Self::Needs, I>) {
        let (wake, next) =
            steps
                .reborrow()
                .next(|list_pat![timer, table, waker, clock, losses]| {
                    let armed = timer.armed?;
                    if table.get(&waker).is_some() {
                        return None;
                    }
                    let at = clock.now().max(armed.at);
                    let expiry =
                        deadline::<T, P>(losses)
                            .filter(|due| *due <= at)
                            .map(|_| LossExpiry {
                                at,
                                peer: armed.peer,
                            });
                    Some((armed.peer, expiry))
                });
        let Some((peer, expiry)) = wake else {
            return;
        };
        if let Some(expiry) = expiry {
            let ((), next) = next.next(|mut firing| firing.fire(expiry));
            next.next(|mut firing| firing.fire(peer));
        } else {
            drop(next);
        }
        steps.next(|list_pat![timer, table, waker, clock, losses]| {
            update::<T, P>(timer, list![table, waker, clock, losses], peer);
        });
    }
    fn end<I: Pos>(steps: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        steps.next(|list_pat![_, table, waker, _, _]| table.clear(&waker));
    }
}

fn deadline<T, P>(losses: &RecoveryLossDetection<T, P>) -> Option<InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    losses
        .0
        .iter()
        .filter_map(|(_, loss)| loss.loss_time())
        .min()
}

fn update<T, P>(
    timer: &mut LossTimer<InstantOf<T>>,
    ::nitori_driver::nitori_hetero::list_pat![table, waker, _, losses]: View<
        '_,
        Update<T, P>,
        EmptyPos,
    >,
    peer: RecoveryPeerLimits,
) where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    timer.armed = deadline::<T, P>(losses).map(|at| Armed { at, peer });
    if let Some(armed) = timer.armed {
        table.set(armed.at, &waker, ConnectionPriority::Timer);
    } else {
        table.clear(&waker);
    }
}

type RefreshLossTypes<T, P, Q> = fn() -> (T, P, Q);

/// Rearms recovery after an outstanding packet changes the loss deadline.
pub struct RefreshLossTimer<T, P, Q>(PhantomData<RefreshLossTypes<T, P, Q>>);

/// The loss state and deadline fields required for a refresh.
#[doc(hidden)]
pub type RefreshLossNeeds<T, P> =
    ::nitori_driver::nitori_hetero::List![Mut<LossTimer<InstantOf<T>>>, Update<T, P>];

#[nitori_driver::export_needs(export)]
impl<T, P, Q> Reaction<LossTimeChanged> for RefreshLossTimer<T, P, Q>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    #[rustfmt::skip]
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<LossTimer<InstantOf<T>>>,
        ::nitori_driver::nitori_hetero::List![
            Mut<
                nitori_driver_timer::TimerTable<
                    nitori_driver::call::ClockOf<Q>,
                    nitori_driver::call::PriorityOf<Q>
                >,
            >,
            WakerOf<LossTimer<InstantOf<T>>>,
            Clock<nitori_driver::call::ClockOf<Q>>,
            Ref<RecoveryLossDetection<T, P>>,
        ],
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![timer, needs]: View<'_, Self::Needs, I>,
        peer: RecoveryPeerLimits,
    ) {
        update::<T, P>(timer, needs, peer);
    }
}

/// Binds the loss timer, then handles expiry and rearms it within the same batch.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_loss_timer {
    (
        $q:ty, $choices:ty, $parts:ty, $plan:ident,
        $expire:ty $(,)?
    ) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            reactions [V1Owner: [
                Recovery: [
                    $crate::v1::recovery::projection::ProbeTimeoutInputsChanged =>
                        $crate::v1::recovery::projection::RefreshProbeTimeout<Choices, Protocol, Q, Transport>,
                ],
            ]];
            checks [
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Recovery, $crate::v1::recovery::projection::ProbeTimeoutInputsChanged,
                    List![$crate::v1::recovery::projection::RefreshProbeTimeout<Choices, Protocol, Q, Transport>],
                >;
            ];
            LossTimerInputs on Recovery: [List![
                Mut<LossTimer<InstantOf<Choices>>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                WakerOf<LossTimer<InstantOf<Choices>>>, Clock<ClockOf<Q>>,
                Ref<RecoveryLossDetection<Choices, Protocol>>,
            ]];
            LossTimerProbeInputsChanged on Recovery: [Fire<$crate::v1::recovery::projection::ProbeTimeoutInputsChanged>];
        }

        $crate::__v1_bind_live_root!(
            $q, $crate::kind::Recovery<$choices, $parts>, $plan, LossWakeLoan
        );

        impl $crate::v1::recovery::projection::RecoveryProjection<
            $crate::kind::Recovery<$choices, $parts>,
            $crate::v1::recovery::projection::LossTimerWakePlan,
        > for $q {
            type Plan = $plan;
        }

        impl $crate::v1::recovery::projection::LossWakePhases<$choices, $parts> for LossWakeLoan<'_> {
            fn timer<R>(
                &mut self,
                f: impl for<'a> FnOnce(::nitori_driver::need::View<
                    'a,
                    $crate::v1::recovery::projection::LossWakeFields<$choices, $parts>,
                    ::nitori_driver::need::EmptyPos,
                >) -> R,
            ) -> R {
                self.lend::<LossTimerInputs, _>(f)
            }

            fn expiry(
                &mut self,
                expiry: $crate::v1::recovery::projection::LossExpiry<$crate::clock::InstantOf<$choices>>,
            ) {
                self.lend::<$expire, _>(|mut reaction| reaction.fire(expiry))
                    .expect("the live recovery must lend its loss-expiry reaction");
            }

            fn probe_inputs_changed(&mut self, peer: $crate::v1::recovery::projection::RecoveryPeerLimits) {
                self.lend::<LossTimerProbeInputsChanged, _>(|mut reaction| reaction.fire(peer));
            }
        }
    };
}
