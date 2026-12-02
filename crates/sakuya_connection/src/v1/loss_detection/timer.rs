//! Schedule the earliest pending time threshold in the recovery layer.

use core::marker::PhantomData;

use nitori_driver::{
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{Clock, EmptyPos, Mut, Need, Pos, Ref, View, WakerOf},
    react::{Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::{list::List0, list_pat};
use sakuya_recovery_v1::factory::LendCongestion;

use crate::{
    clock::{ConnectionChoices, InstantOf, MonotonicClock},
    kind::{self, ConnectionPriority},
    part::DriverPart,
    share::LogicalPathKeys,
    v1::{
        Choices, DriverConnectionArgs, Part,
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf,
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

type ClockOf<T> = <T as ConnectionChoices>::Clock;
type Table<T> = TimerTable<ClockOf<T>, ConnectionPriority>;
type Update<T, P> = ::nitori_driver::nitori_hetero::List![
    Mut<Table<T>>,
    WakerOf<LossTimer<InstantOf<T>>>,
    Clock<ClockOf<T>>,
    Ref<RecoveryLossDetection<T, P>>
];
/// The loss timer's local fields and the post-callback result.
#[doc(hidden)]
pub struct LossTimerNeeds<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Need for LossTimerNeeds<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type View<'a, I: Pos> = LossTimerFields<'a, T, P>;
}

#[doc(hidden)]
pub struct LossTimerFields<'a, T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    timer: View<'a, Update<T, P>, EmptyPos>,
    wake: &'a mut Option<LossTimerWake<InstantOf<T>>>,
}

/// The peer limits and an optional expiry to process before rearming the timer.
#[doc(hidden)]
pub struct LossTimerWake<I> {
    pub peer: RecoveryPeerLimits,
    pub expiry: Option<LossExpiry<I>>,
}

impl<I: 'static> LossTimer<I> {
    /// Assembles the component's short loan and its result slot.
    #[doc(hidden)]
    pub fn component_view<'a, T, P>(
        &'a mut self,
        timer: View<'a, Update<T, P>, EmptyPos>,
        wake: &'a mut Option<LossTimerWake<I>>,
    ) -> ComponentView<'a, Self, LossTimerNeeds<T, P>, EmptyPos>
    where
        T: Choices<Clock: MonotonicClock<Instant = I> + 'static>,
        P: LogicalPathKeys + 'static,
        RecoveryFactoryOf<T, P>:
            LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
    {
        ComponentView {
            state: self,
            needs: LossTimerFields { timer, wake },
        }
    }

    /// Reschedules the timer using the losses that remain after the wake reactions.
    #[doc(hidden)]
    pub fn rearm<T, P>(&mut self, timer: View<'_, Update<T, P>, EmptyPos>, peer: RecoveryPeerLimits)
    where
        T: Choices<Clock: MonotonicClock<Instant = I> + 'static>,
        P: LogicalPathKeys + 'static,
        RecoveryFactoryOf<T, P>:
            LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
    {
        update::<T, P>(self, timer, peer);
    }
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Recovery<T, P>> for LossTimer<InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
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
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs = LossTimerNeeds<T, P>;

    fn wake<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>) {
        let ComponentView {
            state: timer,
            needs,
        } = view;
        let Some(armed) = timer.armed else {
            return;
        };
        let list_pat![table, waker, clock, losses] = needs.timer;
        if table.get(&waker).is_some() {
            return;
        }
        let at = clock.now().max(armed.at);
        let expiry = deadline::<T, P>(losses)
            .filter(|due| *due <= at)
            .map(|_| LossExpiry {
                at,
                peer: armed.peer,
            });
        *needs.wake = Some(LossTimerWake {
            peer: armed.peer,
            expiry,
        });
    }

    fn end<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>, _: EndCause<'_, ()>) {
        let list_pat![table, waker, _, _] = view.needs.timer;
        table.clear(&waker);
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

/// Rearms recovery after an outstanding packet changes the loss deadline.
pub struct RefreshLossTimer<T, P>(PhantomData<fn() -> (T, P)>);

/// The loss state and deadline fields required for a refresh.
#[doc(hidden)]
pub type RefreshLossNeeds<T, P> =
    ::nitori_driver::nitori_hetero::List![Mut<LossTimer<InstantOf<T>>>, Update<T, P>];

impl<T, P> Reaction<LossTimeChanged> for RefreshLossTimer<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    type Needs = RefreshLossNeeds<T, P>;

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
        $q:ty, $choices:ty, $parts:ty, $row:ty, $plan:ident,
        $expire:ty, $probe_inputs:ty $(,)?
    ) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            LossTimerInputs on Recovery: [List![
                Mut<LossTimer<InstantOf<Choices>>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                WakerOf<LossTimer<InstantOf<Choices>>>, Clock<ClockOf<Q>>,
                Ref<RecoveryLossDetection<Choices, Protocol>>,
            ]];
        }

        #[doc(hidden)]
        pub struct $plan;

        impl ::nitori_driver::call::BindComponent<
            $q,
            $crate::kind::Recovery<$choices, $parts>,
            $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>,
            <$row as $crate::v1::RecoverySlots>::loss_timer,
        > for $plan {
            fn bind<R>(
                mut root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $crate::kind::Recovery<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(
                    ::nitori_driver::component::ComponentView<
                        'a,
                        <$row as $crate::v1::RecoverySlots>::loss_timer,
                        <<$row as $crate::v1::RecoverySlots>::loss_timer as
                            ::nitori_driver::component::Component<
                                $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>,
                                ::nitori_driver::call::PartsOf<$q>,
                                $crate::kind::Recovery<$choices, $parts>,
                            >>::Needs,
                        ::nitori_driver::need::EmptyPos,
                    >,
                ) -> R,
            ) -> Option<R> {
                use ::nitori_driver::{driver::ScopedOperation, nitori_hetero::{list, list_pat}};
                type Kind = $crate::kind::Recovery<$choices, $parts>;
                let mut wake = None;
                let result = <LossTimerInputs as ScopedOperation<$q, Kind>>::lend(
                    root.reborrow(), at, context, |list_pat![timer, table, waker, clock, losses]| {
                        f(timer.component_view::<$choices, $parts>(
                            list![table, waker, clock, losses],
                            &mut wake,
                        ))
                    }
                )?;
                if let Some(wake) = wake {
                    // The wake holds a live recovery. Reactions only enqueue tree updates.
                    if let Some(expiry) = wake.expiry {
                        <$expire as ScopedOperation<$q, Kind>>::lend(
                            root.reborrow(), at, context, |mut reaction| reaction.fire(expiry),
                        ).flatten().expect("the live recovery must lend its loss-expiry reaction");
                        <$probe_inputs as ScopedOperation<$q, Kind>>::lend(
                            root.reborrow(), at, context, |mut reaction| reaction.fire(wake.peer),
                        ).flatten().expect("the live recovery must lend its probe-input reaction");
                    }
                    <LossTimerInputs as ScopedOperation<$q, Kind>>::lend(
                        root, at, context, |list_pat![timer, table, waker, clock, losses]| {
                            timer.rearm::<$choices, $parts>(list![table, waker, clock, losses], wake.peer);
                        }
                    ).expect("the live recovery must lend its loss timer to rearm");
                }
                Some(result)
            }
        }
    };
}
