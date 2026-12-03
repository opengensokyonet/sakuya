//! Schedule the connection's idle timeout and record its silent end.

use core::marker::PhantomData;

use nitori_driver::{
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{Clock, EmptyPos, Mut, Need, Pos, View, WakerOf},
    react::{Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::list::List0;
use sakuya_stream_v1::connection::CloseReason;

use crate::{
    clock::{ConnectionChoices, InstantOf},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority},
    part::{DriverComposition, DriverPart},
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{Choices, DriverConnectionArgs, Part, max_idle_timeout},
};

use super::IdleTimeout;

type Timers<T> = TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>;
type TimerNeeds<T> = ::nitori_driver::nitori_hetero::List![
    Mut<Timers<T>>,
    WakerOf<IdleTimeout<InstantOf<T>>>,
    Clock<<T as ConnectionChoices>::Clock>
];

/// The idle component's short loans and its existing close reaction runner.
#[doc(hidden)]
pub trait IdleTimeoutPlans<T, P> {
    type Needs: Need;

    fn expired<I: Pos>(loan: &mut View<'_, Self::Needs, I>) -> bool;
    fn clear<I: Pos>(loan: &mut View<'_, Self::Needs, I>);
    fn close<I: Pos>(loan: &mut View<'_, Self::Needs, I>);
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct IdleTimeout;

    #[derive(nitori_driver::id::Numbered)]
    pub struct IdleDeadlineChanged;
}

impl<I> Numbered for IdleTimeout<I> {
    type Number = <number::IdleTimeout as Numbered>::Number;
}

/// An input to the idle deadline changed.
pub struct IdleDeadlineChanged;

impl Numbered for IdleDeadlineChanged {
    type Number = <number::IdleDeadlineChanged as Numbered>::Number;
}

impl ReactionPoint for IdleDeadlineChanged {
    type Payload<'a> = ();
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>> for IdleTimeout<InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        args: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::new(max_idle_timeout(&args.common.transport_parameters))
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for IdleTimeout<InstantOf<T>>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    L: PartList<L> + DriverComposition,
    L::Composition: IdleTimeoutPlans<T, P>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = <L::Composition as IdleTimeoutPlans<T, P>>::Needs;

    fn wake<I: Pos>(mut needs: View<'_, Self::Needs, I>) {
        if L::Composition::expired::<I>(&mut needs) {
            L::Composition::close::<I>(&mut needs);
        }
    }

    fn end<I: Pos>(mut needs: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        L::Composition::clear::<I>(&mut needs);
    }
}

/// Rearms the idle timer after its deadline inputs changed.
pub struct RefreshIdleTimeout<T>(PhantomData<fn() -> T>);

#[nitori_driver::export_needs(export)]
impl<T: Choices<Clock: 'static>> Reaction<IdleDeadlineChanged> for RefreshIdleTimeout<T> {
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<IdleTimeout<InstantOf<T>>>,
        Mut<nitori_driver_timer::TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<IdleTimeout<InstantOf<T>>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![idle, timers, waker, clock]: View<
            '_,
            Self::Needs,
            I,
        >,
        (): (),
    ) {
        update_timer::<T>(
            idle,
            ::nitori_driver::nitori_hetero::list![timers, waker, clock],
        );
    }
}

/// Check the idle deadline while the component and timer columns are borrowed.
#[doc(hidden)]
pub fn poll_idle_timeout<T: Choices<Clock: 'static>>(
    idle: &mut IdleTimeout<InstantOf<T>>,
    timer: View<'_, TimerNeeds<T>, EmptyPos>,
) -> bool {
    if timer.0.get(&timer.1).is_some() {
        return false;
    }
    let Some(armed) = idle.armed else {
        return false;
    };
    let clock = timer.2;
    let due = idle
        .restarted_at
        .zip(idle.timeout())
        .and_then(|(at, delay)| clock.checked_add(at, delay));
    if due.is_some_and(|at| at <= clock.now().max(armed)) {
        idle.armed = None;
        true
    } else {
        update_timer::<T>(idle, timer);
        false
    }
}

/// Record the timeout and end the connection after releasing its idle state.
#[doc(hidden)]
pub fn finish_idle_close<T, P>(
    mut closing: impl crate::v1::close::roles_driver::CloseDisposition<T, P>,
) where
    T: Choices,
    P: ConnectionErrorsOf,
{
    if closing.write_reason(CloseReason::IdleTimeout) {
        closing.notify_close();
    }
    closing.end_connection();
}

fn update_timer<T: Choices<Clock: 'static>>(
    idle: &mut IdleTimeout<InstantOf<T>>,
    ::nitori_driver::nitori_hetero::list_pat![timers, waker, clock]: View<
        '_,
        TimerNeeds<T>,
        EmptyPos,
    >,
) {
    idle.armed = idle
        .restarted_at
        .zip(idle.timeout())
        .and_then(|(at, delay)| clock.checked_add(at, delay));
    if let Some(at) = idle.armed {
        timers.set(at, &waker, ConnectionPriority::Timer);
    } else {
        timers.clear(&waker);
    }
}

/// Declares the idle deadline reaction at the link path that sent a datagram.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_idle_operations {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($choices:ty, $parts:ty, $root_row:ty, $link_view:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                reaction [FireIdleDeadlineChanged] [IdleDeadlineFiring] point [$crate::v1::idle::IdleDeadlineChanged]
                    on [$crate::kind::LinkPath<$choices, $parts>] from_scoped shares {
                        [$crate::__v1_idle_operations]($choices)
                    }
            ]
        }
    };
    (reactions [$($callback:tt)+] ($($state:tt)*) ($choices:ty)) => {
        $($callback)+! {
            $($state)* => [
                [$crate::v1::idle::RefreshIdleTimeout<$choices>] with [RefreshIdleInputs]
            ]
        }
    };
    (reactions [$($callback:tt)+] ($($state:tt)*) ($choices:ty, receive)) => {
        $($callback)+! {
            $($state)* => [
                [$crate::v1::idle::RefreshIdleTimeout<$choices>] with [ReceiveIdleInputs]
            ]
        }
    };
}

/// Binds the idle timeout and applies its pending close after its state loan returns.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_idle_component {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            RefreshIdleInputs on Link: [List![
                Mut<IdleTimeout<InstantOf<Choices>>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                WakerOf<IdleTimeout<InstantOf<Choices>>>, Clock<ClockOf<Q>>,
            ]];
            ReceiveIdleInputs on Path: [List![
                Mut<IdleTimeout<InstantOf<Choices>>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                WakerOf<IdleTimeout<InstantOf<Choices>>>, Clock<ClockOf<Q>>,
            ]];
            IdleTimeoutInputs on Root: [List![
                Mut<IdleTimeout<InstantOf<Choices>>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                WakerOf<IdleTimeout<InstantOf<Choices>>>, Clock<ClockOf<Q>>,
            ]];
        }

        $crate::__v1_bind_loan_scope!(
            $q, $crate::kind::Connection<$choices, $parts>, $crate::kind::Connection<$choices, $parts>;
            pub IdleTimeoutOperation, IdleTimeoutLoan;
            depth [1 + <ClosingBatch as ::nitori_driver::driver::PlanDepth<
                $q, $crate::kind::Connection<$choices, $parts>,
            >>::DEPTH]
        );

        impl $crate::v1::idle::IdleTimeoutPlans<$choices, $parts> for $q {
            type Needs = ::nitori_driver::driver::ScopedNeed<
                $q, $crate::kind::Connection<$choices, $parts>, IdleTimeoutOperation,
            >;

            fn expired<I: ::nitori_driver::need::Pos>(
                loan: &mut ::nitori_driver::need::View<'_, Self::Needs, I>,
            ) -> bool {
                use ::nitori_driver::{driver::ScopedOperation, nitori_hetero::{list, list_pat}};
                type Root = $crate::kind::Connection<$choices, $parts>;
                <IdleTimeoutInputs as ScopedOperation<$q, Root>>::lend(
                    loan.root.reborrow(), &loan.at, loan.context,
                    |list_pat![state, timers, waker, clock]| {
                        $crate::v1::idle::poll_idle_timeout::<$choices>(state, list![timers, waker, clock])
                    },
                ).expect("the idle component is borrowed on the live root")
            }

            fn clear<I: ::nitori_driver::need::Pos>(
                loan: &mut ::nitori_driver::need::View<'_, Self::Needs, I>,
            ) {
                use ::nitori_driver::{driver::ScopedOperation, nitori_hetero::list_pat};
                type Root = $crate::kind::Connection<$choices, $parts>;
                <IdleTimeoutInputs as ScopedOperation<$q, Root>>::lend(
                    loan.root.reborrow(), &loan.at, loan.context,
                    |list_pat![_, timers, waker, _]| timers.clear(&waker),
                ).expect("the idle component ends before the root is removed");
            }

            fn close<I: ::nitori_driver::need::Pos>(
                loan: &mut ::nitori_driver::need::View<'_, Self::Needs, I>,
            ) {
                use ::nitori_driver::driver::ScopedOperation;
                type Root = $crate::kind::Connection<$choices, $parts>;
                <ClosingBatch as ScopedOperation<$q, Root>>::lend(
                    loan.root.reborrow(), &loan.at, loan.context,
                    |closing| $crate::v1::idle::finish_idle_close::<$choices, $parts>(closing),
                ).expect("the root must lend its idle closing phase");
            }
        }
    };
}
