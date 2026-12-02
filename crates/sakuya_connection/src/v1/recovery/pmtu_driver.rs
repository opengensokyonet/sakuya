//! The PMTU policy's deadline in the connection's root timer table.

use core::marker::PhantomData;

use nitori_driver::{
    component::{Component, ComponentView, EndCause, PartList},
    driver::{PreparedReaction, ReactionPlan},
    id::Numbered,
    need::{Clock, EmptyPos, Mut, Pos, View, WakerOf},
    react::{NodeStarted, Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use sakuya_recovery_v1::pmtu::PmtuPolicy;

use crate::{
    clock::{ConnectionChoices, InstantOf},
    kind::{self, ConnectionPriority},
    part::{DriverComposition, DriverPart},
    share::LogicalPathKeys,
    v1::{Choices, DriverConnectionArgs, Part, component_events::PmtuConcluded},
};

use super::PmtuOf;

/// The link path's datagram size probing policy and its armed deadline.
pub struct RecoveryPmtu<M, I> {
    pub(in crate::v1) policy: M,
    armed: Option<I>,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PmtuConcluded;

    #[derive(nitori_driver::id::Numbered)]
    pub struct PmtuDeadlineChanged;

    #[derive(nitori_driver::id::Numbered)]
    pub struct RecoveryPmtu;
}

impl<M, I> Numbered for RecoveryPmtu<M, I> {
    type Number = <number::RecoveryPmtu as Numbered>::Number;
}

impl Numbered for PmtuConcluded {
    type Number = <number::PmtuConcluded as Numbered>::Number;
}

impl ReactionPoint for PmtuConcluded {
    type Payload<'a> = ();
}

type Timers<T> = TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>;
type TimerNeeds<T, M> =
    ::nitori_driver::nitori_hetero::List![Mut<Timers<T>>, WakerOf<RecoveryPmtu<M, InstantOf<T>>>];

impl<M, I> RecoveryPmtu<M, I> {
    pub(super) fn new(policy: M) -> Self {
        Self {
            policy,
            armed: None,
        }
    }

    pub(in crate::v1) fn update_timer<T>(
        &mut self,
        ::nitori_driver::nitori_hetero::list_pat![timers, waker]: View<
            '_,
            TimerNeeds<T, M>,
            EmptyPos,
        >,
    ) where
        T: Choices<Clock: crate::clock::MonotonicClock<Instant = I> + 'static>,
        I: Copy + 'static,
        M: PmtuPolicy<T::Link> + 'static,
    {
        self.armed = self.policy.next_deadline();
        if let Some(at) = self.armed {
            timers.set(at, &waker, ConnectionPriority::Timer);
        } else {
            timers.clear(&waker);
        }
    }
}

/// The ordered reactions run when PMTU probing changes the conclusion.
pub trait PmtuPlans {
    /// The reactions notified when the PMTU policy changes its datagram size conclusion.
    type Concluded: ReactionPlan<Point = PmtuConcluded> + 'static;
}

impl<T, P, L, M> Component<DriverPart<Part, T, P>, L, kind::Recovery<T, P>>
    for RecoveryPmtu<M, InstantOf<T>>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    L: PartList<L> + DriverComposition<Plans: PmtuPlans>,
    M: PmtuPolicy<T::Link> + 'static,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = ::nitori_driver::nitori_hetero::List![TimerNeeds<T, M>, Clock<T::Clock>, PreparedReaction<<L::Plans as PmtuPlans>::Concluded>];

    fn wake<I: Pos>(
        ComponentView {
            state: pmtu,
            needs: ::nitori_driver::nitori_hetero::list_pat![timer, clock, mut concluded],
        }: ComponentView<'_, Self, Self::Needs, I>,
    ) {
        if timer.0.get(&timer.1).is_some() {
            return;
        }
        let Some(armed) = pmtu.armed else {
            return;
        };
        let now = clock.now().max(armed);
        let changed = pmtu.policy.next_deadline().is_some_and(|due| due <= now)
            && pmtu.policy.on_deadline(now);
        pmtu.update_timer::<T>(timer);
        if changed {
            concluded.fire(());
        }
    }

    fn end<I: Pos>(
        ComponentView {
            needs:
                ::nitori_driver::nitori_hetero::list_pat![
                    ::nitori_driver::nitori_hetero::list_pat![timers, waker],
                    _,
                    _
                ],
            ..
        }: ComponentView<'_, Self, Self::Needs, I>,
        _: EndCause<'_, ()>,
    ) {
        timers.clear(&waker);
    }
}

/// A new recovery registers any deadline its policy already holds.
pub struct StartPmtuTimer<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Reaction<NodeStarted<kind::Recovery<T, P>>> for StartPmtuTimer<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
{
    type Needs = ::nitori_driver::nitori_hetero::List![Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>, TimerNeeds<T, PmtuOf<T, P>>];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![pmtu, timer]: View<'_, Self::Needs, I>,
        (): (),
    ) {
        pmtu.update_timer::<T>(timer);
    }
}

/// The PMTU policy's next probing deadline may have changed.
pub struct PmtuDeadlineChanged;

impl Numbered for PmtuDeadlineChanged {
    type Number = <number::PmtuDeadlineChanged as Numbered>::Number;
}
impl ReactionPoint for PmtuDeadlineChanged {
    type Payload<'a> = ();
}

impl<T, P> Reaction<PmtuDeadlineChanged> for StartPmtuTimer<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
{
    type Needs = ::nitori_driver::nitori_hetero::List![Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>, TimerNeeds<T, PmtuOf<T, P>>];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![pmtu, timer]: View<'_, Self::Needs, I>,
        (): (),
    ) {
        pmtu.update_timer::<T>(timer);
    }
}
