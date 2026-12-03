//! Schedule the two connection ID strategies' deadlines at their logical path.

use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, EndCause, PartList},
    driver::{ScopedNeed, ScopedOperation},
    id::Numbered,
    need::{Clock, EmptyPos, Mut, Pos, Ref, View, WakerOf},
    react::{NodeStarted, Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::{list, list::List0, list_pat};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    connection_id::{DestinationConnectionIdStrategy, local::LocalConnectionIdStrategy},
    kind::{self, ConnectionPriority},
    part::{DriverComposition, DriverPart},
    share::LogicalPathKeys,
    v1::{
        Choices, DriverConnectionArgs, Part,
        component_events::{DestinationConnectionIdsChanged, LocalConnectionIdsChanged},
    },
};

use super::{
    ConnectionIdsOf, LocalConnectionIdIssuer, LocalConnectionIdRegistrationOf,
    ResetTokenRegistrarOf,
};

/// The next deadline of either connection ID strategy at a logical path.
pub struct ConnectionIdTimer<I> {
    deadline: Option<I>,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ConnectionIdTimer;

    #[derive(nitori_driver::id::Numbered)]
    pub struct ConnectionIdDeadlinesChanged;

    #[derive(nitori_driver::id::Numbered)]
    pub struct DestinationConnectionIdsChanged;

    #[derive(nitori_driver::id::Numbered)]
    pub struct LocalConnectionIdsChanged;
}

impl<I> Numbered for ConnectionIdTimer<I> {
    type Number = <number::ConnectionIdTimer as Numbered>::Number;
}

/// A connection ID strategy changed its next deadline.
pub struct ConnectionIdDeadlinesChanged;

impl Numbered for ConnectionIdDeadlinesChanged {
    type Number = <number::ConnectionIdDeadlinesChanged as Numbered>::Number;
}
impl ReactionPoint for ConnectionIdDeadlinesChanged {
    type Payload<'a> = ();
}

impl Numbered for DestinationConnectionIdsChanged {
    type Number = <number::DestinationConnectionIdsChanged as Numbered>::Number;
}
impl ReactionPoint for DestinationConnectionIdsChanged {
    type Payload<'a> = ();
}

impl Numbered for LocalConnectionIdsChanged {
    type Number = <number::LocalConnectionIdsChanged as Numbered>::Number;
}
impl ReactionPoint for LocalConnectionIdsChanged {
    type Payload<'a> = ();
}

type ClockOf<T> = <T as ConnectionChoices>::Clock;
type Table<T> = TimerTable<ClockOf<T>, ConnectionPriority>;
type TimerNeeds<T> = ::nitori_driver::nitori_hetero::List![
    Mut<Table<T>>,
    WakerOf<ConnectionIdTimer<InstantOf<T>>>,
    Clock<ClockOf<T>>
];
type Update<T> = ::nitori_driver::nitori_hetero::List![TimerNeeds<T>, Ref<ConnectionIdsOf<T>>];
type Issuer<T> =
    LocalConnectionIdIssuer<<T as crate::v1::state_choices::StateMakerChoices>::ConnectionIdIssuer>;
/// The timer's short loans and its existing CID notification runners.
#[doc(hidden)]
pub struct ConnectionIdTimerPlan<T, P>(PhantomData<fn() -> (T, P)>);

/// Sequences the CID timer and the two planner notifications in the live path.
#[doc(hidden)]
pub trait ConnectionIdTimerPhases {
    fn expire(&mut self) -> (bool, bool);
    fn destination_changed(&mut self);
    fn local_changed(&mut self);
    fn clear(&mut self);
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>>
    for ConnectionIdTimer<InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self { deadline: None }
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>>
    for ConnectionIdTimer<InstantOf<T>>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    L: PartList<L> + DriverComposition<Composition: Composition>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
    ConnectionIdTimerPlan<T, P>: ScopedOperation<L::Composition, kind::LogicalPath<T, P>>,
    for<'a> <ConnectionIdTimerPlan<T, P> as ScopedOperation<L::Composition, kind::LogicalPath<T, P>>>::View<
        'a,
    >: ConnectionIdTimerPhases,
{
    type Needs = ScopedNeed<L::Composition, kind::LogicalPath<T, P>, ConnectionIdTimerPlan<T, P>>;

    fn wake<I: Pos>(mut phases: View<'_, Self::Needs, I>) {
        let (destination, local) = phases.expire();
        if destination {
            phases.destination_changed();
        }
        if local {
            phases.local_changed();
        }
    }

    fn end<I: Pos>(mut phases: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        phases.clear();
    }
}

/// Update due identifiers and rearm the timer before publishing either change.
#[doc(hidden)]
pub fn expire_connection_ids<T: Choices<Clock: 'static>>(
    timer: &mut ConnectionIdTimer<InstantOf<T>>,
    list_pat![table, waker, clock]: View<'_, TimerNeeds<T>, EmptyPos>,
    ids: &mut ConnectionIdsOf<T>,
    issuer: &mut Issuer<T>,
) -> (bool, bool) {
    let Some(armed) = timer.deadline else {
        return (false, false);
    };
    if table.get(&waker).is_some() {
        return (false, false);
    }
    let now = clock.now().max(armed);
    let deadlines = deadlines::<T>(ids);
    let destination = deadlines.destination.is_some_and(|at| at <= now)
        && DestinationConnectionIdStrategy::<LinkIdOf<T>, InstantOf<T>, ResetTokenRegistrarOf<T>>::on_deadline(
            &mut ids.destination, now,
        );
    let local =
        deadlines.local.is_some_and(|at| at <= now)
            && LocalConnectionIdStrategy::<
                LinkIdOf<T>,
                InstantOf<T>,
                LocalConnectionIdRegistrationOf<T>,
            >::on_deadline(&mut ids.local_strategy, issuer.issuer_mut(), now);
    update::<T>(timer, list![list![table, waker, clock], &*ids]);
    (destination, local)
}

struct Deadlines<I> {
    destination: Option<I>,
    local: Option<I>,
}

fn deadlines<T: Choices>(ids: &ConnectionIdsOf<T>) -> Deadlines<InstantOf<T>> {
    Deadlines {
        destination: DestinationConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            ResetTokenRegistrarOf<T>,
        >::next_deadline(&ids.destination),
        local: LocalConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            LocalConnectionIdRegistrationOf<T>,
        >::next_deadline(&ids.local_strategy),
    }
}

fn update<T: Choices<Clock: 'static>>(
    timer: &mut ConnectionIdTimer<InstantOf<T>>,
    ::nitori_driver::nitori_hetero::list_pat![
        ::nitori_driver::nitori_hetero::list_pat![table, waker, _],
        ids
    ]: View<'_, Update<T>, EmptyPos>,
) {
    let Deadlines { destination, local } = deadlines::<T>(ids);
    timer.deadline = destination.into_iter().chain(local).min();
    if let Some(at) = timer.deadline {
        table.set(at, &waker, ConnectionPriority::Timer);
    } else {
        table.clear(&waker);
    }
}

/// Schedules the next deadline from either connection ID strategy.
pub struct RefreshConnectionIdTimer<T>(PhantomData<fn() -> T>);

impl<T, P> Reaction<NodeStarted<kind::LogicalPath<T, P>>> for RefreshConnectionIdTimer<T>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<ConnectionIdTimer<InstantOf<T>>>,
        Mut<Table<T>>,
        WakerOf<ConnectionIdTimer<InstantOf<T>>>,
        Clock<ClockOf<T>>,
        Ref<ConnectionIdsOf<T>>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![timer, table, waker, clock, ids]: View<
            '_,
            Self::Needs,
            I,
        >,
        (): (),
    ) {
        update::<T>(
            timer,
            ::nitori_driver::nitori_hetero::list![
                ::nitori_driver::nitori_hetero::list![table, waker, clock],
                ids
            ],
        );
    }
}

impl<T> Reaction<ConnectionIdDeadlinesChanged> for RefreshConnectionIdTimer<T>
where
    T: Choices<Clock: 'static>,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<ConnectionIdTimer<InstantOf<T>>>,
        Mut<Table<T>>,
        WakerOf<ConnectionIdTimer<InstantOf<T>>>,
        Clock<ClockOf<T>>,
        Ref<ConnectionIdsOf<T>>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![timer, table, waker, clock, ids]: View<
            '_,
            Self::Needs,
            I,
        >,
        (): (),
    ) {
        update::<T>(
            timer,
            ::nitori_driver::nitori_hetero::list![
                ::nitori_driver::nitori_hetero::list![table, waker, clock],
                ids
            ],
        );
    }
}

/// Binds the identifier timer and fires changes after releasing its state.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_connection_id_timer {
    (
        $q:ty, $choices:ty, $parts:ty, $row:ty, $plan:ident,
        $destination:ty, $local:ty $(,)?
    ) => {
        #[doc(hidden)]
        pub type $plan = $crate::v1::operations::ConnectionIdTimerPlan<$choices, $parts>;
        $crate::__v1_bind_loan_scope! {
            @plan $q, $crate::kind::Connection<$choices, $parts>, $crate::kind::LogicalPath<$choices, $parts>;
            $plan, pub ConnectionIdTimerLoan;
            depth [0]
        }

        impl $crate::v1::operations::ConnectionIdTimerPhases for ConnectionIdTimerLoan<'_> {
            fn expire(&mut self) -> (bool, bool) {
                use ::nitori_driver::{driver::{ScopedOperation, expect_live_plan}, nitori_hetero::{list, list_pat}};
                type Kind = $crate::kind::LogicalPath<$choices, $parts>;
                let result = <ConnectionIdTimerInputs as ScopedOperation<$q, Kind>>::lend(
                    self.root.reborrow(), &self.at, self.context,
                    |list_pat![timer, table, waker, clock, ids, issuer]| {
                        $crate::v1::operations::expire_connection_ids::<$choices>(timer, list![table, waker, clock], ids, issuer)
                    },
                );
                expect_live_plan::<Kind, ConnectionIdTimerInputs, _>(result, "CID timer wake")
            }

            $crate::__v1_bind_connection_id_timer!(@notify $q, $choices, $parts; destination_changed, $destination);
            $crate::__v1_bind_connection_id_timer!(@notify $q, $choices, $parts; local_changed, $local);

            fn clear(&mut self) {
                use ::nitori_driver::{driver::{ScopedOperation, expect_live_plan}, nitori_hetero::list_pat};
                type Kind = $crate::kind::LogicalPath<$choices, $parts>;
                let result = <ConnectionIdTimerInputs as ScopedOperation<$q, Kind>>::lend(
                    self.root.reborrow(), &self.at, self.context,
                    |list_pat![_, table, waker, _, _, _]| { table.clear(&waker); },
                );
                expect_live_plan::<Kind, ConnectionIdTimerInputs, _>(result, "CID timer end");
            }
        }
    };
    (@notify $q:ty, $choices:ty, $parts:ty; $method:ident, $fire:ty) => {
        fn $method(&mut self) {
            use ::nitori_driver::driver::ScopedOperation;
            type Kind = $crate::kind::LogicalPath<$choices, $parts>;
            <$fire as ScopedOperation<$q, Kind>>::lend(
                self.root.reborrow(), &self.at, self.context, |mut reaction| reaction.fire(()),
            ).flatten().expect("the live path must lend its connection ID reaction");
        }
    };
}
