//! Schedule the two connection ID strategies' deadlines at their logical path.

use core::marker::PhantomData;

use nitori_driver::{
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{Clock, EmptyPos, Mut, Need, Pos, Ref, View, WakerOf},
    react::{NodeStarted, Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::{list, list::List0, list_pat};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf, MonotonicClock},
    connection_id::{DestinationConnectionIdStrategy, local::LocalConnectionIdStrategy},
    kind::{self, ConnectionPriority},
    part::DriverPart,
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
/// The logical path's identifier timer and the fields it can change.
#[doc(hidden)]
pub struct ConnectionIdTimerNeeds<T>(PhantomData<fn() -> T>);

impl<T: Choices<Clock: 'static>> Need for ConnectionIdTimerNeeds<T> {
    type View<'a, I: Pos> = ConnectionIdTimerFields<'a, T>;
}

#[doc(hidden)]
pub struct ConnectionIdTimerFields<'a, T: Choices<Clock: 'static>> {
    timer: View<'a, TimerNeeds<T>, EmptyPos>,
    ids: &'a mut ConnectionIdsOf<T>,
    issuer: &'a mut Issuer<T>,
    changed: &'a mut ConnectionIdChanges,
}

/// Which of the two strategies changed during the current timer callback.
#[doc(hidden)]
#[derive(Default)]
pub struct ConnectionIdChanges {
    pub destination: bool,
    pub local: bool,
}

impl<I: 'static> ConnectionIdTimer<I> {
    /// Assembles the component's short loan and its result slot.
    #[doc(hidden)]
    pub fn component_view<'a, T>(
        &'a mut self,
        timer: View<'a, TimerNeeds<T>, EmptyPos>,
        ids: &'a mut ConnectionIdsOf<T>,
        issuer: &'a mut Issuer<T>,
        changed: &'a mut ConnectionIdChanges,
    ) -> ComponentView<'a, Self, ConnectionIdTimerNeeds<T>, EmptyPos>
    where
        T: Choices<Clock: MonotonicClock<Instant = I> + 'static>,
    {
        ComponentView {
            state: self,
            needs: ConnectionIdTimerFields {
                timer,
                ids,
                issuer,
                changed,
            },
        }
    }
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
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = ConnectionIdTimerNeeds<T>;

    fn wake<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>) {
        let ComponentView {
            state: timer,
            needs,
        } = view;
        let Some(armed) = timer.deadline else {
            return;
        };

        let list_pat![table, waker, clock] = needs.timer;
        if table.get(&waker).is_some() {
            return;
        }
        let now = clock.now().max(armed);
        let ids = needs.ids;
        let deadlines = deadlines::<T>(ids);
        let destination =
            deadlines.destination.is_some_and(|at| at <= now)
                && DestinationConnectionIdStrategy::<
                    LinkIdOf<T>,
                    InstantOf<T>,
                    ResetTokenRegistrarOf<T>,
                >::on_deadline(&mut ids.destination, now);
        let local = deadlines.local.is_some_and(|at| at <= now)
            && LocalConnectionIdStrategy::<
                LinkIdOf<T>,
                InstantOf<T>,
                LocalConnectionIdRegistrationOf<T>,
            >::on_deadline(&mut ids.local_strategy, needs.issuer.issuer_mut(), now);

        update::<T>(timer, list![list![table, waker, clock], &*ids]);
        *needs.changed = ConnectionIdChanges { destination, local };
    }

    fn end<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>, _: EndCause<'_, ()>) {
        let list_pat![table, waker, _] = view.needs.timer;
        table.clear(&waker);
    }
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
        pub struct $plan;

        impl ::nitori_driver::call::BindComponent<
            $q,
            $crate::kind::LogicalPath<$choices, $parts>,
            $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>,
            <$row as $crate::v1::LogicalPathSlots>::connection_id_timer,
        > for $plan {
            fn bind<R>(
                mut root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $crate::kind::LogicalPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(
                    ::nitori_driver::component::ComponentView<
                        'a,
                        <$row as $crate::v1::LogicalPathSlots>::connection_id_timer,
                        <<$row as $crate::v1::LogicalPathSlots>::connection_id_timer as
                            ::nitori_driver::component::Component<
                                $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>,
                                ::nitori_driver::call::PartsOf<$q>,
                                $crate::kind::LogicalPath<$choices, $parts>,
                            >>::Needs,
                        ::nitori_driver::need::EmptyPos,
                    >,
                ) -> R,
            ) -> Option<R> {
                use ::nitori_driver::driver::{OperationView, ScopedOperation};
                type Kind = $crate::kind::LogicalPath<$choices, $parts>;
                let mut changed = Default::default();
                let result = {
                    let view = <$q as OperationView<Kind>>::view(root.reborrow(), at, context)?;
                    f(view.connection_id_timer.component_view::<$choices>(
                        ::nitori_driver::nitori_hetero::list![
                            view.parent.timers,
                            view.wakers.connection_id_timer,
                            view.clock,
                        ],
                        view.connection_ids,
                        view.parent.local_connection_id_issuer,
                        &mut changed,
                    ))
                };
                // The path remains live until after these notifications are finished.
                if changed.destination {
                    <$destination as ScopedOperation<$q, Kind>>::lend(
                        root.reborrow(), at, context, |mut reaction| reaction.fire(()),
                    ).flatten().expect("the live path must lend the destination ID reaction");
                }
                if changed.local {
                    <$local as ScopedOperation<$q, Kind>>::lend(
                        root.reborrow(), at, context, |mut reaction| reaction.fire(()),
                    ).flatten().expect("the live path must lend the local ID reaction");
                }
                Some(result)
            }
        }
    };
}
