//! Schedule the two connection ID strategies' deadlines at their logical path.

use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{Clock, Defer, EmptyPos, Fire, Mut, Pos, Ref, SequentialNeeds, View, WakerOf},
    react::{Point, Reaction, ReactionPoint},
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
    type Timing = nitori_driver::react::Deferred;
}

impl Numbered for DestinationConnectionIdsChanged {
    type Number = <number::DestinationConnectionIdsChanged as Numbered>::Number;
}
impl ReactionPoint for DestinationConnectionIdsChanged {
    type Payload<'a> = ();
    type Timing = nitori_driver::react::Deferred;
}

impl Numbered for LocalConnectionIdsChanged {
    type Number = <number::LocalConnectionIdsChanged as Numbered>::Number;
}
impl ReactionPoint for LocalConnectionIdsChanged {
    type Payload<'a> = ();
}

type TimerNeeds<T> = ::nitori_driver::nitori_hetero::List![
    Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
    WakerOf<ConnectionIdTimer<InstantOf<T>>>,
    Clock<<T as ConnectionChoices>::Clock>
];
type Update<T> = ::nitori_driver::nitori_hetero::List![TimerNeeds<T>, Ref<ConnectionIdsOf<T>>];
type Issuer<T> =
    LocalConnectionIdIssuer<<T as crate::v1::state_choices::StateMakerChoices>::ConnectionIdIssuer>;
#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for ConnectionIdTimer<InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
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

macro_rules! connection_id_timer_branches {
    ($($name:ident => [$($needs:tt)+];)+) => {
        type ConnectionIdTimerNeeds<T> = SequentialNeeds<nitori_hetero::List![$($($needs)+),+]>;

        struct ConnectionIdTimerWake<'a, T: Choices<Clock: 'static>, I: Pos> {
            steps: View<'a, ConnectionIdTimerNeeds<T>, I>,
        }

        crate::__v1_receive_branches! {
            @access [impl<T: Choices<Clock: 'static>, I: Pos> ConnectionIdTimerWake<'_, T, I>]
                [<I as Pos>::Inner] [];
            $($name => [$($needs)+];)+
        }

        #[nitori_driver::export_needs(export)]
        impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
            for ConnectionIdTimer<InstantOf<T>>
        where
            T: Choices<Clock: 'static>,
            P: LogicalPathKeys + 'static,
            L: PartList<L>
                + DriverComposition<Composition: Composition<Clock = T::Clock, Priority = ConnectionPriority>>,
            DriverPart<Part, T, P, Layout>:
                nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
        {
            type Needs = SequentialNeeds<nitori_hetero::List![$($($needs)+),+]>;

            fn wake<I: Pos>(steps: View<'_, Self::Needs, I>) {
                let mut wake = ConnectionIdTimerWake::<T, I> { steps };
                let (destination, local) = wake.timer_and_ids(
                    |list_pat![timer, table, waker, clock, ids, issuer]| {
                        expire_connection_ids::<T>(timer, list![table, waker, clock], ids, issuer)
                    },
                );
                if destination {
                    wake.destination_ids_changed(|firing| firing.defer());
                }
                if local {
                    wake.local_ids_changed(|mut firing| firing.fire(()));
                }
            }

            fn end<I: Pos>(steps: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
                ConnectionIdTimerWake::<T, I> { steps }
                    .timer_and_ids(|list_pat![_, table, waker, _, _, _]| table.clear(&waker));
            }
        }
    };
}

connection_id_timer_branches! {
    timer_and_ids => [nitori_hetero::List![
        Mut<ConnectionIdTimer<InstantOf<T>>>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<ConnectionIdTimer<InstantOf<T>>>,
        Clock<<T as ConnectionChoices>::Clock>,
        Mut<ConnectionIdsOf<T>>,
        Mut<LocalConnectionIdIssuer<<T as crate::v1::state_choices::StateMakerChoices>::ConnectionIdIssuer>>,
    ]];
    destination_ids_changed => [Defer<DestinationConnectionIdsChanged>];
    local_ids_changed => [Fire<LocalConnectionIdsChanged>];
}

fn expire_connection_ids<T: Choices<Clock: 'static>>(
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
pub struct RefreshConnectionIdTimer<T, E, Q>(PhantomData<IdTimerReactionTypes<T, E, Q>>);

type IdTimerReactionTypes<T, E, Q> = fn() -> (T, E, Q);

#[nitori_driver::export_needs(export)]
impl<T, E, Q> Reaction<E> for RefreshConnectionIdTimer<T, E, Q>
where
    T: Choices<Clock: 'static>,
    E: for<'a> Point<Payload<'a> = ()>,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
{
    #[rustfmt::skip]
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<ConnectionIdTimer<InstantOf<T>>>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<ConnectionIdTimer<InstantOf<T>>>,
        Clock<nitori_driver::call::ClockOf<Q>>,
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
