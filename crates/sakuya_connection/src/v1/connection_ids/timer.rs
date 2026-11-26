//! Schedule the two connection ID strategies' deadlines at their logical path.

use core::marker::PhantomData;

use frunk_core::{HList, hlist::HNil, hlist_pat};
use nitori_driver::{
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{Cap, Clock, EmptyPos, Mut, Plus, Pos, Ref, View, WakerOf},
    react::{NodeStarted, Reaction, ReactionPoint},
};
use nitori_driver_timer::TimerTable;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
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
type TimerNeeds<T> = HList![
    Mut<Table<T>>,
    WakerOf<ConnectionIdTimer<InstantOf<T>>>,
    Clock<ClockOf<T>>
];
type Update<T> = HList![TimerNeeds<T>, Ref<ConnectionIdsOf<T>>];
type Issuer<T> =
    LocalConnectionIdIssuer<<T as crate::v1::state_choices::StateMakerChoices>::ConnectionIdIssuer>;
type Expire<T> = HList![Mut<ConnectionIdsOf<T>>, Mut<Issuer<T>>];
type Report = HList![
    Cap<DestinationConnectionIdsChanged>,
    Cap<LocalConnectionIdsChanged>
];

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
        _: View<'_, HNil, I>,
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
    type Needs = Plus<HList![Update<T>, Expire<T>, Report]>;

    fn wake<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>) {
        let frunk_core::hlist::HCons {
            head: timer,
            tail: mut needs,
        } = view;
        let Some(armed) = timer.deadline else {
            return;
        };

        let now = {
            let hlist_pat![hlist_pat![table, waker, clock], _] = needs.take::<Update<T>, _>();
            if table.get(&waker).is_some() {
                return;
            }
            clock.now().max(armed)
        };
        let hlist_pat![ids, issuer] = needs.take::<Expire<T>, _>();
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
            >::on_deadline(&mut ids.local_strategy, issuer.issuer_mut(), now);
        update::<T>(timer, needs.take::<Update<T>, _>());
        if destination || local {
            let hlist_pat![mut destination_changed, mut local_changed] = needs.take::<Report, _>();
            if destination {
                destination_changed.fire(());
            }
            if local {
                local_changed.fire(());
            }
        }
    }

    fn end<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>, _: EndCause<'_, ()>) {
        let frunk_core::hlist::HCons {
            tail: mut needs, ..
        } = view;
        let hlist_pat![hlist_pat![table, waker, _], _] = needs.take::<Update<T>, _>();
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
    hlist_pat![hlist_pat![table, waker, _], ids]: View<'_, Update<T>, EmptyPos>,
) {
    let Deadlines { destination, local } = deadlines::<T>(ids);
    timer.deadline = destination.into_iter().chain(local).min();
    if let Some(at) = timer.deadline {
        table.set(at, &waker, ConnectionPriority::Timer);
    } else {
        table.clear(&waker);
    }
}

pub struct RefreshConnectionIdTimer<T>(PhantomData<fn() -> T>);

impl<T, P> Reaction<NodeStarted<kind::LogicalPath<T, P>>> for RefreshConnectionIdTimer<T>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
{
    type Needs = HList![Mut<ConnectionIdTimer<InstantOf<T>>>, Update<T>];

    fn run<I: Pos>(hlist_pat![timer, needs]: View<'_, Self::Needs, I>, (): ()) {
        update::<T>(timer, needs);
    }
}

impl<T> Reaction<ConnectionIdDeadlinesChanged> for RefreshConnectionIdTimer<T>
where
    T: Choices<Clock: 'static>,
{
    type Needs = HList![Mut<ConnectionIdTimer<InstantOf<T>>>, Update<T>];

    fn run<I: Pos>(hlist_pat![timer, needs]: View<'_, Self::Needs, I>, (): ()) {
        update::<T>(timer, needs);
    }
}
