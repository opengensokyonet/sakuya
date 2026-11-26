//! Schedule the connection's idle timeout and record its silent end.

use core::marker::PhantomData;

use frunk_core::{HList, hlist::HNil, hlist_pat};
use nitori_driver::{
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{Cap, Clock, EmptyPos, Mut, Plus, Pos, Requests, View, WakerOf},
    react::{Reaction, ReactionPoint},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_driver_timer::TimerTable;
use sakuya_stream_v1::connection::CloseReason;

use crate::{
    clock::{ConnectionChoices, InstantOf},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionPriority, ConnectionRequest},
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, CloseCauseOf, DriverConnectionArgs, Part, close::CloseReasonRecord,
        component_events::CloseReasonWritten, max_idle_timeout,
    },
};

use super::IdleTimeout;

type Timers<T> = TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>;
type TimerNeeds<T> = HList![
    Mut<Timers<T>>,
    WakerOf<IdleTimeout<InstantOf<T>>>,
    Clock<<T as ConnectionChoices>::Clock>
];
type Record<T, P> = Mut<CloseReasonRecord<CloseCauseOf<T, P>>>;
type EndConnection<T, P> = NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>;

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
        _: View<'_, HNil, I>,
    ) -> Self {
        Self::new(max_idle_timeout(&args.common.transport_parameters))
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for IdleTimeout<InstantOf<T>>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    CloseCauseOf<T, P>: 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = HList![
        TimerNeeds<T>,
        Requests<EndConnection<T, P>>,
        Plus<HList![Record<T, P>, Cap<CloseReasonWritten>]>,
    ];

    fn wake<I: Pos>(
        hlist_pat![idle, timer, requests, mut close]: ComponentView<'_, Self, Self::Needs, I>,
    ) {
        if timer.head.get(&timer.tail.head).is_some() {
            return;
        }
        let Some(armed) = idle.armed else {
            return;
        };
        let clock = timer.tail.tail.head;
        let due = idle
            .restarted_at
            .zip(idle.timeout())
            .and_then(|(at, delay)| clock.checked_add(at, delay));
        if due.is_some_and(|at| at <= clock.now().max(armed)) {
            idle.armed = None;
            let wrote = close
                .take::<Record<T, P>, _>()
                .record(CloseReason::IdleTimeout)
                .is_some();
            if wrote {
                close.take::<Cap<CloseReasonWritten>, _>().fire(());
            }
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::EndConnection,
            ));
        } else {
            update_timer::<T>(idle, timer);
        }
    }

    fn end<I: Pos>(
        hlist_pat![_, hlist_pat![timers, waker, _], _, _]: ComponentView<'_, Self, Self::Needs, I>,
        _: EndCause<'_, ()>,
    ) {
        timers.clear(&waker);
    }
}

pub struct RefreshIdleTimeout<T>(PhantomData<fn() -> T>);

impl<T: Choices<Clock: 'static>> Reaction<IdleDeadlineChanged> for RefreshIdleTimeout<T> {
    type Needs = HList![Mut<IdleTimeout<InstantOf<T>>>, TimerNeeds<T>];

    fn run<I: Pos>(hlist_pat![idle, timer]: View<'_, Self::Needs, I>, (): ()) {
        update_timer::<T>(idle, timer);
    }
}

fn update_timer<T: Choices<Clock: 'static>>(
    idle: &mut IdleTimeout<InstantOf<T>>,
    hlist_pat![timers, waker, clock]: View<'_, TimerNeeds<T>, EmptyPos>,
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
