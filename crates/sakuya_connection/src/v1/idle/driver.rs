//! Schedule the connection's idle timeout and record its silent end.

use core::marker::PhantomData;

use nitori_driver::{
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{Clock, EmptyPos, Fire, Mut, Pos, Requests, SequentialNeeds, View, WakerOf},
    react::{Reaction, ReactionPoint},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::list::List0;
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

type TimerNeeds<T> = ::nitori_driver::nitori_hetero::List![
    Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
    WakerOf<IdleTimeout<InstantOf<T>>>,
    Clock<<T as ConnectionChoices>::Clock>
];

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

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for IdleTimeout<InstantOf<T>>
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
        Self::new(max_idle_timeout(&args.common.transport_parameters))
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for IdleTimeout<InstantOf<T>>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = SequentialNeeds<
        nitori_driver::nitori_hetero::List![
            nitori_driver::nitori_hetero::List![
                Mut<Self>,
                Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
                WakerOf<Self>,
                Clock<<T as ConnectionChoices>::Clock>,
            ],
            Mut<CloseReasonRecord<CloseCauseOf<T, P>>>,
            Fire<CloseReasonWritten>,
            Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
        ],
    >;

    fn wake<I: Pos>(steps: View<'_, Self::Needs, I>) {
        use nitori_driver::nitori_hetero::{list, list_pat};
        let (expired, steps) = steps.next(|list_pat![idle, timers, waker, clock]| {
            poll_idle_timeout::<T>(idle, list![timers, waker, clock])
        });
        if !expired {
            return;
        }
        let (written, steps) =
            steps.next(|record| record.record(CloseReason::IdleTimeout).is_some());
        let steps = if written {
            steps.next(|mut firing| firing.fire(())).1
        } else {
            steps.skip()
        };
        steps.next(|requests| {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::EndConnection,
            ))
        });
    }

    fn end<I: Pos>(steps: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        steps.next(
            |nitori_driver::nitori_hetero::list_pat![_, timers, waker, _]| timers.clear(&waker),
        );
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
