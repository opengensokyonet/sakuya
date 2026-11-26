//! End a link path when its role's deadline arrives.

use frunk_core::{HList, hlist::HNil, hlist_pat};
use nitori_driver::{
    component::{ArgsOf, Build, Component, ComponentView, EndCause, Part, PartList},
    id::Numbered,
    need::{
        At, AtTarget, Clock, EmptyPos, ExactlyOne, Mut, OwnAddress, OwnKey, Pos, Ref, Requests,
        View, WakerOf,
    },
    react::{NodeStarted, Reaction, ReactionPoint},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_driver_timer::TimerTable;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    kind::{self, ConnectionPriority, LogicalPathRequest},
    share::LogicalPathKeys,
    start::PartStarts,
};

use super::{LinkPathRole, LinkPathRoleChanged};

type Timers<T> = TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>;
type Parent<T, P> = KeyAddress<kind::Connection<T, P>, kind::LogicalPath<T, P>>;
type EndPath<T, P> = NodeRequest<kind::Connection<T, P>, kind::LogicalPath<T, P>>;
type TimerNeeds<T, A> = HList![Mut<Timers<T>>, WakerOf<LinkPathExpiry<InstantOf<T>, A>>];

/// The timer of a link path's role, anchored on the logical path at `A`.
pub struct LinkPathExpiry<I, A> {
    armed: Option<I>,
    anchor: core::marker::PhantomData<fn() -> A>,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct LinkPathExpiry;

    #[derive(nitori_driver::id::Numbered)]
    pub struct LinkPathRoleChanged;
}

impl<I, A> Numbered for LinkPathExpiry<I, A> {
    type Number = <number::LinkPathExpiry as Numbered>::Number;
}

impl Numbered for LinkPathRoleChanged {
    type Number = <number::LinkPathRoleChanged as Numbered>::Number;
}

impl ReactionPoint for LinkPathRoleChanged {
    type Payload<'a> = ();
}

impl<I: Copy, A: 'static> LinkPathExpiry<I, A> {
    fn update<T: ConnectionChoices<Clock: crate::clock::MonotonicClock<Instant = I> + 'static>>(
        &mut self,
        hlist_pat![timers, waker]: View<'_, TimerNeeds<T, A>, EmptyPos>,
        role: &LinkPathRole<I>,
    ) where
        I: 'static,
    {
        self.armed = role.end_time();
        if let Some(at) = self.armed {
            timers.set(at, &waker, ConnectionPriority::Timer);
        } else {
            timers.clear(&waker);
        }
    }
}

impl<O, L, T, P, A> Build<O, L, kind::LinkPath<T, P>> for LinkPathExpiry<InstantOf<T>, A>
where
    O: Part<L>,
    L: PartList<L>,
    T: ConnectionChoices,
    P: LogicalPathKeys + 'static,
    A: 'static,
{
    fn build<I: Pos>(
        _: &mut kind::LinkPathStart<T::Link, InstantOf<T>>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, HNil, I>,
    ) -> Self {
        Self {
            armed: None,
            anchor: core::marker::PhantomData,
        }
    }
}

impl<O, L, T, P, A> Component<O, L, kind::LinkPath<T, P>> for LinkPathExpiry<InstantOf<T>, A>
where
    O: Part<L>,
    L: PartList<L>,
    T: ConnectionChoices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    A: AtTarget<Count = ExactlyOne> + 'static,
{
    type Needs = HList![
        TimerNeeds<T, A>,
        Ref<LinkPathRole<InstantOf<T>>>,
        At<A, OwnAddress<Parent<T, P>>>,
        OwnKey<LinkIdOf<T>>,
        Requests<EndPath<T, P>>,
        Clock<T::Clock>,
    ];

    fn wake<I: Pos>(
        hlist_pat![expiry, timer, role, parent, link, requests, clock]: ComponentView<
            '_,
            Self,
            Self::Needs,
            I,
        >,
    ) {
        if timer.head.get(&timer.tail.head).is_some() {
            return;
        }
        let Some(at) = expiry.armed else {
            return;
        };
        if role
            .end_time()
            .is_some_and(|due| due <= clock.now().max(at))
        {
            expiry.armed = None;
            requests.push(NodeRequest::new(
                parent,
                LogicalPathRequest::EndLinkPath(link),
            ));
        } else {
            expiry.update::<T>(timer, role);
        }
    }

    fn end<I: Pos>(
        hlist_pat![_, hlist_pat![timers, waker], _, _, _, _, _]: ComponentView<
            '_,
            Self,
            Self::Needs,
            I,
        >,
        _: EndCause<'_, ()>,
    ) {
        timers.clear(&waker);
    }
}

pub struct UpdateLinkPathExpiry<T, A>(core::marker::PhantomData<fn() -> (T, A)>);

type UpdateNeeds<T, A> = HList![
    Mut<LinkPathExpiry<InstantOf<T>, A>>,
    Ref<LinkPathRole<InstantOf<T>>>,
    TimerNeeds<T, A>,
];

impl<T, P, A> Reaction<NodeStarted<kind::LinkPath<T, P>>> for UpdateLinkPathExpiry<T, A>
where
    T: ConnectionChoices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    A: 'static,
{
    type Needs = UpdateNeeds<T, A>;

    fn run<I: Pos>(hlist_pat![expiry, role, timers]: View<'_, Self::Needs, I>, (): ()) {
        expiry.update::<T>(timers, role);
    }
}

impl<T, A> Reaction<LinkPathRoleChanged> for UpdateLinkPathExpiry<T, A>
where
    T: ConnectionChoices<Clock: 'static>,
    A: 'static,
{
    type Needs = UpdateNeeds<T, A>;

    fn run<I: Pos>(hlist_pat![expiry, role, timers]: View<'_, Self::Needs, I>, (): ()) {
        expiry.update::<T>(timers, role);
    }
}
