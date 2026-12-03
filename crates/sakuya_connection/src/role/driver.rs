//! End a link path when its role's deadline arrives.

use nitori_driver::{
    component::{ArgsOf, Build, Component, EndCause, Part, PartList},
    driver::child_key_step,
    id::Numbered,
    need::{
        AtTarget, Clock, EmptyPos, ExactlyOne, Mut, OwnAddress, OwnKey, Pos, Ref, Requests, View,
        WakerOf,
    },
    react::{NodeStarted, Reaction, ReactionPoint},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::list::List0;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    kind::{self, ConnectionPriority, LogicalPathRequest},
    share::LogicalPathKeys,
    start::PartStarts,
};

use super::{LinkPathRole, LinkPathRoleChanged};

type Timers<T> = TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>;
type LinkAddress<T, P> = KeyAddress<kind::Connection<T, P>, kind::LinkPath<T, P>>;
type EndPath<T, P> = NodeRequest<kind::Connection<T, P>, kind::LogicalPath<T, P>>;
type TimerNeeds<T, A> =
    ::nitori_driver::nitori_hetero::List![Mut<Timers<T>>, WakerOf<LinkPathExpiry<InstantOf<T>, A>>];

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
        ::nitori_driver::nitori_hetero::list_pat![timers, waker]: View<
            '_,
            TimerNeeds<T, A>,
            EmptyPos,
        >,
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
        _: &mut kind::LinkPathBuildStartOf<T, P>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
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
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<LinkPathExpiry<InstantOf<T>, A>>,
        TimerNeeds<T, A>,
        Ref<LinkPathRole<InstantOf<T>>>,
        OwnAddress<LinkAddress<T, P>>,
        OwnKey<LinkIdOf<T>>,
        Requests<EndPath<T, P>>,
        Clock<T::Clock>,
    ];

    fn wake<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![
            expiry, timer, role, address, link, requests, clock
        ]: View<'_, Self::Needs, I>,
    ) {
        if timer.0.get(&timer.1).is_some() {
            return;
        }
        let Some(at) = expiry.armed else {
            return;
        };
        if role
            .end_time()
            .is_some_and(|due| due <= clock.now().max(at))
        {
            let path = child_key_step::<kind::Connection<T, P>, kind::LogicalPath<T, P>, _>(
                address.route(),
            )
            .expect("a link path is below a logical path");
            let parent = KeyAddress::<kind::Connection<T, P>, kind::Connection<T, P>>::child::<
                kind::LogicalPath<T, P>,
                _,
            >(path.key.clone());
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
        ::nitori_driver::nitori_hetero::list_pat![
            _,
            ::nitori_driver::nitori_hetero::list_pat![timers, waker],
            _,
            _,
            _,
            _,
            _
        ]: View<'_, Self::Needs, I>,
        _: EndCause<'_, ()>,
    ) {
        timers.clear(&waker);
    }
}

/// Rearms the expiry timer when the link path changes role.
pub struct UpdateLinkPathExpiry<T, A>(core::marker::PhantomData<fn() -> (T, A)>);

type UpdateNeeds<T, A> = ::nitori_driver::nitori_hetero::List![
    Mut<LinkPathExpiry<InstantOf<T>, A>>,
    Ref<LinkPathRole<InstantOf<T>>>,
    Mut<Timers<T>>,
    WakerOf<LinkPathExpiry<InstantOf<T>, A>>,
];

impl<T, P, A> Reaction<NodeStarted<kind::LinkPath<T, P>>> for UpdateLinkPathExpiry<T, A>
where
    T: ConnectionChoices<Clock: 'static>,
    P: LogicalPathKeys + 'static,
    A: 'static,
{
    type Needs = UpdateNeeds<T, A>;

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![expiry, role, timers, waker]: View<
            '_,
            Self::Needs,
            I,
        >,
        (): (),
    ) {
        expiry.update::<T>(::nitori_driver::nitori_hetero::list![timers, waker], role);
    }
}

impl<T, A> Reaction<LinkPathRoleChanged> for UpdateLinkPathExpiry<T, A>
where
    T: ConnectionChoices<Clock: 'static>,
    A: 'static,
{
    type Needs = UpdateNeeds<T, A>;

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![expiry, role, timers, waker]: View<
            '_,
            Self::Needs,
            I,
        >,
        (): (),
    ) {
        expiry.update::<T>(::nitori_driver::nitori_hetero::list![timers, waker], role);
    }
}
