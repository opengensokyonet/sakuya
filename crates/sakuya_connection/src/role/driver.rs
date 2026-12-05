//! End a link path when its role's deadline arrives.

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, EndCause, Part, PartList},
    driver::child_key_step,
    id::Numbered,
    need::{
        Clock, EmptyPos, Members, Mut, OwnAddress, OwnKey, Pos, Ref, Requests, Under, View,
        WakerOf, Wakes,
    },
    react::{Point, Reaction, ReactionPoint},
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
    v1::{
        Choices, key_phase::KeyPhaseNumbers, migration::rules::ConnectionMigrationOf,
        path_validation::PathValidationOf,
    },
};

use super::{LinkPathRole, LinkPathRoleChanged};

type TimerNeeds<T> = ::nitori_driver::nitori_hetero::List![
    Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
    WakerOf<LinkPathExpiry<InstantOf<T>>>
];

/// The timer for ending a link path when its role expires.
pub struct LinkPathExpiry<I> {
    armed: Option<I>,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct LinkPathExpiry;

    #[derive(nitori_driver::id::Numbered)]
    pub struct LinkPathRoleChanged;
}

impl<I> Numbered for LinkPathExpiry<I> {
    type Number = <number::LinkPathExpiry as Numbered>::Number;
}

impl Numbered for LinkPathRoleChanged {
    type Number = <number::LinkPathRoleChanged as Numbered>::Number;
}

impl ReactionPoint for LinkPathRoleChanged {
    type Payload<'a> = ();
}

impl<I: Copy> LinkPathExpiry<I> {
    fn update<T: ConnectionChoices<Clock: crate::clock::MonotonicClock<Instant = I> + 'static>>(
        &mut self,
        ::nitori_driver::nitori_hetero::list_pat![timers, waker]: View<'_, TimerNeeds<T>, EmptyPos>,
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

#[nitori_driver::export_needs(export)]
impl<O, L, T, P> Build<O, L, kind::LinkPath<T, P>> for LinkPathExpiry<InstantOf<T>>
where
    O: Part<L>,
    L: PartList<L>,
    T: ConnectionChoices,
    P: LogicalPathKeys + 'static,
{
    fn build<I: Pos>(
        _: &mut kind::LinkPathBuildStartOf<T, P>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self { armed: None }
    }
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, P> Component<O, L, kind::LinkPath<T, P>> for LinkPathExpiry<InstantOf<T>>
where
    O: Part<L>,
    L: PartList<L>,
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<LinkPathExpiry<InstantOf<T>>>,
        ::nitori_driver::nitori_hetero::List![
            Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
            WakerOf<LinkPathExpiry<InstantOf<T>>>
        ],
        Ref<LinkPathRole<InstantOf<T>>>,
        OwnAddress<KeyAddress<kind::Connection<T, P>, kind::LinkPath<T, P>>>,
        OwnKey<LinkIdOf<T>>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::LogicalPath<T, P>>>,
        Clock<<T as ConnectionChoices>::Clock>,
        ::nitori_driver::nitori_hetero::List![
            Ref<ConnectionMigrationOf<T>>,
            Under<KeyPhaseNumbers, ::nitori_driver::nitori_hetero::List![
                Ref<LinkPathRole<InstantOf<T>>>,
                Ref<PathValidationOf<T>>,
                WakerOf<PathValidationOf<T>>,
            ]>,
            Wakes<ConnectionPriority>,
        ],
    ];

    fn wake<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![
            expiry,
            timer,
            role,
            address,
            link,
            requests,
            clock,
            ::nitori_driver::nitori_hetero::list_pat![migration, paths, wakes]
        ]: View<'_, Self::Needs, I>,
    ) {
        if timer.0.get(&timer.1).is_some() {
            return;
        }
        let Some(at) = expiry.armed else {
            return;
        };
        let now = clock.now().max(at);
        if role.end_time().is_some_and(|due| due <= now) {
            // Timers due together can be queued in registration order. Let
            // an already queued validation failure use its fallback first.
            if matches!(role, LinkPathRole::Settling(_))
                && migration.fallback() == Some(&link)
                && paths.iter().any(
                    |(_, ::nitori_driver::nitori_hetero::list_pat![role, validation, waker])| {
                        **role == LinkPathRole::Active
                            && validation.abandon_at().is_some_and(|due| due <= now)
                            && timer.0.get(waker).is_none()
                    },
                )
            {
                wakes.wake(&timer.1, ConnectionPriority::Timer);
                return;
            }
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
            _,
            _
        ]: View<'_, Self::Needs, I>,
        _: EndCause<'_, ()>,
    ) {
        timers.clear(&waker);
    }
}

/// Rearms the expiry timer when the link path changes role.
pub struct UpdateLinkPathExpiry<T, E, Q>(core::marker::PhantomData<ExpiryReactionTypes<T, E, Q>>);

type ExpiryReactionTypes<T, E, Q> = fn() -> (T, E, Q);

#[nitori_driver::export_needs(export)]
impl<T, E, Q> Reaction<E> for UpdateLinkPathExpiry<T, E, Q>
where
    T: ConnectionChoices<Clock: 'static>,
    E: for<'a> Point<Payload<'a> = ()>,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
{
    #[rustfmt::skip]
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<LinkPathExpiry<InstantOf<T>>>,
        Ref<LinkPathRole<InstantOf<T>>>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<LinkPathExpiry<InstantOf<T>>>,
    ];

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
