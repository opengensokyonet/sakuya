//! Construct the connection's reset-token registry and path signals.

use core::marker::PhantomData;
use std::sync::Arc;

use nitori_driver::{
    call::Composition,
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    driver::{ScopedNeed, ScopedOperation},
    id::Numbered,
    need::{Need, OwnKey, Pos, Ref, View},
    react::{NodeStarted, Reaction},
};
use nitori_hetero::list::List0;

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::{DestinationConnectionIdStrategy, reset_token::ResetTokenRegistry},
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{Choices, DriverConnectionArgs, Part, stateless_reset::StatelessResetSignal},
};

use super::{
    ConnectionIdsOf, ConnectionResetTokenRegistry, LinkPathResetTokenRegistrar,
    ResetTokenRegistrarOf,
};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ConnectionResetTokenRegistry;
    #[derive(nitori_driver::id::Numbered)]
    pub struct LinkPathResetTokenRegistrar;
}

impl<R> Numbered for ConnectionResetTokenRegistry<R> {
    type Number = <number::ConnectionResetTokenRegistry as Numbered>::Number;
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for ConnectionResetTokenRegistry<T::ResetTokenRegistry>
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
        _: View<'_, List0, I>,
    ) -> Self {
        Self(args.state.reset_token_registry.clone())
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::Connection<T, P>>
    for ConnectionResetTokenRegistry<T::ResetTokenRegistry>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[derive(Numbered)]
pub struct PathResetSignal(pub(in crate::v1) Arc<StatelessResetSignal>);

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>> for PathResetSignal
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
        Self(Arc::new(StatelessResetSignal::new()))
    }
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LogicalPath<T, P>> for PathResetSignal
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<R> Numbered for LinkPathResetTokenRegistrar<R> {
    type Number = <number::LinkPathResetTokenRegistrar as Numbered>::Number;
}

impl<T, P, L> Build<DriverPart<Part, T, P>, L, kind::LinkPath<T, P>>
    for LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<ConnectionResetTokenRegistry<T::ResetTokenRegistry>>,
        Ref<PathResetSignal>,
        OwnKey<LinkIdOf<T>>,
    ];

    fn build<I: Pos>(
        start: &mut kind::LinkPathStart<T::Link, InstantOf<T>>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![registry, signal, link]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self {
        Self {
            registrar: registry.0.registrar(&link.peer, &signal.0),
            peer_switched_local_id: start.peer_switched_local_id,
        }
    }
}

/// The path fields and result slot borrowed by the reset registrar's end callback.
#[doc(hidden)]
pub struct ResetRegistrarEnd<T>(PhantomData<fn() -> T>);

/// The destination strategy and the link it must remove.
#[doc(hidden)]
pub struct ResetRegistrarEndFields<'a, T: Choices> {
    /// The parent logical path's strategies.
    pub ids: &'a mut ConnectionIdsOf<T>,
    /// The ending link's key.
    pub link: LinkIdOf<T>,
    /// Whether the end callback ran and whether it changed the destination strategy.
    pub ended: &'a mut Option<bool>,
}

impl<T: Choices> Need for ResetRegistrarEnd<T> {
    type View<'a, I: Pos> = ResetRegistrarEndFields<'a, T>;
}

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LinkPath<T, P>>
    for LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = ResetRegistrarEnd<T>;

    fn end<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>, _: EndCause<'_, ()>) {
        let ResetRegistrarEndFields { ids, link, ended } = view.needs;
        *ended = Some(remove_link_path::<T>(ids, &link));
    }
}

fn remove_link_path<T: Choices>(ids: &mut ConnectionIdsOf<T>, link: &LinkIdOf<T>) -> bool {
    DestinationConnectionIdStrategy::<LinkIdOf<T>, InstantOf<T>, ResetTokenRegistrarOf<T>>::on_link_path_ended(
        &mut ids.destination, link,
    )
}

/// The connection-ID scopes selected for a link path by its composition.
#[doc(hidden)]
pub struct LinkPathConnectionIdsPlan<T, P>(PhantomData<fn() -> (T, P)>);

/// The connection IDs and reset-token registrar used during link-path startup.
#[doc(hidden)]
pub struct LinkPathConnectionIdFields<'a, T: Choices> {
    /// The registrar holds the observation from the peer's first packet.
    pub registrar: &'a LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>,
    /// The parent logical path's destination ID strategy.
    pub ids: &'a mut ConnectionIdsOf<T>,
    /// The selected link's key within the path.
    pub link: LinkIdOf<T>,
}

impl<T: Choices> LinkPathConnectionIdFields<'_, T> {
    /// Add the selected link path, returning whether the destination queries changed.
    pub fn add(self) -> bool {
        DestinationConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            ResetTokenRegistrarOf<T>,
        >::on_link_path_added(
            &mut self.ids.destination,
            &self.link,
            self.registrar.peer_switched_local_id,
        )
    }
}

/// Operations the connection ID strategy performs when a link path is added.
#[doc(hidden)]
pub trait LinkPathConnectionIdInputs {
    /// Add the path and publish the resulting strategy notices.
    fn add_link_path(&mut self);
}

/// Add the link to its parent's destination strategy and publish its notices.
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub struct AddLinkPathToConnectionIds<T, P, Q>(PhantomData<fn() -> (T, P, Q)>);

impl<T, P, Q> Reaction<NodeStarted<kind::LinkPath<T, P>>> for AddLinkPathToConnectionIds<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    Q: Composition,
    LinkPathConnectionIdsPlan<T, P>: ScopedOperation<Q, kind::LinkPath<T, P>>,
    for<'a> <LinkPathConnectionIdsPlan<T, P> as ScopedOperation<Q, kind::LinkPath<T, P>>>::View<'a>:
        LinkPathConnectionIdInputs,
{
    type Needs = ScopedNeed<Q, kind::LinkPath<T, P>, LinkPathConnectionIdsPlan<T, P>>;

    fn run<I: Pos>(mut needs: View<'_, Self::Needs, I>, _: ()) {
        needs.add_link_path();
    }
}

/// Declares the link-registration phase and the parent path notices it publishes.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_link_connection_id_operations {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                scoped [AddLinkConnectionIdFields] [
                    $crate::v1::operations::LinkPathConnectionIdFields<'a, $choices>
                ] on [$crate::kind::LinkPath<$choices, $parts>] {
                    |root, at, context| {
                        use ::nitori_driver::driver::OperationView;
                        type Over = $crate::kind::LinkPath<$choices, $parts>;
                        let view = <$q as OperationView<Over>>::view(root, at, context)?;
                        Some($crate::v1::operations::LinkPathConnectionIdFields {
                            registrar: view.reset_token_registrar,
                            ids: view.parent.connection_ids,
                            link: view.key,
                        })
                    }
                }
                scoped [LinkPathConnectionIds] [LinkPathConnectionIdsLoan<'a>]
                    on [$crate::kind::LinkPath<$choices, $parts>] {
                    phases { fields => [AddLinkConnectionIdFields], notices => [LinkPathConnectionIdNotices] }
                }
            ]
        }
    };
}

/// Binds the link-path registration plan to the notices for its parent address.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_link_connection_id_operations {
    ($q:ty, $choices:ty, $parts:ty) => {
        struct LinkPathConnectionIdNotices;

        impl ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::LinkPath<$choices, $parts>>
            for LinkPathConnectionIdNotices
        {
            type View<'a> = ConnectionIdNoticesLoan<'a>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $crate::kind::LinkPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                use ::nitori_driver::{
                    driver::{ScopedOperation, child_key_step},
                    structure::KeyAddress,
                };
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let parent = child_key_step::<Root, Path, _>(at.route())?;
                let parent = KeyAddress::<Root, Root>::child::<Path, _>(parent.key.clone());
                <ConnectionIdNotices as ScopedOperation<$q, Path>>::lend(root, &parent, context, f)
            }
        }

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::LinkPath<$choices, $parts>>
            for LinkPathConnectionIdNotices
        {
            const DEPTH: usize = 1 + <ConnectionIdNotices as ::nitori_driver::driver::PlanDepth<
                $q,
                $crate::kind::LogicalPath<$choices, $parts>,
            >>::DEPTH;
        }

        impl $crate::v1::operations::LinkPathConnectionIdInputs for LinkPathConnectionIdsLoan<'_> {
            fn add_link_path(&mut self) {
                let changed = self
                    .fields(|fields| fields.add())
                    .expect("the new link path has its connection ID fields");
                self.notices(|mut notices| notices.destination_changed(changed))
                    .expect("the new link path's parent has connection ID notices");
            }
        }

        impl ::nitori_driver::driver::ScopedOperation<$q, $crate::kind::LinkPath<$choices, $parts>>
            for $crate::v1::operations::LinkPathConnectionIdsPlan<$choices, $parts>
        {
            type View<'a> = LinkPathConnectionIdsLoan<'a>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $crate::kind::LinkPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                <LinkPathConnectionIds as ::nitori_driver::driver::ScopedOperation<
                    $q,
                    $crate::kind::LinkPath<$choices, $parts>,
                >>::lend(root, at, context, f)
            }
        }

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::LinkPath<$choices, $parts>>
            for $crate::v1::operations::LinkPathConnectionIdsPlan<$choices, $parts>
        {
            const DEPTH: usize = <LinkPathConnectionIds as ::nitori_driver::driver::PlanDepth<
                $q,
                $crate::kind::LinkPath<$choices, $parts>,
            >>::DEPTH;
        }

        struct LinkPathResetTokenRegistrarOperation;

        impl
            ::nitori_driver::call::BindComponent<
                $q,
                $crate::kind::LinkPath<$choices, $parts>,
                $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>,
                $crate::v1::connection_ids::LinkPathResetTokenRegistrar<
                    $crate::v1::connection_ids::ResetTokenRegistrarOf<$choices>,
                >,
            > for LinkPathResetTokenRegistrarOperation
        {
            fn bind<R>(
                mut root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $crate::kind::LinkPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(
                    ::nitori_driver::component::ComponentView<
                        'a,
                        $crate::v1::connection_ids::LinkPathResetTokenRegistrar<
                            $crate::v1::connection_ids::ResetTokenRegistrarOf<$choices>,
                        >,
                        $crate::v1::operations::ResetRegistrarEnd<$choices>,
                        ::nitori_driver::need::EmptyPos,
                    >,
                ) -> R,
            ) -> Option<R> {
                use ::nitori_driver::{
                    component::ComponentView,
                    driver::{OperationView, ScopedOperation},
                };
                type Over = $crate::kind::LinkPath<$choices, $parts>;
                let mut ended = None;
                let result = {
                    let view = <$q as OperationView<Over>>::view(root.reborrow(), at, context)?;
                    f(ComponentView {
                        state: view.reset_token_registrar,
                        needs: $crate::v1::operations::ResetRegistrarEndFields {
                            ids: view.parent.connection_ids,
                            link: view.key,
                            ended: &mut ended,
                        },
                    })
                };
                if let Some(changed) = ended {
                    // The ending component's link path is still in the tree here.
                    <LinkPathConnectionIdNotices as ScopedOperation<$q, Over>>::lend(
                        root,
                        at,
                        context,
                        |mut notices| notices.destination_changed(changed),
                    )
                    .expect("the ending link path must lend its connection ID reactions");
                }
                Some(result)
            }
        }
    };
}
