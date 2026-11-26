//! Construct the connection's reset-token registry and path signals.

use core::marker::PhantomData;
use std::sync::Arc;

use frunk_core::{HList, hlist::HNil, hlist_pat};
use nitori_driver::{
    component::{ArgsOf, Build, Component, ComponentView, EndCause, PartList},
    id::Numbered,
    need::{Cap, Mut, OwnKey, Plus, Pos, Ref, View},
    react::{NodeStarted, Reaction},
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::{DestinationConnectionIdStrategy, reset_token::ResetTokenRegistry},
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, DriverConnectionArgs, Part, component_events::DestinationConnectionIdsChanged,
        stateless_reset::StatelessResetSignal,
    },
};

use super::{
    ConnectionIdsOf, ConnectionResetTokenRegistry, LinkPathResetTokenRegistrar,
    ResetTokenRegistrarOf, timer::ConnectionIdDeadlinesChanged,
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
        _: View<'_, HNil, I>,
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
        _: View<'_, HNil, I>,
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
    type BuildNeeds = HList![
        Ref<ConnectionResetTokenRegistry<T::ResetTokenRegistry>>,
        Ref<PathResetSignal>,
        OwnKey<LinkIdOf<T>>,
    ];

    fn build<I: Pos>(
        start: &mut kind::LinkPathStart<T::Link, InstantOf<T>>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        hlist_pat![registry, signal, link]: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self {
            registrar: registry.0.registrar(&link.peer, &signal.0),
            peer_switched_local_id: start.peer_switched_local_id,
        }
    }
}

type PathIds<T> = HList![Mut<ConnectionIdsOf<T>>, OwnKey<LinkIdOf<T>>];
type WithNotices<Data> = Plus<
    HList![
        Data,
        Cap<ConnectionIdDeadlinesChanged>,
        Cap<DestinationConnectionIdsChanged>
    ],
>;

impl<T, P, L> Component<DriverPart<Part, T, P>, L, kind::LinkPath<T, P>>
    for LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P>: nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = WithNotices<PathIds<T>>;

    fn end<I: Pos>(view: ComponentView<'_, Self, Self::Needs, I>, _: EndCause<'_, ()>) {
        let frunk_core::hlist::HCons {
            tail: mut needs, ..
        } = view;
        let hlist_pat![ids, link] = needs.take::<PathIds<T>, _>();
        let changed = DestinationConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            ResetTokenRegistrarOf<T>,
        >::on_link_path_ended(&mut ids.destination, &link);
        needs
            .take::<Cap<ConnectionIdDeadlinesChanged>, _>()
            .fire(());
        if changed {
            needs
                .take::<Cap<DestinationConnectionIdsChanged>, _>()
                .fire(());
        }
    }
}

pub struct AddLinkPathToConnectionIds<T, P>(PhantomData<fn() -> (T, P)>);

impl<T: Choices, P: LogicalPathKeys + 'static> Reaction<NodeStarted<kind::LinkPath<T, P>>>
    for AddLinkPathToConnectionIds<T, P>
{
    type Needs = WithNotices<
        HList![
            Ref<LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>>,
            PathIds<T>
        ],
    >;

    fn run<I: Pos>(mut needs: View<'_, Self::Needs, I>, _: ()) {
        let hlist_pat![registrar, hlist_pat![ids, link]] = needs.take::<HList![
            Ref<LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>>,
            PathIds<T>
        ], _>();
        let changed = DestinationConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            ResetTokenRegistrarOf<T>,
        >::on_link_path_added(
            &mut ids.destination,
            &link,
            registrar.peer_switched_local_id,
        );
        needs
            .take::<Cap<ConnectionIdDeadlinesChanged>, _>()
            .fire(());
        if changed {
            needs
                .take::<Cap<DestinationConnectionIdsChanged>, _>()
                .fire(());
        }
    }
}
