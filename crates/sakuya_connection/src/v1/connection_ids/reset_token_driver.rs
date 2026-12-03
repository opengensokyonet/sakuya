//! Construct the connection's reset-token registry and path signals.

use core::marker::PhantomData;
use std::sync::Arc;

use nitori_driver::{
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{At, Fire, Mut, OwnKey, Pos, Ref, SequentialNeeds, View},
    react::{NodeStarted, Reaction},
};
use nitori_hetero::{List, list::List0, list_pat};

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::{DestinationConnectionIdStrategy, reset_token::ResetTokenRegistry},
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, DriverConnectionArgs, Part, component_events::DestinationConnectionIdsChanged,
        spaces::driver::PacketNumbers, state_choices::StateMakerChoices,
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

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ConnectionResetTokenRegistry<T::ResetTokenRegistry>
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
        Self(args.state.reset_token_registry.clone())
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for ConnectionResetTokenRegistry<T::ResetTokenRegistry>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

/// The signal shared by the reset-token registrations of a logical path.
#[derive(Numbered)]
pub struct PathResetSignal(pub(in crate::v1) Arc<StatelessResetSignal>);

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PathResetSignal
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
        Self(Arc::new(StatelessResetSignal::new()))
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PathResetSignal
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

impl<R> Numbered for LinkPathResetTokenRegistrar<R> {
    type Number = <number::LinkPathResetTokenRegistrar as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LinkPath<T, P>>
    for LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<ConnectionResetTokenRegistry<<T as StateMakerChoices>::ResetTokenRegistry>>,
        Ref<PathResetSignal>,
        OwnKey<LinkIdOf<T>>,
    ];

    fn build<I: Pos>(
        start: &mut kind::LinkPathBuildStartOf<T, P>,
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
            peer_switched_local_id: start.initial.peer_switched_local_id,
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LinkPath<T, P>>
    for LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type Needs = SequentialNeeds<
        List![
            List![Mut<ConnectionIdsOf<T>>, OwnKey<LinkIdOf<T>>],
            At<PacketNumbers, Fire<ConnectionIdDeadlinesChanged>>,
            At<PacketNumbers, Fire<DestinationConnectionIdsChanged>>,
        ],
    >;

    fn end<I: Pos>(steps: View<'_, Self::Needs, I>, _: EndCause<'_, ()>) {
        let (changed, steps) = steps.next(|list_pat![ids, link]| {
            DestinationConnectionIdStrategy::<
                LinkIdOf<T>,
                InstantOf<T>,
                ResetTokenRegistrarOf<T>,
            >::on_link_path_ended(&mut ids.destination, &link)
        });
        let (_, steps) = steps.next(|mut firing| firing.fire(()));
        if changed {
            steps.next(|mut firing| firing.fire(()));
        }
    }
}

/// Add the link to its parent's destination strategy and publish its notices.
#[doc(hidden)]
pub struct AddLinkPathToConnectionIds<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LinkPath<T, P>>> for AddLinkPathToConnectionIds<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>>,
                Mut<ConnectionIdsOf<T>>,
                OwnKey<LinkIdOf<T>>,
            ],
            At<PacketNumbers, Fire<ConnectionIdDeadlinesChanged>>,
            At<PacketNumbers, Fire<DestinationConnectionIdsChanged>>,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        let (changed, steps) = steps.next(|list_pat![registrar, ids, link]| {
            DestinationConnectionIdStrategy::<
                LinkIdOf<T>,
                InstantOf<T>,
                ResetTokenRegistrarOf<T>,
            >::on_link_path_added(
                &mut ids.destination, &link, registrar.peer_switched_local_id,
            )
        });
        let (_, steps) = steps.next(|mut firing| firing.fire(()));
        if changed {
            steps.next(|mut firing| firing.fire(()));
        }
    }
}

/// Binds the link's two CID updates and the notices on its logical path.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_link_connection_id_operations {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            reactions [V1Owner: [Path: [
                $crate::v1::operations::ConnectionIdDeadlinesChanged =>
                    $crate::v1::operations::RefreshConnectionIdTimer<
                        Choices, $crate::v1::operations::ConnectionIdDeadlinesChanged, Q,
                    >,
                $crate::v1::component_events::DestinationConnectionIdsChanged =>
                    $crate::v1::operations::WakeLinkPlanners<
                        Choices, Protocol, $crate::v1::component_events::DestinationConnectionIdsChanged, PacketNumbers,
                    >,
            ]]];
            AddLinkPathConnectionIds on Link: [SequentialNeeds<List![
                List![
                    Mut<LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<Choices>>>,
                    Mut<ConnectionIdsOf<Choices>>,
                    OwnKey<LinkIdOf<Choices>>,
                ],
                At<PacketNumbers, Fire<$crate::v1::operations::ConnectionIdDeadlinesChanged>>,
                At<PacketNumbers, Fire<$crate::v1::component_events::DestinationConnectionIdsChanged>>,
            ]>];
            LinkPathResetTokenRegistrarOperation on Link: [SequentialNeeds<List![
                List![Mut<ConnectionIdsOf<Choices>>, OwnKey<LinkIdOf<Choices>>],
                At<PacketNumbers, Fire<$crate::v1::operations::ConnectionIdDeadlinesChanged>>,
                At<PacketNumbers, Fire<$crate::v1::component_events::DestinationConnectionIdsChanged>>,
            ]>];
        }
    };
}
