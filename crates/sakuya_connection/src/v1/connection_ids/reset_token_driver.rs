//! Construct the connection's reset-token registry and path signals.

use core::marker::PhantomData;
use std::sync::Arc;

use nitori_driver::{
    component::{ArgsOf, Build, Component, EndCause, PartList},
    id::Numbered,
    need::{At, Defer, Members, Mut, OwnKey, Pos, Ref, Under, View},
    react::{NodeStarted, Reaction},
};
use nitori_hetero::{List, list::List0, list_pat};

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::{DestinationConnectionIdStrategy, reset_token::ResetTokenRegistry},
    kind::{self, PathEntryKey},
    part::DriverPart,
    share::LogicalPathKeys,
    start::{OpenStartOf, PartStarts},
    v1::{
        Choices, DriverConnectionArgs, Part, close_request::DatagramAcceptance,
        component_events::DestinationConnectionIdsChanged, spaces::driver::PacketNumbers,
        state_choices::StateMakerChoices, stateless_reset::StatelessResetSignal,
    },
};

use super::{
    ConnectionResetTokenRegistry, LinkPathResetTokenRegistrar, PathDestinationConnectionIdsOf,
    ResetTokenRegistrarOf, timer::ConnectionIdDeadlinesChanged,
};

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ConnectionResetTokenRegistry;
    #[derive(nitori_driver::id::Numbered)]
    pub struct LinkPathResetTokenRegistrar;
    #[derive(nitori_driver::id::Numbered)]
    pub struct PathResetSignal;
}

impl<R> Numbered for ConnectionResetTokenRegistry<R> {
    type Number = <number::ConnectionResetTokenRegistry as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>>
    for ConnectionResetTokenRegistry<T::ResetTokenRegistry>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut OpenStartOf<T, P>,
        args: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self(args.state.reset_token_registry.clone())
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>>
    for ConnectionResetTokenRegistry<T::ResetTokenRegistry>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

/// The signal shared by the reset-token registrations of a logical path, and
/// the registry a datagram whose first packet does not open is checked in,
/// which outlives the open connection.
pub struct PathResetSignal<R> {
    pub(in crate::v1) signal: Arc<StatelessResetSignal>,
    pub(in crate::v1) registry: R,
}

impl<R> Numbered for PathResetSignal<R> {
    type Number = <number::PathResetSignal as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Build<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PathResetSignal<T::ResetTokenRegistry>
where
    T: Choices,
    P: LogicalPathKeys + crate::start::PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut crate::start::InitialPathStartOf<T, P>,
        args: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self {
            signal: Arc::new(StatelessResetSignal::new()),
            registry: args.state.reset_token_registry.clone(),
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PathResetSignal<T::ResetTokenRegistry>
where
    T: Choices,
    P: LogicalPathKeys + crate::start::PartStarts<T, P> + 'static,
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
        Under<DatagramAcceptance, Ref<ConnectionResetTokenRegistry<<T as StateMakerChoices>::ResetTokenRegistry>>>,
        Ref<PathResetSignal<<T as StateMakerChoices>::ResetTokenRegistry>>,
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
        // A queued link path is rejected before construction if the open node ended.
        let (_, registry) = registry
            .iter()
            .next()
            .expect("link creation requires an open connection");
        Self {
            registrar: registry.0.registrar(&link.peer, &signal.signal),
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
    type Needs = List![
        Under<PathEntryKey<P>, Mut<PathDestinationConnectionIdsOf<T>>>,
        OwnKey<LinkIdOf<T>>,
        At<PacketNumbers, Defer<ConnectionIdDeadlinesChanged>>,
        At<PacketNumbers, Defer<DestinationConnectionIdsChanged>>,
    ];

    fn end<I: Pos>(
        list_pat![mut sides, link, deadlines, destinations]: View<'_, Self::Needs, I>,
        _: EndCause<'_, ()>,
    ) {
        // An abandoned path's send side took its reset tokens with it.
        let Some((_, ids)) = sides.iter_mut().next() else {
            return;
        };
        let changed = DestinationConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            ResetTokenRegistrarOf<T>,
        >::on_link_path_ended(&mut ids.destination, &link);
        deadlines.defer();
        if changed {
            destinations.defer();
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
    type Needs = List![
        Mut<LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>>,
        Under<PathEntryKey<P>, Mut<PathDestinationConnectionIdsOf<T>>>,
        OwnKey<LinkIdOf<T>>,
        At<PacketNumbers, Defer<ConnectionIdDeadlinesChanged>>,
        At<PacketNumbers, Defer<DestinationConnectionIdsChanged>>,
    ];

    fn run<I: Pos>(
        list_pat![registrar, mut sides, link, deadlines, destinations]: View<'_, Self::Needs, I>,
        _: (),
    ) {
        // An abandoned path does not send, so its new link registers nothing.
        let Some((_, ids)) = sides.iter_mut().next() else {
            return;
        };
        let changed = DestinationConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            ResetTokenRegistrarOf<T>,
        >::on_link_path_added(
            &mut ids.destination,
            &link,
            registrar.peer_switched_local_id,
        );
        deadlines.defer();
        if changed {
            destinations.defer();
        }
    }
}
