//! The extension's components of the connection's tree.

use nitori_driver::{
    component::{ArgsOf, Build, Component, Part as DriverPart, PartList},
    driver::ExternalAuthority,
    id::Numbered,
    need::{Pos, View},
    nitori_hetero::list::List0,
};
use sakuya_connection::{
    clock::LinkIdOf,
    kind,
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    start::{ConnectionStartOf, PartStarts},
    v1::Choices,
};
use sakuya_wire_address_discovery::AddressDiscovery;

use crate::{
    AddressDiscoveryAuth, AddressDiscoveryConnectionArgs, link_paths::LinkPaths,
    observations::Observations,
};

/// Address discovery on a connection, at its node: what it reports on each
/// link path, and what the peer reported on each link.
#[doc(hidden)]
#[derive(Debug)]
pub struct AddressDiscoveryState<K: 'static, L: 'static, Id: 'static> {
    participation: Option<AddressDiscovery>,
    pub(crate) link_paths: LinkPaths<K, L, Id>,
    pub(crate) observations: Observations<L>,
}

/// The [`AddressDiscoveryState`] of the choices `T` and the parts `P`.
#[doc(hidden)]
pub type AddressDiscoveryStateOf<T, P> =
    AddressDiscoveryState<PathKey<P>, LinkIdOf<T>, LinkPathIdentifierOf<T, P>>;

impl<K, L, Id> AddressDiscoveryState<K, L, Id> {
    fn new(participation: Option<AddressDiscovery>) -> Self {
        Self {
            participation,
            link_paths: LinkPaths::default(),
            observations: Observations::default(),
        }
    }

    /// Whether this side provides observations.
    pub(crate) fn provides(&self) -> bool {
        self.participation.is_some_and(AddressDiscovery::provides)
    }

    /// Whether this side asked for observations.
    pub(crate) fn receives(&self) -> bool {
        self.participation.is_some_and(AddressDiscovery::receives)
    }
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct AddressDiscoveryState;
}

impl<K, L, Id> Numbered for AddressDiscoveryState<K, L, Id> {
    type Number = <number::AddressDiscoveryState as Numbered>::Number;
}

impl<K, L, Id> ExternalAuthority for AddressDiscoveryState<K, L, Id> {
    type Authority = AddressDiscoveryAuth;
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Build<O, L, kind::Connection<T, P>> for AddressDiscoveryStateOf<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: DriverPart<L, Args = AddressDiscoveryConnectionArgs>,
    L: PartList<L>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &AddressDiscoveryConnectionArgs,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::new(own.participation)
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Component<O, L, kind::Connection<T, P>> for AddressDiscoveryStateOf<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: DriverPart<L, Args = AddressDiscoveryConnectionArgs>,
    L: PartList<L>,
{
}
