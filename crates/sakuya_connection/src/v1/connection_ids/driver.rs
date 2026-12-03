//! Construction of the connection ID state.

use core::marker::PhantomData;

use nitori_driver::{
    component::{ArgsOf, Component, PartList},
    id::Numbered,
    need::{Mut, Pos, Ref, View},
    react::{NodeStarted, Reaction},
};
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::transport_parameters::integer::ActiveConnectionIdLimit;

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::{DestinationConnectionIdStrategy, local::ConnectionIdIssuer},
    kind,
    part::DriverPart,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, FindPartStart, PartStarts, part_start},
    v1::{
        Choices, DestinationConnectionIdsOf, DriverConnectionArgs, Part,
        common_choices::CommonSide, first_flight::FirstFlightStart,
        state_choices::StateMakerChoices,
    },
};

use super::{
    ConnectionIds, ConnectionIdsOf, DestinationConnectionIdConfig, DestinationConnectionIdConfigOf,
    FirstLocalConnectionId, InitialDestinationConnectionIds, LocalConnectionIdIssuer,
    LocalTransportParameters, PeerHandshakeConnectionId, ResetTokenRegistrarOf,
    path_connection_ids, path_handshake_connection_id,
};

mod number {
    use super::Numbered;

    #[derive(Numbered)]
    pub struct LocalConnectionIdIssuer;
    #[derive(Numbered)]
    pub struct DestinationConnectionIdConfig;
    #[derive(Numbered)]
    pub struct ConnectionIds;
}

impl<C: ConnectionIdIssuer> Numbered for LocalConnectionIdIssuer<C> {
    type Number = <number::LocalConnectionIdIssuer as Numbered>::Number;
}
impl<C> Numbered for DestinationConnectionIdConfig<C> {
    type Number = <number::DestinationConnectionIdConfig as Numbered>::Number;
}
impl<D, Lo> Numbered for ConnectionIds<D, Lo> {
    type Number = <number::ConnectionIds as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for FirstLocalConnectionId
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        own.state.first_local_connection_id
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for FirstLocalConnectionId
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for LocalConnectionIdIssuer<T::ConnectionIdIssuer>
where
    T: Choices,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        part_start::<Part, T, P>(start)
            .state
            .local_connection_id_issuer
            .moved()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for LocalConnectionIdIssuer<T::ConnectionIdIssuer>
where
    T: Choices,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

/// Settle the preferred address once the root's parameters and issuer exist.
pub struct ConfigurePreferredAddress<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::Connection<T, P>>> for ConfigurePreferredAddress<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<LocalConnectionIdIssuer<T::ConnectionIdIssuer>>,
        Ref<FirstLocalConnectionId>,
        Mut<LocalTransportParameters<Part>>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![issuer, first_id, local]: View<
            '_,
            Self::Needs,
            I,
        >,
        _: (),
    ) {
        let LocalTransportParameters::Configured(slots) = local else {
            unreachable!("the connection has just built its local parameters");
        };
        issuer.configure_preferred_address(<T::Side as CommonSide>::ROLE, *first_id, slots);
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for DestinationConnectionIdConfig<DestinationConnectionIdConfigOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self(own.state.destination_connection_ids.clone())
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for DestinationConnectionIdConfig<DestinationConnectionIdConfigOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for InitialDestinationConnectionIds
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self {
            made_with: own.common.client_dcid,
            before_retry: own.common.original_destination_connection_id,
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for InitialDestinationConnectionIds
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for PeerHandshakeConnectionId
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self::default()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for PeerHandshakeConnectionId
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for ConnectionIdsOf<T>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<DestinationConnectionIdConfig<DestinationConnectionIdConfigOf<T>>>,
        Ref<LocalTransportParameters<Part>>,
        Ref<FirstLocalConnectionId>,
        Ref<InitialDestinationConnectionIds>,
        Mut<LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>>,
        Mut<FirstFlightStart<T>>,
        Mut<PeerHandshakeConnectionId>,
    ];
    fn build<I: Pos>(
        _: &mut (),
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![
            config, parameters, local, initial, issuer, first, peer
        ]: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        let active_limit = parameters
            .sent()
            .or(parameters.configured())
            .and_then(|slots| *Lookup::<Option<ActiveConnectionIdLimit>, _>::get(slots))
            .unwrap_or_default();
        let destination = <DestinationConnectionIdsOf<T> as DestinationConnectionIdStrategy<
            LinkIdOf<T>,
            InstantOf<T>,
            ResetTokenRegistrarOf<T>,
        >>::new(&config.0, active_limit);
        let mut ids = path_connection_ids::<T>(destination, *local, issuer, initial.made_with());
        if let Some(id) = first.take_handshake_connection_id() {
            path_handshake_connection_id::<T>(&mut ids, peer, id);
        }
        ids
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for ConnectionIdsOf<T>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
