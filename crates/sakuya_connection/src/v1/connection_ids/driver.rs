//! Construction of the connection ID state.

use crate::kind::{LogicalPathAdmissions, PathEntryKey};
use core::marker::PhantomData;

use nitori_driver::{
    component::{ArgsOf, Component, PartList},
    id::Numbered,
    need::{Clock, Members, Mut, Pos, Ref, Under, View},
    react::{NodeStarted, Reaction},
};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::transport_parameters::integer::ActiveConnectionIdLimit;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    connection_id::{
        factory::{ConnectionIdFactory, DestinationConnectionIdFactory},
        local::ConnectionIdIssuer,
    },
    kind,
    part::DriverPart,
    protocol::{ProtocolList, VersionOf},
    share::{InitialLogicalPathKey, LogicalPathKeys},
    start::{ConnectionStartOf, OpenStartOf, PartStarts},
    v1::{
        BaseConnectionStart, Choices, DriverConnectionArgs, Part,
        close_request::DatagramAcceptance,
        common_choices::{CommonSide, EventsOf},
        component_events::CloseReasonWritten,
        events::{ConnectionEventSink, ConnectionEvents},
        state_choices::StateMakerChoices,
    },
};

use super::{
    ConnectionIdFactoryOf, ConnectionIdFactoryState, ConnectionIdFactoryStateOf,
    FirstLocalConnectionId, InitialDestinationConnectionIds, InitialDestinationRegistration,
    LocalConnectionIdIssuer, LocalConnectionIdRegistrationOf, LocalHandshakeConnectionId,
    LocalTransportParameters, PathDestinationConnectionIds, PathDestinationConnectionIdsOf,
    PathLocalConnectionIds, PathLocalConnectionIdsOf, PeerHandshakeConnectionId,
    ResetTokenRegistrarOf, initial_local_ids, initial_peer_ids, path_handshake_connection_id,
};

pub(super) fn active_limit(parameters: &LocalTransportParameters<Part>) -> ActiveConnectionIdLimit {
    parameters
        .sent()
        .or(parameters.configured())
        .and_then(|slots| *Lookup::<Option<ActiveConnectionIdLimit>, _>::get(slots))
        .unwrap_or_default()
}

/// A close caused by any later frame revokes the current loan's edits.
pub struct CancelPendingPeerIds<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<CloseReasonWritten> for CancelPendingPeerIds<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = Under<
        DatagramAcceptance,
        ::nitori_driver::nitori_hetero::List![
            Mut<ConnectionIdFactoryStateOf<T, P>>,
            Mut<LogicalPathAdmissions<P>>,
        ],
    >;

    fn run<I: Pos>(mut open: View<'_, Self::Needs, I>, _: ()) {
        let Some((_, ::nitori_driver::nitori_hetero::list_pat![factory, admissions])) =
            open.iter_mut().next()
        else {
            return;
        };
        super::receive_driver::PendingPeerIds::<T, P> {
            factory,
            admissions,
        }
        .cancel_all();
    }
}

mod number {
    use super::Numbered;

    #[derive(Numbered)]
    pub struct LocalConnectionIdIssuer;
    #[derive(Numbered)]
    pub struct InitialDestinationRegistration;
    #[derive(Numbered)]
    pub struct ConnectionIdFactoryState;
    #[derive(Numbered)]
    pub struct PathDestinationConnectionIds;
    #[derive(Numbered)]
    pub struct PathLocalConnectionIds;
}

impl<C: ConnectionIdIssuer> Numbered for LocalConnectionIdIssuer<C> {
    type Number = <number::LocalConnectionIdIssuer as Numbered>::Number;
}
impl<R> Numbered for InitialDestinationRegistration<R> {
    type Number = <number::InitialDestinationRegistration as Numbered>::Number;
}
impl<F, K, D> Numbered for ConnectionIdFactoryState<F, K, D> {
    type Number = <number::ConnectionIdFactoryState as Numbered>::Number;
}
impl<Lo, Target> Numbered for PathLocalConnectionIds<Lo, Target> {
    type Number = <number::PathLocalConnectionIds as Numbered>::Number;
}
impl<D> Numbered for PathDestinationConnectionIds<D> {
    type Number = <number::PathDestinationConnectionIds as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Handshake<T, P>>
    for FirstLocalConnectionId
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut (),
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        own.state.first_local_connection_id
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Handshake<T, P>>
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
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>>
    for LocalConnectionIdIssuer<T::ConnectionIdIssuer>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        start: &mut OpenStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        P::open_start_mut(start).local_connection_id_issuer.moved()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>>
    for LocalConnectionIdIssuer<T::ConnectionIdIssuer>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

/// Configure the preferred address when the handshake starts, before the
/// first path takes its registrations.
pub struct ConfigurePreferredAddress<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::Handshake<T, P>>> for ConfigurePreferredAddress<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        Mut<LocalConnectionIdIssuer<T::ConnectionIdIssuer>>,
        Ref<FirstLocalConnectionId>,
        Mut<LocalTransportParameters<Part>>,
        Mut<ConnectionEventSink<EventsOf<T, P>>>,
        Clock<<T as ConnectionChoices>::Clock>,
    ];

    fn run<I: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![issuer, first_id, local, events, clock]: View<
            '_,
            Self::Needs,
            I,
        >,
        _: (),
    ) {
        let LocalTransportParameters::Configured(slots) = local else {
            unreachable!("the connection has just built its local parameters");
        };
        if let Err(reason) =
            issuer.configure_preferred_address(<T::Side as CommonSide>::ROLE, *first_id, slots)
            && let Some(events) = events.active::<InstantOf<T>>()
        {
            events.preferred_address_issue_failed(clock.now(), reason);
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>>
    for ConnectionIdFactoryStateOf<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut P::OpenStarts,
        own: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self {
            factory: ConnectionIdFactoryOf::<T>::new(&own.state.connection_id_factory),
            pending: Default::default(),
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Open<T, P>>
    for ConnectionIdFactoryStateOf<T, P>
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
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Handshake<T, P>>
    for InitialDestinationConnectionIds
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    fn build<I: Pos>(
        _: &mut (),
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
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Handshake<T, P>>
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
    for InitialDestinationRegistration<LocalConnectionIdRegistrationOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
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
        Self::new(
            P::root_start_mut(start)
                .initial_destination_registration
                .take(),
        )
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for InitialDestinationRegistration<LocalConnectionIdRegistrationOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for LocalHandshakeConnectionId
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
        Self::new(&own.state.first_local_connection_id)
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::Connection<T, P>>
    for LocalHandshakeConnectionId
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
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::SendSide<T, P>>
    for PathDestinationConnectionIdsOf<T>
where
    T: Choices,
    P: LogicalPathKeys + ProtocolList + BaseConnectionStart<T, P> + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<PathEntryKey<P>>,
        Under<DatagramAcceptance, ::nitori_driver::nitori_hetero::List![
            Mut<ConnectionIdFactoryStateOf<T, P>>,
            Ref<LocalTransportParameters<Part>>,
        ]>,
        Under<DatagramAcceptance, Ref<InitialDestinationConnectionIds>>,
        Mut<PeerHandshakeConnectionId>,
    ];
    fn build<I: Pos>(
        start: &mut crate::start::InitialSendSideStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![key, mut open, initial, peer]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self {
        // The entry was admitted in this edit while the connection was open.
        let (_, ::nitori_driver::nitori_hetero::list_pat![factory, parameters]) = open
            .iter_mut()
            .next()
            .expect("an admitted path has an ID factory");
        let key = &key.0;
        let destination = factory.pending.take(key).unwrap_or_else(|| {
            DestinationConnectionIdFactory::<LinkIdOf<T>, InstantOf<T>, ResetTokenRegistrarOf<T>>::create_destination(
                &mut factory.factory, active_limit(parameters),
            )
        });
        // The original destination belongs to the first send side only.
        // Reconstructing an entry under the same key cannot replay it.
        let Some(first) = start.as_mut().filter(|_| *key == P::initial_key()) else {
            return PathDestinationConnectionIds {
                destination,
                handshake_known: false,
                ending: false,
            };
        };
        // A delayed initial start can outlive the handshake. In that case
        // it cannot reinstall the original destination.
        let Some((_, initial)) = initial.iter().next() else {
            return PathDestinationConnectionIds {
                destination,
                handshake_known: false,
                ending: false,
            };
        };
        let mut ids = initial_peer_ids::<T>(destination, initial.made_with());
        if let Some(id) = P::initial_send_side_start_mut(first).take() {
            path_handshake_connection_id::<T>(&mut ids, peer, id);
        }
        ids
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::SendSide<T, P>>
    for PathDestinationConnectionIdsOf<T>
where
    T: Choices,
    P: LogicalPathKeys + crate::start::PartStarts<T, P> + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout>
    nitori_driver::component::Build<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PathLocalConnectionIdsOf<T>
where
    T: Choices,
    P: LogicalPathKeys + crate::start::PartStarts<T, P> + ProtocolList + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
    type BuildNeeds = ::nitori_driver::nitori_hetero::List![
        Ref<PathEntryKey<P>>,
        Under<DatagramAcceptance, ::nitori_driver::nitori_hetero::List![
            Mut<ConnectionIdFactoryStateOf<T, P>>,
            Mut<LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>>,
        ]>,
        Under<DatagramAcceptance, Ref<FirstLocalConnectionId>>,
    ];
    fn build<I: Pos>(
        _: &mut crate::start::InitialPathStartOf<T, P>,
        _: &DriverConnectionArgs<T, P>,
        _: &ArgsOf<L>,
        ::nitori_driver::nitori_hetero::list_pat![key, mut open, local]: View<
            '_,
            Self::BuildNeeds,
            I,
        >,
    ) -> Self {
        // The entry was admitted in this edit while the connection was open.
        let (_, ::nitori_driver::nitori_hetero::list_pat![factory, issuer]) = open
            .iter_mut()
            .next()
            .expect("an admitted path has an open connection");
        if key.0 == P::initial_key() {
            return initial_local_ids::<T>(
                &mut factory.factory,
                local.iter().next().map(|(_, first)| **first),
                issuer,
            );
        }
        use crate::connection_id::factory::{LocalConnectionIdFactory, LocalConnectionIdStart};
        let local_strategy =
            LocalConnectionIdFactory::<
                LinkIdOf<T>,
                InstantOf<T>,
                super::LocalConnectionIdRegistrationOf<T>,
            >::create_local(&mut factory.factory, LocalConnectionIdStart::Additional);
        PathLocalConnectionIds {
            delivery: super::delivery::Destination::AwaitingReceiver,
            local_strategy,
            peer_limit_told: super::PeerLimitTold::NotYet,
            confirmation_told: false,
        }
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, L, Layout> Component<DriverPart<Part, T, P, Layout>, L, kind::LogicalPath<T, P>>
    for PathLocalConnectionIdsOf<T>
where
    T: Choices,
    P: crate::start::PartStarts<T, P> + LogicalPathKeys + 'static,
    L: PartList<L>,
    DriverPart<Part, T, P, Layout>:
        nitori_driver::component::Part<L, Args = DriverConnectionArgs<T, P>>,
{
}
