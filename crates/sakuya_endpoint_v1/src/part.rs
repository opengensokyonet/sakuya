//! The parts of an endpoint, the configuration of each, and how a
//! connection's start values are made from it.
//!
//! An endpoint takes its own list of parts, each standing for a part of
//! the connections it makes ([`EndpointMarker`]); the list of parts of the
//! connections follows from it ([`ConnectionPartsOf`]). A connection is
//! built from what each of its parts declares it needs in the connection
//! node, a list in the order of the list of parts
//! ([`ConnectionArgsOf`](sakuya_connection::start::ConnectionArgsOf)). The
//! configuration of a role holds one value for each part of the endpoint,
//! found from its list, which the application may replace in an incoming
//! or outgoing connection; when the connection is made, each part makes
//! the start values of its part of the connection from its configuration
//! and from the facts the endpoint knows about the connection. A part of a
//! connection configured with its start values as they are needs no part
//! of the endpoint of its own ([`PassThroughPart`]).

use core::{fmt, marker::PhantomData};

use nitori_hetero::list::{FullList, List0, for_list_shapes};
use sakuya_connection::{
    clock::LinkIdOf,
    connection_id::local::ConnectionIdIssuer,
    protocol::{ProtocolList, VersionOf},
    start::PartStart,
    v1::{
        self, Side,
        amplification::AddressValidation,
        common_choices::CommonSide,
        connection_ids::{FirstLocalConnectionId, LocalConnectionIdIssuer},
        crypto::CryptoReceiveCapacities,
        first_flight::FirstFlight,
        input::InitialPathReceiver,
        link::LinkFacts,
    },
};
use sakuya_connection_version_negotiation::FullyDeployedVersions;
use sakuya_link::Link as _;
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::loss::LossThresholds;
use sakuya_wire::version::Version;
use sakuya_wire_v1::{connection_id::ConnectionId, header::V1, role::Role};
use smallvec::SmallVec;

/// A part of an endpoint: the part of a connection it stands for
/// ([`Connection`](Self::Connection)).
///
/// An endpoint takes a list of its own parts and makes connections of the
/// list of the parts they stand for ([`ConnectionPartsOf`]). A part of a
/// connection that the endpoint configures with what it gives the
/// connection node, as it is, is one through [`PassThroughPart`]; version
/// 1, which takes the facts the endpoint knows about the connection, is
/// its own.
pub trait EndpointMarker {
    /// The part of the connection.
    type Connection;
}

/// A part of an endpoint, as it configures its part of a connection.
///
/// `T` is the connection's choices and `L` its whole list of parts. Every
/// part of a list an endpoint makes connections of implements it.
pub trait EndpointPart<T: v1::Choices, L: ProtocolList>:
    EndpointMarker<Connection: PartStart<T, L>>
where
    VersionOf<L>: VersionProtection<T::Crypto>,
{
    /// The part's configuration, one in the configuration of each role and
    /// one in each incoming or outgoing connection.
    type Config: Clone;
    /// Whether this part promises reception with either QUIC Bit.
    fn requires_clear_quic_bit_reception(_: &Self::Config) -> bool {
        false
    }
}

/// An extension sees the same immutable facts as the root.
pub trait EndpointExtensionPart<T: v1::Choices, L: ProtocolList>: EndpointPart<T, L>
where
    VersionOf<L>: VersionProtection<T::Crypto>,
{
    /// What the part of the connection needs given when the connection
    /// node is built, from the configuration and the facts of the
    /// connection.
    fn connection_args(
        config: Self::Config,
        facts: &ConnectionFacts<T, VersionOf<L>>,
    ) -> PartConnectionArgsOf<Self, T, L>;
}

/// Version queries on the root part of an endpoint's part list, implemented
/// by [`sakuya_connection::v1::Part`] and
/// [`VersionNegotiationPart`](crate::version_negotiation_part::VersionNegotiationPart).
pub trait EndpointBasePart<T: v1::Choices, L: ProtocolList>: EndpointPart<T, L>
where
    VersionOf<L>: VersionProtection<T::Crypto>,
{
    /// Consume the first flight, registrations and first link exactly once.
    fn connection_args(
        config: Self::Config,
        facts: &ConnectionFacts<T, VersionOf<L>>,
        core: CoreFacts<T, VersionOf<L>>,
    ) -> RootStart<T, PartConnectionArgsOf<Self, T, L>>;

    /// The wire version used as the original version for a client connection
    /// configured with `config` (used for NEW_TOKEN scoping and initial version).
    fn original_version(config: &Self::Config) -> Version;

    /// The wire versions registered in `RouteMatcher::for_versions` for a
    /// connection configured with `config`.
    fn route_versions(config: &Self::Config) -> SmallVec<[Version; 2]>;
}

/// What the part of the connection that the endpoint's part `P` stands
/// for needs given when the connection node is built.
pub type PartConnectionArgsOf<P, T, L> =
    <<P as EndpointMarker>::Connection as PartStart<T, L>>::Input;

/// The part of the endpoint for the part of a connection `P` that is
/// configured with what it is given when the connection node is built, as
/// it is: the DATAGRAM extension, the reliable stream reset extension.
pub struct PassThroughPart<P>(PhantomData<fn() -> P>);

impl<P> fmt::Debug for PassThroughPart<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PassThroughPart")
    }
}

impl<P> EndpointMarker for PassThroughPart<P> {
    type Connection = P;
}

/// The part's configuration is what its part of the connection is given.
impl<T, L, P> EndpointPart<T, L> for PassThroughPart<P>
where
    T: v1::Choices,
    L: ProtocolList,
    VersionOf<L>: VersionProtection<T::Crypto>,
    P: PartStart<T, L, Input: Clone>,
{
    type Config = P::Input;
    fn requires_clear_quic_bit_reception(config: &Self::Config) -> bool {
        P::requires_clear_quic_bit_reception(config)
    }
}

impl<T, L, P> EndpointExtensionPart<T, L> for PassThroughPart<P>
where
    T: v1::Choices,
    L: ProtocolList,
    VersionOf<L>: VersionProtection<T::Crypto>,
    P: PartStart<T, L, Input: Clone>,
{
    fn connection_args(config: Self::Config, _: &ConnectionFacts<T, VersionOf<L>>) -> P::Input {
        config
    }
}

/// The parts of a connection that a list of parts of an endpoint stand
/// for, in the order of the list.
pub trait EndpointMarkers {
    /// The list of parts of the connection.
    type Connection;
}

/// The list of parts of the connections an endpoint with the list of parts
/// `EL` makes.
pub type ConnectionPartsOf<EL> = <EL as EndpointMarkers>::Connection;

/// The configurations of a list of parts of an endpoint, and the start
/// values of the parts of the connection made from them; `Whole` is the
/// connection's whole list of parts.
pub trait PartConfigs<T: v1::Choices, Whole: ProtocolList>
where
    VersionOf<Whole>: VersionProtection<T::Crypto>,
{
    /// One configuration for each part, in the order of the list.
    type Configs: Clone;
    /// Whether any configured part requires both QUIC Bit values.
    fn requires_clear_quic_bit_reception(_: &Self::Configs) -> bool;
    /// The start values of each part of the connection, in the order of
    /// the list.
    type Args;
}

trait ExtensionConfigs<T: v1::Choices, Whole: ProtocolList>: PartConfigs<T, Whole>
where
    VersionOf<Whole>: VersionProtection<T::Crypto>,
{
    /// Each extension's start values.
    fn connection_args(
        configs: Self::Configs,
        facts: &ConnectionFacts<T, VersionOf<Whole>>,
    ) -> Self::Args;
}

/// Queries the root part's original and route versions from a list's
/// configuration tuple.
pub trait EndpointRootConfig<T: v1::Choices, Whole: ProtocolList>: PartConfigs<T, Whole>
where
    VersionOf<Whole>: VersionProtection<T::Crypto>,
{
    /// Assemble the root and extensions with one set of owned inputs.
    fn start(
        configs: Self::Configs,
        facts: &ConnectionFacts<T, VersionOf<Whole>>,
        core: CoreFacts<T, VersionOf<Whole>>,
    ) -> RootStart<T, Self::Args>;

    /// The original version of a connection configured with `configs`.
    fn original_version(configs: &Self::Configs) -> Version;

    /// The route versions of a connection configured with `configs`.
    fn route_versions(configs: &Self::Configs) -> SmallVec<[Version; 2]>;
}

macro_rules! endpoint_parts {
    (empty $empty:path) => {
        impl EndpointMarkers for $empty {
            type Connection = List0;
        }

        impl<T: v1::Choices, Whole: ProtocolList> PartConfigs<T, Whole> for $empty
        where
            VersionOf<Whole>: VersionProtection<T::Crypto>,
        {
            type Configs = List0;fn requires_clear_quic_bit_reception(_: &Self::Configs)->bool{false}
            type Args = List0;
        }

        impl<T: v1::Choices, Whole: ProtocolList> ExtensionConfigs<T, Whole> for $empty
        where VersionOf<Whole>: VersionProtection<T::Crypto> {

            fn connection_args(
                _: List0,
                _: &ConnectionFacts<T, VersionOf<Whole>>,
            ) -> List0 {
                List0
            }
        }
    };
    (segment $krate:ident::list::$segment:ident; $rest:ident $tail:ident; $(($part:ident $config:ident))+) => {
        impl<$($part: EndpointMarker,)+ $rest> EndpointMarkers for $krate::list::$segment<$($part,)+ $rest>
        where
            $rest: FullList + EndpointMarkers<Connection: FullList>,
        {
            type Connection = $krate::list::$segment<$($part::Connection,)+ $rest::Connection>;
        }

        impl<T, Whole, $($part,)+ $rest> PartConfigs<T, Whole> for $krate::list::$segment<$($part,)+ $rest>
        where
            T: v1::Choices,
            Whole: ProtocolList,
            VersionOf<Whole>: VersionProtection<T::Crypto>,
            $($part: EndpointPart<T, Whole>,)+
            $rest: FullList + PartConfigs<T, Whole, Configs: FullList, Args: FullList>,
        {
            fn requires_clear_quic_bit_reception(configs:&Self::Configs)->bool{
              let $krate::list::$segment($($config,)+ $tail) = configs;
              $($part::requires_clear_quic_bit_reception($config) ||)+ $rest::requires_clear_quic_bit_reception($tail)
            }
            type Configs = $krate::list::$segment<$($part::Config,)+ $rest::Configs>;
            type Args = $krate::list::$segment<$(PartConnectionArgsOf<$part, T, Whole>,)+ $rest::Args>;
        }

        impl<T, Whole, $($part,)+ $rest> ExtensionConfigs<T, Whole> for $krate::list::$segment<$($part,)+ $rest>
        where
            T: v1::Choices,
            Whole: ProtocolList,
            VersionOf<Whole>: VersionProtection<T::Crypto>,
            $($part: EndpointExtensionPart<T, Whole>,)+
            $rest: FullList + ExtensionConfigs<T, Whole, Configs: FullList, Args: FullList>,
        {
            fn connection_args(
                configs: Self::Configs,
                facts: &ConnectionFacts<T, VersionOf<Whole>>,
            ) -> Self::Args {
                let $krate::list::$segment($($config,)+ $tail) = configs;
                $krate::list::$segment(
                    $($part::connection_args($config, facts),)+
                    $rest::connection_args($tail, facts),
                )
            }
        }

        endpoint_parts!(@root $krate::list::$segment; $rest $tail; $(($part $config))+);
    };
    (@root $krate:ident::list::$segment:ident; $rest:ident $tail:ident; ($head:ident $first:ident) $(($part:ident $config:ident))*) => {
        impl<T, Whole, $head, $($part,)* $rest> EndpointRootConfig<T, Whole> for $krate::list::$segment<$head, $($part,)* $rest>
        where
            T: v1::Choices,
            Whole: ProtocolList,
            VersionOf<Whole>: VersionProtection<T::Crypto>,
            $head: EndpointBasePart<T, Whole>,
            $($part: EndpointExtensionPart<T, Whole>,)*
            $rest: FullList + ExtensionConfigs<T, Whole, Configs: FullList, Args: FullList>,
        {
            fn start(
                configs: Self::Configs,
                facts: &ConnectionFacts<T, VersionOf<Whole>>,
                core: CoreFacts<T, VersionOf<Whole>>,
            ) -> RootStart<T, Self::Args> {
                let $krate::list::$segment($first, $($config,)* $tail) = configs;
                let RootStart { args, link } = $head::connection_args($first, facts, core);
                RootStart { link, args: $krate::list::$segment(
                    args, $($part::connection_args($config, facts),)*
                    $rest::connection_args($tail, facts),
                ) }
            }
            fn original_version(configs: &Self::Configs) -> Version {
                $head::original_version(&configs.0)
            }
            fn route_versions(configs: &Self::Configs) -> SmallVec<[Version; 2]> {
                $head::route_versions(&configs.0)
            }
        }
    };
}

for_list_shapes!(endpoint_parts);

/// What the endpoint knows about a connection it makes, for the parts to
/// make their start values from. All queries remain available to every
/// part after the root has taken its one-time inputs.
pub struct ConnectionFacts<T: v1::Choices, V: VersionProtection<T::Crypto> = V1> {
    first_link_id: LinkIdOf<T>,
    client_initial_version: Version,
    validation: AddressValidation,
    client_dcid: ConnectionId,
    first_local_connection_id: ConnectionId,
    incoming: Option<IncomingStart<V>>,
}

pub(crate) struct IncomingStart<V> {
    pub(crate) original: V,
    client_scid: ConnectionId,
    original_destination_connection_id: Option<ConnectionId>,
    pub(crate) fully_deployed: FullyDeployedVersions,
}

/// The facts of a connection that the root part takes.
pub struct CoreFacts<T: v1::Choices, V: VersionProtection<T::Crypto> = V1> {
    pub(crate) link: T::Link,
    pub(crate) crypto: T::Crypto,
    pub(crate) side: <T::Side as Side>::Start,
    pub(crate) client_dcid: ConnectionId,
    pub(crate) original_destination_connection_id: Option<ConnectionId>,
    pub(crate) first_link: LinkFacts,
    pub(crate) crypto_receive: CryptoReceiveCapacities,
    pub(crate) loss_thresholds: LossThresholds,
    pub(crate) first_flight: FirstFlight<T, V>,
    pub(crate) initial_receiver: InitialPathReceiver<T::Receiver>,
    pub(crate) initial_destination_registration:
        Option<<T::ConnectionIdIssuer as ConnectionIdIssuer>::Registration>,
    pub(crate) reset_token_registry: T::ResetTokenRegistry,
    pub(crate) first_local_connection_id: FirstLocalConnectionId,
    pub(crate) local_connection_id_issuer: LocalConnectionIdIssuer<T::ConnectionIdIssuer>,
}

/// Start values built from the owned inputs and the link to start them on.
pub struct RootStart<T: v1::Choices, A> {
    /// The root or assembled list of connection arguments.
    pub args: A,
    /// The original link passed through by the root.
    pub link: T::Link,
}

impl<T: v1::Choices, V: VersionProtection<T::Crypto>> ConnectionFacts<T, V> {
    pub(crate) fn incoming(
        core: &CoreFacts<T, V>,
        client_scid: ConnectionId,
        original: V,
        fully_deployed: FullyDeployedVersions,
    ) -> Self {
        let incoming = IncomingStart {
            original,
            client_scid,
            original_destination_connection_id: core.original_destination_connection_id,
            fully_deployed,
        };
        Self::new(core, original.version(), Some(incoming))
    }

    pub(crate) fn outgoing(core: &CoreFacts<T, V>, original: Version) -> Self {
        Self::new(core, original, None)
    }

    fn new(
        core: &CoreFacts<T, V>,
        client_initial_version: Version,
        incoming: Option<IncomingStart<V>>,
    ) -> Self {
        Self {
            first_link_id: core.link.id().clone(),
            client_initial_version,
            validation: core.first_link.validation,
            client_dcid: core.client_dcid,
            first_local_connection_id: core.first_local_connection_id.id(),
            incoming,
        }
    }

    /// The role of this endpoint in the connection.
    pub fn role(&self) -> Role {
        T::Side::ROLE
    }

    /// The identity and ends of the link the connection starts on.
    pub fn first_link_id(&self) -> &LinkIdOf<T> {
        &self.first_link_id
    }

    /// Address validation on the first link for anti-amplification purposes.
    /// A client is exempt and starts with [`AddressValidation::Validated`].
    pub fn address_validation(&self) -> AddressValidation {
        self.validation
    }

    /// The Destination Connection ID used for Initial protection at start.
    /// On a server after Retry this is the Retry's Source Connection ID.
    pub fn client_dcid(&self) -> &ConnectionId {
        &self.client_dcid
    }

    /// The first local connection ID, possibly of zero length.
    pub fn first_local_connection_id(&self) -> &ConnectionId {
        &self.first_local_connection_id
    }

    /// The client's Source Connection ID observed on an incoming attempt.
    /// For an outgoing connection see [`Self::first_local_connection_id`].
    pub fn client_scid(&self) -> Option<&ConnectionId> {
        self.incoming.as_ref().map(|start| &start.client_scid)
    }

    /// The client's original Destination Connection ID recovered by a server
    /// after Retry. Otherwise [`Self::client_dcid`] already gives that ID.
    pub fn original_destination_connection_id(&self) -> Option<&ConnectionId> {
        self.incoming
            .as_ref()
            .and_then(|start| start.original_destination_connection_id.as_ref())
    }

    /// The wire version the client starts this attempt with, before any
    /// compatible version change. The client selects it and the server
    /// observes it on the incoming attempt.
    pub fn client_initial_version(&self) -> Version {
        self.client_initial_version
    }

    /// The wire version of the client's first Initial packet, for an incoming
    /// server connection.
    pub fn original_version(&self) -> Option<Version> {
        self.incoming.as_ref().map(|_| self.client_initial_version)
    }

    /// The version tag and binding deployment retained at admission, even
    /// if the binding stops or a new recognizer accepts different versions.
    pub(crate) fn incoming_start(&self) -> Option<&IncomingStart<V>> {
        self.incoming.as_ref()
    }

    /// The effective `fully_deployed_versions` of the binding on which an
    /// incoming server connection arrived.
    pub fn fully_deployed_versions(&self) -> Option<&[Version]> {
        self.incoming
            .as_ref()
            .map(|versions| versions.fully_deployed.as_slice())
    }
}

impl<T: v1::Choices, V: VersionProtection<T::Crypto>> fmt::Debug for ConnectionFacts<T, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionFacts")
            .field("role", &self.role())
            .finish_non_exhaustive()
    }
}
