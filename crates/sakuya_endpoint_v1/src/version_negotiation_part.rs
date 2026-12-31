//! Compatible Version Negotiation ([RFC 9368]) as an endpoint root part.
//!
//! Server handshakes advertise the incoming binding's effective deployment.
//! The suite's server arguments control which version is selected.
//!
//! [RFC 9368]: https://www.rfc-editor.org/rfc/rfc9368.html

use core::{fmt, marker::PhantomData};

use nitori_hetero::{
    list::{At, NonEmpty},
    position::In,
};
use sakuya_connection::{
    protocol::{PacketVersionSpec, ProtocolList, VersionOf, VersionSpecOf},
    share::LogicalPathKeys,
    start::PartStart,
    v1::{
        self as connection, ClientSide, ServerSide, Side,
        connection_ids::ConnectionIdFactoryConfigOf, recovery::RecoveryConfigOf,
    },
};
use sakuya_connection_version_negotiation::{
    OnlyV1, OnlyV1ClientArgs, Part as VnPart, SuiteVersionMissingError, VersionSuite,
    VnConnectionArgs,
};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_wire::version::Version;
use sakuya_wire_v1::header::{LongHeaderVersion as _, VERSION};
use smallvec::SmallVec;

use crate::{
    choices::EndpointChoices,
    outgoing::Outgoing,
    part::{
        ConnectionFacts, ConnectionPartsOf, CoreFacts, EndpointBasePart, EndpointMarker,
        EndpointPart, PartConfigs, RootStart,
    },
    role::ConnectingClientRole,
    v1::{ConnectionConfig, build_v1_connection_args},
};

/// Endpoint root part for [`sakuya_connection_version_negotiation::Part<VS>`].
pub struct VersionNegotiationPart<VS>(PhantomData<fn() -> VS>);

impl<VS> Clone for VersionNegotiationPart<VS> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<VS> Copy for VersionNegotiationPart<VS> {}

impl<VS> Default for VersionNegotiationPart<VS> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<VS> fmt::Debug for VersionNegotiationPart<VS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VersionNegotiationPart")
            .finish_non_exhaustive()
    }
}

impl<VS> PartialEq for VersionNegotiationPart<VS> {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl<VS> Eq for VersionNegotiationPart<VS> {}

impl<VS> EndpointMarker for VersionNegotiationPart<VS> {
    type Connection = VnPart<VS>;
}

/// Server-side endpoint configuration for [`VersionNegotiationPart<VS>`].
///
/// The endpoint validates deployment lists when it creates the routing
/// domain and registers a binding. An invalid override fails registration
/// with [`AddBindingError::FullyDeployedVersions`](crate::endpoint::AddBindingError::FullyDeployedVersions).
/// Every connection receives that binding's resolved list, including an
/// explicitly empty one, independently of these selection and routing options.
pub struct VersionNegotiationServerConfig<
    T: connection::Choices,
    L: LogicalPathKeys,
    VS: VersionSuite,
> {
    /// Base QUIC v1 connection configuration.
    pub connection: ConnectionConfig<T, L>,
    /// Per-connection server arguments for the [`VersionSuite`].
    pub server_args: VS::ServerArgs,
    /// Wire versions registered for local CID routes in addition to those
    /// inferred by the endpoint on acceptance.
    pub route_versions: SmallVec<[Version; 2]>,
}

impl<T: connection::Choices, L: LogicalPathKeys, VS: VersionSuite>
    VersionNegotiationServerConfig<T, L, VS>
{
    /// Creates a server configuration from `connection` and `server_args` with
    /// empty `route_versions` (inferred from the endpoint and binding on
    /// acceptance). Available Versions always come from the binding's
    /// effective deployment (RFC 9368 §3).
    pub fn new(connection: ConnectionConfig<T, L>, server_args: VS::ServerArgs) -> Self {
        Self {
            connection,
            server_args,
            route_versions: SmallVec::new(),
        }
    }

    /// Sets the `route_versions` registered for local connection IDs.
    #[must_use = "use the returned value to apply the configuration"]
    pub fn with_route_versions(mut self, versions: impl IntoIterator<Item = Version>) -> Self {
        self.route_versions = versions.into_iter().collect();
        self
    }
}

impl<T, L, VS> Clone for VersionNegotiationServerConfig<T, L, VS>
where
    T: connection::Choices,
    L: LogicalPathKeys,
    VS: VersionSuite,
    ConnectionConfig<T, L>: Clone,
    VS::ServerArgs: Clone,
{
    fn clone(&self) -> Self {
        Self {
            connection: self.connection.clone(),
            server_args: self.server_args.clone(),
            route_versions: self.route_versions.clone(),
        }
    }
}

impl<T, L, VS> Default for VersionNegotiationServerConfig<T, L, VS>
where
    T: connection::Choices,
    L: LogicalPathKeys,
    VS: VersionSuite,
    ConnectionConfig<T, L>: Default,
    VS::ServerArgs: Default,
{
    fn default() -> Self {
        Self::new(ConnectionConfig::default(), VS::ServerArgs::default())
    }
}

impl<T, L, VS> fmt::Debug for VersionNegotiationServerConfig<T, L, VS>
where
    T: connection::Choices,
    L: LogicalPathKeys,
    VS: VersionSuite,
    VS::ServerArgs: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VersionNegotiationServerConfig")
            .field("connection", &self.connection)
            .field("server_args", &self.server_args)
            .field("route_versions", &self.route_versions)
            .finish()
    }
}

/// Client-side endpoint configuration for [`VersionNegotiationPart<VS>`].
pub struct VersionNegotiationClientConfig<
    T: connection::Choices,
    L: LogicalPathKeys,
    VS: VersionSuite,
> {
    /// Base QUIC v1 connection configuration.
    pub connection: ConnectionConfig<T, L>,
    /// Per-connection client arguments for the [`VersionSuite`].
    pub client_args: VS::ClientArgs,
}

impl<T: connection::Choices, L: LogicalPathKeys, VS: VersionSuite>
    VersionNegotiationClientConfig<T, L, VS>
{
    /// Creates a client configuration from `connection` and `client_args`.
    pub fn new(connection: ConnectionConfig<T, L>, client_args: VS::ClientArgs) -> Self {
        Self {
            connection,
            client_args,
        }
    }
}

impl<T, L, VS> Clone for VersionNegotiationClientConfig<T, L, VS>
where
    T: connection::Choices,
    L: LogicalPathKeys,
    VS: VersionSuite,
    ConnectionConfig<T, L>: Clone,
    VS::ClientArgs: Clone,
{
    fn clone(&self) -> Self {
        Self {
            connection: self.connection.clone(),
            client_args: self.client_args.clone(),
        }
    }
}

impl<T, L, VS> Default for VersionNegotiationClientConfig<T, L, VS>
where
    T: connection::Choices,
    L: LogicalPathKeys,
    VS: VersionSuite,
    ConnectionConfig<T, L>: Default,
    VS::ClientArgs: Default,
{
    fn default() -> Self {
        Self::new(ConnectionConfig::default(), VS::ClientArgs::default())
    }
}

impl<T, L, VS> fmt::Debug for VersionNegotiationClientConfig<T, L, VS>
where
    T: connection::Choices,
    L: LogicalPathKeys,
    VS: VersionSuite,
    VS::ClientArgs: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VersionNegotiationClientConfig")
            .field("connection", &self.connection)
            .field("client_args", &self.client_args)
            .finish()
    }
}

/// Side dispatch connecting [`VersionNegotiationPart<VS>`] to its server or
/// client configuration and connection argument builder.
pub trait VersionNegotiationSide<VS: VersionSuite>: Side {
    /// Configuration type for this side.
    type Config<T: connection::Choices, L: LogicalPathKeys>: Clone;

    /// Returns the original wire version for a connection configured with
    /// `config`.
    fn original_version<T: connection::Choices, L: LogicalPathKeys>(
        config: &Self::Config<T, L>,
    ) -> Version;

    /// Returns the wire versions registered for a connection configured with
    /// `config`.
    fn route_versions<T: connection::Choices, L: LogicalPathKeys>(
        config: &Self::Config<T, L>,
    ) -> SmallVec<[Version; 2]>;

    /// Builds [`VnConnectionArgs`] from `config` and `facts`.
    fn connection_args<T, L>(
        config: Self::Config<T, L>,
        facts: &ConnectionFacts<T, VS::Version>,
        core: CoreFacts<T, VS::Version>,
    ) -> RootStart<T, VnConnectionArgs<T, L, VS>>
    where
        T: connection::Choices<Side = Self>,
        L: LogicalPathKeys,
        VS::Version: VersionProtection<T::Crypto>;
}

impl<H, Ti, VS> VersionNegotiationSide<VS> for connection::Server<H, Ti>
where
    Self: ServerSide,
    H: 'static,
    Ti: 'static,
    VS: VersionSuite,
    VS::ServerArgs: Clone,
{
    type Config<T: connection::Choices, L: LogicalPathKeys> =
        VersionNegotiationServerConfig<T, L, VS>;

    fn original_version<T: connection::Choices, L: LogicalPathKeys>(
        config: &Self::Config<T, L>,
    ) -> Version {
        config.route_versions.first().copied().unwrap_or(VERSION)
    }

    fn route_versions<T: connection::Choices, L: LogicalPathKeys>(
        config: &Self::Config<T, L>,
    ) -> SmallVec<[Version; 2]> {
        config.route_versions.clone()
    }

    fn connection_args<T, L>(
        config: Self::Config<T, L>,
        facts: &ConnectionFacts<T, VS::Version>,
        core: CoreFacts<T, VS::Version>,
    ) -> RootStart<T, VnConnectionArgs<T, L, VS>>
    where
        T: connection::Choices<Side = Self>,
        L: LogicalPathKeys,
        VS::Version: VersionProtection<T::Crypto>,
    {
        // Invariant: the sealed server role supplies incoming facts.
        let Some(incoming) = facts.incoming_start() else {
            unreachable!("the server role supplies admitted inputs");
        };
        let RootStart { args: base, link } = build_v1_connection_args(config.connection, core);
        RootStart {
            link,
            args: VnConnectionArgs::server(
                base,
                incoming.original,
                config.server_args,
                incoming.fully_deployed.clone(),
            ),
        }
    }
}

impl<H, Si, Rp, VS> VersionNegotiationSide<VS> for connection::Client<H, Si, Rp>
where
    Self: ClientSide,
    H: 'static,
    Si: 'static,
    Rp: 'static,
    VS: VersionSuite,
    VS::ClientArgs: Clone,
{
    type Config<T: connection::Choices, L: LogicalPathKeys> =
        VersionNegotiationClientConfig<T, L, VS>;

    fn original_version<T: connection::Choices, L: LogicalPathKeys>(
        config: &Self::Config<T, L>,
    ) -> Version {
        VS::original_version(&config.client_args).version()
    }

    fn route_versions<T: connection::Choices, L: LogicalPathKeys>(
        config: &Self::Config<T, L>,
    ) -> SmallVec<[Version; 2]> {
        let original = VS::original_version(&config.client_args);
        VS::compatible_targets(original, &config.client_args)
            .into_iter()
            .map(|version| version.version())
            .collect()
    }

    fn connection_args<T, L>(
        config: Self::Config<T, L>,
        _: &ConnectionFacts<T, VS::Version>,
        core: CoreFacts<T, VS::Version>,
    ) -> RootStart<T, VnConnectionArgs<T, L, VS>>
    where
        T: connection::Choices<Side = Self>,
        L: LogicalPathKeys,
        VS::Version: VersionProtection<T::Crypto>,
    {
        let RootStart { args: base, link } = build_v1_connection_args(config.connection, core);
        RootStart {
            link,
            args: VnConnectionArgs::client(base, config.client_args),
        }
    }
}

impl<T, L, VS> EndpointPart<T, L> for VersionNegotiationPart<VS>
where
    T: connection::Choices,
    T::Side: VersionNegotiationSide<VS>,
    L: ProtocolList + LogicalPathKeys,
    VersionSpecOf<L>: PacketVersionSpec<Version = VS::Version>,
    VS: VersionSuite,
    VS::Version: VersionProtection<T::Crypto>,
    VnPart<VS>: PartStart<T, L, Input = VnConnectionArgs<T, L, VS>>,
    RecoveryConfigOf<T, L>: Clone,
    ConnectionIdFactoryConfigOf<T>: Clone,
    <T::Side as VersionNegotiationSide<VS>>::Config<T, L>: Clone,
{
    type Config = <T::Side as VersionNegotiationSide<VS>>::Config<T, L>;
}

impl<T, L, VS> EndpointBasePart<T, L> for VersionNegotiationPart<VS>
where
    T: connection::Choices,
    T::Side: VersionNegotiationSide<VS>,
    L: ProtocolList + LogicalPathKeys,
    VersionSpecOf<L>: PacketVersionSpec<Version = VS::Version>,
    VS: VersionSuite,
    VS::Version: VersionProtection<T::Crypto>,
    VnPart<VS>: PartStart<T, L, Input = VnConnectionArgs<T, L, VS>>,
    RecoveryConfigOf<T, L>: Clone,
    ConnectionIdFactoryConfigOf<T>: Clone,
    <T::Side as VersionNegotiationSide<VS>>::Config<T, L>: Clone,
{
    fn connection_args(
        config: Self::Config,
        facts: &ConnectionFacts<T, VS::Version>,
        core: CoreFacts<T, VS::Version>,
    ) -> RootStart<T, VnConnectionArgs<T, L, VS>> {
        <T::Side as VersionNegotiationSide<VS>>::connection_args(config, facts, core)
    }
    fn original_version(config: &Self::Config) -> Version {
        <T::Side as VersionNegotiationSide<VS>>::original_version::<T, L>(config)
    }

    fn route_versions(config: &Self::Config) -> SmallVec<[Version; 2]> {
        <T::Side as VersionNegotiationSide<VS>>::route_versions::<T, L>(config)
    }
}

impl<E, C, VS> Outgoing<E, C>
where
    E: EndpointChoices,
    C: ConnectingClientRole<E>,
    VS: VersionSuite,
    VS::Version: VersionProtection<E::Crypto>,
    VS::ClientArgs: Clone,
    C::Parts: NonEmpty<Head = VersionNegotiationPart<VS>>,
    ConnectionPartsOf<C::Parts>: ProtocolList + LogicalPathKeys,
    VersionOf<ConnectionPartsOf<C::Parts>>: VersionProtection<E::Crypto>,
    <C::Parts as PartConfigs<C::Choices, ConnectionPartsOf<C::Parts>>>::Configs: At<
            In<0>,
            Item = VersionNegotiationClientConfig<C::Choices, ConnectionPartsOf<C::Parts>, VS>,
        >,
{
    /// Returns the client's version negotiation arguments.
    pub fn version_negotiation_args(&self) -> &VS::ClientArgs {
        &self.config().parts.at().client_args
    }

    /// Replaces the client's version negotiation arguments.
    pub fn set_client_version_args(&mut self, args: VS::ClientArgs) {
        self.config_mut().parts.at_mut().client_args = args;
    }

    /// Builder-style helper replacing the client's version negotiation arguments.
    #[must_use = "use the returned value to apply the configuration"]
    pub fn with_version_negotiation_args(mut self, args: VS::ClientArgs) -> Self {
        self.set_client_version_args(args);
        self
    }
}

impl<E, C> Outgoing<E, C>
where
    E: EndpointChoices,
    C: ConnectingClientRole<E>,
    C::Parts: NonEmpty<Head = VersionNegotiationPart<OnlyV1>>,
    ConnectionPartsOf<C::Parts>: ProtocolList + LogicalPathKeys,
    VersionOf<ConnectionPartsOf<C::Parts>>: VersionProtection<E::Crypto>,
    <C::Parts as PartConfigs<C::Choices, ConnectionPartsOf<C::Parts>>>::Configs: At<
            In<0>,
            Item = VersionNegotiationClientConfig<C::Choices, ConnectionPartsOf<C::Parts>, OnlyV1>,
        >,
{
    /// Marks this connection attempt as reacting to an incompatible Version
    /// Negotiation packet ([RFC 9368 §2.2]). `version_preference` lists every
    /// version the application would have used, most preferred first, version 1
    /// among them, for the check for a downgrade
    /// ([`OnlyV1ClientArgs::reacting_to_version_negotiation`]).
    ///
    /// # Errors
    ///
    /// [`SuiteVersionMissingError`] when `version_preference` does not list
    /// version 1; the arguments stay as they were.
    ///
    /// [RFC 9368 §2.2]: https://www.rfc-editor.org/rfc/rfc9368.html#section-2.2
    pub fn react_to_version_negotiation(
        &mut self,
        version_preference: Vec<Version>,
    ) -> Result<(), SuiteVersionMissingError> {
        let args = OnlyV1ClientArgs::reacting_to_version_negotiation(version_preference)?;
        self.set_client_version_args(args);
        Ok(())
    }
}
