//! Configuration shared by the routing domain and settings chosen per connection.
//!
//! The endpoint checks its version declarations at construction. Each
//! connection configuration checks its CRYPTO capacities against QUIC's
//! minimum when they are supplied or replaced; whoever runs the handshake
//! checks them against the messages it reads. Starting the connection checks
//! loss detection thresholds against the endpoint clock.

use core::{
    fmt,
    net::{SocketAddrV4, SocketAddrV6},
};

use kasen_handshake::crypto_stream::CryptoLevel;

use nitori_hetero::list::Lookup;
use sakuya_connection::{
    protocol::{ProtocolList, VersionOf},
    v1::{
        self as connection,
        crypto::{
            CryptoCapacityError, CryptoReceiveCapacities, HandshakeWindow, InitialWindow,
            OneRttWindow,
        },
    },
};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::loss::{GranularityBelowClockError, LossThresholds};
use sakuya_wire::version::Version;
use sakuya_wire_v1::header::{VersionRecognizer, is_reserved_version};
use sakuya_wire_v1::transport_parameters::preferred_address::PreferredAddressFamilies;
use snafu::{ResultExt as _, Snafu, ensure};

use crate::{
    choices::EndpointChoices,
    part::{ConnectionPartsOf, EndpointMarkers, EndpointPart, PartConfigs},
};

/// The clocks, packet protection and connection ID machinery of one domain.
pub struct EndpointConfig<E: EndpointChoices> {
    /// The clock of the endpoint and its connections.
    pub clock: E::Clock,
    /// The backend that protects packets.
    pub crypto: E::Crypto,
    /// The random source.
    pub random: E::Random,
    /// The calendar clock tokens are dated by.
    pub wall_clock: E::WallClock,
    /// The configuration the connection ID generator of each connection is
    /// made from. It matches `recognizer`, so it is the same for both roles
    /// and cannot be replaced for one connection.
    pub connection_ids: <E::ConnectionIds as sakuya_datagram_routing_v1::route::recognizer::ConnectionIdGenerator>::Config,
    /// What tells the lengths of the destination connection IDs of short
    /// headers.
    pub recognizer: E::Recognizer,
}

impl<E: EndpointChoices> fmt::Debug for EndpointConfig<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointConfig").finish_non_exhaustive()
    }
}

/// How much CRYPTO data a server connection accepts at each encryption
/// level past what its handshake has read: a server receives no
/// handshake messages in 1-RTT packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ServerCryptoReceiveCapacities {
    /// At the Initial level, which receives the ClientHello.
    pub initial: usize,
    /// At the Handshake level, which receives the client's Finished, and
    /// its certificate if the handshake asks for one. Nothing checks the room
    /// for a certificate: give what
    /// [`HandshakeWindow::server_message_requirement`] says with `true`.
    pub handshake: usize,
}

/// How much CRYPTO data a client connection accepts at each encryption
/// level past what its handshake has read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClientCryptoReceiveCapacities {
    /// At the Initial level, which receives the ServerHello.
    pub initial: usize,
    /// At the Handshake level, which receives the server's flight.
    pub handshake: usize,
    /// At the 1-RTT level, which receives NewSessionTicket messages.
    pub one_rtt: usize,
}

/// Whether a server can start a connection without advertising an address.
/// The host binds the address on the endpoint. Advertising it does not
/// guarantee that the client will validate or use it.
///
/// An address of all zeros with port zero stands for a missing family
/// (RFC 9000 §18.2). When every address given is one, there is nothing to
/// advertise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreferredAddressConfig {
    /// Omit the parameter if there is no address or no separate ID can be
    /// issued.
    BestEffort(PreferredAddressFamilies),
    /// Fail startup if the address cannot be advertised.
    Required(PreferredAddressFamilies),
}

/// Whether `addresses` is written as a value without an address of either
/// family, which a client rejects. The flow information and scope ID of an
/// IPv6 address are not written.
pub(crate) fn encodes_no_address(addresses: &PreferredAddressFamilies) -> bool {
    let no_ipv4 = |ipv4: &SocketAddrV4| ipv4.ip().is_unspecified() && ipv4.port() == 0;
    let no_ipv6 = |ipv6: &SocketAddrV6| ipv6.ip().is_unspecified() && ipv6.port() == 0;
    match addresses {
        PreferredAddressFamilies::Ipv4(ipv4) => no_ipv4(ipv4),
        PreferredAddressFamilies::Ipv6(ipv6) => no_ipv6(ipv6),
        PreferredAddressFamilies::Both(ipv4, ipv6) => no_ipv4(ipv4) && no_ipv6(ipv6),
    }
}

/// The configuration of one server connection, for connections of the
/// choices `T` and the endpoint's list of parts `L`. It says nothing of the
/// handshake, which the application starts when it has the connection.
///
/// The host gives it to the attempt as it starts
/// ([`ReadyInput::start`](crate::incoming::registered::ReadyInput::start),
/// [`PrereadInput::start`](crate::incoming::PrereadInput::start)), and can
/// choose or change it until then.
pub struct ServerConnectionConfig<T, L>
where
    T: connection::Choices,
    L: EndpointMarkers + PartConfigs<T, ConnectionPartsOf<L>>,
    ConnectionPartsOf<L>: ProtocolList,
    VersionOf<ConnectionPartsOf<L>>: VersionProtection<T::Crypto>,
{
    checked_crypto_receive: CryptoReceiveCapacities,
    loss_thresholds: LossThresholds,
    /// The configuration of each part, in the order of the list of parts.
    pub parts: L::Configs,
    /// The preferred address to advertise. The connection supplies the ID and token.
    pub preferred_address: Option<PreferredAddressConfig>,
}

impl<T, L> ServerConnectionConfig<T, L>
where
    T: connection::Choices,
    L: EndpointMarkers + PartConfigs<T, ConnectionPartsOf<L>>,
    ConnectionPartsOf<L>: ProtocolList,
    VersionOf<ConnectionPartsOf<L>>: VersionProtection<T::Crypto>,
{
    /// The connection configuration with the given CRYPTO capacities, loss
    /// detection thresholds and configurations of the parts.
    ///
    /// The connection opens the windows of both levels as it starts. This
    /// checks them against QUIC's minimum only. The handshake function checks
    /// them against the messages it reads when it is first polled. If one is
    /// too small, the function gives the handshake and its configuration back,
    /// and the host can raise the window. Choose the sizes with
    /// [`InitialWindow::server_message_requirement`] and
    /// [`HandshakeWindow::server_message_requirement`], the latter also for
    /// whether the handshake asks for a client certificate, which nothing
    /// checks. [`Self::new_initial`] leaves the Handshake window for the
    /// handshake to give.
    ///
    /// # Errors
    ///
    /// [`InvalidEndpointConfigError::CryptoReceiveCapacity`] when a capacity
    /// is below QUIC's minimum.
    pub fn new(
        crypto_receive: ServerCryptoReceiveCapacities,
        loss_thresholds: LossThresholds,
        parts: L::Configs,
    ) -> Result<Self, InvalidEndpointConfigError> {
        let windows = check_server_capacities(Grant::All(crypto_receive))?;
        Ok(Self::with_windows(windows, loss_thresholds, parts))
    }

    /// Start with only the Initial receive budget, in bytes. Give the later
    /// windows to the handshake before its function starts.
    ///
    /// # Errors
    ///
    /// [`InvalidEndpointConfigError::CryptoReceiveCapacity`] if Initial is
    /// smaller than QUIC's minimum.
    pub fn new_initial(
        initial: usize,
        loss_thresholds: LossThresholds,
        parts: L::Configs,
    ) -> Result<Self, InvalidEndpointConfigError> {
        let windows = check_server_capacities(Grant::Initial(initial))?;
        Ok(Self::with_windows(windows, loss_thresholds, parts))
    }

    fn with_windows(
        checked_crypto_receive: CryptoReceiveCapacities,
        loss_thresholds: LossThresholds,
        parts: L::Configs,
    ) -> Self {
        Self {
            checked_crypto_receive,
            loss_thresholds,
            parts,
            preferred_address: None,
        }
    }

    /// The number of bytes granted for Initial, including in a staged start.
    pub fn initial_capacity(&self) -> usize {
        self.checked_crypto_receive.initial_window().capacity()
    }

    /// All configured budgets, or `None` while later windows are pending.
    pub fn crypto_receive(&self) -> Option<ServerCryptoReceiveCapacities> {
        Some(ServerCryptoReceiveCapacities {
            initial: self.initial_capacity(),
            handshake: self
                .checked_crypto_receive
                .capacity(CryptoLevel::Handshake)?,
        })
    }

    /// Replaces the capacities of the CRYPTO data a connection receives, to
    /// be chosen as for [`Self::new`].
    ///
    /// # Errors
    ///
    /// [`InvalidEndpointConfigError::CryptoReceiveCapacity`] when a capacity
    /// is below QUIC's minimum; the configuration is then unchanged.
    pub fn set_crypto_receive(
        &mut self,
        crypto_receive: ServerCryptoReceiveCapacities,
    ) -> Result<(), InvalidEndpointConfigError> {
        self.checked_crypto_receive = check_server_capacities(Grant::All(crypto_receive))?;
        Ok(())
    }
}

impl<T, L> ServerConnectionConfig<T, L>
where
    T: connection::Choices,
    L: EndpointMarkers + PartConfigs<T, ConnectionPartsOf<L>>,
    ConnectionPartsOf<L>: ProtocolList,
    VersionOf<ConnectionPartsOf<L>>: VersionProtection<T::Crypto>,
{
    /// The thresholds of loss detection.
    pub fn loss_thresholds(&self) -> &LossThresholds {
        &self.loss_thresholds
    }

    /// Replaces the thresholds of loss detection.
    ///
    /// The endpoint checks the timer granularity against its clock when
    /// the server starts ordinary I/O.
    pub fn set_loss_thresholds(&mut self, loss_thresholds: LossThresholds) {
        self.loss_thresholds = loss_thresholds;
    }

    /// The configuration of the part `P`.
    pub fn part<P: EndpointPart<T, ConnectionPartsOf<L>>, I>(&self) -> &P::Config
    where
        L::Configs: Lookup<P::Config, I>,
    {
        self.parts.get()
    }

    /// The configuration of the part `P`, to change.
    pub fn part_mut<P: EndpointPart<T, ConnectionPartsOf<L>>, I>(&mut self) -> &mut P::Config
    where
        L::Configs: Lookup<P::Config, I>,
    {
        self.parts.get_mut()
    }

    /// The checked start windows. Inspect each level with
    /// [`CryptoReceiveCapacities::window_state`] to distinguish a pending
    /// budget from a level this side does not receive.
    pub fn checked_crypto_receive(&self) -> CryptoReceiveCapacities {
        self.checked_crypto_receive
    }
}

impl<T, L> Clone for ServerConnectionConfig<T, L>
where
    T: connection::Choices,
    L: EndpointMarkers + PartConfigs<T, ConnectionPartsOf<L>>,
    ConnectionPartsOf<L>: ProtocolList,
    VersionOf<ConnectionPartsOf<L>>: VersionProtection<T::Crypto>,
{
    fn clone(&self) -> Self {
        Self {
            checked_crypto_receive: self.checked_crypto_receive,
            loss_thresholds: self.loss_thresholds,
            parts: self.parts.clone(),
            preferred_address: self.preferred_address,
        }
    }
}

impl<T, L> fmt::Debug for ServerConnectionConfig<T, L>
where
    T: connection::Choices,
    L: EndpointMarkers + PartConfigs<T, ConnectionPartsOf<L>>,
    ConnectionPartsOf<L>: ProtocolList,
    VersionOf<ConnectionPartsOf<L>>: VersionProtection<T::Crypto>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConnectionConfig")
            .field("crypto_receive", &self.checked_crypto_receive)
            .field("loss_thresholds", &self.loss_thresholds)
            .field("preferred_address", &self.preferred_address)
            .finish_non_exhaustive()
    }
}

/// The configuration of the client role, for connections of the choices
/// `T` and the endpoint's list of parts `L`, with the store `St` of address
/// validation tokens and the Retry policy `Rp`. It says nothing of the
/// handshake, which the application starts when it has the connection.
///
/// The host supplies this when configuring an outgoing link.
pub struct ClientConfig<T, L, St, Rp>
where
    T: connection::Choices,
    L: EndpointMarkers + PartConfigs<T, ConnectionPartsOf<L>>,
    ConnectionPartsOf<L>: ProtocolList,
    VersionOf<ConnectionPartsOf<L>>: VersionProtection<T::Crypto>,
{
    checked_crypto_receive: CryptoReceiveCapacities,
    loss_thresholds: LossThresholds,
    /// The configuration of each part, in the order of the list of parts.
    pub parts: L::Configs,
    /// Where the address validation tokens servers give are kept, per
    /// server name. A connection takes the token it starts with from the
    /// store in its configuration when it starts, and puts the tokens its
    /// server gives into a clone of it; replacing it with `()` breaks
    /// continuity with servers (RFC 9000 §8.1.3).
    pub address_tokens: St,
    /// What decides whether a connection goes on after a valid Retry.
    pub retry_policy: Rp,
    /// Initial byte capacity of each logical path's datagram receive area.
    /// A full area drops new datagrams. It counts 16 KiB for each block it
    /// copies datagrams into and a small fixed amount for each datagram, so
    /// a capacity below one block and one such amount admits none. Before
    /// handshake completion the handshake owner can raise the initial
    /// path's limit. Future paths inherit the increase. Existing additional
    /// paths keep their own limits.
    pub receive_queue_byte_capacity: usize,
}

impl<T, L, St, Rp> ClientConfig<T, L, St, Rp>
where
    T: connection::Choices,
    L: EndpointMarkers + PartConfigs<T, ConnectionPartsOf<L>>,
    ConnectionPartsOf<L>: ProtocolList,
    VersionOf<ConnectionPartsOf<L>>: VersionProtection<T::Crypto>,
{
    /// The configuration with the given CRYPTO capacities, loss detection
    /// thresholds, configurations of the parts, store of address validation
    /// tokens and Retry policy, and a receive queue of 256 KiB.
    ///
    /// The connection opens the windows of all three levels as it starts.
    /// This checks them against QUIC's minimum only. The handshake function
    /// checks them against the messages it reads when it is first polled. If
    /// one is too small, the function gives the handshake and its
    /// configuration back, and the host can raise the window. Choose the sizes
    /// with [`InitialWindow::client_message_requirement`],
    /// [`HandshakeWindow::client_message_requirement`] and
    /// [`OneRttWindow::client_message_requirement`]. [`Self::new_initial`]
    /// leaves the later windows for the handshake to give.
    ///
    /// # Errors
    ///
    /// [`InvalidEndpointConfigError::CryptoReceiveCapacity`] when a capacity
    /// is below QUIC's minimum.
    pub fn new(
        crypto_receive: ClientCryptoReceiveCapacities,
        loss_thresholds: LossThresholds,
        parts: L::Configs,
        address_tokens: St,
        retry_policy: Rp,
    ) -> Result<Self, InvalidEndpointConfigError> {
        let windows = check_client_capacities(Grant::All(crypto_receive))?;
        Ok(Self::with_windows(
            windows,
            loss_thresholds,
            parts,
            address_tokens,
            retry_policy,
        ))
    }

    /// Start with only the Initial receive budget, in bytes. Give the later
    /// windows to the handshake before its function starts.
    ///
    /// # Errors
    ///
    /// [`InvalidEndpointConfigError::CryptoReceiveCapacity`] if Initial is
    /// smaller than QUIC's minimum.
    pub fn new_initial(
        initial: usize,
        loss_thresholds: LossThresholds,
        parts: L::Configs,
        address_tokens: St,
        retry_policy: Rp,
    ) -> Result<Self, InvalidEndpointConfigError> {
        let windows = check_client_capacities(Grant::Initial(initial))?;
        Ok(Self::with_windows(
            windows,
            loss_thresholds,
            parts,
            address_tokens,
            retry_policy,
        ))
    }

    fn with_windows(
        checked_crypto_receive: CryptoReceiveCapacities,
        loss_thresholds: LossThresholds,
        parts: L::Configs,
        address_tokens: St,
        retry_policy: Rp,
    ) -> Self {
        Self {
            checked_crypto_receive,
            loss_thresholds,
            parts,
            address_tokens,
            retry_policy,
            receive_queue_byte_capacity: DEFAULT_RECEIVE_QUEUE_BYTE_CAPACITY,
        }
    }

    /// The number of bytes granted for Initial, including in a staged start.
    pub fn initial_capacity(&self) -> usize {
        self.checked_crypto_receive.initial_window().capacity()
    }

    /// All configured budgets, or `None` while later windows are pending.
    pub fn crypto_receive(&self) -> Option<ClientCryptoReceiveCapacities> {
        Some(ClientCryptoReceiveCapacities {
            initial: self.initial_capacity(),
            handshake: self
                .checked_crypto_receive
                .capacity(CryptoLevel::Handshake)?,
            one_rtt: self.checked_crypto_receive.capacity(CryptoLevel::OneRtt)?,
        })
    }

    /// Replaces the capacities of the CRYPTO data a connection receives, to
    /// be chosen as for [`Self::new`].
    ///
    /// # Errors
    ///
    /// [`InvalidEndpointConfigError::CryptoReceiveCapacity`] when a capacity
    /// is below QUIC's minimum; the configuration is then unchanged.
    pub fn set_crypto_receive(
        &mut self,
        crypto_receive: ClientCryptoReceiveCapacities,
    ) -> Result<(), InvalidEndpointConfigError> {
        self.checked_crypto_receive = check_client_capacities(Grant::All(crypto_receive))?;
        Ok(())
    }
}

impl<T, L, St, Rp> ClientConfig<T, L, St, Rp>
where
    T: connection::Choices,
    L: EndpointMarkers + PartConfigs<T, ConnectionPartsOf<L>>,
    ConnectionPartsOf<L>: ProtocolList,
    VersionOf<ConnectionPartsOf<L>>: VersionProtection<T::Crypto>,
{
    /// The thresholds of loss detection.
    pub fn loss_thresholds(&self) -> &LossThresholds {
        &self.loss_thresholds
    }

    /// The configuration of the part `P`.
    pub fn part<P: EndpointPart<T, ConnectionPartsOf<L>>, I>(&self) -> &P::Config
    where
        L::Configs: Lookup<P::Config, I>,
    {
        self.parts.get()
    }

    /// The configuration of the part `P`, to change.
    pub fn part_mut<P: EndpointPart<T, ConnectionPartsOf<L>>, I>(&mut self) -> &mut P::Config
    where
        L::Configs: Lookup<P::Config, I>,
    {
        self.parts.get_mut()
    }

    /// The checked start windows. Inspect each level with
    /// [`CryptoReceiveCapacities::window_state`] to distinguish a pending
    /// budget from a level this side does not receive.
    pub fn checked_crypto_receive(&self) -> CryptoReceiveCapacities {
        self.checked_crypto_receive
    }
}

impl<T, L, St: Clone, Rp: Clone> Clone for ClientConfig<T, L, St, Rp>
where
    T: connection::Choices,
    L: EndpointMarkers + PartConfigs<T, ConnectionPartsOf<L>>,
    ConnectionPartsOf<L>: ProtocolList,
    VersionOf<ConnectionPartsOf<L>>: VersionProtection<T::Crypto>,
{
    fn clone(&self) -> Self {
        Self {
            checked_crypto_receive: self.checked_crypto_receive,
            loss_thresholds: self.loss_thresholds,
            parts: self.parts.clone(),
            address_tokens: self.address_tokens.clone(),
            retry_policy: self.retry_policy.clone(),
            receive_queue_byte_capacity: self.receive_queue_byte_capacity,
        }
    }
}

impl<T, L, St, Rp> fmt::Debug for ClientConfig<T, L, St, Rp>
where
    T: connection::Choices,
    L: EndpointMarkers + PartConfigs<T, ConnectionPartsOf<L>>,
    ConnectionPartsOf<L>: ProtocolList,
    VersionOf<ConnectionPartsOf<L>>: VersionProtection<T::Crypto>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("crypto_receive", &self.checked_crypto_receive)
            .field("loss_thresholds", &self.loss_thresholds)
            .field(
                "receive_queue_byte_capacity",
                &self.receive_queue_byte_capacity,
            )
            .finish_non_exhaustive()
    }
}

/// The byte capacity of the receive area of a connection's datagram
/// receiver unless one is given: 256 KiB (for now, until measured).
pub(crate) const DEFAULT_RECEIVE_QUEUE_BYTE_CAPACITY: usize = 256 * 1024;

enum Grant<T> {
    Initial(usize),
    All(T),
}

/// Each level's capacity against QUIC's minimum. The endpoint does not know
/// the messages the handshake reads: whoever runs the handshake checks the
/// capacities against them.
fn check_server_capacities(
    grant: Grant<ServerCryptoReceiveCapacities>,
) -> Result<CryptoReceiveCapacities, InvalidEndpointConfigError> {
    let context = CryptoReceiveCapacitySnafu {
        role: EndpointRole::Server,
    };
    Ok(match grant {
        Grant::Initial(bytes) => CryptoReceiveCapacities::server_initial(
            InitialWindow::check(bytes, 0).context(context)?,
        ),
        Grant::All(all) => CryptoReceiveCapacities::server_windows(
            InitialWindow::check(all.initial, 0).context(context)?,
            HandshakeWindow::check(all.handshake, 0).context(context)?,
        ),
    })
}

/// As [`check_server_capacities`], for a client.
fn check_client_capacities(
    grant: Grant<ClientCryptoReceiveCapacities>,
) -> Result<CryptoReceiveCapacities, InvalidEndpointConfigError> {
    let context = CryptoReceiveCapacitySnafu {
        role: EndpointRole::Client,
    };
    Ok(match grant {
        Grant::Initial(bytes) => CryptoReceiveCapacities::client_initial(
            InitialWindow::check(bytes, 0).context(context)?,
        ),
        Grant::All(all) => CryptoReceiveCapacities::client_windows(
            InitialWindow::check(all.initial, 0).context(context)?,
            HandshakeWindow::check(all.handshake, 0).context(context)?,
            OneRttWindow::check(all.one_rtt, 0).context(context)?,
        ),
    })
}

/// `thresholds` checked against the precision of the
/// endpoint's clock: they may have been made against another.
pub(crate) fn thresholds_against_clock(
    thresholds: &LossThresholds,
    clock: &impl nitori_clock::MonotonicClock,
) -> Result<LossThresholds, GranularityBelowClockError> {
    LossThresholds::new(
        thresholds.packet_threshold(),
        thresholds.time_threshold(),
        thresholds.granularity(),
        clock.timer_granularity(),
    )
}

/// Checks the versions a server offers in Version Negotiation packets:
/// versions `recognizer` accepts, and no reserved version.
pub(crate) fn check_offered_versions<R: VersionRecognizer>(
    recognizer: &R,
    versions: &[Version],
) -> Result<(), OfferedVersionsError> {
    for &version in versions {
        ensure!(!is_reserved_version(version), ReservedSnafu { version });
        ensure!(
            recognizer.recognize(version).is_some(),
            UnsupportedSnafu { version }
        );
    }
    Ok(())
}

/// Checks `fully_deployed_versions`: rejects `Version::NEGOTIATION` and
/// reserved versions (`0x?a?a?a?a`), without requiring versions to be
/// recognized by the local endpoint.
pub(crate) fn check_fully_deployed_versions(
    versions: &[Version],
) -> Result<(), FullyDeployedVersionsError> {
    for &version in versions {
        ensure!(version != Version::NEGOTIATION, DeployedNegotiationSnafu);
        ensure!(
            !is_reserved_version(version),
            DeployedReservedSnafu { version }
        );
    }
    Ok(())
}

/// Which role's configuration failed a check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EndpointRole {
    /// The server role's.
    Server,
    /// The client role's.
    Client,
}

/// A configuration of an endpoint whose values do not agree with one
/// another.
#[derive(Debug, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum InvalidEndpointConfigError {
    /// The versions a server offers in Version Negotiation packets.
    #[snafu(display("versions to offer"))]
    OfferedVersions {
        /// Which version does not belong.
        source: OfferedVersionsError,
    },
    /// The fully deployed versions configured for the server.
    #[snafu(display("fully deployed versions"))]
    FullyDeployedVersions {
        /// Which version does not belong.
        source: FullyDeployedVersionsError,
    },
    /// The capacity of a level of CRYPTO data is below QUIC's minimum.
    #[snafu(display("CRYPTO receive capacity of the {role:?} role"))]
    CryptoReceiveCapacity {
        /// The role whose configuration it is.
        role: EndpointRole,
        /// The level, its capacity, and what it needs.
        source: CryptoCapacityError,
    },
}

/// A list of fully deployed versions containing invalid entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum FullyDeployedVersionsError {
    /// The list contains the Version Negotiation sentinel `0x00000000`.
    #[snafu(display("version 0x00000000 is the Version Negotiation sentinel"))]
    DeployedNegotiation,
    /// The list holds a reserved version (`0x?a?a?a?a`).
    #[snafu(display("version {:#010x} is reserved", version.get()))]
    DeployedReserved {
        /// The version.
        version: Version,
    },
}

/// A list of versions to offer in Version Negotiation packets that does not
/// hold only versions the endpoint accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(visibility(pub(crate)))]
pub enum OfferedVersionsError {
    /// The list holds a version routing does not support: a client using it
    /// would discard the Version Negotiation packet (RFC 9000 §6.2).
    #[snafu(display("version {:#010x} is not supported", version.get()))]
    Unsupported {
        /// The version.
        version: Version,
    },
    /// The list holds a reserved version; the endpoint adds one of its own
    /// to each packet (RFC 9000 §6.3).
    #[snafu(display("version {:#010x} is reserved", version.get()))]
    Reserved {
        /// The version.
        version: Version,
    },
}

/// What the host declares about a binding when it adds it: what holds for
/// every link of the binding.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BindingDeclarations {
    /// Whether the transport itself has validated the peer's address of
    /// every link of the binding, so that the first logical link of a new
    /// connection on it starts validated; `false` for UDP.
    pub transport_validated: bool,
    /// The versions a Version Negotiation packet sent on the binding lists;
    /// `None` uses the routing domain's offer.
    pub offered_versions: Option<Vec<Version>>,
    /// All QUIC versions known to be fully deployed on this binding
    /// ([RFC 9368 §4]); `None` falls back to the domain's
    /// `fully_deployed_versions`, then to `offered_versions`.
    pub fully_deployed_versions: Option<Vec<Version>>,
}
