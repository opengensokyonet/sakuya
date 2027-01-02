//! Outgoing links and connections.
//!
//! [`BindingHandle::connect_link`](crate::endpoint::BindingHandle::connect_link)
//! and [`BindingHandle::dispatched_link`](crate::endpoint::BindingHandle::dispatched_link)
//! return an [`OutgoingLink`]. The application can choose the client
//! configuration and server name after obtaining the link.
//!
//! [`Outgoing::start`] registers the first local connection ID, takes an
//! address validation token from the selected store and makes the connection.

use crate::connection::RegisterFirstLocalError;
use alloc::sync::Arc;
use core::fmt;
use nitori_crypto::{Random as _, RandomError};
use sakuya_connection::connection_id::local::ConnectionIdGenerationError;
use sakuya_connection::{
    v1::handshake::Started,
    v1::{
        address_token::fits_initial_packet, amplification::AddressValidation,
        first_flight::FirstFlight, handshake_done::ClientOnlyStart, input::InitialPathReceiver,
        link::LinkFacts,
    },
};
use sakuya_link::Link as _;
use sakuya_recovery_v1::loss::GranularityBelowClockError;
use sakuya_wire_v1::connection_id::ConnectionId;
#[cfg(any(test, feature = "test-util"))]
use snafu::Snafu;

use crate::{
    choices::{ConnectionDatagramReceiver, EndpointChoices, LinkOf, ZeroLengthOccupancyOf},
    client_token::{AddressTokenStore, KeyedAddressTokenSink},
    config::thresholds_against_clock,
    connection::{make_connection, register_first_local},
    domain::Domain,
    endpoint::{BindingStoppedError, EndpointClosedError, receive_area_capacity},
    part::{ConnectionFacts, CoreFacts, EndpointRootConfig, PartConfigs},
    role::ConnectingClientRole,
    zero_length::{ZeroLengthLocalCidInUseError, ZeroLengthLocals as _},
};

/// The configuration for client role `C` on an endpoint of choices `E`.
pub type ClientConfigOf<C, E> = crate::config::ClientConfig<
    <C as ConnectingClientRole<E>>::Choices,
    <C as ConnectingClientRole<E>>::Parts,
    <C as ConnectingClientRole<E>>::AddressTokens,
    <C as ConnectingClientRole<E>>::RetryPolicy,
>;

/// The length of the destination connection ID a client chooses for its
/// first Initial: the shortest QUIC version 1 allows (RFC 9000 §7.2).
const INITIAL_DCID_LEN: usize = 8;

/// A link held for an outgoing connection, before the host chooses the
/// client's configuration. Holding it keeps the link in use. It does not
/// register a connection ID or take a token.
pub struct OutgoingLink<E: EndpointChoices> {
    domain: Arc<Domain<E>>,
    link: LinkOf<E>,
}

impl<E: EndpointChoices> OutgoingLink<E> {
    pub(crate) fn new(domain: Arc<Domain<E>>, link: LinkOf<E>) -> Self {
        Self { domain, link }
    }

    /// The link supplied by the original binding.
    pub fn link(&self) -> &LinkOf<E> {
        &self.link
    }

    /// Chooses the client role and moves the given configuration into an
    /// outgoing connection on this link. [`Outgoing::start`] checks the
    /// original binding, endpoint and timer granularity before registering.
    ///
    /// `server_name` is the key of the server's address validation tokens in
    /// the configuration's store. The endpoint does not give it to the
    /// handshake.
    pub fn configure<C: ConnectingClientRole<E>>(
        self,
        config: ClientConfigOf<C, E>,
        server_name: <C::AddressTokens as AddressTokenStore>::ServerName,
    ) -> Outgoing<E, C> {
        Outgoing {
            domain: self.domain,
            config,
            link: self.link,
            server_name,
            zero_length: None,
            initial_dcid: None,
        }
    }
}

impl<E: EndpointChoices> fmt::Debug for OutgoingLink<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutgoingLink")
            .field("link", &self.link)
            .finish_non_exhaustive()
    }
}

/// A connection a client is about to start, over a link it took, before
/// the application starts it or drops it.
pub struct Outgoing<E: EndpointChoices, C: ConnectingClientRole<E>> {
    domain: Arc<Domain<E>>,
    config: ClientConfigOf<C, E>,
    link: LinkOf<E>,
    server_name: <C::AddressTokens as AddressTokenStore>::ServerName,
    zero_length: Option<ZeroLengthOccupancyOf<E>>,
    initial_dcid: Option<ConnectionId>,
}

impl<E: EndpointChoices, C: ConnectingClientRole<E>> Outgoing<E, C> {
    /// The link the connection will start over.
    pub fn link(&self) -> &LinkOf<E> {
        &self.link
    }

    /// The configuration the connection will be made with.
    pub fn config(&self) -> &ClientConfigOf<C, E> {
        &self.config
    }

    /// The configuration the connection will be made with, to change.
    pub fn config_mut(&mut self) -> &mut ClientConfigOf<C, E> {
        &mut self.config
    }

    /// Makes the connection use zero-length local connection IDs on the
    /// local end of its link, which it then occupies until it ends or this
    /// outgoing connection is dropped.
    ///
    /// # Errors
    ///
    /// [`ZeroLengthLocalCidInUseError`] when another connection occupies
    /// that local end.
    pub fn use_zero_length_local_cid(&mut self) -> Result<(), ZeroLengthLocalCidInUseError> {
        if self.zero_length.is_none() {
            let local = self.link.id().local.clone();
            self.zero_length = Some(self.domain.zero_length.occupy(local)?);
        }
        Ok(())
    }

    /// Replaces the destination connection ID of the client's first Initial,
    /// which the endpoint otherwise draws at random when the connection
    /// starts. Only for tests: a deployment must not choose a predictable
    /// one (RFC 9000 §7.2).
    ///
    /// # Errors
    ///
    /// [`InitialDcidLengthError`] when `dcid` is not 8 to 20 bytes long.
    #[cfg(any(test, feature = "test-util"))]
    pub fn set_initial_dcid(&mut self, dcid: ConnectionId) -> Result<(), InitialDcidLengthError> {
        let length = dcid.as_bytes().len();
        snafu::ensure!(
            (INITIAL_DCID_LEN..=20).contains(&length),
            InitialDcidLengthSnafu { length }
        );
        self.initial_dcid = Some(dcid);
        Ok(())
    }

    /// Starts the connection: chooses the destination connection ID of its
    /// first Initial, generates and registers its first local connection
    /// ID, takes a token for the server name from the configuration's store
    /// of address validation tokens, then returns [`Started`]. Drive the
    /// handshake alongside the transport. The client handshake supplies
    /// the ClientHello before the driver can send the first Initial.
    /// A [shared driver](sakuya_connection::shared::SharedState)
    /// also gives the application access through handles.
    ///
    /// The token, which every Initial packet of the connection carries, is
    /// not put back into the store whatever becomes of the connection
    /// (RFC 9000 §8.1.3); one too long to leave room in an Initial packet is
    /// dropped. The tokens the server gives go into a clone of the store,
    /// under the same server name.
    ///
    /// # Errors
    ///
    /// [`StartOutgoingError`] ends the attempt if the first local ID cannot
    /// be generated. An incompatible link for the advertised QUIC Bit capability,
    /// a closed endpoint, a stopped original binding driver,
    /// a timer granularity finer than its
    /// clock, or failure to draw the initial destination ID returns the
    /// outgoing connection with nothing registered.
    #[expect(
        clippy::result_large_err,
        reason = "return the configured attempt to its owner without allocating"
    )]
    pub fn start(mut self) -> Result<Started<C::Composition>, StartOutgoingError<Self>> {
        let stopped = self.link.binding_stopped();
        if self.domain.is_closed() {
            return Err(StartOutgoingError::EndpointClosed {
                input: self,
                source: EndpointClosedError,
            });
        }
        if stopped {
            return Err(StartOutgoingError::BindingStopped {
                input: self,
                source: BindingStoppedError,
            });
        }
        let accepts_clear = C::Parts::requires_clear_quic_bit_reception(&self.config.parts);
        if accepts_clear && !self.link.allows_any_first_byte() {
            return Err(StartOutgoingError::IncompatibleQuicBit {
                input: self,
                source: sakuya_connection::protocol::IncompatibleQuicBitError,
            });
        }

        let loss_thresholds =
            match thresholds_against_clock(self.config.loss_thresholds(), &self.domain.clock) {
                Ok(thresholds) => thresholds,
                Err(source) => {
                    return Err(StartOutgoingError::TimerGranularity {
                        input: self,
                        source,
                    });
                }
            };
        let client_dcid = match self.initial_dcid {
            Some(dcid) => dcid,
            None => match random_initial_dcid(&self.domain) {
                Ok(dcid) => dcid,
                Err(source) => {
                    return Err(StartOutgoingError::Random {
                        input: self,
                        source,
                    });
                }
            },
        };
        let receiver = ConnectionDatagramReceiver::<E>::new(receive_area_capacity(
            self.config.receive_queue_byte_capacity,
        ));
        // invariant: the capacity is within the bound a queue can have.
        let mut receiver = receiver.expect("the capacity is within the bound");
        let original_version = C::Parts::original_version(&self.config.parts);
        let route_versions = C::Parts::route_versions(&self.config.parts);
        receiver.accepts_clear = accepts_clear;
        let first_local = match register_first_local(
            &self.domain,
            &mut receiver,
            &self.link,
            &mut self.zero_length,
            route_versions,
        ) {
            Ok(first_local) => first_local,
            Err(RegisterFirstLocalError::Closed { source }) => {
                return Err(StartOutgoingError::EndpointClosed {
                    input: self,
                    source,
                });
            }
            Err(RegisterFirstLocalError::BindingStopped { source }) => {
                return Err(StartOutgoingError::BindingStopped {
                    input: self,
                    source,
                });
            }
            Err(RegisterFirstLocalError::Generation { source }) => {
                return Err(StartOutgoingError::FirstLocalConnectionId { source });
            }
        };
        let Self {
            domain,
            config,
            link,
            server_name,
            zero_length: _,
            initial_dcid: _,
        } = self;
        let token = config
            .address_tokens
            .take(&server_name, original_version)
            .filter(|token| {
                fits_initial_packet(token.len(), client_dcid.len(), first_local.id.id().len())
            })
            .unwrap_or_default();
        let sink = KeyedAddressTokenSink::new(config.address_tokens.clone(), server_name);
        let core = CoreFacts {
            link,
            crypto: domain.crypto.clone(),
            side: ClientOnlyStart::new(token, sink, config.retry_policy.clone()),
            client_dcid,
            original_destination_connection_id: None,
            first_link: LinkFacts {
                validation: AddressValidation::Validated,
            },
            crypto_receive: config.checked_crypto_receive(),
            loss_thresholds,
            first_flight: FirstFlight::Datagrams(Vec::new()),
            initial_receiver: InitialPathReceiver::new(receiver),
            initial_destination_registration: None,
            reset_token_registry: domain.reset_tokens.clone(),
            first_local_connection_id: first_local.id,
            local_connection_id_issuer: first_local.issuer,
        };
        Ok(make_connection::<C::Parts, C::Composition>(
            domain.clock.clone(),
            config.parts,
            ConnectionFacts::outgoing(&core, original_version),
            core,
        ))
    }
}

/// A destination connection ID for a client's first Initial, from the
/// endpoint's random source.
fn random_initial_dcid<E: EndpointChoices>(
    domain: &Domain<E>,
) -> Result<ConnectionId, RandomError> {
    let bytes = domain.random.random::<INITIAL_DCID_LEN>()?;
    // invariant: eight bytes are within the length of a connection ID.
    Ok(ConnectionId::try_from(&bytes[..]).expect("eight bytes make a connection ID"))
}

/// An outgoing connection could not be started. Failure to generate its
/// first local ID ends the attempt. Other errors return the outgoing connection.
pub enum StartOutgoingError<H> {
    /// The attempt ended before a first non-empty local ID could be registered.
    FirstLocalConnectionId {
        /// The permanent reason issuance stopped.
        source: ConnectionIdGenerationError,
    },
    /// The endpoint has been closed.
    EndpointClosed {
        /// The original client startup input.
        input: H,
        /// The endpoint's closing.
        source: EndpointClosedError,
    },
    /// The original binding driver stopped before the connection started.
    BindingStopped {
        /// The client startup input with its original link.
        input: H,
        /// Why the link no longer receives.
        source: BindingStoppedError,
    },
    /// This connection requires a link accepting both QUIC Bit values.
    IncompatibleQuicBit {
        /// The original, reusable input.
        input: H,
        /// Why the link is incompatible.
        source: sakuya_connection::protocol::IncompatibleQuicBitError,
    },
    /// The timer granularity of the loss detection thresholds in the
    /// configuration is finer than the endpoint's clock (RFC 9002 §6.1.2).
    TimerGranularity {
        /// The original client startup input.
        input: H,
        /// The granularity and the clock's.
        source: GranularityBelowClockError,
    },
    /// The endpoint's random source gave no destination connection ID for
    /// the first Initial.
    Random {
        /// The original client startup input.
        input: H,
        /// The random source's failure.
        source: RandomError,
    },
}

impl<H> fmt::Debug for StartOutgoingError<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, source): (_, &dyn fmt::Debug) = match self {
            Self::FirstLocalConnectionId { source } => ("FirstLocalConnectionId", source),
            Self::EndpointClosed { source, .. } => ("EndpointClosed", source),
            Self::BindingStopped { source, .. } => ("BindingStopped", source),
            Self::IncompatibleQuicBit { source, .. } => ("IncompatibleQuicBit", source),
            Self::TimerGranularity { source, .. } => ("TimerGranularity", source),
            Self::Random { source, .. } => ("Random", source),
        };
        f.debug_struct(name)
            .field("source", source)
            .finish_non_exhaustive()
    }
}

impl<H> fmt::Display for StartOutgoingError<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the outgoing connection was not started")
    }
}

impl<H> core::error::Error for StartOutgoingError<H> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::FirstLocalConnectionId { source } => Some(source),
            Self::EndpointClosed { source, .. } => Some(source),
            Self::BindingStopped { source, .. } => Some(source),
            Self::IncompatibleQuicBit { source, .. } => Some(source),
            Self::TimerGranularity { source, .. } => Some(source),
            Self::Random { source, .. } => Some(source),
        }
    }
}

impl<E: EndpointChoices, C: ConnectingClientRole<E>> fmt::Debug for Outgoing<E, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Outgoing")
            .field("link", &self.link)
            .field("zero_length", &self.zero_length.is_some())
            .finish_non_exhaustive()
    }
}

/// The destination connection ID of a client's first Initial is not 8 to
/// 20 bytes long (RFC 9000 §7.2, §17.2).
#[cfg(any(test, feature = "test-util"))]
#[cfg_attr(
    feature = "test-util",
    doc = r"
```compile_fail,E0616
use sakuya_endpoint_v1::outgoing::InitialDcidLengthError;
fn inspect(error: &InitialDcidLengthError) {
    let _ = error.length;
}
```
"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("an initial destination connection ID of {length} bytes is not 8 to 20 bytes"))]
pub struct InitialDcidLengthError {
    length: usize,
}

#[cfg(any(test, feature = "test-util"))]
impl InitialDcidLengthError {
    /// The length in bytes of the rejected destination connection ID.
    #[must_use]
    pub const fn length(&self) -> usize {
        self.length
    }
}
