//! Starting normal I/O on an incoming attempt.

use super::{
    receiving::{MessageRead, PrereadInput},
    registered::ReadyInput,
    *,
};
use crate::{
    address_token::{AddressTokens, DatedNewTokenIssuer, NewTokenAddress},
    choices::{ReaderKind, ZeroLengthOccupancyOf},
    config::{PreferredAddressConfig, encodes_no_address, thresholds_against_clock},
    connection::{RegisterFirstLocalError, make_connection, register_first_local},
    endpoint::BindingStoppedError,
    part::{ConnectionFacts, CoreFacts, EndpointRootConfig, PartConfigs},
    zero_length::{ZeroLengthLocalCidInUseError, ZeroLengthLocals as _},
};
use sakuya_connection::{
    connection_id::local::ConnectionIdGenerationError,
    v1::{
        amplification::AddressValidation, handshake::Started, input::InitialPathReceiver,
        link::LinkFacts, new_token::ServerOnlyStart,
    },
};
use sakuya_recovery_v1::loss::GranularityBelowClockError;
use sakuya_wire_v1::header::VersionRecognizer as _;

/// What the host chose about the connection's own connection IDs. It goes
/// with the attempt until the attempt starts.
pub(super) struct LocalIdChoices<E: EndpointChoices> {
    /// The hold on the link's local end for zero-length connection IDs.
    zero_length: Option<ZeroLengthOccupancyOf<E>>,
    /// The connection ID generator the connection is made with, instead of
    /// one made from the endpoint's configuration.
    generator: Option<E::ConnectionIds>,
}

impl<E: EndpointChoices> LocalIdChoices<E> {
    /// Nothing chosen: the connection generates its IDs by the endpoint's
    /// configuration.
    pub(super) fn new() -> Self {
        Self {
            zero_length: None,
            generator: None,
        }
    }
}

/// An attempt that can start: it has an Initial, and no reader is in the
/// middle of its first message.
pub(super) trait StartSource<E: EndpointChoices, S: AcceptingServerRole<E>>: Sized {
    fn registered(&mut self) -> Registered<'_, E, S::Tokens>;
    fn into_first_flight(self) -> StartingFlight<E, S>;
}

/// The parts of an attempt that a failed start leaves as they were.
pub(super) struct Registered<'a, E: EndpointChoices, Tk> {
    pub(super) route: &'a mut RegisteredRoute<E, Tk>,
    pub(super) local_ids: &'a mut LocalIdChoices<E>,
}

/// What a started attempt gives to its connection.
pub(super) struct StartingFlight<E: EndpointChoices, S: AcceptingServerRole<E>> {
    pub(super) route: RegisteredRoute<E, S::Tokens>,
    pub(super) first_flight: FirstFlightOf<E, S>,
}

/// The datagrams for the connection, which stop counting in the quota of
/// the incoming attempts.
fn datagrams<E: EndpointChoices, S: AcceptingServerRole<E>>(
    taken: Vec<TakenDatagram<E>>,
) -> FirstFlightOf<E, S> {
    FirstFlight::Datagrams(taken.into_iter().map(|taken| taken.datagram).collect())
}

impl<E: EndpointChoices, S: AcceptingServerRole<E>> StartSource<E, S> for ReadyInput<E, S::Tokens> {
    fn registered(&mut self) -> Registered<'_, E, S::Tokens> {
        Registered {
            route: &mut self.route,
            local_ids: &mut self.local_ids,
        }
    }

    fn into_first_flight(self) -> StartingFlight<E, S> {
        StartingFlight {
            route: self.route,
            first_flight: datagrams::<E, S>(self.datagrams),
        }
    }
}

impl<E: EndpointChoices, S: AcceptingServerRole<E>> StartSource<E, S>
    for PrereadInput<E, S, MessageRead>
{
    fn registered(&mut self) -> Registered<'_, E, S::Tokens> {
        Registered {
            route: &mut self.route,
            local_ids: &mut self.local_ids,
        }
    }

    fn into_first_flight(self) -> StartingFlight<E, S> {
        StartingFlight {
            route: self.route,
            first_flight: match self.flight {
                IncomingFlight::Taken(taken) => datagrams::<E, S>(taken),
                IncomingFlight::Read(state) => FirstFlight::Read(*state),
            },
        }
    }
}

impl<E: EndpointChoices, Tk> Registered<'_, E, Tk> {
    fn use_zero_length_local_cid(self) -> Result<(), ZeroLengthLocalCidInUseError> {
        if self.local_ids.zero_length.is_none() {
            let local = self.route.link.id().local.clone();
            self.local_ids.zero_length = Some(self.route.domain.zero_length.occupy(local)?);
        }
        Ok(())
    }
}

impl<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> ReadyInput<E, Tk> {
    /// Makes the connection use zero-length local connection IDs on the
    /// local end of its link, which it then occupies until it ends or this
    /// input is dropped. Reading before deciding keeps this choice.
    ///
    /// # Errors
    ///
    /// [`ZeroLengthLocalCidInUseError`] when another connection occupies
    /// that local end.
    pub fn use_zero_length_local_cid(&mut self) -> Result<(), ZeroLengthLocalCidInUseError> {
        Registered {
            route: &mut self.route,
            local_ids: &mut self.local_ids,
        }
        .use_zero_length_local_cid()
    }

    /// Makes the connection generate its connection IDs with `generator`
    /// instead of one made from the endpoint's configuration: its first
    /// local connection ID at startup, and those it issues later.
    ///
    /// It is an experiment, for a server behind a Relay that forwards
    /// without encapsulation: the Relay must know each connection ID before
    /// the server issues it.
    #[cfg(feature = "passthrough_experiment")]
    pub fn use_connection_ids(&mut self, generator: E::ConnectionIds) {
        self.local_ids.generator = Some(generator);
    }

    /// Enable ordinary I/O by registering the server's first local
    /// connection ID, with the configuration `config` of the connection.
    /// Returns the driver and unique handshake authority together in
    /// [`Started`]. Drive the handshake alongside the transport.
    /// A [shared driver](sakuya_connection::shared::SharedConnection)
    /// also gives the application access through handles.
    ///
    /// Bound how long the handshake may take. The Initial packet that led
    /// here was not opened yet, and the connection does not end by itself if
    /// neither it nor a later one can be: the idle timeout starts only when a
    /// packet is processed.
    ///
    /// # Errors
    ///
    /// [`StartIncomingError`]. An incompatible first link for the advertised QUIC Bit
    /// capability, a closed endpoint, a stopped original binding
    /// driver, a timer granularity finer than the endpoint's clock, and a
    /// required address that is missing or goes with a zero-length ID return
    /// this input, with its registration, and `config`: the host can start
    /// it again with either one changed, or refuse it. The attempt ends if
    /// the first connection ID or the one for a required preferred address
    /// cannot be generated.
    #[expect(
        clippy::result_large_err,
        clippy::type_complexity,
        reason = "the error gives the input and the configuration back by value"
    )]
    pub fn start<S: AcceptingServerRole<E, Tokens = Tk>>(
        self,
        config: ServerConfigOf<E, S>,
    ) -> Result<Started<S::Composition>, StartIncomingError<Self, ServerConfigOf<E, S>>> {
        start::<E, S, Self>(self, config)
    }
}

impl<E: EndpointChoices, S: AcceptingServerRole<E>> PrereadInput<E, S, MessageRead> {
    /// Makes the connection use zero-length local connection IDs on the
    /// local end of its link, which it then occupies until it ends or this
    /// input is dropped.
    ///
    /// # Errors
    ///
    /// [`ZeroLengthLocalCidInUseError`] when another connection occupies
    /// that local end.
    pub fn use_zero_length_local_cid(&mut self) -> Result<(), ZeroLengthLocalCidInUseError> {
        Registered {
            route: &mut self.route,
            local_ids: &mut self.local_ids,
        }
        .use_zero_length_local_cid()
    }

    /// Makes the connection generate its connection IDs with `generator`
    /// instead of one made from the endpoint's configuration: its first
    /// local connection ID at startup, and those it issues later.
    ///
    /// It is an experiment, for a server behind a Relay that forwards
    /// without encapsulation: the Relay must know each connection ID before
    /// the server issues it.
    #[cfg(feature = "passthrough_experiment")]
    pub fn use_connection_ids(&mut self, generator: E::ConnectionIds) {
        self.local_ids.generator = Some(generator);
    }

    /// Enable ordinary I/O by registering the server's first local
    /// connection ID, with the configuration `config` of the connection.
    /// Returns the driver and unique handshake authority together in
    /// [`Started`]. Drive the handshake alongside the transport.
    /// A [shared driver](sakuya_connection::shared::SharedConnection)
    /// also gives the application access through handles.
    ///
    /// A strict connection removes clear 0-RTT packets from the held inputs.
    /// It resumes from the set Initials alone, keeping a recorded ClientHello
    /// when their ordered CRYPTO bytes supply it. The Initial window is the larger one of
    /// `config` and of [`settings`](Self::settings). Its limits on the packets
    /// that wait for keys are those of `config`, higher or lower than during
    /// the reading: the packets held already stay and count toward them, and
    /// a new one is kept only when there is room for it.
    ///
    /// # Errors
    ///
    /// [`StartIncomingError`]. An incompatible first link for the advertised QUIC Bit
    /// capability, a closed endpoint, a stopped original binding
    /// driver, a timer granularity finer than the endpoint's clock, and a
    /// required address that is missing or goes with a zero-length ID return
    /// this input, with its registration, and `config`: the host can start
    /// it again with either one changed, or refuse it. The attempt ends if
    /// the first connection ID or the one for a required preferred address
    /// cannot be generated.
    #[expect(
        clippy::result_large_err,
        clippy::type_complexity,
        reason = "the error gives the input and the configuration back by value"
    )]
    pub fn start(
        self,
        config: ServerConfigOf<E, S>,
    ) -> Result<Started<S::Composition>, StartIncomingError<Self, ServerConfigOf<E, S>>> {
        start::<E, S, Self>(self, config)
    }
}

#[expect(
    clippy::result_large_err,
    clippy::type_complexity,
    reason = "the error gives the input and the configuration back by value"
)]
fn start<E: EndpointChoices, S: AcceptingServerRole<E>, H: StartSource<E, S>>(
    mut input: H,
    config: ServerConfigOf<E, S>,
) -> Result<Started<S::Composition>, StartIncomingError<H, ServerConfigOf<E, S>>> {
    let Registered { route, local_ids } = input.registered();
    let stopped = route.link.binding_stopped();
    if route.domain.is_closed() {
        return Err(StartIncomingError::EndpointClosed {
            input,
            config,
            source: EndpointClosedError,
        });
    }
    if stopped {
        return Err(StartIncomingError::BindingStopped {
            input,
            config,
            source: BindingStoppedError,
        });
    }
    let accepts_clear = S::Parts::requires_clear_quic_bit_reception(&config.parts);
    if accepts_clear && !route.link.allows_any_first_byte() {
        return Err(StartIncomingError::IncompatibleQuicBit {
            input,
            config,
            source: sakuya_connection::protocol::IncompatibleQuicBitError,
        });
    }

    let loss_thresholds =
        match thresholds_against_clock(config.loss_thresholds(), &route.domain.clock) {
            Ok(thresholds) => thresholds,
            Err(source) => {
                return Err(StartIncomingError::TimerGranularity {
                    input,
                    config,
                    source,
                });
            }
        };
    let link = route.link.clone();
    let recognizer = E::VersionRecognizer::default();
    let mut route_versions = S::Parts::route_versions(&config.parts);
    let mut push_version = |version: Version| {
        if !route_versions.contains(&version) {
            route_versions.push(version);
        }
    };
    push_version(route.facts.version);
    let births = &route.domain.births;
    let declarations = route.declarations.as_deref();
    for &version in births
        .offered_versions(declarations)
        .iter()
        .chain(births.fully_deployed_versions(declarations).as_slice())
    {
        if recognizer.recognize(version).is_some() {
            push_version(version);
        }
    }
    let preferred = match (local_ids.zero_length.is_some(), config.preferred_address) {
        (true, Some(PreferredAddressConfig::Required(_))) => {
            return Err(StartIncomingError::RequiredAddressWithZeroLength { input, config });
        }
        (true, _) => None,
        (false, Some(PreferredAddressConfig::Required(addresses)))
            if encodes_no_address(&addresses) =>
        {
            return Err(StartIncomingError::RequiredAddressMissing { input, config });
        }
        (false, Some(PreferredAddressConfig::BestEffort(addresses)))
            if encodes_no_address(&addresses) =>
        {
            None
        }
        (false, configured) => configured,
    };
    route.receiver.accepts_clear = accepts_clear;
    let mut first_local = match register_first_local(
        &route.domain,
        &mut route.receiver,
        &link,
        &mut local_ids.zero_length,
        &mut local_ids.generator,
        route_versions,
    ) {
        Ok(first_local) => first_local,
        Err(RegisterFirstLocalError::Closed { source }) => {
            return Err(StartIncomingError::EndpointClosed {
                input,
                config,
                source,
            });
        }
        Err(RegisterFirstLocalError::BindingStopped { source }) => {
            return Err(StartIncomingError::BindingStopped {
                input,
                config,
                source,
            });
        }
        Err(RegisterFirstLocalError::Generation { source }) => {
            return Err(StartIncomingError::FirstLocalConnectionId { source });
        }
    };
    if let Some(preferred) = preferred {
        let addresses = match preferred {
            PreferredAddressConfig::Required(addresses)
            | PreferredAddressConfig::BestEffort(addresses) => addresses,
        };
        if let Err(source) = first_local.issuer.prepare_preferred_address(addresses)
            && matches!(preferred, PreferredAddressConfig::Required(_))
        {
            // Drop both the incoming registration and the new handshake ID.
            return Err(StartIncomingError::PreferredAddressConnectionId { source });
        }
    }
    // From here the receiver is the connection's, which judges what it
    // reads: the client may now change its address. The registration it
    // was found by stays in place and goes to the connection by itself.
    let initial_destination_registration = route.receiver.leave_incoming(ReaderKind::Connection);
    let StartingFlight {
        route:
            RegisteredRoute {
                domain,
                receiver,
                facts,
                version,
                client_dcid,
                client_scid,
                declarations,
                tokens,
                ..
            },
        first_flight,
    } = input.into_first_flight();
    let (validation, original_destination_connection_id) = match facts.token {
        ReturnedToken::Retry { original_dcid, .. } => {
            (AddressValidation::Validated, Some(original_dcid))
        }
        ReturnedToken::NewToken(NewTokenAddress::Validated) => (AddressValidation::Validated, None),
        _ if declarations.as_ref().is_some_and(|d| d.transport_validated) => {
            (AddressValidation::Validated, None)
        }
        _ => (AddressValidation::NotValidated, None),
    };
    let core = CoreFacts {
        link,
        side: ServerOnlyStart::new(DatedNewTokenIssuer::new(
            tokens.new_token_issuer(),
            Arc::clone(&domain.wall_clock),
        )),
        crypto: domain.crypto.clone(),
        client_dcid,
        original_destination_connection_id,
        first_link: LinkFacts { validation },
        crypto_receive: config.checked_crypto_receive(),
        loss_thresholds,
        first_flight,
        initial_receiver: InitialPathReceiver::new(receiver),
        initial_destination_registration,
        reset_token_registry: domain.reset_tokens.clone(),
        first_local_connection_id: first_local.id,
        local_connection_id_issuer: first_local.issuer,
    };
    Ok(make_connection::<S::Parts, S::Composition>(
        domain.clock.clone(),
        config.parts,
        ConnectionFacts::incoming(
            &core,
            client_scid,
            version.tag,
            domain
                .births
                .fully_deployed_versions(declarations.as_deref())
                .clone(),
        ),
        core,
    ))
}

/// Server I/O could not start. Configuration and endpoint errors return the
/// original input `H` and the configuration `C` given to start it with.
/// Connection ID generation failures release both.
pub enum StartIncomingError<H, C> {
    /// The configuration requires the connection to state a preferred
    /// address, but the connection uses zero-length connection IDs, with
    /// which a server cannot state one (RFC 9000 §18.2).
    RequiredAddressWithZeroLength {
        /// The input, before local ID generation or registration.
        input: H,
        /// The configuration.
        config: C,
    },
    /// The configuration requires the connection to state a preferred
    /// address, but every address it gives is all zeros with port zero,
    /// which stands for a missing family (RFC 9000 §18.2).
    RequiredAddressMissing {
        /// The input, before local ID generation or registration.
        input: H,
        /// The configuration.
        config: C,
    },
    /// The handshake ID was released because the required address lacked an ID.
    PreferredAddressConnectionId {
        /// The permanent reason issuance stopped.
        source: ConnectionIdGenerationError,
    },
    /// The attempt ended before a first non-empty local ID could be registered.
    FirstLocalConnectionId {
        /// The permanent reason issuance stopped.
        source: ConnectionIdGenerationError,
    },
    /// The endpoint has been closed. The connection can still be refused.
    EndpointClosed {
        /// The original input with its registration.
        input: H,
        /// The configuration.
        config: C,
        /// The endpoint's closing.
        source: EndpointClosedError,
    },
    /// The original binding driver stopped before the connection started.
    BindingStopped {
        /// The original input with its link.
        input: H,
        /// The configuration.
        config: C,
        /// Why the link no longer receives.
        source: BindingStoppedError,
    },
    /// This connection requires a link accepting both QUIC Bit values.
    IncompatibleQuicBit {
        /// The original, reusable input.
        input: H,
        /// Original configuration.
        config: C,
        /// Why the link is incompatible.
        source: sakuya_connection::protocol::IncompatibleQuicBitError,
    },
    /// The timer granularity of the loss detection thresholds in the
    /// configuration is finer than the endpoint's clock (RFC 9002 §6.1.2).
    TimerGranularity {
        /// The original input with its registration.
        input: H,
        /// The configuration.
        config: C,
        /// The granularity and the clock's.
        source: GranularityBelowClockError,
    },
}

impl<H, C> fmt::Debug for StartIncomingError<H, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequiredAddressWithZeroLength { .. } => f
                .debug_struct("RequiredAddressWithZeroLength")
                .finish_non_exhaustive(),
            Self::RequiredAddressMissing { .. } => f
                .debug_struct("RequiredAddressMissing")
                .finish_non_exhaustive(),
            Self::PreferredAddressConnectionId { source } => f
                .debug_struct("PreferredAddressConnectionId")
                .field("source", source)
                .finish(),
            Self::FirstLocalConnectionId { source } => f
                .debug_struct("FirstLocalConnectionId")
                .field("source", source)
                .finish(),
            Self::EndpointClosed { source, .. } => f
                .debug_struct("EndpointClosed")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::BindingStopped { source, .. } => f
                .debug_struct("BindingStopped")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::IncompatibleQuicBit { source, .. } => f
                .debug_struct("IncompatibleQuicBit")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::TimerGranularity { source, .. } => f
                .debug_struct("TimerGranularity")
                .field("source", source)
                .finish_non_exhaustive(),
        }
    }
}

impl<H, C> fmt::Display for StartIncomingError<H, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RequiredAddressWithZeroLength { .. } => {
                "a required preferred address needs a non-empty local connection ID"
            }
            Self::RequiredAddressMissing { .. } => {
                "a required preferred address has no address of either family"
            }
            _ => "the server could not start normal I/O",
        })
    }
}

impl<H, C> core::error::Error for StartIncomingError<H, C> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::RequiredAddressWithZeroLength { .. } | Self::RequiredAddressMissing { .. } => {
                None
            }
            Self::FirstLocalConnectionId { source }
            | Self::PreferredAddressConnectionId { source } => Some(source),
            Self::EndpointClosed { source, .. } => Some(source),
            Self::BindingStopped { source, .. } => Some(source),
            Self::IncompatibleQuicBit { source, .. } => Some(source),
            Self::TimerGranularity { source, .. } => Some(source),
        }
    }
}
