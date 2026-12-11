//! The incoming connections a server endpoint gives the application.
//!
//! When a datagram that may start a connection passes the reflow driver's
//! stateless checks, routing publishes a receiver for it and the endpoint
//! puts an incoming connection in a queue: the datagram, its link, the
//! receiver that already takes the client's later datagrams, the facts of
//! the attempt and a clone of the server's connection configuration. The application
//! takes incoming connections from [`Endpoint::incoming`](crate::endpoint::Endpoint::incoming),
//! may replace parts of their configuration, and accepts, retries, refuses
//! or drops each; dropping one refuses it silently and revokes its
//! registration.

use core::{
    convert::Infallible,
    fmt,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use sakuya_connection::protocol::StreamResetsOf;
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use core::future::poll_fn;
use futures_util::Stream;
use kasen_handshake::{clock::Clock as _, server::engine::FirstClientHello};
use nitori_clock::MonotonicClock as _;
use nitori_crypto::RandomError;
use nitori_sync::{SharedState as _, Synchronization as _};
use sakuya_connection::v1::input::LogicalPathDatagramReceiver as _;
use sakuya_connection::{
    connection_driver::{ConnectionDriver, NativeComposition, PartsKeep},
    dispatch::FrameFieldsErrors,
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    start::PartStarts,
    v1::{
        CryptoReceiveBufferOf,
        advancing::HandshakeStart,
        amplification::AddressValidation,
        close_request::CloseRequestCell,
        error::V1ConnectionErrorOf,
        first_flight::{
            FirstFlight, FirstFlightReadState, ReadFirstFlightError, read_first_flight,
        },
        input::{HeldInput, InitialPathReceiver},
        link::LinkFacts,
        new_token::ServerOnlyStart,
    },
};
use sakuya_link::{EcnMarking, Link, OutgoingDatagram};
use sakuya_link::{
    MIN_DATAGRAM_SIZE,
    byte_quota::{ByteCharge, ByteQuota},
};
use sakuya_recovery_v1::loss::GranularityBelowClockError;
use sakuya_stream_v1::connection::TransportImmediateClose;
use sakuya_wire::{
    parts::{Alternative, Lookup},
    version::Version,
};
use sakuya_wire_v1::connection_id::ConnectionId;
use sakuya_wire_v1::frame::{FrameRun, set::FrameSet};
use sakuya_wire_v1::header::{LongPacketType, codec::read_long_header_identity};

use crate::{
    address_token::{AddressTokens as _, DatedNewTokenIssuer, NewTokenAddress},
    choices::{
        ConnectionDatagramReceiver, DatagramOf, EndpointChoices, LinkOf, PeerOf, SharedStateOf,
        SynchronizationOf, ZeroLengthOccupancyOf, claim_copied,
    },
    config::{ServerConnectionConfig, thresholds_against_clock},
    connection::{make_connection, register_first_local},
    domain::{Born, Domain},
    dropped_input::DroppedInputCounts,
    endpoint::EndpointClosedError,
    handshake::ServerHandshakeConfig as _,
    invalid_token::encode_initial_close,
    late_initial::{Answer, GoneWatch, LateInitials},
    part::PartConfigs,
    part::{ConnectionPartsOf, CoreFacts},
    passthrough::{PassthroughHandoff, PassthroughReceiver},
    reflow,
    retry::{EncodeStatelessRetryError, encode_stateless_retry, generate_stateless_scid},
    role::AcceptingServerRole,
    stateless_check::{AdmittedDatagram, IncomingLoad, ReturnedToken},
    v1::ConnectionConfig as V1ConnectionConfig,
    zero_length::{ZeroLengthLocalCidInUseError, ZeroLengthLocals as _},
};

mod initial_arrival;

pub use initial_arrival::{InitialArrivedError, ReflowDriverGoneError};

/// What [`Endpoint::incoming`](crate::endpoint::Endpoint::incoming) gives: a
/// new connection before it is accepted, of a version the server can
/// terminate (`T`) or only parse (`P`).
///
/// An endpoint without versions it only parses has `P` = [`Infallible`],
/// so the item is taken apart with an irrefutable pattern:
/// `let Incoming::Terminable(half) = item;`.
#[derive(Debug)]
pub enum Incoming<T, P = Infallible> {
    /// A connection of a version the server terminates.
    Terminable(T),
    /// A connection of a version the server only parses.
    ParseOnly(P),
}

/// What an incoming connection is known by before it is accepted, from the
/// datagram that started it; nothing in it is authenticated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingFacts<Peer> {
    /// The peer's end of the link the datagram arrived on.
    pub peer: Peer,
    /// The version of the datagram's first packet.
    pub version: Version,
    /// The address validation token the client's Initial returned.
    pub token: ReturnedToken,
    /// Whether the datagram's first packet was 0-RTT rather than Initial.
    pub born_from_zero_rtt: bool,
}

/// A new connection of a version the server terminates, before the
/// application accepts it, retries it, refuses it or drops it.
///
/// Its registration under the client's first destination connection ID is
/// published already: the client's later datagrams for it queue in its
/// receiver, and make no other incoming connection.
pub struct TerminableIncoming<E: EndpointChoices, S: AcceptingServerRole<E>> {
    domain: Arc<Domain<E>>,
    config: ServerConnectionConfig<S::Choices, S::Parts, S::Handshake>,
    receiver: ConnectionDatagramReceiver<E>,
    /// The link the first datagram arrived on.
    link: LinkOf<E>,
    facts: IncomingFacts<PeerOf<E>>,
    client_dcid: ConnectionId,
    client_scid: ConnectionId,
    transport_validated: bool,
    zero_length: Option<ZeroLengthOccupancyOf<E>>,
    /// The first flight so far.
    flight: IncomingFlight<E, S>,
    /// The connection ID generator the connection is made with, instead of
    /// one made from the endpoint's configuration.
    connection_ids: Option<E::ConnectionIds>,
    /// Whether a datagram whose first packet is an Initial is in the first
    /// flight.
    has_initial: bool,
    late: Arc<LateInitials<E>>,
    /// The endpoint's token component, which issues the token of a Retry
    /// sent for this connection; the endpoint validates the token the
    /// client returns with the same component.
    tokens: S::Tokens,
}

/// The first flight of an incoming connection: the datagrams taken from its
/// receiver, or what reading them left.
enum IncomingFlight<E: EndpointChoices, S: AcceptingServerRole<E>> {
    /// The datagrams taken, the first first: they come first in the first
    /// flight, before what the receiver delivers. Each counts in the
    /// endpoint's quota of the datagrams that incoming connections hold,
    /// until the connection takes them up or the first flight is read.
    Taken(Vec<TakenDatagram<E>>),
    /// What reading the first flight left, the first ClientHello in it;
    /// boxed, as it is much larger than the datagrams.
    Read(Box<FirstFlightReadState<S::Choices>>),
}

/// A datagram of the first flight, and what it counts for in the quota of
/// the datagrams that incoming connections hold.
struct TakenDatagram<E: EndpointChoices> {
    datagram: DatagramOf<E>,
    /// Released when the datagram goes on to the connection.
    _charge: ByteCharge,
}

/// How many datagrams an incoming connection born from 0-RTT takes at most
/// before its Initial, the first one included; later ones of the same
/// attempt are dropped (RFC 9000 §5.2.2 lets a server buffer a limited
/// number of 0-RTT packets). It is the default of
/// [`max_held_inputs`](crate::v1::ConnectionConfig::max_held_inputs), as
/// many as the connection holds until it can open them.
const MAX_DATAGRAMS_BEFORE_INITIAL: usize = 16;

impl<E: EndpointChoices, S: AcceptingServerRole<E>> IncomingFlight<E, S> {
    /// Takes `datagram`, counted by `charge`, into the first flight, after
    /// those taken before.
    fn take(&mut self, datagram: DatagramOf<E>, charge: ByteCharge) {
        match self {
            Self::Taken(datagrams) => datagrams.push(TakenDatagram {
                datagram,
                _charge: charge,
            }),
            // invariant: the first flight is read only once a datagram with
            // an Initial was taken, and only those before it are taken here
            Self::Read(_) => unreachable!("nothing is taken once the first flight was read"),
        }
    }

    /// Whether another 0-RTT datagram before the Initial still fits within
    /// [`MAX_DATAGRAMS_BEFORE_INITIAL`].
    fn can_take_before_initial(&self) -> bool {
        matches!(
            self,
            Self::Taken(datagrams) if datagrams.len() < MAX_DATAGRAMS_BEFORE_INITIAL
        )
    }

    /// Takes `datagram`, a datagram of 0-RTT before the Initial, into the
    /// first flight unless [`MAX_DATAGRAMS_BEFORE_INITIAL`] were taken;
    /// drops it otherwise.
    fn take_before_initial(&mut self, datagram: DatagramOf<E>, charge: ByteCharge) {
        if !self.can_take_before_initial() {
            return;
        }
        self.take(datagram, charge);
    }
}

impl<E: EndpointChoices, S: AcceptingServerRole<E>> TerminableIncoming<E, S> {
    /// The incoming connection of what routing published, with a clone of
    /// the server's connection configuration from `config`.
    pub(crate) fn born(
        domain: &Arc<Domain<E>>,
        config: &S::Config,
        late: &Arc<LateInitials<E>>,
        born: Born<E>,
        admitted: AdmittedDatagram,
        charge: ByteCharge,
    ) -> Self {
        let link = born.datagram.link().id();
        let facts = IncomingFacts {
            peer: link.peer.clone(),
            version: born.initial.version(),
            token: admitted.token,
            born_from_zero_rtt: admitted.born_from_zero_rtt,
        };
        Self {
            transport_validated: domain.transport_validated(&link.binding),
            domain: Arc::clone(domain),
            config: config.connection.clone(),
            receiver: born.receiver,
            client_dcid: *born.initial.dcid(),
            client_scid: *born.initial.scid(),
            link: born.datagram.link().clone(),
            flight: IncomingFlight::Taken(vec![TakenDatagram {
                datagram: born.datagram,
                _charge: charge,
            }]),
            connection_ids: None,
            has_initial: !admitted.born_from_zero_rtt,
            facts,
            zero_length: None,
            late: Arc::clone(late),
            tokens: config.tokens.clone(),
        }
    }

    /// What the incoming connection is known by.
    pub fn facts(&self) -> &IncomingFacts<PeerOf<E>> {
        &self.facts
    }

    /// The configuration the connection will be made with: a clone of the
    /// server's connection configuration, which the application may change.
    pub fn config(&self) -> &ServerConnectionConfig<S::Choices, S::Parts, S::Handshake> {
        &self.config
    }

    /// The configuration the connection will be made with, to change.
    pub fn config_mut(
        &mut self,
    ) -> &mut ServerConnectionConfig<S::Choices, S::Parts, S::Handshake> {
        &mut self.config
    }

    /// Makes the connection use zero-length local connection IDs on the
    /// local end of its link, which it then occupies until it ends or this
    /// incoming connection is dropped.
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

    /// Makes the connection generate its connection IDs with `generator`
    /// instead of one made from the endpoint's configuration: its first
    /// local connection ID when it is accepted, and those it issues later.
    ///
    /// It is an experiment, for a server behind a Relay that forwards
    /// without encapsulation: the Relay must know each connection ID before
    /// the server issues it.
    #[cfg(feature = "passthrough_experiment")]
    pub fn use_connection_ids(&mut self, generator: E::ConnectionIds) {
        self.connection_ids = Some(generator);
    }

    /// Accepts the connection: generates and registers its first local
    /// connection ID, then returns the [`ConnectionDriver`] of the role's
    /// composition. The host can wrap it to drive it and take the
    /// application's handles from it
    /// ([`SharedConnection`](sakuya_connection::shared::SharedConnection)).
    ///
    /// # Errors
    ///
    /// [`AcceptIncomingError`], which gives the incoming connection back as
    /// it was: once the endpoint has been closed, when it may still be
    /// refused; when the timer granularity of its loss detection thresholds
    /// is finer than the endpoint's clock, as it may be after its
    /// configuration was replaced.
    #[expect(
        clippy::result_large_err,
        reason = "the error gives the incoming connection back by value"
    )]
    #[expect(
        clippy::type_complexity,
        reason = "the endpoint returns the concrete driver of the role's composition"
    )]
    pub fn accept(
        mut self,
    ) -> Result<
        ConnectionDriver<
            <S::Composition as NativeComposition<S::Choices, ConnectionPartsOf<S::Parts>>>::Composition,
        >,
        AcceptIncomingError<Self>,
    >
    where
        ConnectionPartsOf<S::Parts>: ConnectionErrorsOf
        + PartStarts<S::Choices, ConnectionPartsOf<S::Parts>>
        + PartsKeep<S::Choices, ConnectionPartsOf<S::Parts>>,
{
        if self.domain.is_closed() {
            return Err(AcceptIncomingError::EndpointClosed {
                half: self,
                source: EndpointClosedError,
            });
        }
        let loss_thresholds = match thresholds_against_clock(
            self.config.loss_thresholds(),
            self.domain.clock.timer_granularity(),
        ) {
            Ok(thresholds) => thresholds,
            Err(source) => {
                return Err(AcceptIncomingError::TimerGranularity { half: self, source });
            }
        };
        let link = self.link.clone();
        let first_local = match register_first_local(
            &self.domain,
            &mut self.receiver,
            &link,
            &mut self.zero_length,
            self.connection_ids.take(),
        ) {
            Ok(first_local) => first_local,
            Err(source) => return Err(AcceptIncomingError::EndpointClosed { half: self, source }),
        };
        // From here the receiver is the connection's: what it takes in no
        // longer counts in the quota of the incoming connections, and what
        // it holds already stops counting in it.
        self.receiver.lock().stop_charging();
        let Self {
            domain,
            config,
            receiver,
            link: _,
            facts,
            client_dcid,
            client_scid: _,
            transport_validated,
            zero_length: _,
            flight,
            connection_ids: _,
            has_initial: _,
            late: _,
            tokens,
        } = self;
        let (validation, original_destination_connection_id) = match facts.token {
            ReturnedToken::Retry { original_dcid, .. } => {
                (AddressValidation::Validated, Some(original_dcid))
            }
            ReturnedToken::NewToken(NewTokenAddress::Validated) => {
                (AddressValidation::Validated, None)
            }
            _ if transport_validated => (AddressValidation::Validated, None),
            _ => (AddressValidation::NotValidated, None),
        };
        let handshake = config.handshake();
        let core = CoreFacts {
            side: ServerOnlyStart::new(DatedNewTokenIssuer::new(
                tokens.new_token_issuer(),
                Arc::clone(&domain.wall_clock),
            )),
            crypto: domain.crypto.clone(),
            handshake: HandshakeStart::new(handshake.start(), handshake.limits()),
            client_dcid,
            original_destination_connection_id,
            first_link: LinkFacts { validation },
            crypto_receive: config.checked_crypto_receive(),
            loss_thresholds,
            first_flight: match flight {
                // the datagrams go to the connection, and stop counting in
                // the quota of the incoming connections
                IncomingFlight::Taken(taken) => {
                    FirstFlight::Datagrams(taken.into_iter().map(|taken| taken.datagram).collect())
                }
                IncomingFlight::Read(state) => FirstFlight::Read(*state),
            },
            initial_receiver: InitialPathReceiver::new(receiver),
            reset_token_registry: domain.reset_tokens.clone(),
            first_local_connection_id: first_local.id,
            local_connection_id_issuer: first_local.issuer,
            close_request: CloseRequestCell::new(),
        };
        Ok(make_connection::<S::Choices, S::Parts, S::Composition>(
            domain.clock.clone(),
            config.parts,
            core,
            link,
        ))
    }

    /// Waits until a datagram whose first packet is an Initial arrives for
    /// an incoming connection born from 0-RTT, and gives the incoming
    /// connection back; at once for any other incoming connection.
    ///
    /// The datagram must be at least 1200 bytes (RFC 9000 §14.1), come from
    /// the client's address and carry the client's source connection ID of
    /// the first 0-RTT packet. Datagrams of 0-RTT that do so join the first
    /// flight before it, up to a limit; any other datagram belongs to
    /// another attempt and is not taken. The endpoint checks its token as
    /// it checks the first datagram of every other incoming connection; one
    /// that fails is dropped, and the wait goes on. Only the packet type is
    /// read: whether the Initial is valid is the connection's to find. How
    /// long to wait is the application's: dropping the future drops the
    /// incoming connection.
    ///
    /// # Errors
    ///
    /// [`InitialArrivedError`] once the endpoint's reflow driver is gone:
    /// nothing checks an Initial any more, so none can complete the wait.
    /// The incoming connection comes back without its Initial, for the
    /// application to refuse or drop.
    #[expect(
        clippy::result_large_err,
        reason = "the error gives the incoming connection back by value"
    )]
    pub async fn initial_arrived(mut self) -> Result<Self, InitialArrivedError<Self>> {
        // made once there is something to wait for
        let mut watch = None;
        while !self.has_initial {
            let watch = watch.get_or_insert_with(GoneWatch::default);
            let link = self.link.id().clone();
            let scid = self.client_scid;
            let datagram = poll_fn(|cx| {
                if self.late.poll_gone(watch, cx).is_ready() {
                    return Poll::Ready(None);
                }
                loop {
                    let mut area = self.receiver.lock();
                    let Some(delivery) = area.front() else {
                        match area.poll_ready(cx) {
                            Poll::Ready(()) => continue,
                            Poll::Pending => return Poll::Pending,
                        }
                    };
                    // the same attempt: the link and the client's source
                    // connection ID of the first 0-RTT packet, on an
                    // Initial or more 0-RTT; any other datagram is another
                    // attempt's, and is not wanted
                    let ours = delivery.arrival().link().id() == &link
                        && first_packet(delivery.bytes()).map(|(scid, _)| scid) == Some(scid);
                    let datagram = ours.then(|| claim_copied::<E>(delivery));
                    let candidate = area.discard_front();
                    // the candidate goes outside the receive area: dropping
                    // one not claimed may hand the datagram off
                    drop(area);
                    drop(candidate);
                    if let Some(datagram) = datagram {
                        return Poll::Ready(Some(datagram));
                    }
                }
            })
            .await;
            let Some(datagram) = datagram else {
                return Err(InitialArrivedError {
                    half: self,
                    source: ReflowDriverGoneError,
                });
            };
            let quota = self.domain.births.accounts().incoming();
            if first_packet(datagram.payload().as_ref()).is_some_and(|(_, initial)| !initial) {
                // More of the client's 0-RTT, before its Initial.
                if self.flight.can_take_before_initial() {
                    if let Some(charge) = quota.charge(datagram.payload().len()) {
                        self.flight.take_before_initial(datagram, charge);
                    } else {
                        quota.count_refused();
                    }
                }
                continue;
            }
            if datagram.payload().as_ref().len() < MIN_DATAGRAM_SIZE {
                continue;
            }
            match self.late.check(datagram).await {
                Answer::Admitted(token, datagram) => {
                    // The Initial counts in the quota of the incoming
                    // connections from here on; if it has no room, it is
                    // dropped and the client sends it again.
                    if let Some(charge) = quota.charge(datagram.payload().len()) {
                        self.facts.token = token;
                        self.flight.take(datagram, charge);
                        self.has_initial = true;
                    } else {
                        quota.count_refused();
                    }
                }
                Answer::Dropped => {}
                Answer::Gone => {
                    return Err(InitialArrivedError {
                        half: self,
                        source: ReflowDriverGoneError,
                    });
                }
            }
        }
        Ok(self)
    }

    /// Reads the client's first ClientHello without sending anything, and
    /// gives it with the incoming connection, which the application then
    /// accepts, retries, refuses, hands off or drops as it decides.
    ///
    /// An incoming connection born from 0-RTT first waits for its Initial,
    /// as [`initial_arrived`](Self::initial_arrived) does. The datagrams of
    /// the first flight are read as the connection would receive them, under
    /// the message limits of the handshake and the limits of the
    /// configuration of version 1 (`Ic` is its position among the
    /// configurations of the parts; `Ie` and `Iv` are found as for
    /// [`read_first_flight`]). What was read goes into the connection when it
    /// is accepted: the ClientHello is not read again. When the
    /// configuration [keeps a layout](crate::config::ServerConnectionConfig::keep_first_flight_layout),
    /// the reading keeps one for [`into_passthrough_handoff`](Self::into_passthrough_handoff).
    /// Once the ClientHello was read, it is given again at once. How long
    /// to wait is the application's: dropping the future drops the incoming
    /// connection.
    ///
    /// # Errors
    ///
    /// [`ReadClientHelloError`] when no Initial can arrive for an incoming
    /// connection born from 0-RTT, as for `initial_arrived`, or when a
    /// packet of the first flight causes a connection error, the client
    /// closed the attempt, or the ClientHello does not read, as
    /// [`ReadFirstFlightError`] says. Nothing was sent; the incoming connection comes back with what
    /// was read, for the application to refuse or drop.
    #[expect(
        clippy::result_large_err,
        reason = "the error gives the incoming connection back by value"
    )]
    pub async fn read_client_hello<Ic, Ie, Iv>(
        mut self,
    ) -> Result<
        (FirstClientHello, Self),
        ReadClientHelloError<Self, ConnectionErrorOf<ConnectionPartsOf<S::Parts>>>,
    >
    where
        <S::Parts as PartConfigs<S::Choices, ConnectionPartsOf<S::Parts>>>::Configs:
            Lookup<V1ConnectionConfig<S::Choices, ConnectionPartsOf<S::Parts>>, Ic>,
        CryptoReceiveBufferOf<S::Choices>: Unpin,
        ConnectionPartsOf<S::Parts>:
            FrameFieldsErrors<ConnectionPartsOf<S::Parts>> + StreamResetsOf,
        <ConnectionPartsOf<S::Parts> as ConnectionErrorsOf>::ConnectionErrors:
            Alternative<V1ConnectionErrorOf<ConnectionPartsOf<S::Parts>>, Ie>,
        for<'f> <ConnectionPartsOf<S::Parts> as FrameSet>::Run<&'f [u8]>:
            Alternative<FrameRun<&'f [u8]>, Iv>,
    {
        if !self.has_initial {
            self = match self.initial_arrived().await {
                Ok(half) => half,
                Err(InitialArrivedError { half, source }) => {
                    return Err(ReadClientHelloError::InitialCannotArrive { half, source });
                }
            };
        }
        let flight = core::mem::replace(&mut self.flight, IncomingFlight::Taken(Vec::new()));
        let (mut state, taken) = match flight {
            IncomingFlight::Taken(taken) => {
                // the datagrams go to the reading, and stop counting in the
                // quota of the incoming connections
                let datagrams: Vec<_> = taken.into_iter().map(|taken| taken.datagram).collect();
                let v1 =
                    Lookup::<V1ConnectionConfig<S::Choices, ConnectionPartsOf<S::Parts>>, Ic>::get(
                        &self.config.parts,
                    );
                let mut state = Box::new(FirstFlightReadState::new(
                    &self.domain.crypto,
                    &self.client_dcid,
                    &self.config.checked_crypto_receive(),
                    v1.max_ack_ranges,
                    v1.max_held_inputs,
                    v1.max_held_input_bytes,
                ));
                if self.config.keep_first_flight_layout {
                    state.keep_layout();
                }
                (state, datagrams)
            }
            IncomingFlight::Read(state) => {
                if let Some(first) = state.first_client_hello() {
                    let first = first.clone();
                    self.flight = IncomingFlight::Read(state);
                    return Ok((first, self));
                }
                (state, Vec::new())
            }
        };
        let limits = self.config.handshake().limits();
        let read = read_first_flight::<S::Choices, ConnectionPartsOf<S::Parts>, Ie, Iv, _, _>(
            &mut state,
            taken,
            &mut self.receiver,
            limits,
        )
        .await;
        let first = state.first_client_hello().cloned();
        self.flight = IncomingFlight::Read(state);
        match (read, first) {
            (Ok(()), Some(first)) => Ok((first, self)),
            // invariant: the reading ends well only once it read the first
            // ClientHello
            (Ok(()), None) => unreachable!("the reading ends with the first ClientHello"),
            (Err(source), _) => Err(ReadClientHelloError::FirstFlight { half: self, source }),
        }
    }

    /// Hands the connection off for passthrough forwarding instead of
    /// accepting it: gives what forwarding its datagrams to another server
    /// takes, after [`read_client_hello`](Self::read_client_hello) read the
    /// first ClientHello with a layout kept. Nothing is sent.
    ///
    /// The receiver goes with it, under the client's first destination
    /// connection ID: the client's later datagrams for the connection keep
    /// coming to it, and make no other incoming connection; see
    /// [`PassthroughReceiver::recv`] for which it takes.
    ///
    /// # Errors
    ///
    /// [`PassthroughHandoffError`], which gives the incoming connection back
    /// as it was: [`NotRead`](PassthroughHandoffError::NotRead) before the
    /// first ClientHello was read; [`NoLayout`](PassthroughHandoffError::NoLayout)
    /// when the reading kept no layout.
    #[expect(
        clippy::result_large_err,
        reason = "the error gives the incoming connection back by value"
    )]
    pub fn into_passthrough_handoff(
        self,
    ) -> Result<PassthroughHandoff<E>, PassthroughHandoffError<Self>> {
        match &self.flight {
            IncomingFlight::Read(state) if state.first_client_hello().is_some() => {
                if state.layout().is_none() {
                    return Err(PassthroughHandoffError::NoLayout(self));
                }
            }
            _ => return Err(PassthroughHandoffError::NotRead(self)),
        }
        let Self {
            domain,
            mut receiver,
            link,
            facts,
            client_dcid,
            client_scid,
            flight,
            ..
        } = self;
        // invariant: as matched above
        let IncomingFlight::Read(state) = flight else {
            unreachable!("the first flight was read")
        };
        let (Some(client_hello), held, Some(layout)) = state.into_parts() else {
            unreachable!("the first ClientHello was read with a layout kept")
        };
        let client = link.id().clone();
        // The receiver goes to the application, whose memory it is.
        receiver.lock().stop_charging();
        let zero_rtt = held
            .into_iter()
            .map(|held| match held {
                HeldInput::Packet(packet) => packet.into_parts().0.into_bytes(),
                // invariant: reading the first flight holds 0-RTT packets
                // only
                HeldInput::Candidate(_) => {
                    unreachable!("reading the first flight holds no candidate")
                }
            })
            .collect();
        Ok(PassthroughHandoff {
            link,
            version: facts.version,
            client_dcid,
            client_scid,
            client_hello,
            layout,
            zero_rtt,
            receiver: PassthroughReceiver::new(domain, receiver, client, client_scid),
        })
    }

    /// Retries the connection: sends a Retry packet with an address
    /// validation token, without keeping any state, and waits until the link
    /// took it (RFC 9000 §8.1.2).
    ///
    /// The client answers with a new Initial that carries the token. The
    /// endpoint validates it as it does after a stateless Retry and gives
    /// another incoming connection, whose [`facts`](Self::facts) hold
    /// [`ReturnedToken::Retry`]; the connection made from it states the
    /// `original_destination_connection_id` and `retry_source_connection_id`
    /// transport parameters from it (RFC 9000 §7.3). This incoming connection
    /// is dropped once the Retry is sent, and its registration revoked.
    ///
    /// # Errors
    ///
    /// [`RetryError`], which gives the incoming connection back as it was,
    /// its registration kept, when no Retry was sent:
    ///
    /// - [`RetryError::UnbindablePeer`] when the token component cannot bind
    ///   a token to the peer ([`AddressTokens::binds`](crate::address_token::AddressTokens::binds)), so a token cannot be
    ///   checked against it;
    /// - [`RetryError::AlreadyRetried`] when the client's Initial already
    ///   returned a valid Retry token: a client accepts one Retry per
    ///   connection attempt (RFC 9000 §17.2.5.2);
    /// - [`RetryError::Random`] when the random source failed to issue the
    ///   token;
    /// - [`RetryError::Encode`] when the Retry cannot be encoded;
    /// - [`RetryError::AmplificationLimited`] when the Retry is more than
    ///   three times the bytes received from the client, as it may be for a
    ///   connection born from 0-RTT before its Initial arrived;
    /// - [`RetryError::EndpointClosed`] once the endpoint has been closed;
    /// - [`RetryError::Send`] when the link failed to send.
    #[expect(
        clippy::result_large_err,
        reason = "the error gives the incoming connection back by value"
    )]
    pub async fn retry(self) -> Result<(), RetryError<Self, <LinkOf<E> as Link>::SendError>> {
        if !self.tokens.binds(&self.facts.peer) {
            return Err(RetryError::UnbindablePeer(self));
        }
        if matches!(self.facts.token, ReturnedToken::Retry { .. }) {
            return Err(RetryError::AlreadyRetried(self));
        }
        let token = match self.tokens.issue_retry(
            &self.facts.peer,
            &self.client_dcid,
            self.domain.wall_clock.now(),
        ) {
            Ok(token) => token,
            Err(source) => return Err(RetryError::Random { half: self, source }),
        };
        let scid = generate_stateless_scid::<E::ConnectionIds>(&self.domain.connection_ids);
        let packet = match encode_stateless_retry(
            &self.domain.crypto,
            &self.client_dcid,
            &self.client_scid,
            &scid,
            &token,
        ) {
            Ok(packet) => packet,
            Err(source) => return Err(RetryError::Encode { half: self, source }),
        };
        if packet.len() > self.received_bytes().saturating_mul(3) {
            return Err(RetryError::AmplificationLimited(self));
        }
        if self.domain.is_closed() {
            return Err(RetryError::EndpointClosed {
                half: self,
                source: EndpointClosedError,
            });
        }
        let batch = [OutgoingDatagram {
            payload: &packet,
            ecn: EcnMarking::NotEct,
        }];
        let link = self.link.clone();
        match link.send(&batch).await {
            Ok(_) => Ok(()),
            Err(source) => Err(RetryError::Send { half: self, source }),
        }
    }

    /// Refuses the connection: sends an Initial packet that closes the
    /// attempt with `close`, without keeping any state, and waits until the
    /// link took it (RFC 9000 §5.2.2).
    ///
    /// Only a transport close can be sent in an Initial packet (RFC 9000
    /// §12.4); its reason phrase is cut so that the packet is at most three
    /// times the bytes received from the client, whose address is not
    /// validated (RFC 9000 §8.1).
    ///
    /// # Errors
    ///
    /// [`RefuseError`] when the link failed to send; it gives the incoming
    /// connection back, which can still be accepted or refused.
    #[expect(
        clippy::result_large_err,
        reason = "the error gives the incoming connection back by value"
    )]
    pub async fn refuse(
        self,
        close: TransportImmediateClose,
    ) -> Result<(), RefuseError<Self, <LinkOf<E> as Link>::SendError>> {
        let scid = generate_stateless_scid::<E::ConnectionIds>(&self.domain.connection_ids);
        let limit = self.received_bytes().saturating_mul(3);
        let packet = encode_initial_close(
            &self.domain.crypto,
            &self.client_dcid,
            &self.client_scid,
            &scid,
            &close,
            limit,
        );
        let batch = [OutgoingDatagram {
            payload: &packet,
            ecn: EcnMarking::NotEct,
        }];
        let link = self.link.clone();
        match link.send(&batch).await {
            Ok(_) => Ok(()),
            Err(source) => Err(RefuseError { half: self, source }),
        }
    }

    /// How many bytes arrived from the client's address for this
    /// connection: the datagrams taken on the link of the first. Before the
    /// address is validated, what the server sends there is at most three
    /// times as much (RFC 9000 §8.1).
    ///
    /// Once the first flight was read, it is the bytes the reading counted,
    /// on that same link.
    fn received_bytes(&self) -> usize {
        match &self.flight {
            IncomingFlight::Taken(datagrams) => {
                let link = self.link.id();
                datagrams
                    .iter()
                    .filter(|taken| taken.datagram.link().id() == link)
                    .map(|taken| taken.datagram.payload().as_ref().len())
                    .sum()
            }
            IncomingFlight::Read(state) => state.received_bytes(),
        }
    }
}

impl<E: EndpointChoices, S: AcceptingServerRole<E>> fmt::Debug for TerminableIncoming<E, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TerminableIncoming")
            .field("version", &self.facts.version)
            .field("token", &self.facts.token)
            .field("born_from_zero_rtt", &self.facts.born_from_zero_rtt)
            .finish_non_exhaustive()
    }
}

/// The incoming connection `H` could not be accepted. It is given back as it
/// was, its registration kept, for the application to refuse, change or
/// drop.
pub enum AcceptIncomingError<H> {
    /// The endpoint has been closed. The connection can still be refused.
    EndpointClosed {
        /// The incoming connection, as it was.
        half: H,
        /// The endpoint's closing.
        source: EndpointClosedError,
    },
    /// The timer granularity of the loss detection thresholds in the
    /// configuration is finer than the endpoint's clock (RFC 9002 §6.1.2).
    TimerGranularity {
        /// The incoming connection, as it was.
        half: H,
        /// The granularity and the clock's.
        source: GranularityBelowClockError,
    },
}

impl<H> fmt::Debug for AcceptIncomingError<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EndpointClosed { source, .. } => f
                .debug_struct("EndpointClosed")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::TimerGranularity { source, .. } => f
                .debug_struct("TimerGranularity")
                .field("source", source)
                .finish_non_exhaustive(),
        }
    }
}

impl<H> fmt::Display for AcceptIncomingError<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the incoming connection was not accepted")
    }
}

impl<H> core::error::Error for AcceptIncomingError<H> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::EndpointClosed { source, .. } => Some(source),
            Self::TimerGranularity { source, .. } => Some(source),
        }
    }
}

/// The incoming connection could not be refused: the link failed to send
/// the close.
pub struct RefuseError<H, S> {
    /// The incoming connection, as it was.
    pub half: H,
    /// Why the link did not send.
    pub source: S,
}

impl<H, S: fmt::Debug> fmt::Debug for RefuseError<H, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefuseError")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl<H, S> fmt::Display for RefuseError<H, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the link did not send the close that refuses the connection")
    }
}

impl<H, S: core::error::Error + 'static> core::error::Error for RefuseError<H, S> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// The first ClientHello of the incoming connection `H` could not be read;
/// `C` is the connection's error. Nothing was sent.
pub enum ReadClientHelloError<H, C> {
    /// The incoming connection was born from 0-RTT, and no Initial can
    /// arrive for it.
    InitialCannotArrive {
        /// The incoming connection, without its Initial.
        half: H,
        /// Why no Initial can arrive.
        source: ReflowDriverGoneError,
    },
    /// Reading the first flight failed.
    FirstFlight {
        /// The incoming connection, with what was read.
        half: H,
        /// The failure.
        source: ReadFirstFlightError<C>,
    },
}

impl<H, C: fmt::Debug> fmt::Debug for ReadClientHelloError<H, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InitialCannotArrive { source, .. } => f
                .debug_struct("InitialCannotArrive")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::FirstFlight { source, .. } => f
                .debug_struct("FirstFlight")
                .field("source", source)
                .finish_non_exhaustive(),
        }
    }
}

impl<H, C> fmt::Display for ReadClientHelloError<H, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the first ClientHello of the incoming connection could not be read")
    }
}

impl<H, C: core::error::Error + 'static> core::error::Error for ReadClientHelloError<H, C> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::InitialCannotArrive { source, .. } => Some(source),
            Self::FirstFlight { source, .. } => Some(source),
        }
    }
}

/// The incoming connection `H` could not be handed off for passthrough
/// forwarding. It is given back as it was.
pub enum PassthroughHandoffError<H> {
    /// Its first ClientHello was not read.
    NotRead(H),
    /// Its first ClientHello was read without a layout of the first flight
    /// kept.
    NoLayout(H),
}

impl<H> fmt::Debug for PassthroughHandoffError<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRead(_) => f.write_str("NotRead"),
            Self::NoLayout(_) => f.write_str("NoLayout"),
        }
    }
}

impl<H> fmt::Display for PassthroughHandoffError<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotRead(_) => "the first ClientHello of the incoming connection was not read",
            Self::NoLayout(_) => {
                "the first flight of the incoming connection was read without a layout"
            }
        })
    }
}

impl<H> core::error::Error for PassthroughHandoffError<H> {}

/// The incoming connection `H` was not retried: no Retry was sent. It is
/// given back as it was, its registration kept, for the application to
/// accept, refuse, change or drop.
pub enum RetryError<H, S> {
    /// The token component cannot bind a token to the peer, so a token
    /// cannot be checked against it.
    UnbindablePeer(H),
    /// The client's Initial already returned a valid Retry token.
    AlreadyRetried(H),
    /// The Retry is more than three times the bytes received from the
    /// client, whose address is not validated (RFC 9000 §8.1).
    AmplificationLimited(H),
    /// The endpoint has been closed.
    EndpointClosed {
        /// The incoming connection, as it was.
        half: H,
        /// The endpoint's closing.
        source: EndpointClosedError,
    },
    /// The random source failed to issue the token.
    Random {
        /// The incoming connection, as it was.
        half: H,
        /// The random source's failure.
        source: RandomError,
    },
    /// The Retry cannot be encoded.
    Encode {
        /// The incoming connection, as it was.
        half: H,
        /// Why the packet cannot be encoded.
        source: EncodeStatelessRetryError,
    },
    /// The link failed to send the Retry.
    Send {
        /// The incoming connection, as it was.
        half: H,
        /// Why the link did not send.
        source: S,
    },
}

impl<H, S: fmt::Debug> fmt::Debug for RetryError<H, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnbindablePeer(_) => f.debug_tuple("UnbindablePeer").finish_non_exhaustive(),
            Self::AlreadyRetried(_) => f.debug_tuple("AlreadyRetried").finish_non_exhaustive(),
            Self::AmplificationLimited(_) => f
                .debug_tuple("AmplificationLimited")
                .finish_non_exhaustive(),
            Self::EndpointClosed { source, .. } => f
                .debug_struct("EndpointClosed")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::Random { source, .. } => f
                .debug_struct("Random")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::Encode { source, .. } => f
                .debug_struct("Encode")
                .field("source", source)
                .finish_non_exhaustive(),
            Self::Send { source, .. } => f
                .debug_struct("Send")
                .field("source", source)
                .finish_non_exhaustive(),
        }
    }
}

impl<H, S> fmt::Display for RetryError<H, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnbindablePeer(_) => "the Retry was not sent: no token can be bound to the peer",
            Self::AlreadyRetried(_) => "the Retry was not sent: the client was already retried",
            Self::AmplificationLimited(_) => {
                "the Retry was not sent: it exceeds the amplification limit"
            }
            Self::EndpointClosed { .. }
            | Self::Random { .. }
            | Self::Encode { .. }
            | Self::Send { .. } => "the Retry was not sent",
        })
    }
}

impl<H, S: core::error::Error + 'static> core::error::Error for RetryError<H, S> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::UnbindablePeer(_) | Self::AlreadyRetried(_) | Self::AmplificationLimited(_) => {
                None
            }
            Self::EndpointClosed { source, .. } => Some(source),
            Self::Random { source, .. } => Some(source),
            Self::Encode { source, .. } => Some(source),
            Self::Send { source, .. } => Some(source),
        }
    }
}

/// The queue of incoming connections of a server endpoint, which the reflow
/// driver fills and the application's incoming streams take from.
#[doc(hidden)]
pub struct IncomingShared<E: EndpointChoices, S: AcceptingServerRole<E>> {
    config: S::Config,
    domain: Arc<Domain<E>>,
    capacity: NonZeroUsize,
    /// The queue and its receivers, in the wrapper the host chose.
    state: SharedStateOf<E, IncomingState<E, S>>,
    counts: DropCounts,
    late: Arc<LateInitials<E>>,
}

struct IncomingState<E: EndpointChoices, S: AcceptingServerRole<E>> {
    queue: VecDeque<TerminableIncoming<E, S>>,
    waiting_born_from_zero_rtt: usize,
    receivers: usize,
    next_receiver: u64,
    wakers: Vec<(u64, Waker)>,
    /// No more incoming connections: the endpoint was closed or its reflow
    /// driver dropped.
    ended: bool,
}

#[derive(Default)]
struct DropCounts {
    incoming_queue_full: AtomicU64,
    zero_rtt_incoming_limit_reached: AtomicU64,
    version_negotiation_queue_full: AtomicU64,
    version_negotiation_send_set_full: AtomicU64,
    retry_send_set_full: AtomicU64,
}

impl<E: EndpointChoices, S: AcceptingServerRole<E>> IncomingShared<E, S> {
    pub(crate) fn new(config: S::Config, domain: &Arc<Domain<E>>) -> Self {
        let late_capacity = config.quotas.late_initial_queue_capacity;
        let late_byte_capacity = config.quotas.late_initial_queue_byte_capacity;
        Self {
            capacity: config.quotas.incoming_queue_capacity,
            config,
            domain: Arc::clone(domain),
            state: SynchronizationOf::<E>::share(IncomingState {
                queue: VecDeque::new(),
                waiting_born_from_zero_rtt: 0,
                receivers: 0,
                next_receiver: 0,
                wakers: Vec::new(),
                ended: false,
            }),
            counts: DropCounts::default(),
            late: Arc::new(LateInitials::new(late_capacity, late_byte_capacity)),
        }
    }

    pub(crate) fn late(&self) -> &Arc<LateInitials<E>> {
        &self.late
    }

    /// The quota of the datagrams that incoming connections not accepted
    /// yet hold.
    pub(crate) fn incoming_quota(&self) -> &Arc<ByteQuota> {
        self.domain.births.accounts().incoming()
    }

    pub(crate) fn config(&self) -> &S::Config {
        &self.config
    }

    pub(crate) fn capacity(&self) -> usize {
        self.capacity.get()
    }

    /// Whether the domain offers new connections, given `state`: someone
    /// takes them, and the endpoint neither was closed nor lost its reflow
    /// driver.
    fn refresh_offering(&self, state: &IncomingState<E, S>) {
        let offering = state.receivers > 0 && !state.ended && !self.domain.is_closed();
        self.domain.births.set_offering(offering);
    }

    /// The incoming connections waiting for the application.
    pub(crate) fn load(&self) -> IncomingLoad {
        self.state
            .with(|state| reflow::load(state.queue.len(), state.waiting_born_from_zero_rtt))
    }

    /// Queues `half` for the application, and wakes the streams waiting.
    pub(crate) fn push(&self, half: TerminableIncoming<E, S>) {
        /// What pushing did.
        enum Pushed<H> {
            /// Queued; the streams waiting are woken.
            Queued(Vec<(u64, Waker)>),
            /// Nobody takes it: it is dropped outside the wrapper.
            Refused(H),
        }

        let pushed = self.state.with(|state| {
            if state.ended || state.receivers == 0 {
                return Pushed::Refused(half);
            }
            if half.facts.born_from_zero_rtt {
                state.waiting_born_from_zero_rtt += 1;
            }
            state.queue.push_back(half);
            Pushed::Queued(core::mem::take(&mut state.wakers))
        });
        match pushed {
            Pushed::Queued(wakers) => {
                for (_, waker) in wakers {
                    waker.wake();
                }
            }
            Pushed::Refused(half) => drop(half),
        }
    }

    /// Ends the incoming connections: queued ones are dropped, and every
    /// stream ends.
    pub(crate) fn end(&self) {
        let (queue, wakers) = self.state.with(|state| {
            state.ended = true;
            state.waiting_born_from_zero_rtt = 0;
            self.refresh_offering(state);
            (
                core::mem::take(&mut state.queue),
                core::mem::take(&mut state.wakers),
            )
        });
        drop(queue);
        for (_, waker) in wakers {
            waker.wake();
        }
    }

    fn register_receiver(&self) -> u64 {
        self.state.with(|state| {
            state.receivers += 1;
            let id = state.next_receiver;
            state.next_receiver += 1;
            self.refresh_offering(state);
            id
        })
    }

    fn deregister_receiver(&self, id: u64) {
        let (removed, dropped_queue) = self.state.with(|state| {
            state.receivers -= 1;
            let removed = state
                .wakers
                .iter()
                .position(|(receiver, _)| *receiver == id)
                .map(|position| state.wakers.swap_remove(position));
            let dropped_queue = if state.receivers == 0 {
                state.waiting_born_from_zero_rtt = 0;
                core::mem::take(&mut state.queue)
            } else {
                VecDeque::new()
            };
            self.refresh_offering(state);
            (removed, dropped_queue)
        });
        drop(removed);
        drop(dropped_queue);
    }

    fn poll_next(&self, id: u64, cx: &mut Context<'_>) -> Poll<Option<TerminableIncoming<E, S>>> {
        self.state.with(|state| {
            if let Some(half) = state.queue.pop_front() {
                if half.facts.born_from_zero_rtt {
                    state.waiting_born_from_zero_rtt -= 1;
                }
                return Poll::Ready(Some(half));
            }
            if state.ended || self.domain.is_closed() {
                return Poll::Ready(None);
            }
            match state
                .wakers
                .iter_mut()
                .find(|(receiver, _)| *receiver == id)
            {
                Some((_, waker)) => waker.clone_from(cx.waker()),
                None => state.wakers.push((id, cx.waker().clone())),
            }
            Poll::Pending
        })
    }

    pub(crate) fn count_incoming_queue_full(&self) {
        self.counts
            .incoming_queue_full
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn count_retry_send_set_full(&self) {
        self.counts
            .retry_send_set_full
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn count_version_negotiation_send_set_full(&self) {
        self.counts
            .version_negotiation_send_set_full
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn set_version_negotiation_queue_dropped(&self, dropped: u64) {
        self.counts
            .version_negotiation_queue_full
            .store(dropped, Ordering::Relaxed);
    }

    pub(crate) fn dropped_input_counts(&self) -> DroppedInputCounts {
        let read = |count: &AtomicU64| count.load(Ordering::Relaxed);
        DroppedInputCounts {
            incoming_queue_full: read(&self.counts.incoming_queue_full),
            incoming_queue_bytes_full: self.incoming_quota().refused(),
            zero_rtt_incoming_limit_reached: read(&self.counts.zero_rtt_incoming_limit_reached),
            late_initial_queue_full: self.late.dropped(),
            late_initial_queue_bytes_full: self.late.dropped_bytes(),
            unclaimed_bytes_full: self.domain.births.accounts().unclaimed().refused(),
            version_negotiation_queue_full: read(&self.counts.version_negotiation_queue_full),
            version_negotiation_send_set_full: read(&self.counts.version_negotiation_send_set_full),
            retry_send_set_full: read(&self.counts.retry_send_set_full),
            // the connections' receive areas are the endpoint's to count,
            // for its client connections as well
            ..DroppedInputCounts::default()
        }
    }

    pub(crate) fn count_zero_rtt_incoming_limit_reached(&self) {
        self.counts
            .zero_rtt_incoming_limit_reached
            .fetch_add(1, Ordering::Relaxed);
    }
}

impl<E: EndpointChoices, S: AcceptingServerRole<E>> fmt::Debug for IncomingShared<E, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (waiting, receivers, ended) = self
            .state
            .with(|state| (state.queue.len(), state.receivers, state.ended));
        f.debug_struct("IncomingShared")
            .field("waiting", &waiting)
            .field("receivers", &receivers)
            .field("ended", &ended)
            .finish_non_exhaustive()
    }
}

/// The incoming connections of a server endpoint, as the application takes
/// them: one receiver of them.
///
/// Each incoming connection goes to one receiver; with several, whichever
/// polls first takes the next. While no receiver exists, the endpoint offers
/// no new connection, and when the last receiver is dropped any queued
/// incoming connections not taken yet are dropped. The stream ends once the
/// endpoint is closed or its reflow driver is dropped.
pub struct IncomingStream<E: EndpointChoices, S: AcceptingServerRole<E>> {
    shared: Arc<IncomingShared<E, S>>,
    id: u64,
}

impl<E: EndpointChoices, S: AcceptingServerRole<E>> IncomingStream<E, S> {
    pub(crate) fn new(shared: Arc<IncomingShared<E, S>>) -> Self {
        let id = shared.register_receiver();
        Self { shared, id }
    }
}

impl<E: EndpointChoices, S: AcceptingServerRole<E>> Stream for IncomingStream<E, S> {
    type Item = Incoming<TerminableIncoming<E, S>>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.shared
            .poll_next(self.id, cx)
            .map(|half| half.map(Incoming::Terminable))
    }
}

impl<E: EndpointChoices, S: AcceptingServerRole<E>> Drop for IncomingStream<E, S> {
    fn drop(&mut self) {
        self.shared.deregister_receiver(self.id);
    }
}

impl<E: EndpointChoices, S: AcceptingServerRole<E>> fmt::Debug for IncomingStream<E, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IncomingStream")
            .field("shared", &self.shared)
            .finish()
    }
}

/// The source connection ID of the first packet of the datagram `bytes`
/// when it is a QUIC version 1 Initial or 0-RTT packet, and whether it is an
/// Initial.
fn first_packet(bytes: &[u8]) -> Option<(ConnectionId, bool)> {
    let identity = read_long_header_identity(bytes)?;
    match identity.packet_type() {
        LongPacketType::Initial => Some((identity.scid(), true)),
        LongPacketType::ZeroRtt => Some((identity.scid(), false)),
        LongPacketType::Handshake | LongPacketType::Retry => None,
    }
}
