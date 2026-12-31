//! Keep a published receiver and its first flight before choosing a connection.

use core::fmt;
use std::sync::Arc;

use sakuya_datagram_routing_v1::claim::queue::QueueByteCapacityError;
use sakuya_link::{Link as _, LinkId, byte_quota::ByteCharge};
use sakuya_wire::version::Version;

use super::{
    AdmittedVersion, IncomingFacts, InitialArrivedError, RegisteredRoute, TakenDatagram,
    initial_arrival::InitialArrival,
};
use crate::{
    address_token::{AddressTokens, UsedNewTokens},
    choices::{EndpointChoices, LinkOf, LocalOf, PeerOf, SharedStateOf, ZeroLengthOccupancyOf},
    domain::{Born, Domain},
    stateless_check::AdmittedDatagram,
};

/// A registered attempt whose first datagram can be either 0-RTT or Initial.
/// The receiver owns the route registration. Each retained datagram keeps
/// its existing byte charge until it is consumed or dropped.
pub struct RegisteredInput<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> {
    pub(super) route: RegisteredRoute<E, Tk>,
    pub(super) datagrams: Vec<TakenDatagram<E>>,
    has_initial: bool,
    used_new_tokens: SharedStateOf<E, UsedNewTokens>,
}

/// An attempt with an admitted Initial that nothing has read. The host
/// starts it with a connection configuration, reads its first ClientHello
/// before deciding, or replies.
pub struct ReadyInput<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> {
    pub(super) route: RegisteredRoute<E, Tk>,
    pub(super) datagrams: Vec<TakenDatagram<E>>,
    pub(super) zero_length: Option<ZeroLengthOccupancyOf<E>>,
}

impl<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> RegisteredInput<E, Tk> {
    pub(crate) fn new(
        domain: Arc<Domain<E>>,
        born: Born<E>,
        admitted: AdmittedDatagram,
        version: AdmittedVersion<E>,
        charge: ByteCharge,
        tokens: Arc<Tk>,
        used_new_tokens: SharedStateOf<E, UsedNewTokens>,
    ) -> Self {
        let link = born.datagram.link().clone();
        let facts = IncomingFacts {
            peer: link.id().peer.clone(),
            version: born.initial.version(),
            token: admitted.token,
            born_from_zero_rtt: admitted.born_from_zero_rtt,
        };
        Self {
            route: RegisteredRoute {
                declarations: born.declarations,
                domain,
                receiver: born.receiver,
                client_dcid: *born.initial.dcid(),
                client_scid: *born.initial.scid(),
                link,
                facts,
                version,
                tokens,
            },
            datagrams: vec![TakenDatagram {
                datagram: born.datagram,
                _charge: charge,
            }],
            has_initial: !admitted.born_from_zero_rtt,
            used_new_tokens,
        }
    }

    /// The facts established so far for this attempt.
    pub fn facts(&self) -> &IncomingFacts<PeerOf<E>> {
        &self.route.facts
    }

    /// The identity of the link that delivered the first datagram.
    pub fn first_link_id(&self) -> &LinkId<LocalOf<E>, PeerOf<E>> {
        self.route.link.id()
    }

    /// Returns immediately for an admitted Initial. An attempt that began
    /// with 0-RTT uses the same receiver and token record to await its Initial.
    ///
    /// Only a matching link, client source connection ID and version can
    /// extend this flight; other datagrams go to the host as they arrive. The
    /// Initial can follow 0-RTT in its datagram, which needs to be at least
    /// 1200 bytes.
    /// Matching 0-RTT datagrams can join the flight up to the receiver's
    /// limit. The receiver records a NEW_TOKEN only when the Initial fits.
    /// A stopped binding still supplies its queued input.
    /// Closing the endpoint interrupts a pending wait. Dropping the future
    /// releases the registration and the input it owns.
    ///
    /// # Errors
    ///
    /// Returns the input on endpoint closure, when the original binding
    /// stops before enough input arrives, or with a response to an invalid
    /// Retry token. The response can be sent independently.
    #[expect(
        clippy::result_large_err,
        reason = "the caller regains the complete input"
    )]
    pub async fn initial_arrived(
        mut self,
    ) -> Result<ReadyInput<E, Tk>, InitialArrivedError<Self, LinkOf<E>>> {
        if !self.has_initial {
            let arrival = InitialArrival::<E, Tk> {
                domain: &self.route.domain,
                receiver: &mut self.route.receiver,
                binding: self.route.link.registration(),
                recognizer: self.route.version.recognizer,
                datagrams: &mut self.datagrams,
                tokens: self.route.tokens.as_ref(),
                used_new_tokens: &self.used_new_tokens,
            };
            match arrival.wait().await {
                Ok(token) => {
                    self.route.facts.token = token;
                }
                Err(source) => {
                    return Err(InitialArrivedError {
                        input: self,
                        source,
                    });
                }
            }
        }
        Ok(ReadyInput {
            route: self.route,
            datagrams: self.datagrams,
            zero_length: None,
        })
    }
}

impl<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> ReadyInput<E, Tk> {
    /// The attempt facts, including the outcome of the Initial token check.
    pub fn facts(&self) -> &IncomingFacts<PeerOf<E>> {
        &self.route.facts
    }

    /// The identity of the link that delivered the first datagram.
    pub fn first_link_id(&self) -> &LinkId<LocalOf<E>, PeerOf<E>> {
        self.route.link.id()
    }

    /// Versions offered on the original binding, with the server fallback.
    pub fn offered_versions(&self) -> &[Version] {
        self.route
            .domain
            .births
            .offered_versions(self.route.declarations.as_deref())
    }

    /// The original binding's effective fully deployed versions.
    pub fn fully_deployed_versions(&self) -> &[Version] {
        self.route
            .domain
            .births
            .fully_deployed_versions(self.route.declarations.as_deref())
            .as_slice()
    }

    /// Raises the first path's datagram receive area to at least `byte_capacity`
    /// bytes. Returns whether the limit increased. Further paths start with
    /// the resulting limit. Queued datagrams, the registration and the
    /// endpoint's shared incoming quota stay in place.
    ///
    /// # Errors
    ///
    /// [`QueueByteCapacityError`] if the requested capacity exceeds the
    /// supported maximum. The original limit then remains in effect.
    pub fn ensure_receive_queue_byte_capacity(
        &mut self,
        byte_capacity: usize,
    ) -> Result<bool, QueueByteCapacityError> {
        self.route.receiver.ensure_byte_capacity(byte_capacity)
    }
}

impl<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> fmt::Debug for RegisteredInput<E, Tk> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredInput")
            .field("version", &self.route.facts.version)
            .field("born_from_zero_rtt", &self.route.facts.born_from_zero_rtt)
            .field("has_initial", &self.has_initial)
            .finish_non_exhaustive()
    }
}

impl<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> fmt::Debug for ReadyInput<E, Tk> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadyInput")
            .field("version", &self.route.facts.version)
            .field("token", &self.route.facts.token)
            .finish()
    }
}
