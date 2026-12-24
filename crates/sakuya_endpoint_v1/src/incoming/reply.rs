//! Responses sent on the incoming link, before normal connection I/O.

use super::registered::{ReadyInput, RegisteredInput};
use super::*;
use crate::address_token::AddressTokens;
use crate::{
    invalid_token::encode_initial_close_for,
    retry::{EncodeStatelessRetryError, encode_stateless_retry_for, generate_stateless_scid},
};
use kasen_handshake::clock::Clock as _;
use nitori_crypto::RandomError;
use sakuya_link::{EcnMarking, MIN_DATAGRAM_SIZE, OutgoingDatagram};
use sakuya_stream_v1::connection::TransportImmediateClose;

pub(super) trait ReplySource<E: EndpointChoices>: Sized {
    type Tokens: AddressTokens<PeerOf<E>>;
    fn route(&self) -> &RegisteredRoute<E, Self::Tokens>;
    fn received_bytes(&self) -> usize;
}

pub(super) fn received<E: EndpointChoices>(
    link: &LinkOf<E>,
    datagrams: &[TakenDatagram<E>],
) -> usize {
    datagrams
        .iter()
        .filter(|taken| taken.datagram.link().id() == link.id())
        .fold(0usize, |n, taken| {
            n.saturating_add(taken.datagram.payload().as_ref().len())
        })
}

impl<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> ReplySource<E> for ReadyInput<E, Tk> {
    type Tokens = Tk;
    fn route(&self) -> &RegisteredRoute<E, Tk> {
        &self.route
    }
    fn received_bytes(&self) -> usize {
        received::<E>(&self.route.link, &self.datagrams)
    }
}

impl<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> ReplySource<E> for RegisteredInput<E, Tk> {
    type Tokens = Tk;
    fn route(&self) -> &RegisteredRoute<E, Tk> {
        &self.route
    }
    fn received_bytes(&self) -> usize {
        received::<E>(&self.route.link, &self.datagrams)
    }
}

pub(super) async fn retry<E: EndpointChoices, H: ReplySource<E>>(
    input: H,
) -> Result<(), RetryError<H, <LinkOf<E> as Link>::SendError>> {
    let route = input.route();
    // A closed endpoint need not issue a token that goes nowhere.
    if route.domain.is_closed() {
        return Err(RetryError::EndpointClosed {
            input,
            source: EndpointClosedError,
        });
    }
    if matches!(route.facts.token, ReturnedToken::Retry { .. }) {
        return Err(RetryError::AlreadyRetried(input));
    }
    if !route.tokens.binds(&route.facts.peer) {
        return Err(RetryError::UnbindablePeer(input));
    }
    let token = match route.tokens.issue_retry(
        &route.facts.peer,
        &route.client_dcid,
        route.facts.version,
        route.domain.wall_clock.now(),
    ) {
        Ok(token) => token,
        Err(source) => {
            return Err(RetryError::Random { input, source });
        }
    };
    let scid = generate_stateless_scid::<E::ConnectionIds>(&route.domain.connection_ids);
    let packet = match encode_stateless_retry_for(
        route.version.tag,
        &route.domain.crypto,
        &route.client_dcid,
        &route.client_scid,
        &scid,
        &token,
    ) {
        Ok(packet) => packet,
        Err(source) => {
            return Err(RetryError::Encode { input, source });
        }
    };
    if packet.len() > input.received_bytes().saturating_mul(3) {
        return Err(RetryError::AmplificationLimited(input));
    }
    // The token component is the host's, and may have closed the endpoint.
    if route.domain.is_closed() {
        return Err(RetryError::EndpointClosed {
            input,
            source: EndpointClosedError,
        });
    }
    let batch = [OutgoingDatagram {
        payload: &packet,
        ecn: EcnMarking::NotEct,
    }];
    // The input stays registered while the link sends, and ends with it: a
    // failed send may still have sent, and a second Retry must not follow.
    let link = route.link.clone();
    match link.send(&batch).await {
        Ok(_) => Ok(()),
        Err(source) => Err(RetryError::Send { source }),
    }
}

pub(super) async fn refuse<E: EndpointChoices, H: ReplySource<E>>(
    input: H,
    close: TransportImmediateClose,
) -> Result<(), RefuseError<H, <LinkOf<E> as Link>::SendError>> {
    let route = input.route();
    let scid = generate_stateless_scid::<E::ConnectionIds>(&route.domain.connection_ids);
    // Three times what was received (RFC 9000 §8.1), and no more than every
    // path carries (RFC 9000 §14). An empty reason phrase is far below the
    // latter, so only the former can leave no room for a refusal.
    let limit = input
        .received_bytes()
        .saturating_mul(3)
        .min(MIN_DATAGRAM_SIZE);
    let packet = encode_initial_close_for(
        route.version.tag,
        &route.domain.crypto,
        &route.client_dcid,
        &route.client_scid,
        &scid,
        &close,
        limit,
    );
    if packet.len() > limit {
        return Err(RefuseError::AmplificationLimited { input });
    }
    let batch = [OutgoingDatagram {
        payload: &packet,
        ecn: EcnMarking::NotEct,
    }];
    // As for a Retry, a failed send ends the attempt: a second reply could
    // exceed the allowance.
    let link = route.link.clone();
    match link.send(&batch).await {
        Ok(_) => Ok(()),
        Err(source) => Err(RefuseError::Send { source }),
    }
}

#[expect(
    clippy::result_large_err,
    reason = "a failed reply returns the input and its registration by value"
)]
impl<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> ReadyInput<E, Tk> {
    /// Request that the client try again with a token, using this attempt's link.
    ///
    /// # Errors
    ///
    /// [`RetryError`]. Every failure before the packet was given to the link
    /// returns the input with its registration. A failed send
    /// ([`Send`](RetryError::Send)) ends the attempt.
    pub async fn retry(self) -> Result<(), RetryError<Self, <LinkOf<E> as Link>::SendError>> {
        retry::<E, _>(self).await
    }

    /// Reject the attempt with a transport close. No connection configuration
    /// or handshake configuration is needed.
    ///
    /// The reply is at most 1200 bytes and at most three times the bytes
    /// received; the reason phrase is cut to fit.
    ///
    /// # Errors
    ///
    /// [`RefuseError`] returns the input if the reply does not fit. A failed
    /// send ([`Send`](RefuseError::Send)) ends the attempt.
    pub async fn refuse(
        self,
        close: TransportImmediateClose,
    ) -> Result<(), RefuseError<Self, <LinkOf<E> as Link>::SendError>> {
        refuse::<E, _>(self, close).await
    }
}

#[expect(
    clippy::result_large_err,
    reason = "a failed reply returns the input and its registration by value"
)]
impl<E: EndpointChoices, Tk: AddressTokens<PeerOf<E>>> RegisteredInput<E, Tk> {
    /// Reject the attempt with a transport close. No connection configuration
    /// or handshake configuration is needed.
    ///
    /// The reply is at most 1200 bytes and at most three times the bytes
    /// received; the reason phrase is cut to fit.
    ///
    /// # Errors
    ///
    /// [`RefuseError`] returns the input if the reply does not fit. A failed
    /// send ([`Send`](RefuseError::Send)) ends the attempt.
    pub async fn refuse(
        self,
        close: TransportImmediateClose,
    ) -> Result<(), RefuseError<Self, <LinkOf<E> as Link>::SendError>> {
        refuse::<E, _>(self, close).await
    }
}

/// The attempt was not refused. A reply that was not given to the link
/// returns the input `H` with its registration.
#[derive(Debug, snafu::Snafu)]
#[snafu(module)]
pub enum RefuseError<H, S> {
    /// Even an empty reason phrase exceeds the response allowance.
    #[snafu(display("the refusal exceeds the amplification limit"))]
    AmplificationLimited {
        /// The input with its registration.
        input: H,
    },
    /// The link failed to send the response. That does not mean that nothing
    /// was sent, so the attempt ended: another response could exceed three
    /// times the bytes received from the client (RFC 9000 §8.1).
    #[snafu(display("the link could not send the refusal"))]
    Send {
        /// Why the link did not send.
        source: S,
    },
}

/// The Retry was not sent. A failure before the packet was given to the link
/// returns the host's input `H` with its registration.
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
        /// The original input with its registration.
        input: H,
        /// The endpoint's closing.
        source: EndpointClosedError,
    },
    /// The random source failed to issue the token.
    Random {
        /// The original input with its registration.
        input: H,
        /// The random source's failure.
        source: RandomError,
    },
    /// The Retry cannot be encoded.
    Encode {
        /// The original input with its registration.
        input: H,
        /// Why the packet cannot be encoded.
        source: EncodeStatelessRetryError,
    },
    /// The link failed to send the Retry. That does not mean that nothing was
    /// sent, so the attempt ended: a client takes one Retry only (RFC 9000
    /// §17.2.5.2), and another could exceed the amplification limit.
    Send {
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
            Self::Send { source } => f.debug_struct("Send").field("source", source).finish(),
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
            Self::Send { source } => Some(source),
        }
    }
}
