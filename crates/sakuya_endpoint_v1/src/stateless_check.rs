//! Stateless checks of a datagram that may start a connection.
//!
//! Before registering an attempt, a host can use
//! [`StatelessCheck::first_datagram`] to make the following checks:
//!
//! - It ignores an Initial in a datagram smaller than 1200 bytes
//!   ([RFC 9000 §14.1]).
//! - It validates the address validation token the Initial carries. A Retry
//!   token that does not validate closes the attempt with INVALID_TOKEN once
//!   the Initial packet opens under its derived Initial keys
//!   ([RFC 9000 §8.1.2]); one that does not open is released as unreadable.
//!   A NEW_TOKEN token is accepted once.
//! - It drops an Initial without a valid Retry token whose destination
//!   connection ID is shorter than 8 bytes ([RFC 9000 §7.2]).
//! - It asks the [`StatelessRetryPolicy`] whether to answer with a stateless
//!   Retry, unless the Initial carries a valid Retry token or no token can be
//!   bound to the peer.
//! - For a datagram with 0-RTT and no Initial, it checks the destination
//!   connection ID length and the bound on incoming connections born from
//!   0-RTT, and never sends a Retry.
//!
//! The Initial counts wherever it is in the datagram. The packets are found
//! by their plaintext headers alone, and only those with the version and
//! both connection IDs of the first one are of the attempt. An Initial in a
//! datagram smaller than 1200 bytes does not hide the 0-RTT beside it,
//! which is then taken as if it came alone.
//!
//! An incoming connection born from 0-RTT checks its own late Initial
//! with the same token checks and record as a first Initial.
//!
//! [RFC 9000 §7.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-7.2
//! [RFC 9000 §8.1.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.2
//! [RFC 9000 §14.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-14.1

use std::{fmt, marker::PhantomData, num::NonZeroUsize};

use bytes::Bytes;
use sakuya_datagram_routing_v1::route::recognizer::ConnectionIdGenerator;
use sakuya_packet_protection_v1::{
    backend::CryptoBackend, header_protection::HeaderProtection as _, initial::INITIAL_AEAD,
    packet_key::SingleSpacePacketKey as _, version::VersionProtection,
};
use sakuya_wire_v1::connection_id::ConnectionId;
use sakuya_wire_v1::header::{LongHeaderVersion as _, V1, VersionRecognizer};
use time::UtcDateTime;

use crate::{
    address_token::{AddressTokens, NewTokenAddress, TokenOutcome, UsedNewTokens, ValidNewToken},
    invalid_token::encode_invalid_token_close_for,
    quota::ServerQuotas,
    retry::{
        PresentedToken, StatelessRetryDecision, StatelessRetryInput, StatelessRetryPolicy,
        encode_stateless_retry_for, generate_stateless_scid,
    },
};

mod attempt_packets;

pub(crate) use attempt_packets::{AttemptInitial, AttemptPackets};

/// The shortest destination connection ID a client chooses for its first
/// Initial and 0-RTT packets in QUIC version 1 ([RFC 9000 §7.2]).
///
/// [RFC 9000 §7.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-7.2
const MIN_CLIENT_DCID_LEN: usize = 8;

/// Stateless checks for datagrams that may start a connection.
///
/// It holds the server's token component `T`, its stateless Retry policy
/// `P`, the packet protection backend `B` for Retry and Initial packets, the
/// configuration of the connection ID generator `G` for their source
/// connection IDs, and the record of accepted NEW_TOKEN tokens, shared by
/// its first and late Initial checks.
pub struct StatelessCheck<T, P, B, G: ConnectionIdGenerator, R = V1> {
    tokens: T,
    datagrams: DatagramCheck<P, B, G, R>,
    used_new_tokens: UsedNewTokens,
}

/// The checks a server can run without holding its record of accepted tokens.
pub(crate) struct DatagramCheck<P, B, G: ConnectionIdGenerator, R> {
    retry_policy: P,
    backend: B,
    generator: G::Config,
    incoming_capacity: NonZeroUsize,
    zero_rtt_incoming_limit: Option<usize>,
    reception: sakuya_wire_v1::header::QuicBitReception,
    version_recognizer: R,
    generator_type: PhantomData<fn() -> G>,
}

impl<T, P, B, G> StatelessCheck<T, P, B, G, V1>
where
    B: CryptoBackend,
    G: ConnectionIdGenerator,
{
    /// The steps with the given components, bounded by `quotas`, recognizing
    /// QUIC version 1 only.
    #[must_use]
    pub fn new(
        tokens: T,
        retry_policy: P,
        backend: B,
        generator: G::Config,
        quotas: &ServerQuotas,
    ) -> Self {
        Self::with_recognizer(tokens, retry_policy, backend, generator, quotas, V1)
    }
}

impl<T, P, B, G, R> StatelessCheck<T, P, B, G, R>
where
    B: CryptoBackend,
    G: ConnectionIdGenerator,
    R: VersionRecognizer + Copy,
    R::Version: VersionProtection<B>,
{
    /// The steps with the given components and version recognizer `version_recognizer`,
    /// bounded by `quotas`.
    #[must_use]
    pub fn with_recognizer(
        tokens: T,
        retry_policy: P,
        backend: B,
        generator: G::Config,
        quotas: &ServerQuotas,
        version_recognizer: R,
    ) -> Self {
        Self {
            tokens,
            datagrams: DatagramCheck::with_recognizer(
                retry_policy,
                backend,
                generator,
                quotas,
                version_recognizer,
            ),
            used_new_tokens: UsedNewTokens::new(quotas.used_new_tokens_capacity),
        }
    }

    /// Select the receive rule of the binding for first and late packets.
    #[must_use = "use the returned value to apply the configuration"]
    pub fn with_quic_bit_reception(
        mut self,
        reception: sakuya_wire_v1::header::QuicBitReception,
    ) -> Self {
        self.datagrams.reception = reception;
        self
    }
    /// The token component, whose NEW_TOKEN issuer each connection takes.
    pub fn tokens(&self) -> &T {
        &self.tokens
    }

    /// What to do with `datagram`, which no connection claims and which may
    /// start one, arriving from `peer` while `load` describes the incoming
    /// connections waiting for the application.
    ///
    /// `peer` is `None` when the token component cannot bind a token to the
    /// link's peer ([`AddressTokens::binds`]): a token cannot be checked
    /// against it, so tokens count as invalid NEW_TOKEN
    /// tokens and no Retry is sent.
    pub fn first_datagram<Peer>(
        &mut self,
        datagram: &[u8],
        peer: Option<&Peer>,
        load: IncomingLoad,
        now: UtcDateTime,
    ) -> FirstDatagramOutcome
    where
        T: AddressTokens<Peer>,
        P: StatelessRetryPolicy<Peer>,
    {
        let CheckedDatagram {
            mut outcome,
            new_token,
        } = self.datagrams.first_datagram_unrecorded(
            &self.tokens,
            datagram,
            peer,
            load,
            now,
            |valid| self.used_new_tokens.available(valid, now),
        );
        if let (FirstDatagramOutcome::Admit(admitted), Some(token)) = (&mut outcome, new_token) {
            admitted.token = token.record(&mut self.used_new_tokens, now);
        }
        outcome
    }

    /// What to do with `datagram`, a datagram with an Initial, arriving
    /// from `peer` for an incoming connection born from 0-RTT.
    ///
    /// The incoming connection already exists, so no stateless Retry is
    /// sent; the application can still send a Retry from the incoming
    /// connection.
    pub fn late_initial<Peer>(
        &mut self,
        datagram: &[u8],
        peer: Option<&Peer>,
        now: UtcDateTime,
    ) -> LateInitialOutcome
    where
        T: AddressTokens<Peer>,
    {
        let CheckedDatagram {
            mut outcome,
            new_token,
        } = self
            .datagrams
            .token_check(&self.tokens)
            .late_datagram_unrecorded(datagram, peer, now, |valid| {
                self.used_new_tokens.available(valid, now)
            });
        if let (LateInitialOutcome::Admit(returned), Some(token)) = (&mut outcome, new_token) {
            *returned = token.record(&mut self.used_new_tokens, now);
        }
        outcome
    }
}

impl<P, B, G, R> DatagramCheck<P, B, G, R>
where
    B: CryptoBackend,
    G: ConnectionIdGenerator,
    R: VersionRecognizer + Copy,
    R::Version: VersionProtection<B>,
{
    #[must_use]
    pub(crate) fn with_recognizer(
        retry_policy: P,
        backend: B,
        generator: G::Config,
        quotas: &ServerQuotas,
        version_recognizer: R,
    ) -> Self {
        Self {
            retry_policy,
            backend,
            generator,
            incoming_capacity: quotas.incoming_queue_capacity,
            zero_rtt_incoming_limit: Some(quotas.zero_rtt_incoming_limit),
            version_recognizer,
            reception: Default::default(),
            generator_type: PhantomData,
        }
    }

    pub(crate) fn for_host(
        retry_policy: P,
        backend: B,
        generator: G::Config,
        incoming_capacity: NonZeroUsize,
        version_recognizer: R,
    ) -> Self {
        Self {
            retry_policy,
            backend,
            generator,
            incoming_capacity,
            zero_rtt_incoming_limit: None,
            version_recognizer,
            reception: Default::default(),
            generator_type: PhantomData,
        }
    }

    fn token_check<'a, T>(&'a self, tokens: &'a T) -> TokenCheck<'a, T, B, G, R> {
        let mut check = TokenCheck::new(
            tokens,
            &self.backend,
            &self.generator,
            self.version_recognizer,
        );
        check.reception = self.reception;
        check
    }

    /// Consult the record only for a valid NEW_TOKEN. Admission, if it
    /// happens, records the token after the policy and quota checks.
    pub(crate) fn first_datagram_unrecorded<Peer, T>(
        &self,
        tokens: &T,
        datagram: &[u8],
        peer: Option<&Peer>,
        load: IncomingLoad,
        now: UtcDateTime,
        available: impl FnOnce(&ValidNewToken) -> bool,
    ) -> CheckedDatagram<FirstDatagramOutcome>
    where
        T: AddressTokens<Peer>,
        P: StatelessRetryPolicy<Peer>,
    {
        let Some(packets) =
            AttemptPackets::read(datagram, &self.version_recognizer, self.reception)
        else {
            return CheckedDatagram::without_new_token(FirstDatagramOutcome::Release(
                ReleaseReason::Unreadable,
            ));
        };
        self.check_packets(tokens, datagram, packets, peer, load, now, available)
    }

    /// The admission service keeps the version from this same parse.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check_packets<Peer, T>(
        &self,
        tokens: &T,
        datagram: &[u8],
        packets: AttemptPackets<R::Version>,
        peer: Option<&Peer>,
        load: IncomingLoad,
        now: UtcDateTime,
        available: impl FnOnce(&ValidNewToken) -> bool,
    ) -> CheckedDatagram<FirstDatagramOutcome>
    where
        T: AddressTokens<Peer>,
        P: StatelessRetryPolicy<Peer>,
    {
        let initial = match packets {
            AttemptPackets::Initial(initial) => initial,
            AttemptPackets::ZeroRtt { dcid, .. } => {
                return CheckedDatagram::without_new_token(self.zero_rtt(&dcid, load));
            }
            AttemptPackets::SmallInitial { .. } => {
                return CheckedDatagram::without_new_token(FirstDatagramOutcome::Release(
                    ReleaseReason::TooSmall,
                ));
            }
        };
        let checked = match self
            .token_check(tokens)
            .unrecorded_returned_token(datagram, &initial, peer, now, available)
        {
            Ok(token) => token,
            Err(RefusedToken::Close(close)) => {
                return CheckedDatagram::without_new_token(
                    FirstDatagramOutcome::SendInvalidTokenClose(close),
                );
            }
            Err(RefusedToken::Unreadable) => {
                return CheckedDatagram::without_new_token(FirstDatagramOutcome::Release(
                    ReleaseReason::Unreadable,
                ));
            }
        };
        let presented = match checked.outcome {
            ReturnedToken::Retry { .. } => return checked.map(admit_initial),
            ReturnedToken::Absent => PresentedToken::Absent,
            ReturnedToken::NewToken(address) => PresentedToken::NewToken(address),
            ReturnedToken::InvalidNewToken => PresentedToken::InvalidNewToken,
        };
        // A client's first Initial carries a destination connection ID of at
        // least 8 bytes ([RFC 9000 §7.2]), and one that does not conform is
        // dropped ([RFC 9000 §5.2.2]). An Initial with a Retry token, admitted
        // above, carries the source connection ID the Retry chose instead.
        if initial.dcid.as_bytes().len() < MIN_CLIENT_DCID_LEN {
            return CheckedDatagram::without_new_token(FirstDatagramOutcome::Release(
                ReleaseReason::InitialDcidTooShort,
            ));
        }
        let Some(peer) = peer else {
            return checked.map(admit_initial);
        };
        let decision = self.retry_policy.decide(&StatelessRetryInput {
            token: presented,
            peer,
            waiting_incoming: load.waiting,
            incoming_capacity: self.incoming_capacity,
        });
        if decision == StatelessRetryDecision::SendRetry
            && let Some(retry) = self.retry(tokens, &initial, peer, now)
        {
            return CheckedDatagram::without_new_token(FirstDatagramOutcome::SendRetry(retry));
        }
        checked.map(admit_initial)
    }

    fn zero_rtt(&self, dcid: &ConnectionId, load: IncomingLoad) -> FirstDatagramOutcome {
        // A 0-RTT packet of the first flight carries the destination
        // connection ID of the client's first Initial ([RFC 9000 §7.2]).
        if dcid.as_bytes().len() < MIN_CLIENT_DCID_LEN {
            return FirstDatagramOutcome::Release(ReleaseReason::ZeroRttDcidTooShort);
        }
        if self
            .zero_rtt_incoming_limit
            .is_some_and(|limit| load.waiting_born_from_zero_rtt >= limit)
        {
            return FirstDatagramOutcome::Release(ReleaseReason::ZeroRttIncomingLimitReached);
        }
        FirstDatagramOutcome::Admit(AdmittedDatagram {
            born_from_zero_rtt: true,
            token: ReturnedToken::Absent,
        })
    }

    /// The stateless Retry for `initial`, or `None` when none can be made:
    /// the random source failed, the generated source connection ID equals the
    /// Initial's destination connection ID, or `backend` does not support
    /// AES-128-GCM for the Retry integrity tag.
    fn retry<Peer, T>(
        &self,
        tokens: &T,
        initial: &AttemptInitial<R::Version>,
        peer: &Peer,
        now: UtcDateTime,
    ) -> Option<Bytes>
    where
        T: AddressTokens<Peer>,
    {
        let token = tokens
            .issue_retry(peer, &initial.dcid, initial.version.version(), now)
            .ok()?;
        let scid = generate_stateless_scid::<G>(&self.generator);
        encode_stateless_retry_for(
            initial.version,
            &self.backend,
            &initial.dcid,
            &initial.scid,
            &scid,
            &token,
        )
        .ok()
    }
}

/// An incoming connection checks a late Initial without a Retry policy.
pub(crate) struct TokenCheck<'a, T, B, G: ConnectionIdGenerator, R> {
    tokens: &'a T,
    backend: &'a B,
    generator: &'a G::Config,
    reception: sakuya_wire_v1::header::QuicBitReception,
    version_recognizer: R,
}

impl<'a, T, B, G, R> TokenCheck<'a, T, B, G, R>
where
    B: CryptoBackend,
    G: ConnectionIdGenerator,
    R: VersionRecognizer + Copy,
    R::Version: VersionProtection<B>,
{
    pub(crate) fn new(
        tokens: &'a T,
        backend: &'a B,
        generator: &'a G::Config,
        version_recognizer: R,
    ) -> Self {
        Self {
            tokens,
            backend,
            generator,
            reception: Default::default(),
            version_recognizer,
        }
    }

    fn late_datagram_unrecorded<Peer>(
        &self,
        datagram: &[u8],
        peer: Option<&Peer>,
        now: UtcDateTime,
        available: impl FnOnce(&ValidNewToken) -> bool,
    ) -> CheckedDatagram<LateInitialOutcome>
    where
        T: AddressTokens<Peer>,
    {
        let release =
            |reason| CheckedDatagram::without_new_token(LateInitialOutcome::Release(reason));
        match AttemptPackets::read(datagram, &self.version_recognizer, self.reception) {
            Some(AttemptPackets::Initial(initial)) => {
                self.late_initial_unrecorded(datagram, &initial, peer, now, available)
            }
            Some(AttemptPackets::SmallInitial { .. }) => release(ReleaseReason::TooSmall),
            Some(AttemptPackets::ZeroRtt { .. }) | None => release(ReleaseReason::Unreadable),
        }
    }

    pub(crate) fn late_initial_unrecorded<Peer>(
        &self,
        datagram: &[u8],
        initial: &AttemptInitial<R::Version>,
        peer: Option<&Peer>,
        now: UtcDateTime,
        available: impl FnOnce(&ValidNewToken) -> bool,
    ) -> CheckedDatagram<LateInitialOutcome>
    where
        T: AddressTokens<Peer>,
    {
        match self.unrecorded_returned_token(datagram, initial, peer, now, available) {
            Ok(checked) => checked.map(LateInitialOutcome::Admit),
            Err(RefusedToken::Close(close)) => {
                CheckedDatagram::without_new_token(LateInitialOutcome::SendInvalidTokenClose(close))
            }
            Err(RefusedToken::Unreadable) => CheckedDatagram::without_new_token(
                LateInitialOutcome::Release(ReleaseReason::Unreadable),
            ),
        }
    }

    /// The token the Initial returned, or what became of one that is not
    /// valid: unreadable when the Initial does not open under its derived
    /// client Initial keys, which cover the token, and an INVALID_TOKEN close
    /// when it opens and the token is a Retry token (RFC 9000 §8.1.2).
    /// A NEW_TOKEN token still available in the shared record accompanies the
    /// result until admission.
    fn unrecorded_returned_token<Peer>(
        &self,
        datagram: &[u8],
        initial: &AttemptInitial<R::Version>,
        peer: Option<&Peer>,
        now: UtcDateTime,
        available: impl FnOnce(&ValidNewToken) -> bool,
    ) -> Result<CheckedDatagram<ReturnedToken>, RefusedToken>
    where
        T: AddressTokens<Peer>,
    {
        if initial.token.is_empty() {
            return Ok(CheckedDatagram::without_new_token(ReturnedToken::Absent));
        }
        let Some(peer) = peer else {
            return Ok(CheckedDatagram::without_new_token(
                ReturnedToken::InvalidNewToken,
            ));
        };
        let opens = || {
            datagram.get(initial.packet.clone()).is_some_and(|packet| {
                initial_opens(
                    initial.version,
                    self.backend,
                    &initial.dcid,
                    packet,
                    initial.pn_offset,
                )
            })
        };
        match self
            .tokens
            .validate(&initial.token, peer, initial.version.version(), now)
        {
            TokenOutcome::Retry { original_dcid } => {
                Ok(CheckedDatagram::without_new_token(ReturnedToken::Retry {
                    original_dcid,
                    retry_scid: initial.dcid,
                }))
            }
            TokenOutcome::NewToken(valid) => {
                if !available(&valid) {
                    return Ok(CheckedDatagram::without_new_token(
                        ReturnedToken::InvalidNewToken,
                    ));
                }
                Ok(CheckedDatagram {
                    outcome: ReturnedToken::NewToken(valid.address),
                    new_token: Some(UnrecordedNewToken(valid)),
                })
            }
            // what alters a Retry token on the way can make it read as no Retry
            // token: admitted as such, the attempt would never complete
            TokenOutcome::InvalidNewToken if !opens() => Err(RefusedToken::Unreadable),
            TokenOutcome::InvalidNewToken => Ok(CheckedDatagram::without_new_token(
                ReturnedToken::InvalidNewToken,
            )),
            TokenOutcome::InvalidRetry if !opens() => Err(RefusedToken::Unreadable),
            TokenOutcome::InvalidRetry => {
                let scid = generate_stateless_scid::<G>(self.generator);
                Err(RefusedToken::Close(encode_invalid_token_close_for(
                    initial.version,
                    self.backend,
                    &initial.dcid,
                    &initial.scid,
                    &scid,
                )))
            }
        }
    }
}

/// Why an Initial packet whose token failed validation is not admitted.
enum RefusedToken {
    /// The Initial packet opened; send this INVALID_TOKEN close.
    Close(Bytes),
    /// The Initial packet did not open; release it as unreadable.
    Unreadable,
}

/// Whether `packet` opens under the client Initial keys derived from
/// `version` and `dcid` (RFC 9001 §5.2, §5.4.2, §5.5).
fn initial_opens<B: CryptoBackend, V: VersionProtection<B>>(
    version: V,
    backend: &B,
    dcid: &ConnectionId,
    packet: &[u8],
    pn_offset: usize,
) -> bool {
    let Ok(secrets) = version.initial_secrets(backend, dcid) else {
        return false;
    };
    let Ok(header_key) = V::HeaderKey::derive(version, backend, INITIAL_AEAD, &secrets.client)
    else {
        return false;
    };
    let Ok(packet_key) = V::PacketKey::derive(version, backend, INITIAL_AEAD, &secrets.client)
    else {
        return false;
    };
    let mut buf = packet.to_vec();
    let Ok(truncated) = header_key.remove(&mut buf, pn_offset) else {
        return false;
    };
    let pn = truncated.decode(None);
    let header_len = pn_offset + truncated.encoded_len().get();
    packet_key.open(pn, &mut buf, header_len).is_ok()
}

impl<T, P, B, G: ConnectionIdGenerator, R> fmt::Debug for StatelessCheck<T, P, B, G, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatelessCheck")
            .field("used_new_tokens", &self.used_new_tokens.len())
            .field("incoming_capacity", &self.datagrams.incoming_capacity)
            .field(
                "zero_rtt_incoming_limit",
                &self.datagrams.zero_rtt_incoming_limit,
            )
            .finish_non_exhaustive()
    }
}

/// Only an admission can carry a NEW_TOKEN to record.
#[derive(Debug)]
pub(crate) struct CheckedDatagram<O> {
    pub(crate) outcome: O,
    pub(crate) new_token: Option<UnrecordedNewToken>,
}

impl<O> CheckedDatagram<O> {
    fn without_new_token(outcome: O) -> Self {
        Self {
            outcome,
            new_token: None,
        }
    }

    fn map<U>(self, map: impl FnOnce(O) -> U) -> CheckedDatagram<U> {
        CheckedDatagram {
            outcome: map(self.outcome),
            new_token: self.new_token,
        }
    }
}

/// A NEW_TOKEN token that was available when inspected.
#[derive(Debug)]
pub(crate) struct UnrecordedNewToken(ValidNewToken);

impl UnrecordedNewToken {
    pub(crate) fn validated(&self) -> &ValidNewToken {
        &self.0
    }

    /// Inspection neither reserves the token nor extends its lifetime.
    #[must_use]
    pub(crate) fn record(self, used: &mut UsedNewTokens, now: UtcDateTime) -> ReturnedToken {
        if used.accept_once(&self.0, now) {
            ReturnedToken::NewToken(self.0.address)
        } else {
            ReturnedToken::InvalidNewToken
        }
    }
}

fn admit_initial(token: ReturnedToken) -> FirstDatagramOutcome {
    FirstDatagramOutcome::Admit(AdmittedDatagram {
        born_from_zero_rtt: false,
        token,
    })
}

/// The incoming connections waiting for the application when a datagram
/// arrives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IncomingLoad {
    /// How many incoming connections wait for the application.
    pub waiting: usize,
    /// How many of those were born from 0-RTT: made from a datagram without
    /// an Initial that counts.
    pub waiting_born_from_zero_rtt: usize,
}

/// A complete response on the link a datagram arrived on. The original
/// datagram and any loan of it are no longer needed to send this packet.
#[must_use = "a response is only sent if the application submits it"]
pub struct StatelessResponse<L> {
    /// The link the request arrived on.
    pub link: L,
    /// The encoded packet.
    pub payload: Bytes,
}

impl<L: sakuya_link::Link> StatelessResponse<L> {
    /// Offers the packet to the link once. Cancelling the send does not
    /// return the request; the packet might already have gone out.
    ///
    /// # Errors
    ///
    /// The link's send error if it cannot take the packet.
    pub async fn send(self) -> Result<sakuya_link::SendAcceptance<L::Instant>, L::SendError> {
        self.link
            .send(&[sakuya_link::OutgoingDatagram {
                payload: &self.payload,
                ecn: sakuya_link::EcnMarking::NotEct,
            }])
            .await
    }
}

impl<L> fmt::Debug for StatelessResponse<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatelessResponse")
            .field("bytes", &self.payload.len())
            .finish_non_exhaustive()
    }
}

/// What to do with the first datagram of a possible new connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirstDatagramOutcome {
    /// Make an incoming connection from the datagram.
    Admit(AdmittedDatagram),
    /// Send this stateless Retry packet and keep nothing.
    SendRetry(Bytes),
    /// Send this Initial packet, which closes the attempt with
    /// INVALID_TOKEN, and keep nothing.
    SendInvalidTokenClose(Bytes),
    /// Release the datagram.
    Release(ReleaseReason),
}

/// What an incoming connection learns from the datagram it is made from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedDatagram {
    /// Whether the attempt has no Initial yet: the datagram carries 0-RTT
    /// and no Initial, or one ignored because the datagram is smaller than
    /// 1200 bytes.
    pub born_from_zero_rtt: bool,
    /// The token the Initial returned.
    pub token: ReturnedToken,
}

/// What to do with an Initial that arrived late for an incoming connection
/// born from 0-RTT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LateInitialOutcome {
    /// Give the datagram to the incoming connection, with the token the
    /// Initial returned.
    Admit(ReturnedToken),
    /// Send this Initial packet, which closes the attempt with
    /// INVALID_TOKEN.
    SendInvalidTokenClose(Bytes),
    /// Release the datagram.
    Release(ReleaseReason),
}

/// The token a client returned in its Initial, as the endpoint found it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReturnedToken {
    /// The Initial carries no token.
    Absent,
    /// A valid Retry token: the client's address is validated. The server
    /// states both connection IDs in its transport parameters
    /// ([RFC 9000 §7.3]).
    ///
    /// [RFC 9000 §7.3]: https://www.rfc-editor.org/rfc/rfc9000.html#section-7.3
    Retry {
        /// The destination connection ID of the Initial the Retry answered,
        /// for `original_destination_connection_id`.
        original_dcid: ConnectionId,
        /// The destination connection ID of this Initial, which the Retry
        /// gave as its source connection ID, for
        /// `retry_source_connection_id`.
        retry_scid: ConnectionId,
    },
    /// A NEW_TOKEN token accepted for the first time.
    NewToken(NewTokenAddress),
    /// A token that is not a valid Retry token, nor a valid NEW_TOKEN token
    /// accepted for the first time, and that the endpoint treats as absent
    /// ([RFC 9000 §8.1.3]).
    ///
    /// [RFC 9000 §8.1.3]: https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.3
    InvalidNewToken,
}

/// Why a datagram is released.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReleaseReason {
    /// The first packet is not a readable Initial or 0-RTT packet of a
    /// recognized version, a datagram that should bring a late Initial
    /// carries 0-RTT only, or an Initial carrying an invalid Retry token
    /// fails packet protection verification ([RFC 9000 §8.1.2]).
    ///
    /// [RFC 9000 §8.1.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.2
    Unreadable,
    /// The datagram carries an Initial without 0-RTT and is smaller than
    /// 1200 bytes ([RFC 9000 §14.1]).
    ///
    /// [RFC 9000 §14.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-14.1
    TooSmall,
    /// The Initial has no Retry token and its
    /// destination connection ID is shorter than a client's first one can be
    /// ([RFC 9000 §7.2], [RFC 9000 §5.2.2]).
    ///
    /// [RFC 9000 §7.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-7.2
    /// [RFC 9000 §5.2.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-5.2.2
    InitialDcidTooShort,
    /// The datagram carries 0-RTT with a destination connection ID shorter
    /// than a client's first one can be ([RFC 9000 §7.2]).
    ///
    /// [RFC 9000 §7.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-7.2
    ZeroRttDcidTooShort,
    /// The datagram carries 0-RTT and no Initial, and as many incoming
    /// connections born from 0-RTT wait as
    /// [`ServerQuotas::zero_rtt_incoming_limit`] allows. The caller can count
    /// this result. See [`ServerQuotas`] for how hosts enforce the limit.
    ZeroRttIncomingLimitReached,
}

#[cfg(test)]
mod tests;
