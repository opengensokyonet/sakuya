//! What an endpoint is composed with, and the types of its routing domain
//! that follow from it.

use alloc::sync::Arc;
use core::fmt;

use nitori_clock::MonotonicClock;
use nitori_crypto::Random;
use nitori_sync::Synchronization;
use sakuya_connection::v1::{
    input::LogicalPathDatagramReceiver, stateless_reset::StatelessResetSignal,
};
use sakuya_datagram_routing_v1::{
    claim::{
        candidate::DatagramClaimCandidate,
        deliverer::DatagramDeliverer,
        queue::{
            DatagramDelivery, DatagramDeliveryPoster, DatagramDeliveryQueue, PostRefusedError,
            QueueByteCapacityError,
        },
    },
    route::{
        acceptance::{ReflowHandoff, UnclaimedWork},
        index::RouteIndex,
        interpretation::{FirstPacketInterpretation, RecognizedInitial},
        recognizer::ConnectionIdRecognizer,
        reset::{StatelessResetTarget as _, StatelessResetTokens as _},
    },
};
use sakuya_link::{CopiedPayload, Link as _, ReceivedDatagram, byte_quota::ByteCharge};
use sakuya_packet_protection_v1::{backend::CryptoBackend, version::VersionProtection};
use sakuya_wire_v1::{
    connection_id::StatelessResetToken,
    header::{V1, VersionRecognizer},
};

mod attempt_match;

pub(crate) use attempt_match::ReaderKind;
use attempt_match::{AttemptMatch, AttemptReader, Judgment};

use crate::{
    domain::ReceiveAccounts,
    link::{EndpointLink, sum::LinkSum},
    synchronization::EndpointSynchronization,
    unmatched::UnclaimedWorkPoster,
    zero_length::{ZeroLengthLocals, ZeroLengthRegistration},
};

/// What the host chooses for the routing domain.
///
/// A type the host defines implements it, as the choices of a connection
/// are given ([`v1::Choices`](sakuya_connection::v1::Choices)); the values
/// come with the [`EndpointConfig`](crate::config::EndpointConfig).
pub trait EndpointChoices: 'static {
    /// The receiver registered for complete datagrams with no destination.
    /// Use a custom receiver to filter or queue before copying a payload.
    type Unmatched: crate::unmatched::ReceiveUnmatched<Self> + 'static
        = crate::unmatched::queue::QueuedReceiver<Self>
    where
        Self: Sized;
    /// Link types supported by this routing domain, for example
    /// `Sum![UdpLink<C>]`. Supply the binding itself when adding it.
    /// The chosen position identifies the link and its address types.
    type Links: LinkSum;
    /// The clock of the endpoint and its connections, whose instants are
    /// those its links report.
    type Clock: MonotonicClock<Instant = <Self::Links as LinkSum>::Instant> + 'static;
    /// The cryptographic backend that protects packets: the connections'
    /// and that of the packets the endpoint sends without a connection.
    type Crypto: CryptoBackend + Clone + 'static;
    /// The random source of the endpoint: the destination connection IDs a
    /// client chooses, and the reserved versions of Version Negotiation
    /// packets.
    type Random: Random;
    /// The calendar clock that address validation tokens are dated by.
    type WallClock: kasen_handshake::clock::Clock;
    /// What generates the connection IDs of each connection; the endpoint
    /// keeps its configuration and makes one generator for each
    /// connection.
    type ConnectionIds: crate::issuer::generator::IntoConnectionIdSequence<Sequence: 'static>
        + 'static;
    /// What tells the lengths of the destination connection IDs of short
    /// headers, by the encoding the connection ID generator uses.
    type Recognizer: ConnectionIdRecognizer<LocalOf<Self>, PeerOf<Self>>;
    /// How the endpoint's state is synchronized: the family of its tables,
    /// queues, claim lock and state wrappers, such as
    /// [`RefCellEndpointSynchronization`](crate::synchronization::RefCellEndpointSynchronization)
    /// for an endpoint on one thread.
    type Synchronization: EndpointSynchronization;
    /// What recognizes the QUIC versions the endpoint accepts on long headers.
    type VersionRecognizer: VersionRecognizer<
            Version: VersionProtection<Self::Crypto>
                         + Copy
                         + Eq
                         + fmt::Debug
                         + Send
                         + Sync
                         + 'static,
        > + Default
        + Copy
        + Send
        + Sync
        + 'static = V1;
}

/// How the state of an endpoint of the choices `E` is synchronized.
pub type SynchronizationOf<E> = <E as EndpointChoices>::Synchronization;
/// What builds the hashers of the maps of an endpoint of the choices `E`.
pub(crate) type HashBuilderOf<E> = <SynchronizationOf<E> as EndpointSynchronization>::HashBuilder;
/// A wrapper of state of type `T` of an endpoint of the choices `E`.
pub(crate) type SharedStateOf<E, T> = <SynchronizationOf<E> as Synchronization>::SharedState<T>;

/// The link of an endpoint of the choices `E`.
pub type LinkOf<E> =
    EndpointLink<<E as EndpointChoices>::Links, <E as EndpointChoices>::Synchronization>;
/// This side's end of a link of an endpoint of the choices `E`.
pub type LocalOf<E> = <<E as EndpointChoices>::Links as LinkSum>::Local;
/// The peer's end of a link of an endpoint of the choices `E`.
pub type PeerOf<E> = <<E as EndpointChoices>::Links as LinkSum>::Peer;
/// A datagram an endpoint of the choices `E` receives.
pub type DatagramOf<E> = ReceivedDatagram<CopiedPayload, LinkOf<E>>;
/// A datagram that every candidate left unclaimed, which routing hands to
/// the host receiver.
pub(crate) type WorkOf<E> = UnclaimedWork<CopiedPayload, LinkOf<E>, ByteCharge>;
/// Where routing hands unclaimed datagrams over.
pub(crate) type ReflowPosterOf<E> = UnclaimedWorkPoster<E>;
/// What takes over a datagram every candidate left, in the routing domain of
/// an endpoint of the choices `E`.
pub type HandoffOf<E> = ReflowHandoff<ReflowPosterOf<E>, LocalOf<E>, ByteCharge>;
/// The candidate routing gives a deliverer of an endpoint of the choices
/// `E`, with each datagram.
pub(crate) type CandidateOf<E> = DatagramClaimCandidate<DatagramOf<E>, LocalOf<E>, HandoffOf<E>>;
/// The view of a datagram in the receive area of a connection of an
/// endpoint of the choices `E`.
pub(crate) type DeliveryViewOf<'a, E> =
    DatagramDelivery<'a, DatagramOf<E>, LinkOf<E>, HandoffOf<E>>;

/// Claims `delivery` and copies it out as a datagram of its own.
///
/// Transitional: the claimed bytes are copied once more into a payload of
/// their own for callers that still take the datagram by value.
pub(crate) fn claim_copied<E: EndpointChoices>(delivery: DeliveryViewOf<'_, E>) -> DatagramOf<E> {
    let arrival = delivery.arrival().clone();
    let bytes = delivery.claim();
    ReceivedDatagram::new(CopiedPayload::from(&*bytes), arrival)
}

/// The index of the route entries of an endpoint of the choices `E`.
pub(crate) type RouteIndexOf<E> =
    <SynchronizationOf<E> as EndpointSynchronization>::RouteIndex<EndpointDeliverer<E>, LocalOf<E>>;
/// A route entry the endpoint registered for a connection.
pub(crate) type RegistrationOf<E> = <RouteIndexOf<E> as RouteIndex<LocalOf<E>>>::Registration;
/// The table of the peers' stateless reset tokens of an endpoint of the
/// choices `E`, shared by its routing, which detects resets, and its
/// connections, which register the tokens.
pub type ResetTokensOf<E> = <SynchronizationOf<E> as EndpointSynchronization>::StatelessResetTokens<
    PeerOf<E>,
    Arc<StatelessResetSignal>,
>;
/// The receive queue of a connection of an endpoint of the choices `E`.
pub(crate) type ReceiveQueueOf<E> =
    <SynchronizationOf<E> as EndpointSynchronization>::DatagramDeliveryQueue<
        DatagramOf<E>,
        LinkOf<E>,
        HandoffOf<E>,
    >;
/// What posts to the receive queue of a connection of an endpoint of the
/// choices `E`.
pub(crate) type ReceivePosterOf<E> =
    <ReceiveQueueOf<E> as DatagramDeliveryQueue<DatagramOf<E>, LinkOf<E>, HandoffOf<E>>>::Poster;
/// The local ends on which a connection of an endpoint of the choices `E`
/// uses zero-length connection IDs.
pub(crate) type ZeroLengthLocalsOf<E> =
    <SynchronizationOf<E> as EndpointSynchronization>::ZeroLengthLocals<LocalOf<E>>;
/// One connection's hold on a local end for zero-length connection IDs, in
/// an endpoint of the choices `E`.
pub(crate) type ZeroLengthOccupancyOf<E> =
    <ZeroLengthLocalsOf<E> as ZeroLengthLocals<LocalOf<E>>>::Occupancy;

/// The deliverer of every route entry of an endpoint: it copies each
/// datagram, with its candidate, into the receive area of one connection's
/// datagram receiver.
///
/// It holds only a weak poster, and where it cannot post, nothing is copied.
/// Once the connection's receiver is gone, the candidate is dropped without
/// a claim. A datagram the receive area cannot hold is claimed there and
/// then, so it is lost, and is counted in the endpoint's accounts.
///
/// The deliverer of an incoming attempt judges each datagram before copying
/// it, since the host may read late or never: it claims the attempt's own
/// and leaves every other to routing at once. Once the attempt started, it
/// leaves out only those of other sources, and the connection judges the
/// rest. Once it was handed off for forwarding, the deliverer still claims
/// the client's own, those with a long header from the client's source
/// connection ID over the client's link, and leaves every other to routing,
/// so that others cannot fill the receive area. A datagram the receive area
/// cannot hold never makes a second attempt.
#[doc(hidden)]
pub struct EndpointDeliverer<E: EndpointChoices> {
    poster: ReceivePosterOf<E>,
    accounts: Arc<ReceiveAccounts>,
    /// `None` for the entry of an incoming attempt, which no short header
    /// matches.
    reset_tokens: Option<ResetTokensOf<E>>,
    /// The receiver opens no packets, so nothing after the deliverer checks a
    /// datagram for a stateless reset.
    forwards: bool,
    /// Only for the entry an incoming attempt was registered under.
    attempt: Option<AttemptMatch<E>>,
}

impl<E: EndpointChoices> EndpointDeliverer<E> {
    pub(crate) fn new(
        poster: ReceivePosterOf<E>,
        accounts: Arc<ReceiveAccounts>,
        reset_tokens: Option<ResetTokensOf<E>>,
    ) -> Self {
        Self {
            poster,
            accounts,
            reset_tokens,
            forwards: false,
            attempt: None,
        }
    }

    /// The deliverer of an entry whose receiver forwards datagrams as they
    /// are: it checks each for a stateless reset before queueing it.
    pub(crate) fn for_forwarding(self) -> Self {
        Self {
            forwards: true,
            ..self
        }
    }

    /// Runs the target `datagram` resets, if it is a stateless reset from its
    /// peer.
    fn check_stateless_reset(&self, datagram: &ReceivedDatagram<&[u8], LinkOf<E>>) -> bool {
        let target = datagram
            .payload()
            .last_chunk::<{ StatelessResetToken::LEN }>()
            .and_then(|tail| {
                self.reset_tokens
                    .as_ref()?
                    .detect_from(&StatelessResetToken::new(*tail), &datagram.link().id().peer)
            });
        let Some(target) = target else {
            return false;
        };
        target.stateless_reset_received();
        true
    }

    /// The deliverer of the incoming attempt of `receiver`, whose first
    /// datagram arrived over `link` with the first packet `initial`.
    pub(crate) fn for_attempt(
        receiver: &mut ConnectionDatagramReceiver<E>,
        link: &LinkOf<E>,
        initial: &RecognizedInitial<LocalOf<E>>,
        accounts: Arc<ReceiveAccounts>,
    ) -> Self {
        let reader = AttemptReader::default();
        receiver.reader = Some(reader.clone());
        Self {
            attempt: Some(AttemptMatch::new(link, initial, reader)),
            ..Self::new(receiver.poster(), accounts, None)
        }
    }
}

#[cfg(test)]
std::thread_local! {
    pub(crate) static BEFORE_POST: core::cell::Cell<Option<Box<dyn FnOnce()>>> = const {core::cell::Cell::new(None)};
}

impl<E: EndpointChoices> DatagramDeliverer<DatagramOf<E>, LinkOf<E>> for EndpointDeliverer<E> {
    type Handoff = HandoffOf<E>;

    fn deliver(
        &self,
        datagram: &ReceivedDatagram<&[u8], LinkOf<E>>,
        mut candidate: CandidateOf<E>,
    ) {
        // Routing leaves the check of a short header to its receivers. A
        // connection makes it when its first packet does not open.
        let unchecked = matches!(
            candidate.route_match().interpretation(),
            FirstPacketInterpretation::Short { .. }
        );
        if unchecked && self.forwards && self.check_stateless_reset(datagram) {
            return;
        }
        let judgment = self
            .attempt
            .as_ref()
            .map_or(Judgment::LeaveToReader, |attempt| {
                attempt.judge(datagram, candidate.route_match().interpretation())
            });
        let decision = match judgment {
            Judgment::Claim => Some(candidate.take_decision()),
            Judgment::LeaveToReader => None,
            Judgment::Decline => return,
        };
        #[cfg(test)]
        if let Some(action) = BEFORE_POST.take() {
            action();
        }
        let posted = self.poster.post(datagram, candidate);
        // Only now is it known whether a receiver is there. The entry is
        // still found for a moment after the receiver closed, and what comes
        // then is for a new attempt.
        if let Some(decision) = decision
            && posted != Err(PostRefusedError::Closed)
        {
            decision.claim();
        }
        // No receiver reads what was not queued.
        if unchecked && !self.forwards && posted.is_err() {
            self.check_stateless_reset(datagram);
        }
        // A closed queue has no receiver left to count for, and a refusal
        // of the incoming quota is counted where the quota is.
        if posted == Err(PostRefusedError::AreaFull) {
            self.accounts.count_receive_area_full();
        }
    }
}

impl<E: EndpointChoices> fmt::Debug for EndpointDeliverer<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointDeliverer")
            .field("closed", &self.poster.is_closed())
            .finish()
    }
}

/// A logical path's datagram receiver for the endpoint choices `E`:
/// the [`Receiver`](sakuya_connection::v1::MakerChoices::Receiver) of its
/// connections' choices.
///
/// It is the delivery queue its route entries post to, and it holds the
/// entry of a zero-length first local connection ID, registered by its
/// local end, which is revoked when the receiver is dropped, with the
/// connection's first logical path. The entries of the connection IDs that
/// are not empty are kept by the connection's local connection ID strategy.
///
/// While it is the receiver of an incoming attempt, it also holds the entry
/// under the client's first destination connection ID. The connection takes
/// that one over when it starts, and revokes it once no packet it reads can
/// carry that connection ID, or, when it began to close before, as its first
/// logical path ends.
pub struct ConnectionDatagramReceiver<E: EndpointChoices> {
    queue: ReceiveQueueOf<E>,
    byte_capacity: usize,
    pub(crate) clear_until: Option<Arc<core::sync::atomic::AtomicBool>>,
    pub(crate) accepts_clear: bool,
    initial: Option<RegistrationOf<E>>,
    /// What the deliverer of the `initial` entry reads to know who judges.
    reader: Option<AttemptReader>,
    first_local: Option<ZeroLengthRegistration<RegistrationOf<E>, ZeroLengthOccupancyOf<E>>>,
}

impl<E: EndpointChoices> ConnectionDatagramReceiver<E> {
    pub(crate) fn new(byte_capacity: usize) -> Result<Self, QueueByteCapacityError> {
        Ok(Self {
            queue: ReceiveQueueOf::<E>::new(byte_capacity)?,
            byte_capacity,
            clear_until: None,
            accepts_clear: false,
            initial: None,
            reader: None,
            first_local: None,
        })
    }

    /// The configured limit, independent of the bytes currently held.
    pub(crate) fn byte_capacity(&self) -> usize {
        self.byte_capacity
    }

    /// Keep the limit used by the connection ID issuer for further paths
    /// in sync with this receiver. The queue keeps its posters and quota.
    pub(crate) fn ensure_byte_capacity(
        &mut self,
        byte_capacity: usize,
    ) -> Result<bool, QueueByteCapacityError> {
        let increased = self.queue.lock().ensure_byte_capacity(byte_capacity)?;
        if increased {
            self.byte_capacity = byte_capacity;
        }
        Ok(increased)
    }

    /// The original destination ID belongs only to the server's initial path.
    pub(crate) fn with_initial(mut self, registration: RegistrationOf<E>) -> Self {
        self.initial = Some(registration);
        self
    }

    /// Ends the time as the receiver of an incoming attempt: `reader` reads it
    /// from now on, which decides what is queued for it, and what the receiver
    /// holds and takes in no longer counts in the quota of the attempts.
    ///
    /// Returns the entry under the client's first destination connection ID,
    /// still in place, for the new owner to keep: dropping it revokes it.
    #[must_use]
    pub(crate) fn leave_incoming(&mut self, reader: ReaderKind) -> Option<RegistrationOf<E>> {
        let flag = self.clear_until.take();
        let mut queue = self.queue.lock();
        if let Some(flag) = &flag {
            // Forwarding retains the binding's full capability, even after
            // a rejected start returned this receiver to its owner.
            if matches!(reader, ReaderKind::Forwarder) {
                self.accepts_clear = true;
            } else if !self.accepts_clear {
                flag.store(true, core::sync::atomic::Ordering::Release);
            }
        }
        if let Some(judging) = &self.reader {
            judging.set(reader, self.accepts_clear);
        }
        if !self.accepts_clear {
            queue.require_fixed_bit();
        }
        queue.stop_charging();
        drop(queue);
        self.initial.take()
    }

    /// Takes the entry under the client's first destination connection ID out
    /// of the receiver of an attempt that goes on.
    #[cfg(test)]
    pub(crate) fn test_take_initial(&mut self) -> Option<RegistrationOf<E>> {
        self.initial.take()
    }

    /// A poster to the receiver's queue, for the deliverer of a new entry.
    pub(crate) fn poster(&self) -> ReceivePosterOf<E> {
        self.queue.poster()
    }

    /// Keeps the entry of a zero-length first local connection ID.
    pub(crate) fn keep_first_local(
        &mut self,
        registration: ZeroLengthRegistration<RegistrationOf<E>, ZeroLengthOccupancyOf<E>>,
    ) {
        self.first_local = Some(registration);
    }
}

impl<E: EndpointChoices> LogicalPathDatagramReceiver<LinkOf<E>> for ConnectionDatagramReceiver<E> {
    type Handoff = HandoffOf<E>;
    type Locked<'a>
        =
        <ReceiveQueueOf<E> as DatagramDeliveryQueue<DatagramOf<E>, LinkOf<E>, HandoffOf<E>>>::Locked<
            'a,
        >
    where
        Self: 'a;

    fn lock(&mut self) -> Self::Locked<'_> {
        self.queue.lock()
    }
}

impl<E: EndpointChoices> fmt::Debug for ConnectionDatagramReceiver<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionDatagramReceiver")
            .field("initial", &self.initial.is_some())
            .field("first_local", &self.first_local.is_some())
            .finish()
    }
}
