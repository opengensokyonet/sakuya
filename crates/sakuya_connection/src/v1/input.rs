//! What a logical path receives: the datagram receiver it takes datagrams
//! from, the inputs it holds until their keys come, and the call that takes
//! each of them in.
//!
//! The receiving call runs on each logical path. Whenever
//! it looks for its next input, it first registers to be woken by the
//! logical path's [`StatelessResetSignal`](super::stateless_reset::StatelessResetSignal), then looks at it: once routing,
//! or a connection that could not open the reset, has marked it, the call writes [`CloseReason::StatelessReset`](sakuya_stream_v1::connection::CloseReason::StatelessReset) into the
//! record of why the connection closed, unless a reason is already there,
//! and puts every link path into `Draining` (RFC 9000 §10.3.1), as a
//! CONNECTION_CLOSE frame from the peer does. It then goes on taking inputs
//! in, which draining link paths drop. It goes through one input at a time:
//!
//! 1. The next input is the first held one, in the order of arrival, that
//!    the keys installed since can process; otherwise the next of the first
//!    datagrams the connection was made with, which the first logical path
//!    owns; otherwise the next delivery of the logical path's datagram
//!    receiver ([`LogicalPathDatagramReceiver`]).
//!    The logical path takes the records of its receiver's receive area out
//!    all at once when it has none taken out left, holding the area only
//!    for that, and reads them oldest first without holding it.
//!    A logical path without a receiver waits until a held input can go.
//!    One poll handles at most
//!    [`max_datagrams_per_poll`](LogicalPathReceivingLimits::max_datagrams_per_poll)
//!    inputs; at the limit the call wakes itself and yields once, so that
//!    the connection's other calls, and other tasks of the executor, are
//!    not held up while the peer keeps sending. The records taken out and
//!    not handled yet are the first the next poll handles.
//! 2. A datagram delivered is the oldest record taken out of the receiver's
//!    receive area, which the logical path judges by its first packet,
//!    reading the record in place. A short header is a 1-RTT packet: before the 1-RTT
//!    receive keys this side does not judge, and holds the datagram, moved
//!    out with its candidate into an allocation of its own size (RFC 9001
//!    §5.7); with them, the logical path claims the datagram, and a packet
//!    that does not open is dropped as any other; once no 1-RTT receive
//!    keys can come, the datagram is not wanted. A datagram is held only
//!    for 1-RTT receive keys that will come: once the connection wrote a
//!    reason to close, or when the link path it arrived over is closing or
//!    draining, a short header is claimed with or without them, and its
//!    packets are received as below, which counts the datagram toward the
//!    anti-amplification limit (RFC 9000 §8.1), answers it with a close
//!    where the connection is closing (RFC 9000 §10.2.1), and drops what
//!    does not open. A long header found by
//!    the first Destination Connection ID a client chose is claimed when
//!    its Source Connection ID is the one the peer chose for the
//!    handshake; before a packet from the peer opened, a server claims one
//!    that arrived over the link of its first datagram with the one that
//!    datagram states, and a client claims it
//!    ([`long_header_belongs`](super::long_header_claim::long_header_belongs)); it is not wanted otherwise. Any other
//!    long header is claimed. A datagram not wanted is removed, its
//!    candidate dropped. A datagram claimed stays in its record and is
//!    processed there, in place.
//! 3. The anti-amplification limit of the logical link the datagram arrived
//!    over counts the whole datagram before any packet in it is read (RFC
//!    9000 §8.1).
//! 4. The packets are cut from the datagram, in its record, and
//!    [received](super::receive) one by one, each with a copy of the
//!    datagram's arrival facts, the protection removed in place. A packet whose keys
//!    have not come is held; a packet whose Destination Connection ID
//!    differs from the first one's is passed over (RFC 9000 §12.2); a
//!    header that tells no boundary ends the datagram. When the first packet of
//!    a datagram that began with a short header is not processed, the last
//!    bytes of the datagram, kept from before opening it overwrote them, are
//!    compared with the stateless reset tokens of the link's peer (RFC 9000
//!    §10.3.1); so are those of one held or not wanted. A server passes over
//!    the Initial packets of a datagram whose whole payload is shorter than
//!    [`MIN_DATAGRAM_SIZE`] and receives its other packets (RFC 9000 §14.1). A packet that causes
//!    a connection error writes it into the record of why the connection
//!    closed; the rest of the datagram is dropped, and the call yields, so
//!    that the link paths enter closing before the next input.
//!
//!    A server's 1-RTT packet over a logical link with no link path opens,
//!    and, when it is no duplicate, goes to [migration](super::migration)
//!    unless the connection is closing. If dropped, the rest of the datagram
//!    goes with it. If admitted, it is copied into an allocation of its own
//!    size and the record released, since a 1-RTT packet is the last of its
//!    datagram, and the call requests a `Candidate` link path
//!    over the link and asks to end each link path the migration policy named. Once
//!    the driver made them, the packet goes on, the datagram counts toward
//!    the anti-amplification limit of the new link path's entry, and the
//!    rest of the datagram follows. Each packet processed goes to connection
//!    migration too. The local connection ID strategy hears when the peer
//!    switched connection IDs, and the active link path may switch. The
//!    driver applies resulting requests, such as moving a recovery layer,
//!    before the next packet. Connection migration also receives path
//!    validation conclusions after each packet processed, for
//!    the PATH_RESPONSE frames it carried, and before the next input, for
//!    a validation that gave up at its deadline, which wakes the call. A
//!    failed validation of the active link path of the initial logical
//!    path with no validated path to return to closes the connection
//!    silently instead (on another logical path,
//!    [`AdditionalPathValidationFailed`](super::path_validation::AdditionalPathValidationFailed)
//!    lets the part abandoning it consult the connection's policy first), for
//!    [`AbortCause::PathValidationFailed`](sakuya_stream_v1::connection::AbortCause::PathValidationFailed): unless a reason is already
//!    written, every link path drains at once and nothing is sent (RFC 9000
//!    §9.3.2); the rest of the datagram is dropped.
//! 5. When the link path the datagram arrived on is still closing once
//!    its packets were received, and its close packet is sealed, the
//!    datagram is one more the close packet may answer: the close packet
//!    counts it, and the link path's planner decides by the count whether
//!    it goes again.
//!
//! Holding a new input, packet or candidate, must fit both the path's
//! [`max_held_inputs`](LogicalPathReceivingLimits::max_held_inputs) and its
//! [`max_held_input_bytes`](LogicalPathReceivingLimits::max_held_input_bytes).
//! The first flight can have admitted more under its own limits. These
//! inputs remain held and count against both limits until released.
//! A packet or datagram held owns its bytes in an allocation of
//! exactly their size, which the logical path counts; the record it was cut
//! or moved from is released when the datagram is done with, and its block
//! freed once its last record is. A server
//! drops Retry and Version Negotiation packets. A client applies the
//! [Retry](super::retry) and [Version Negotiation](super::version_negotiation)
//! rules.

use core::{
    cell::RefMut,
    fmt,
    num::NonZeroUsize,
    ops::DerefMut,
    task::{Context, Poll},
};

use std::collections::VecDeque;

use sakuya_datagram_routing_v1::{
    claim::{
        finish::UnclaimedHandoff,
        queue::{
            BoxedDatagramDelivery, DatagramDelivery, DatagramDeliveryQueue,
            DatagramDeliveryQueueState, DiscardedDatagram, RefCellDatagramDeliveryQueue,
            TakenDatagramDeliveries,
        },
        route_match::DatagramRouteMatchInfo,
    },
    route::{association::MatchAssociation, interpretation::FirstPacketInterpretation},
};
use sakuya_link::{ArrivalFacts, CopiedPayload, Link, MIN_DATAGRAM_SIZE, ReceivedDatagram};

use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_wire_v1::connection_id::{ConnectionId, ConnectionIdLength, StatelessResetToken};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    header::{V1, VersionRecognizer},
    protected_packet::{IntoPacketsError, Packet, PacketCursor, ProtectedPacket},
    role::Role,
};

use super::{
    Choices,
    events::{ConnectionEventSink, ConnectionEvents, PacketEvents, PlainPacket},
    first_flight::{AttemptIdentity, FirstFlightPacket, FirstFlightStart},
    migration::rules::PathValidationClose,
    receive::{OpenedPacket, ReceivedPacket, destination_of, long_scid},
};

/// A datagram as it arrived over the link `Lk`.
type DatagramOf<Lk> = ReceivedDatagram<CopiedPayload, Lk>;

/// The receive area of a datagram receiver over the link `Lk`, in a routing
/// domain whose handoff is `H`.
pub(super) type ReceiveAreaOf<Lk, H> = DatagramDeliveryQueueState<DatagramOf<Lk>, Lk, H>;

/// A datagram a logical path holds, moved out of its receive area with its
/// candidate, over the link `Lk`, in a routing domain whose handoff is `H`.
type BoxedDeliveryOf<Lk, H> = BoxedDatagramDelivery<DatagramOf<Lk>, Lk, H>;

/// The records a logical path took out of its receive area, over the link
/// `Lk`, in a routing domain whose handoff is `H`.
type TakenOf<Lk, H> = TakenDatagramDeliveries<DatagramOf<Lk>, Lk, H>;

/// The datagram receiver of one logical path: where the deliverers of its
/// route entries put what routing gives them, and where its receiving call
/// takes each delivery from.
///
/// Its receive area holds every datagram delivered, each with its
/// candidate, as one record; the receiving call holds the area
/// ([`lock`](Self::lock)) only to take every record out at once
/// ([`take_all`](DatagramDeliveryQueueState::take_all)), and reads, claims
/// and processes the records it took in place without holding it.
///
/// `Lk` is the link datagrams arrive over.
pub trait LogicalPathDatagramReceiver<Lk: Link> {
    /// What takes over a datagram that every candidate left, in the routing
    /// domain the receiver's deliverers serve.
    type Handoff: UnclaimedHandoff<DatagramOf<Lk>>;

    /// The receive area, held so that no deliverer posts to it meanwhile.
    type Locked<'a>: DerefMut<Target = ReceiveAreaOf<Lk, Self::Handoff>>
    where
        Self: 'a;

    /// Holds the receive area until the value returned is dropped.
    fn lock(&mut self) -> Self::Locked<'_>;
}

/// A delivery queue on one thread is a receiver: its deliverers post to it.
impl<Lk: Link, H: UnclaimedHandoff<DatagramOf<Lk>>> LogicalPathDatagramReceiver<Lk>
    for RefCellDatagramDeliveryQueue<DatagramOf<Lk>, Lk, H>
{
    type Handoff = H;
    type Locked<'a>
        = RefMut<'a, ReceiveAreaOf<Lk, H>>
    where
        Self: 'a;

    fn lock(&mut self) -> Self::Locked<'_> {
        DatagramDeliveryQueue::lock(self)
    }
}

/// An input a logical path holds until the keys to process it come.
///
/// `Lk` is the link datagrams arrive over and `H` the handoff of the
/// routing domain.
// most held inputs are packets: boxing them would allocate for each
#[allow(clippy::large_enum_variant)]
pub enum HeldInput<Lk: Link, H: UnclaimedHandoff<DatagramOf<Lk>>, V = V1> {
    /// A packet cut from a datagram this logical path took, whose level has
    /// no receive keys yet: a 0-RTT packet before a server decided on
    /// 0-RTT, a Handshake packet before the Handshake keys, a 1-RTT packet
    /// before the 1-RTT receive keys. Its bytes were copied into an
    /// allocation of exactly their size; the datagram's buffer is not kept.
    Packet(ReceivedPacket<Box<[u8]>, Lk, V>),
    /// A datagram whose first packet is a 1-RTT packet, which waits for
    /// the 1-RTT receive keys to be judged (a waiting candidate): moved out
    /// of the receive area with its candidate, its bytes copied into an
    /// allocation of exactly their size.
    Candidate(BoxedDeliveryOf<Lk, H>),
}

impl<Lk: Link, H: UnclaimedHandoff<DatagramOf<Lk>>, V> HeldInput<Lk, H, V> {
    /// How many bytes the input counts for against the limit of bytes held:
    /// the size of its allocation, a packet's or a datagram's.
    pub(super) fn held_bytes(&self) -> usize {
        match self {
            Self::Packet(packet) => packet.packet().bytes().len(),
            Self::Candidate(delivery) => delivery.bytes().len(),
        }
    }

    /// Whether the input can go on: the level it waits for is no longer
    /// waited for.
    fn released(&self, levels: ReceivableLevels) -> bool {
        match self {
            Self::Packet(packet) => levels.at(packet.packet().level()),
            // the first packet of a held candidate is a 1-RTT packet
            Self::Candidate(_) => levels.at(EncryptionLevel::OneRtt),
        }
    }
}

/// For each encryption level, whether its packets are no longer waited
/// for: the receive keys have come, or none are to come.
#[derive(Debug, Clone, Copy)]
struct ReceivableLevels {
    initial: bool,
    zero_rtt: bool,
    handshake: bool,
    one_rtt: bool,
}

impl ReceivableLevels {
    fn by_level(receivable: impl Fn(EncryptionLevel) -> bool) -> Self {
        Self {
            initial: receivable(EncryptionLevel::Initial),
            zero_rtt: receivable(EncryptionLevel::ZeroRtt),
            handshake: receivable(EncryptionLevel::Handshake),
            one_rtt: receivable(EncryptionLevel::OneRtt),
        }
    }

    /// Whether the packets of `level` are no longer waited for.
    fn at(self, level: EncryptionLevel) -> bool {
        match level {
            EncryptionLevel::Initial => self.initial,
            EncryptionLevel::ZeroRtt => self.zero_rtt,
            EncryptionLevel::Handshake => self.handshake,
            EncryptionLevel::OneRtt => self.one_rtt,
        }
    }
}

impl<Lk, H, V> fmt::Debug for HeldInput<Lk, H, V>
where
    Lk: Link + fmt::Debug,
    Lk::Local: fmt::Debug,
    Lk::Instant: fmt::Debug,
    H: UnclaimedHandoff<DatagramOf<Lk>>,
    V: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Packet(packet) => f.debug_tuple("Packet").field(packet).finish(),
            Self::Candidate(candidate) => f.debug_tuple("Candidate").field(candidate).finish(),
        }
    }
}

/// The datagram receiver of a connection's initial path, given when the
/// connection is made and taken only when building its initial logical path.
pub struct InitialPathReceiver<R>(Option<R>);

impl<R> InitialPathReceiver<R> {
    /// The receiver `receiver`, for the connection's initial path.
    pub fn new(receiver: R) -> Self {
        Self(Some(receiver))
    }

    /// The receiver, the first time it is asked for; `None` afterwards.
    pub(crate) fn take(&mut self) -> Option<R> {
        self.0.take()
    }
}

impl<R> fmt::Debug for InitialPathReceiver<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitialPathReceiver")
            .field("taken", &self.0.is_none())
            .finish_non_exhaustive()
    }
}

/// The receiving limits shared by the current and future paths. The
/// receive area of an existing additional path is never resized here.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, nitori_driver::id::Numbered)]
pub struct PathReceiveSettings {
    pub(super) limits: LogicalPathReceivingLimits,
    enlarged_to: Option<usize>,
}

impl PathReceiveSettings {
    pub(super) fn new(limits: LogicalPathReceivingLimits) -> Self {
        Self {
            limits,
            enlarged_to: None,
        }
    }

    pub(super) fn remember_increase(&mut self, bytes: usize) {
        self.enlarged_to = Some(self.enlarged_to.map_or(bytes, |old| old.max(bytes)));
    }

    pub(super) fn apply_to<Lk: Link, R: LogicalPathDatagramReceiver<Lk>>(&self, receiver: &mut R) {
        if let Some(bytes) = self.enlarged_to {
            // Only a size accepted by the initial queue is recorded. The
            // upper bound is the same for every DatagramDeliveryQueueState.
            receiver
                .lock()
                .ensure_byte_capacity(bytes)
                .expect("the initial queue accepted this capacity");
        }
    }
}

/// The limits of the receiving call of every logical path of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, nitori_driver::id::Numbered)]
pub struct LogicalPathReceivingLimits {
    /// How many inputs, datagrams and held inputs released, one poll of the
    /// call handles at most before it yields.
    pub max_datagrams_per_poll: NonZeroUsize,
    /// Input count limit for admitting new inputs waiting for keys.
    /// Inputs held during prereading stay and count toward both limits.
    pub max_held_inputs: usize,
    /// Byte limit for admitting new inputs, counting each allocation at
    /// its actual size. An arriving input that would exceed either limit
    /// is dropped, even if the first flight already exceeds the limit.
    pub max_held_input_bytes: usize,
}

/// What a logical path receives: its datagram receiver, if it has one, the
/// datagrams it receives before what the receiver delivers, and the inputs
/// it holds until their keys come, in the order of arrival.
///
/// `Lk` is the link datagrams arrive over, `R` the receiver.
pub struct LogicalPathInput<Lk: Link, R: LogicalPathDatagramReceiver<Lk>, V = V1> {
    receiver: Option<R>,
    initial: bool,
    /// The first datagrams not read yet, and the length of a short
    /// header's Destination Connection ID they are cut with.
    first: VecDeque<DatagramOf<Lk>>,
    first_dcid_len: ConnectionIdLength,
    /// The attempt a server was made for, by its first datagram.
    attempt: Option<AttemptIdentity<Lk>>,
    /// The Initial packets read with the first flight before the
    /// connection was made, which the connection's events hear of when the
    /// receiving call first looks for an input.
    first_read: Vec<FirstFlightPacket<Lk::Instant>>,
    first_crypto_error: Option<super::crypto::CryptoFrameError>,
    /// The records taken out of the receiver's receive area, not handled
    /// yet, oldest first; the first is the datagram being received while
    /// one is.
    taken: Option<TakenOf<Lk, R::Handoff>>,
    held: VecDeque<HeldInput<Lk, R::Handoff, V>>,
    /// The bytes the inputs in `held` count for, by
    /// [`HeldInput::held_bytes`].
    held_bytes: usize,
    waiting_for_keys: Option<core::task::Waker>,
    validation_changed: bool,
    waiting_for_validation: Option<core::task::Waker>,
    /// The first reason seen while applying the pending validation conclusions.
    validation_close: Option<PathValidationClose>,
    limits: LogicalPathReceivingLimits,
    /// The inputs handled in this poll of the receiving call.
    handled: usize,
}

use next_input::NextInput;

mod next_input {
    use super::*;

    /// The next action from a logical path's input.
    // Held inputs were already owned by the queue. Do not allocate just
    // to move one to the receiving call.
    #[allow(clippy::large_enum_variant)]
    pub enum NextInput<Lk: Link, R: LogicalPathDatagramReceiver<Lk>, V = V1> {
        /// An input whose keys are no longer awaited.
        Held(HeldInput<Lk, R::Handoff, V>),
        /// A datagram from the first flight, with its short header CID length.
        First(DatagramOf<Lk>, ConnectionIdLength),
        /// A record taken out of the receive area of the path's datagram
        /// receiver is there, for the receiving call to judge in place.
        Delivery,
    }
}

#[doc(hidden)]
pub mod driver;

pub(super) fn initial_path_input<T: Choices, V: VersionProtection<T::Crypto>>(
    receiver: Option<T::Receiver>,
    limits: LogicalPathReceivingLimits,
    start: &mut FirstFlightStart<T, V>,
) -> LogicalPathInput<T::Link, T::Receiver, V> {
    let held = start.take_held();
    // The first flight checked this total against its byte budget as
    // it admitted each input. Do not admit the same inputs a second time.
    let held_bytes = held.iter().map(HeldInput::held_bytes).sum();
    LogicalPathInput {
        initial: true,
        first: start.take_datagrams().into(),
        first_dcid_len: start.dcid_len(),
        attempt: start.take_attempt(),
        first_read: start.take_received(),
        first_crypto_error: start.crypto_error.take(),
        held: held.into(),
        held_bytes,
        ..LogicalPathInput::new(receiver, limits)
    }
}

/// The last bytes of the datagram `bytes` that `route` brought, read as a
/// stateless reset token, when routing left the check to the receiver: it
/// begins with a short header (RFC 9000 §10.3.1).
fn unchecked_tail<Local>(
    route: &DatagramRouteMatchInfo<Local>,
    bytes: &[u8],
) -> Option<StatelessResetToken> {
    let FirstPacketInterpretation::Short { .. } = route.interpretation() else {
        return None;
    };
    bytes
        .last_chunk::<{ StatelessResetToken::LEN }>()
        .map(|tail| StatelessResetToken::new(*tail))
}

/// What cutting the datagram being received came to.
#[allow(clippy::large_enum_variant)] // packets stay with their owning receive call
enum DatagramCut<'a, Lk: Link, V = V1> {
    /// A protected packet, its bytes those of the datagram, to process in
    /// place.
    Protected(ReceivedPacket<&'a mut [u8], Lk, V>),
    /// A Retry or Version Negotiation packet, which a client reads.
    Unprotected(Packet<&'a mut [u8], V>),
    /// A packet this side ignores: the next may be wanted.
    Skipped,
    /// No packet is left.
    End,
}

/// Where the bytes of the datagram being received are.
enum DatagramBytes<Lk: Link, H: UnclaimedHandoff<DatagramOf<Lk>>> {
    /// The oldest of the records the logical path took out of its receive
    /// area, claimed.
    Record,
    /// A datagram of the first flight, which the logical path owns.
    First(CopiedPayload),
    /// A datagram held for the 1-RTT receive keys, claimed.
    Held(BoxedDeliveryOf<Lk, H>),
    /// Let go of: no packet of it is left to cut.
    Released,
}

impl<Lk: Link, H: UnclaimedHandoff<DatagramOf<Lk>>, R: VersionRecognizer + Copy>
    StoppedDatagram<Lk, H, R>
{
    fn new(
        bytes: DatagramBytes<Lk, H>,
        arrival: ArrivalFacts<Lk>,
        size: usize,
        dcid_len: ConnectionIdLength,
        recognizer: R,
    ) -> Self {
        Self {
            bytes,
            opened: None,
            cursor: PacketCursor::with_versions(dcid_len, recognizer),
            arrival,
            size,
            counted: false,
            first_source: None,
            seen_open: false,
            unchecked_tail: None,
        }
    }

    /// A datagram of the first flight, cut with `dcid_len` as the length of
    /// a short header's Destination Connection ID, using `recognizer`.
    pub(crate) fn first_for(
        datagram: DatagramOf<Lk>,
        dcid_len: ConnectionIdLength,
        recognizer: R,
    ) -> Self {
        let size = datagram.payload().len();
        let (payload, arrival) = datagram.into_parts();
        Self::new(
            DatagramBytes::First(payload),
            arrival,
            size,
            dcid_len,
            recognizer,
        )
    }

    /// Claims `delivery`, the oldest record taken out of the receive area,
    /// to receive it in place, with the length of a short header's
    /// Destination Connection ID that [`short_dcid_len`] reads from its
    /// route, using `recognizer`.
    pub(crate) fn in_record_for(
        delivery: DatagramDelivery<'_, DatagramOf<Lk>, Lk, H>,
        recognizer: R,
    ) -> Self {
        let dcid_len = short_dcid_len(delivery.route_match());
        let arrival = delivery.arrival().clone();
        let size = delivery.bytes().len();
        let unchecked_tail = unchecked_tail(delivery.route_match(), delivery.bytes());
        delivery.claim();
        Self {
            unchecked_tail,
            ..Self::new(DatagramBytes::Record, arrival, size, dcid_len, recognizer)
        }
    }

    /// Claims `held`, a datagram held for the 1-RTT receive keys, to receive
    /// it in its own allocation, using `recognizer`.
    pub(crate) fn held_for(mut held: BoxedDeliveryOf<Lk, H>, recognizer: R) -> Self {
        let dcid_len = short_dcid_len(held.route_match());
        let arrival = held.arrival().clone();
        let size = held.bytes().len();
        let unchecked_tail = unchecked_tail(held.route_match(), held.bytes());
        held.delivery().claim();
        Self {
            unchecked_tail,
            ..Self::new(
                DatagramBytes::Held(held),
                arrival,
                size,
                dcid_len,
                recognizer,
            )
        }
    }

    /// Whether the datagram is still the oldest record taken out, which
    /// [`release`](Self::release) removes.
    fn holds_record(&self) -> bool {
        matches!(self.bytes, DatagramBytes::Record)
    }

    /// Lets the bytes of the datagram go: the record it is in is removed
    /// from `taken`, the records taken out, freeing its block once the
    /// block's last record is gone, and what it kept besides its bytes, with
    /// its candidate, claimed, comes back to be dropped. No packet of it is
    /// cut after.
    fn release(
        &mut self,
        taken: Option<&mut TakenOf<Lk, H>>,
    ) -> Option<DiscardedDatagram<DatagramOf<Lk>, Lk, H>> {
        match core::mem::replace(&mut self.bytes, DatagramBytes::Released) {
            // invariant: the record of a datagram being received stays the
            // oldest one taken out until it is released
            DatagramBytes::Record => taken.and_then(TakenDatagramDeliveries::discard_front),
            DatagramBytes::First(_) | DatagramBytes::Held(_) | DatagramBytes::Released => None,
        }
    }

    /// Cuts the next packet of the datagram, whose bytes are in `taken`, the
    /// records taken out, when it is the oldest of them.
    fn next_packet<'a>(
        &'a mut self,
        taken: Option<&'a mut TakenOf<Lk, H>>,
        role: Role,
    ) -> DatagramCut<'a, Lk, R::Version> {
        let bytes: &'a mut [u8] = match &mut self.bytes {
            DatagramBytes::Record => match taken.and_then(TakenDatagramDeliveries::front) {
                Some(delivery) => delivery.claim(),
                // invariant: the record of a datagram being received stays
                // the oldest one taken out until it is released
                None => unreachable!("the datagram being received is in the oldest record"),
            },
            DatagramBytes::First(payload) => payload,
            DatagramBytes::Held(held) => held.delivery().claim(),
            DatagramBytes::Released => return DatagramCut::End,
        };
        // A server ignores Initial packets in a datagram too short to
        // have carried a client's first flight (RFC 9000 §14.1).
        let initial_allowed = role == Role::Client || self.size >= MIN_DATAGRAM_SIZE;
        // The strict cursor reports only FixedBitClear for the first
        // packet. Keep its source before advancing past that boundary.
        // The normal set-bit path uses the header decoded below.
        if role == Role::Server
            && self.first_source.is_none()
            && bytes.first().is_some_and(|byte| byte & 0xc0 == 0x80)
        {
            let mut header = &bytes[..];
            self.first_source = sakuya_wire::header::codec::read_long_header(&mut header)
                .ok()
                .and_then(|long| ConnectionId::new(long.scid().as_bytes()).ok());
        }
        match self.cursor.next_packet(bytes) {
            None | Some(Err(IntoPacketsError::UnreadableBoundary { .. })) => DatagramCut::End,
            Some(Ok(Packet::Protected(ProtectedPacket::Initial(..)))) if !initial_allowed => {
                DatagramCut::Skipped
            }
            Some(Ok(Packet::Protected(packet))) => {
                // No Initial packet may have opened yet to tell the client's
                // ID by (RFC 9000 §7.2), but a client puts packets of one
                // connection in a datagram (§12.2), which name one source.
                let of_other_source = role == Role::Server
                    && long_scid(&packet)
                        .is_some_and(|source| *self.first_source.get_or_insert(source) != source);
                DatagramCut::Protected(
                    ReceivedPacket::new(packet, self.arrival.clone())
                        .with_source_compared(of_other_source),
                )
            }
            Some(Ok(packet @ (Packet::Retry(..) | Packet::VersionNegotiation(..)))) => {
                if role == Role::Client {
                    DatagramCut::Unprotected(packet)
                } else {
                    DatagramCut::Skipped
                }
            }
            Some(Err(IntoPacketsError::DcidDiffersFromFirst | IntoPacketsError::FixedBitClear)) => {
                DatagramCut::Skipped
            }
        }
    }
}

#[cfg(feature = "test-util")]
impl<Lk: Link, R: LogicalPathDatagramReceiver<Lk>, V> LogicalPathInput<Lk, R, V> {
    /// Lets go of `datagram`, which this logical path took to receive, as
    /// its receiving call does once it received it, and gives a copy of its
    /// bytes, for a test to look at.
    #[doc(hidden)]
    pub fn finish_datagram<VR: VersionRecognizer>(
        &mut self,
        mut datagram: StoppedDatagram<Lk, R::Handoff, VR>,
    ) -> Vec<u8> {
        let bytes = match &mut datagram.bytes {
            DatagramBytes::Record => self
                .taken
                .as_mut()
                .and_then(TakenDatagramDeliveries::front)
                .map(|delivery| delivery.bytes().to_vec()),
            DatagramBytes::First(payload) => Some(payload.to_vec()),
            DatagramBytes::Held(held) => Some(held.bytes().to_vec()),
            DatagramBytes::Released => None,
        };
        drop(datagram.release_any(self.taken.as_mut()));
        bytes.unwrap_or_default()
    }

    /// The bytes the receiver's receive area holds, with what the records
    /// taken out of it still hold, for a test to see them given back.
    #[doc(hidden)]
    pub fn receive_area_held_bytes(&mut self) -> usize {
        let taken = self
            .taken
            .as_ref()
            .map_or(0, TakenDatagramDeliveries::held_bytes);
        let area = self.receiver.as_mut().map_or(0, |receiver| {
            let area = receiver.lock();
            debug_assert_eq!(
                area.taken_bytes(),
                taken,
                "the area counts what was taken out"
            );
            area.held_bytes() + area.taken_bytes()
        });
        area.max(taken)
    }
}

impl<Lk: Link, R: LogicalPathDatagramReceiver<Lk>, V> LogicalPathInput<Lk, R, V> {
    pub(super) fn receiver(&self) -> Option<&R> {
        self.receiver.as_ref()
    }

    pub(super) fn is_initial(&self) -> bool {
        self.initial
    }

    pub(super) fn ensure_receive_queue_byte_capacity(
        &mut self,
        bytes: usize,
    ) -> Result<bool, super::handshake::transport::ReceiveQueueGrowthError> {
        use super::handshake::transport::ReceiveQueueGrowthError;
        let receiver = self
            .receiver
            .as_mut()
            .ok_or(ReceiveQueueGrowthError::NoReceiver)?;
        let result = receiver.lock().ensure_byte_capacity(bytes)?;
        Ok(result)
    }

    /// The input of a logical path that takes datagrams from `receiver`, if
    /// any, within `limits`, and holds nothing yet.
    pub fn new(receiver: Option<R>, limits: LogicalPathReceivingLimits) -> Self {
        Self {
            receiver,
            initial: false,
            first: VecDeque::new(),
            first_dcid_len: ConnectionIdLength::ZERO,
            attempt: None,
            first_read: Vec::new(),
            first_crypto_error: None,
            taken: None,
            held: VecDeque::new(),
            held_bytes: 0,
            waiting_for_keys: None,
            validation_changed: false,
            waiting_for_validation: None,
            validation_close: None,
            limits,
            handled: 0,
        }
    }

    /// The limits the logical path receives within.
    pub fn limits(&self) -> LogicalPathReceivingLimits {
        self.limits
    }

    /// How many inputs are held.
    pub fn held_len(&self) -> usize {
        self.held.len()
    }

    /// How many bytes the inputs held count for.
    pub fn held_bytes(&self) -> usize {
        self.held_bytes
    }

    /// Hold `input`, unless as many inputs as the limit allows are held
    /// already, or holding it would pass the limit of bytes: then it is
    /// dropped.
    fn hold(&mut self, input: HeldInput<Lk, R::Handoff, V>) {
        let size = input.held_bytes();
        if self.room().is_some_and(|room| size <= room) {
            self.held_bytes += size;
            self.held.push_back(input);
        }
    }

    /// How many bytes another input may take, if both limits have room.
    /// The first flight may already hold more than the new byte limit.
    fn room(&self) -> Option<usize> {
        if self.held.len() >= self.limits.max_held_inputs {
            return None;
        }
        self.limits
            .max_held_input_bytes
            .checked_sub(self.held_bytes)
            .filter(|remaining| *remaining > 0)
    }

    /// The first held input, in the order of arrival, that `levels`
    /// release. Once the last one is released, the hold lets its room go:
    /// inputs are held only while the handshake's keys come.
    fn release(&mut self, levels: ReceivableLevels) -> Option<HeldInput<Lk, R::Handoff, V>> {
        let at = self.held.iter().position(|input| input.released(levels))?;
        let input = self.held.remove(at);
        self.held_bytes -= input.as_ref().map_or(0, HeldInput::held_bytes);
        if self.held.is_empty() {
            self.held = VecDeque::new();
        }
        input
    }

    /// Whether this poll has handled as many inputs as it may; if so, the
    /// count starts again for the next poll.
    fn yield_due(&mut self) -> bool {
        let due = self.handled >= self.limits.max_datagrams_per_poll.get();
        if due {
            self.handled = 0;
        }
        due
    }

    /// Use up this poll's inputs, so that the call yields before the next.
    fn use_up(&mut self) {
        self.handled = self.limits.max_datagrams_per_poll.get();
    }

    fn poll_next(
        &mut self,
        levels: ReceivableLevels,
        cx: &mut Context<'_>,
    ) -> Poll<NextInput<Lk, R, V>> {
        if self.yield_due() {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let next = if let Some(held) = self.release(levels) {
            NextInput::Held(held)
        } else if let Some(datagram) = self.first.pop_front() {
            NextInput::First(datagram, self.first_dcid_len)
        } else if self.taken.as_ref().is_some_and(|taken| !taken.is_empty()) {
            NextInput::Delivery
        } else {
            let Some(receiver) = self.receiver.as_mut() else {
                self.handled = 0;
                return Poll::Pending;
            };
            let mut area = receiver.lock();
            if area.poll_ready(cx).is_pending() {
                drop(area);
                self.handled = 0;
                return Poll::Pending;
            }
            // the area is held only while its records are taken out
            let taken = area.take_all();
            drop(area);
            // what was taken out before is empty
            self.taken = Some(taken);
            NextInput::Delivery
        };
        self.handled += 1;
        Poll::Ready(next)
    }
}

impl<Lk: Link, R: LogicalPathDatagramReceiver<Lk>, V> fmt::Debug for LogicalPathInput<Lk, R, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogicalPathInput")
            .field("receiver", &self.receiver.is_some())
            .field("first", &self.first.len())
            .field(
                "taken",
                &self.taken.as_ref().map_or(0, TakenDatagramDeliveries::len),
            )
            .field("held", &self.held.len())
            .field("held_bytes", &self.held_bytes)
            .finish_non_exhaustive()
    }
}

fn report_first_flight<E, P, I>(sink: &mut ConnectionEventSink<E>, read: Vec<FirstFlightPacket<I>>)
where
    E: PacketEvents<I, P> + ConnectionEvents<I>,
    I: Copy,
{
    for packet in read {
        let Some(events) = sink.active::<I>() else {
            return;
        };
        let plain = PlainPacket {
            level: EncryptionLevel::Initial,
            number: packet.number,
            bytes: &packet.bytes,
            header_len: packet.header_len,
            wire_len: packet.wire_len,
            pmtu_probe: false,
        };
        E::packet_received(events, packet.at, &plain);
    }
}

/// The length of the Destination Connection ID of a short header in a
/// datagram routed as `route` says: the length the interpretation read,
/// and after a long header that of the connection ID it was found by, which
/// every packet of the datagram carries (RFC 9000 §12.2).
pub(super) fn short_dcid_len<Local>(route: &DatagramRouteMatchInfo<Local>) -> ConnectionIdLength {
    match route.interpretation() {
        FirstPacketInterpretation::Short { dcid_len, .. } => dcid_len,
        FirstPacketInterpretation::Long { .. } | FirstPacketInterpretation::VersionNegotiation => {
            match route.association() {
                MatchAssociation::LocalCid(cid) | MatchAssociation::InitialDcid(cid) => {
                    AsRef::<ConnectionId>::as_ref(cid).length()
                }
                MatchAssociation::ZeroCid(_) => ConnectionIdLength::ZERO,
            }
        }
    }
}

/// The kind of the receiving call of a logical path. It subscribes to the
/// 0-RTT, Handshake and 1-RTT keys installed and discarded: once they are
/// installed, or a server decided on 0-RTT, the inputs held for them go.
#[derive(Debug)]
pub struct LogicalPathReceivingKind;

/// A datagram being received, which its receiving can stop for a change of
/// structure: where its bytes are, the packet that waits for its link path,
/// if one does, where cutting its packets stands, the facts of its arrival,
/// its size and whether it was counted toward the anti-amplification limit
/// of its logical link.
///
/// While the packet waits for its link path, the datagram holds no record:
/// that packet, copied, is the last of it.
#[doc(hidden)]
pub struct StoppedDatagram<Lk: Link, H: UnclaimedHandoff<DatagramOf<Lk>>, R: VersionRecognizer = V1>
{
    bytes: DatagramBytes<Lk, H>,
    opened: Option<OpenedPacket<Box<[u8]>, Lk, R::Version>>,
    cursor: PacketCursor<R>,
    arrival: ArrivalFacts<Lk>,
    size: usize,
    counted: bool,
    /// The first long header names the source even if its bit is clear.
    first_source: Option<ConnectionId>,
    /// The link path's role was read, and was not closing, at the last
    /// packet since the datagram stopped or the structure last settled.
    seen_open: bool,
    /// The last bytes of a datagram that began with a short header, which
    /// routing did not check for a stateless reset, until its first packet is
    /// cut: opening it can overwrite them.
    unchecked_tail: Option<StatelessResetToken>,
}

#[cfg(feature = "test-util")]
impl<Lk: Link, H: UnclaimedHandoff<DatagramOf<Lk>>, R: VersionRecognizer>
    StoppedDatagram<Lk, H, R>
{
    fn release_any(
        &mut self,
        taken: Option<&mut TakenOf<Lk, H>>,
    ) -> Option<DiscardedDatagram<DatagramOf<Lk>, Lk, H>> {
        match core::mem::replace(&mut self.bytes, DatagramBytes::Released) {
            DatagramBytes::Record => taken.and_then(TakenDatagramDeliveries::discard_front),
            DatagramBytes::First(_) | DatagramBytes::Held(_) | DatagramBytes::Released => None,
        }
    }
}
