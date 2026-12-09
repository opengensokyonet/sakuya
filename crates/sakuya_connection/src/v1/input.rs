//! What a logical path receives: the datagram receiver it takes datagrams
//! from, the inputs it holds until their keys come, and the call that takes
//! each of them in.
//!
//! The receiving call runs on each logical path. Whenever
//! it looks for its next input, it first registers to be woken by the
//! logical path's [`StatelessResetSignal`](super::stateless_reset::StatelessResetSignal), then looks at it: once routing
//! has marked it, the call writes [`CloseReason::StatelessReset`](sakuya_stream_v1::connection::CloseReason::StatelessReset) into the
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
//!    A logical path without a receiver waits until a held input can go.
//!    One poll handles at most
//!    [`max_datagrams_per_poll`](LogicalPathReceivingLimits::max_datagrams_per_poll)
//!    inputs; at the limit the call wakes itself and yields once, so that
//!    the connection's other calls, and other tasks of the executor, are
//!    not held up while the peer keeps sending.
//! 2. A delivery the logical path already owns is taken as it is. A
//!    competing candidate is judged by the first packet of its datagram. A
//!    short header is a 1-RTT packet: before the 1-RTT receive keys this
//!    side waits, holding the candidate; with them, the logical path takes
//!    the datagram when a copy of the packet opens with them, and leaves it
//!    to the other candidates otherwise (RFC 9001 §5.7). A long header is
//!    taken when its Source Connection ID is the one the peer chose for the
//!    handshake, and by a client before a packet from the peer opened
//!    ([`long_header_belongs`](super::long_header_claim::long_header_belongs)); it is left to the other candidates
//!    otherwise.
//! 3. The anti-amplification limit of the logical link the datagram arrived
//!    over counts the whole datagram before any packet in it is read (RFC
//!    9000 §8.1).
//! 4. The packets are cut from the datagram and [received](super::receive)
//!    one by one, each with a copy of the datagram's arrival facts. A packet whose keys
//!    have not come is held; a packet whose Destination Connection ID
//!    differs from the first one's is passed over (RFC 9000 §12.2); a
//!    header that tells no boundary ends the datagram. A server passes over
//!    the Initial packets of a datagram whose whole payload is shorter than
//!    [`MIN_DATAGRAM_SIZE`] and receives its other packets (RFC 9000 §14.1). A packet that causes
//!    a connection error writes it into the record of why the connection
//!    closed; the rest of the datagram is dropped, and the call yields, so
//!    that the link paths enter closing before the next input.
//!
//!    A server's 1-RTT packet over a logical link with no link path opens,
//!    and, when it is no duplicate, goes to [migration](super::migration)
//!    unless the connection is closing. If dropped, the rest of the datagram
//!    goes with it. If admitted, the call requests a `Candidate` link path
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
//!    failed validation of the active link path with no validated path to
//!    return to closes the connection silently instead, for
//!    [`AbortCause::PathValidationFailed`](sakuya_stream_v1::connection::AbortCause::PathValidationFailed): unless a reason is already
//!    written, every link path drains at once and nothing is sent (RFC 9000
//!    §9.3.2); the rest of the datagram is dropped.
//! 5. When the link path the datagram arrived on is still closing once
//!    its packets were received, and its close packet is sealed, the
//!    datagram is one more the close packet may answer: the close packet
//!    counts it, and the link path's planner decides by the count whether
//!    it goes again.
//!
//! The inputs held, packets and candidates alike, are at most
//! [`max_held_inputs`](LogicalPathReceivingLimits::max_held_inputs) in
//! number and [`max_held_input_bytes`](LogicalPathReceivingLimits::max_held_input_bytes)
//! in bytes for the logical path; past either the input that arrives is
//! dropped. A packet held owns its bytes in an allocation of exactly their
//! size, which the logical path counts; the buffer it was cut from is
//! released when the datagram is done with. A server
//! drops Retry and Version Negotiation packets. A client applies the
//! [Retry](super::retry) and [Version Negotiation](super::version_negotiation)
//! rules.

use core::{
    fmt,
    num::NonZeroUsize,
    task::{Context, Poll},
};

use std::collections::VecDeque;

use nitori_io::SplitTo;
use sakuya_datagram_routing_v1::{
    claim::{
        candidate::DatagramClaimCandidate,
        delivery::DatagramDelivery,
        finish::UnclaimedHandoff,
        lock::DatagramClaimLock,
        queue::{DatagramDeliveryQueue as _, RefCellDatagramDeliveryQueue},
        route_match::DatagramRouteMatchInfo,
    },
    route::{association::MatchAssociation, interpretation::FirstPacketInterpretation},
};
use sakuya_link::{ArrivalFacts, Link, MIN_DATAGRAM_SIZE, ReceivedDatagram};
use sakuya_packet_protection_v1::backend::CryptoBackend;

use sakuya_wire_v1::connection_id::{ConnectionId, ConnectionIdLength};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    packet_number::PacketNumber,
    protected_packet::{IntoPackets, IntoPacketsError, Packet, ProtectedPacket, into_packets},
    role::Role,
};

use super::{
    Choices,
    events::{ConnectionEventSink, ConnectionEvents, PacketEvents, PlainPacket},
    first_flight::{FirstFlightPacket, FirstFlightStart},
    keys::OneRttReceiveKeys,
    migration::rules::PathValidationClose,
    receive::{OpenedPacket, ReceivedPacket, destination_of, open_one_rtt, packet_number_offset},
};

/// A datagram as it arrived over the link `Lk`.
type DatagramOf<Lk> = ReceivedDatagram<<Lk as Link>::Payload, Lk>;

/// What routing gives a receiver of datagrams over the link `Lk`, in a
/// routing domain whose handoff is `H` and whose candidates compete under
/// `C`.
type DeliveryOf<Lk, H, C> = DatagramDelivery<DatagramOf<Lk>, <Lk as Link>::Local, H, C>;

/// A candidate for a datagram over the link `Lk`, in a routing domain whose
/// handoff is `H` and whose candidates compete under `C`.
type CandidateOf<Lk, H, C> = DatagramClaimCandidate<DatagramOf<Lk>, <Lk as Link>::Local, H, C>;

/// The datagram receiver of one logical path: where the deliverers of its
/// route entries put what routing gives them, and where its receiving call
/// takes each delivery from.
///
/// `Lk` is the link datagrams arrive over.
pub trait LogicalPathDatagramReceiver<Lk: Link> {
    /// What takes over a datagram that every candidate left, in the routing
    /// domain the receiver's deliverers serve.
    type Handoff: UnclaimedHandoff<DatagramOf<Lk>>;
    /// The lock the candidates of that routing domain compete under.
    type ClaimLock: DatagramClaimLock;

    /// The next delivery, or `Pending` until there is one; the waker of `cx`
    /// is woken when one comes.
    fn poll_next(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<DeliveryOf<Lk, Self::Handoff, Self::ClaimLock>>;
}

/// A delivery queue on one thread is a receiver: its deliverers post to it.
impl<Lk: Link, H: UnclaimedHandoff<DatagramOf<Lk>>, C: DatagramClaimLock>
    LogicalPathDatagramReceiver<Lk>
    for RefCellDatagramDeliveryQueue<DatagramDelivery<DatagramOf<Lk>, Lk::Local, H, C>>
{
    type Handoff = H;
    type ClaimLock = C;

    fn poll_next(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<DatagramDelivery<DatagramOf<Lk>, Lk::Local, H, C>> {
        self.poll_recv(cx)
    }
}

/// An input a logical path holds until the keys to process it come.
///
/// `Lk` is the link datagrams arrive over, `H` the handoff of the routing
/// domain and `C` the lock its candidates compete under.
// most held inputs are packets: boxing them would allocate for each
#[allow(clippy::large_enum_variant)]
pub enum HeldInput<Lk: Link, H: UnclaimedHandoff<DatagramOf<Lk>>, C: DatagramClaimLock> {
    /// A packet cut from a datagram this logical path took, whose level has
    /// no receive keys yet: a 0-RTT packet before a server decided on
    /// 0-RTT, a Handshake packet before the Handshake keys, a 1-RTT packet
    /// before the 1-RTT receive keys. Its bytes were copied into an
    /// allocation of exactly their size; the datagram's buffer is not kept.
    Packet(ReceivedPacket<Box<[u8]>, Lk>),
    /// A competing candidate whose first packet is a 1-RTT packet, which
    /// waits for the 1-RTT receive keys to be judged.
    Candidate(DatagramClaimCandidate<DatagramOf<Lk>, Lk::Local, H, C>),
}

impl<Lk: Link, H: UnclaimedHandoff<DatagramOf<Lk>>, C: DatagramClaimLock> HeldInput<Lk, H, C> {
    /// How many bytes the input counts for against the limit of bytes held:
    /// the size of a packet's allocation. A candidate counts none for now:
    /// it holds its datagram as the datagram's routing keeps it.
    fn held_bytes(&self) -> usize {
        match self {
            Self::Packet(packet) => packet.packet().bytes().len(),
            Self::Candidate(_) => 0,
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

impl<Lk, H, C> fmt::Debug for HeldInput<Lk, H, C>
where
    Lk: Link + fmt::Debug,
    Lk::Payload: fmt::Debug,
    Lk::Local: fmt::Debug,
    Lk::Instant: fmt::Debug,
    H: UnclaimedHandoff<DatagramOf<Lk>>,
    C: DatagramClaimLock,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Packet(packet) => f.debug_tuple("Packet").field(packet).finish(),
            Self::Candidate(candidate) => f.debug_tuple("Candidate").field(candidate).finish(),
        }
    }
}

/// The datagram receiver of a connection's initial path, given when the
/// connection is made and taken by the first logical path built.
pub struct InitialPathReceiver<R>(Option<R>);

impl<R> InitialPathReceiver<R> {
    /// The receiver `receiver`, for the connection's initial path.
    pub fn new(receiver: R) -> Self {
        Self(Some(receiver))
    }

    /// Move the receiver out into a new value, leaving this one empty.
    pub(crate) fn moved(&mut self) -> Self {
        Self(self.0.take())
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

/// The limits of the receiving call of every logical path of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, nitori_driver::id::Numbered)]
pub struct LogicalPathReceivingLimits {
    /// How many inputs, datagrams and held inputs released, one poll of the
    /// call handles at most before it yields.
    pub max_datagrams_per_poll: NonZeroUsize,
    /// How many inputs a logical path holds at most until their keys come.
    pub max_held_inputs: usize,
    /// How many bytes the inputs a logical path holds take at most until
    /// their keys come, each counted as the size of its own allocation.
    /// With [`max_held_inputs`](Self::max_held_inputs) it limits what is
    /// held: the input that arrives when either would be passed is dropped.
    pub max_held_input_bytes: usize,
}

/// What a logical path receives: its datagram receiver, if it has one, the
/// datagrams it receives before what the receiver delivers, and the inputs
/// it holds until their keys come, in the order of arrival.
///
/// `Lk` is the link datagrams arrive over, `R` the receiver.
pub struct LogicalPathInput<Lk: Link, R: LogicalPathDatagramReceiver<Lk>> {
    receiver: Option<R>,
    /// The first datagrams not read yet, and the length of a short
    /// header's Destination Connection ID they are cut with.
    first: VecDeque<DatagramOf<Lk>>,
    first_dcid_len: ConnectionIdLength,
    /// The Initial packets read with the first flight before the
    /// connection was made, which the connection's events hear of when the
    /// receiving call first looks for an input.
    first_read: Vec<FirstFlightPacket<Lk::Instant>>,
    held: VecDeque<HeldInput<Lk, R::Handoff, R::ClaimLock>>,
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
    /// The datagram whose receiving stopped for them, to go on with once
    /// they are made.
    stopped: Option<StoppedDatagram<Lk>>,
}

use next_input::NextInput;

mod next_input {
    use super::*;

    /// The next action from a logical path's input.
    // Held inputs were already owned by the queue. Do not allocate just
    // to move one to the receiving call.
    #[allow(clippy::large_enum_variant)]
    pub enum NextInput<Lk: Link, R: LogicalPathDatagramReceiver<Lk>> {
        /// Apply queued structure changes and resume the stopped datagram.
        Stopped,
        /// An input whose keys are no longer awaited.
        Held(HeldInput<Lk, R::Handoff, R::ClaimLock>),
        /// A datagram from the first flight, with its short header CID length.
        First(DatagramOf<Lk>, ConnectionIdLength),
        /// A delivery from the path's routed input queue.
        Delivery(DeliveryOf<Lk, R::Handoff, R::ClaimLock>),
    }
}

#[doc(hidden)]
pub mod driver;

pub(super) fn initial_path_input<T: Choices>(
    receiver: Option<T::Receiver>,
    limits: LogicalPathReceivingLimits,
    start: &mut FirstFlightStart<T>,
) -> LogicalPathInput<T::Link, T::Receiver> {
    let mut input = LogicalPathInput::new(receiver, limits);
    input.start_with(
        start.take_datagrams(),
        start.dcid_len(),
        start.take_held(),
        start.take_received(),
    );
    input
}

/// The next packet while processing an owned datagram.
#[allow(clippy::large_enum_variant)] // packets stay with their owning receive call
enum DatagramPacket<Lk: Link> {
    Protected(ReceivedPacket<Lk::Payload, Lk>),
    Unprotected(Packet<Lk::Payload>),
}

impl<Lk: Link> StoppedDatagram<Lk>
where
    Lk::Payload: SplitTo + AsRef<[u8]>,
{
    fn new(datagram: DatagramOf<Lk>, dcid_len: ConnectionIdLength) -> Self {
        let size = datagram.payload().as_ref().len();
        let (payload, arrival) = datagram.into_parts();
        Self {
            opened: None,
            packets: into_packets(payload, dcid_len),
            arrival,
            size,
            counted: false,
            seen_open: false,
        }
    }

    fn next_packet(&mut self, role: Role) -> Option<DatagramPacket<Lk>> {
        // A server ignores Initial packets in a datagram too short to
        // have carried a client's first flight (RFC 9000 §14.1).
        let initial_allowed = role == Role::Client || self.size >= MIN_DATAGRAM_SIZE;
        for packet in self.packets.by_ref() {
            match packet {
                Ok(Packet::Protected(ProtectedPacket::Initial(..))) if !initial_allowed => {}
                Ok(Packet::Protected(packet)) => {
                    return Some(DatagramPacket::Protected(ReceivedPacket::new(
                        packet,
                        self.arrival.clone(),
                    )));
                }
                Ok(packet @ (Packet::Retry(..) | Packet::VersionNegotiation(..))) => {
                    if role == Role::Client {
                        return Some(DatagramPacket::Unprotected(packet));
                    }
                }
                Err(IntoPacketsError::DcidDiffersFromFirst | IntoPacketsError::FixedBitClear) => {}
                Err(IntoPacketsError::UnreadableBoundary { .. }) => break,
            }
        }
        None
    }
}

impl<Lk: Link, R: LogicalPathDatagramReceiver<Lk>> LogicalPathInput<Lk, R> {
    /// The input of a logical path that takes datagrams from `receiver`, if
    /// any, within `limits`, and holds nothing yet.
    pub fn new(receiver: Option<R>, limits: LogicalPathReceivingLimits) -> Self {
        Self {
            receiver,
            first: VecDeque::new(),
            first_dcid_len: ConnectionIdLength::ZERO,
            first_read: Vec::new(),
            held: VecDeque::new(),
            held_bytes: 0,
            waiting_for_keys: None,
            validation_changed: false,
            waiting_for_validation: None,
            validation_close: None,
            limits,
            handled: 0,
            stopped: None,
        }
    }

    /// Receive `datagrams`, which the logical path owns, before anything
    /// the receiver delivers, cutting them with `dcid_len` as the length of
    /// a short header's Destination Connection ID; hold `held`, as far as
    /// the limit allows; and give the connection's events `read`, the
    /// Initial packets read with the first flight, first.
    pub(super) fn start_with(
        &mut self,
        datagrams: Vec<DatagramOf<Lk>>,
        dcid_len: ConnectionIdLength,
        held: Vec<HeldInput<Lk, R::Handoff, R::ClaimLock>>,
        read: Vec<FirstFlightPacket<Lk::Instant>>,
    ) {
        self.first.extend(datagrams);
        self.first_dcid_len = dcid_len;
        self.first_read = read;
        for input in held {
            self.hold(input);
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

    /// The inputs held, in the order of arrival.
    pub fn held(&self) -> impl Iterator<Item = &HeldInput<Lk, R::Handoff, R::ClaimLock>> {
        self.held.iter()
    }

    /// How many bytes the inputs held count for.
    pub fn held_bytes(&self) -> usize {
        self.held_bytes
    }

    /// Hold `input`, unless as many inputs as the limit allows are held
    /// already, or holding it would pass the limit of bytes: then it is
    /// dropped.
    fn hold(&mut self, input: HeldInput<Lk, R::Handoff, R::ClaimLock>) {
        let size = input.held_bytes();
        // invariant: what is held never passes the limit of bytes, so the
        // subtraction does not underflow
        if self.held.len() < self.limits.max_held_inputs
            && size <= self.limits.max_held_input_bytes - self.held_bytes
        {
            self.held_bytes += size;
            self.held.push_back(input);
        }
    }

    /// The first held input, in the order of arrival, that `levels`
    /// release. Once the last one is released, the hold lets its room go:
    /// inputs are held only while the handshake's keys come.
    fn release(
        &mut self,
        levels: ReceivableLevels,
    ) -> Option<HeldInput<Lk, R::Handoff, R::ClaimLock>> {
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

    /// Whether a change of structure waits to be handed to the driver, or
    /// a datagram stopped for one.
    fn stopped(&self) -> bool {
        self.stopped.is_some()
    }

    fn poll_next(
        &mut self,
        levels: ReceivableLevels,
        cx: &mut Context<'_>,
    ) -> Poll<NextInput<Lk, R>> {
        if self.stopped() {
            return Poll::Ready(NextInput::Stopped);
        }
        if self.yield_due() {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let next = if let Some(held) = self.release(levels) {
            NextInput::Held(held)
        } else if let Some(datagram) = self.first.pop_front() {
            NextInput::First(datagram, self.first_dcid_len)
        } else {
            let delivery = self
                .receiver
                .as_mut()
                .map(|receiver| receiver.poll_next(cx));
            match delivery {
                Some(Poll::Ready(delivery)) => NextInput::Delivery(delivery),
                Some(Poll::Pending) | None => {
                    self.handled = 0;
                    return Poll::Pending;
                }
            }
        };
        self.handled += 1;
        Poll::Ready(next)
    }
}

impl<Lk: Link, R: LogicalPathDatagramReceiver<Lk>> fmt::Debug for LogicalPathInput<Lk, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogicalPathInput")
            .field("receiver", &self.receiver.is_some())
            .field("first", &self.first.len())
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
        FirstPacketInterpretation::Short { dcid_len } => dcid_len,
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

/// Whether the first packet of `datagram`, a 1-RTT packet whose
/// Destination Connection ID is `dcid_len` long, opens with `keys`, its
/// packet number decoded against `largest` and its generation selected
/// against `lowest` as [`open_one_rtt`] does. A copy is opened: the datagram
/// stays as it arrived, and nothing is recorded or counted.
fn first_packet_opens<B: CryptoBackend, I: Copy>(
    keys: &OneRttReceiveKeys<B, I>,
    lowest: Option<PacketNumber>,
    datagram: &[u8],
    dcid_len: ConnectionIdLength,
    largest: Option<PacketNumber>,
) -> bool {
    let Some(Ok(Packet::Protected(packet @ ProtectedPacket::OneRtt(..)))) =
        into_packets(datagram, dcid_len).next()
    else {
        return false;
    };
    let Some(pn_offset) = packet_number_offset(&packet) else {
        return false;
    };
    let mut copy = packet.into_bytes().to_vec();
    open_one_rtt(keys, lowest, &mut copy, pn_offset, largest).is_ok()
}

/// The kind of the receiving call of a logical path. It subscribes to the
/// 0-RTT, Handshake and 1-RTT keys installed and discarded: once they are
/// installed, or a server decided on 0-RTT, the inputs held for them go.
#[derive(Debug)]
pub struct LogicalPathReceivingKind;

/// A datagram whose receiving stopped for a change of structure: the packet
/// that waits for its link path, if one does, the packets after it, the
/// facts of its arrival, its size and whether it was counted toward the
/// anti-amplification limit of its logical link.
struct StoppedDatagram<Lk: Link> {
    opened: Option<OpenedPacket<Box<[u8]>, Lk>>,
    packets: IntoPackets<Lk::Payload>,
    arrival: ArrivalFacts<Lk>,
    size: usize,
    counted: bool,
    /// The link path's role was read, and was not closing, at the last
    /// packet since the datagram stopped or the structure last settled.
    seen_open: bool,
}
