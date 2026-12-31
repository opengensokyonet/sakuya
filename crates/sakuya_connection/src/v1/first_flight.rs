//! What a connection is given from its first flight (RFC 9368 §2), and
//! where what it was given waits until the parts of the tree that take it
//! are built.
//!
//! A connection is made with [`FirstFlight`] in two forms. An endpoint that
//! answers at once gives the first datagrams themselves: the first logical
//! path receives them before anything its receiver delivers, through the
//! same code as every later datagram, and the components are built as for
//! any connection. An endpoint that decides before answering has read the
//! first flight outside the connection already; it gives what that reading
//! left, [`FirstFlightReadState`], and each component it concerns takes its
//! own piece of it, once, instead of starting empty: the CRYPTO receiver,
//! the Initial keys, the receive journals and the ACK obligation of the
//! Initial space of the first logical path, the bytes received for the
//! anti-amplification limit of the first logical link, and the inputs held
//! for the first logical path. The first ClientHello read with it waits for
//! the server handshake; when a reader took bytes and recorded no message,
//! the handshake is told that they do not come again.
//!
//! A strict connection filters held 0-RTT packets individually. After
//! the first authenticated clear Initial, a separate receive history
//! tracks only set Initials. Both share the attempt and datagram credit.
//!
//! Before the root is built, each node gets its own start. The initial
//! send side gets the peer's handshake connection ID, the first link
//! entry gets the received byte count, the open node gets the latest
//! arrival of a successfully processed Initial for its idle timer, and
//! the initial logical path gets the remaining [`FirstFlightStart`].
//!
//! [`read_initial_with_for`] is the reading outside the connection. It takes
//! datagrams from the registered receiver one by one and receives
//! what a first flight carries with the same functions as the receiving
//! call of a logical path: an Initial packet is opened, checked, read frame
//! by frame and recorded; a 0-RTT packet is held until the handshake
//! decides on it. Between datagrams the caller can read the ordered
//! Initial bytes and keep its own parser state outside the connection.
//!
//! A server considering passthrough forwarding asks the reader to keep
//! a [`FirstFlightLayout`]
//! as well: the Initial packets are opened in place, so what was read is
//! what it takes to build them again, not the datagrams as they arrived.
//!
//! The layout and the plaintext kept for the connection's events grow with
//! every datagram, and a client can send Initial packets forever without
//! completing its ClientHello. These records and the separate set-only
//! history's unread CRYPTO bytes and ranges share
//! [a limit](FirstFlightReadState::set_max_retained_bytes).

pub(in crate::v1) mod driver;
mod receiving;

pub use receiving::{InitialReader, read_initial_with_for};

use bytes::Bytes;
use core::{fmt, mem, ops::Range};
use kasen_handshake::{
    handshake::HandshakeError,
    server::{
        handshake::FirstMessage,
        hello::{FirstClientHello, ReadFirstClientHelloError},
    },
};
use sakuya_datagram_routing_v1::claim::queue::TakenDatagramDeliveries;
use sakuya_link::{CopiedPayload, Link, LinkId, ReceivedDatagram};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::{
    ack_obligation::AckObligation,
    receive_journals::{MaxAckRanges, ReceiveJournals},
};
use sakuya_stream_v1::connection::ImmediateClose;
use sakuya_wire::header::codec::read_long_header;
use sakuya_wire_v1::connection_id::{ConnectionId, ConnectionIdLength};
use sakuya_wire_v1::{
    header::V1,
    packet_number::{PacketNumber, PacketNumberLength},
};
use snafu::Snafu;

use super::{
    AckObligationOf, Choices, CryptoReceiveBufferOf, ServerSide,
    crypto::{
        CryptoFrameError, CryptoReceiveCapacities, CryptoReceiver, CryptoWindowError,
        FirstFlightCrypto, InitialWindow,
    },
    input::{HeldInput, LogicalPathDatagramReceiver},
    keys::{LevelKeys, initial_level_keys},
};
use crate::clock::{ConnectionChoices, InstantOf};

/// How many bytes reading a first flight keeps of it at most, unless the
/// host [says otherwise](FirstFlightReadState::set_max_retained_bytes).
pub const DEFAULT_MAX_RETAINED_BYTES: usize = 256 * 1024;

/// A datagram as it arrived over the link `Lk`.
type DatagramOf<Lk> = ReceivedDatagram<CopiedPayload, Lk>;

/// The handoff of the routing domain of the choices `T`.
type HandoffOf<T> = <<T as crate::v1::MakerChoices>::Receiver as LogicalPathDatagramReceiver<
    <T as ConnectionChoices>::Link,
>>::Handoff;

/// An input held for a logical path of the choices `T`.
type HeldInputOf<T, V = V1> = HeldInput<<T as ConnectionChoices>::Link, HandoffOf<T>, V>;

/// The first flight a connection of the choices `T` is given when it is
/// made.
// given once, by value, when the connection is made: boxing what was read
// would allocate for nothing
#[allow(clippy::large_enum_variant)]
pub enum FirstFlight<T: Choices, V: VersionProtection<T::Crypto> = V1> {
    /// The first datagrams, not read yet: the first logical path receives
    /// them first, in this order. A client, which has no first flight to
    /// receive, gives none.
    Datagrams(Vec<DatagramOf<T::Link>>),
    /// What reading the first datagrams before deciding left.
    Read(FirstFlightReadState<T, V>),
}

/// The initial path gets its records whether or not the host preread
/// the flight. Only a preread flight has a running CRYPTO input.
pub(super) struct FirstFlightInputs<T: Choices, V: VersionProtection<T::Crypto>> {
    pub(super) path: FirstFlightStart<T, V>,
    pub(super) read: Option<InitialInput<T, V>>,
}

/// What tells the datagrams of the attempt a server was made for from those
/// of other attempts until a packet opened, as its first datagram gives it.
pub(super) struct AttemptIdentity<Lk: Link> {
    /// The link the datagram arrived over.
    pub(super) link: LinkId<Lk::Local, Lk::Peer>,
    /// The client's Source Connection ID as the datagram states it, which may
    /// have been altered on the way unless a packet of it opened.
    pub(super) source: ConnectionId,
}

impl<Lk: Link> AttemptIdentity<Lk> {
    /// Of the attempt `datagram` belongs to, by its first packet; `None` when
    /// that has no long header version 1 can have.
    fn of(datagram: &DatagramOf<Lk>) -> Option<Self> {
        let mut bytes: &[u8] = datagram.payload();
        let header = read_long_header(&mut bytes).ok()?;
        let source = ConnectionId::new(header.scid().as_bytes()).ok()?;
        Some(Self {
            link: datagram.link().id().clone(),
            source,
        })
    }
}

/// What accompanies the path's records when its first flight was read.
pub(super) struct InitialInput<T: Choices, V: VersionProtection<T::Crypto>> {
    pub(super) keys: Box<LevelKeys<T::Crypto, V>>,
    pub(super) crypto: CryptoReceiver<CryptoReceiveBufferOf<T>>,
    pub(super) first: FirstMessage,
}

impl<T: Choices, V: VersionProtection<T::Crypto>> FirstFlight<T, V> {
    /// Consume the flight once, keeping its receive progress together until
    /// the path, the connection root and the open node take their inputs.
    pub(super) fn into_inputs(
        self,
        dcid_len: ConnectionIdLength,
        capacities: &mut CryptoReceiveCapacities,
    ) -> FirstFlightInputs<T, V> {
        match self {
            Self::Datagrams(datagrams) => FirstFlightInputs {
                path: FirstFlightStart {
                    attempt: datagrams.first().and_then(AttemptIdentity::of),
                    datagrams,
                    ..FirstFlightStart::empty(dcid_len)
                },
                read: None,
            },
            Self::Read(mut state) => {
                state.start.crypto_error = state.initial.crypto_error;
                let first = state.initial.message();
                let crypto = state.initial.crypto.into_receiver(capacities);
                state.start.journals = Some(state.initial.journals);
                state.start.ack = Some(state.initial.ack);
                state.start.handshake_connection_id = state.initial.source;
                state.start.last_processed_at = state.initial.last;
                state.start.received = state.initial.received;
                FirstFlightInputs {
                    path: state.start,
                    read: Some(InitialInput {
                        keys: state.keys,
                        first,
                        crypto,
                    }),
                }
            }
        }
    }
}

impl<T: Choices, V: VersionProtection<T::Crypto>> fmt::Debug for FirstFlight<T, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Datagrams(datagrams) => f
                .debug_struct("Datagrams")
                .field("len", &datagrams.len())
                .finish(),
            Self::Read(state) => f.debug_tuple("Read").field(state).finish(),
        }
    }
}

/// What a server read from the first datagrams of a connection before
/// starting ordinary I/O. The server supplies it as [`FirstFlight::Read`]
/// at startup.
///
/// It is read at Initial: the CRYPTO data received at Initial, the Initial
/// keys, the receive journals and the ACK obligation of the Initial space,
/// the bytes the first datagrams held in all, the 0-RTT packets held until
/// the handshake decides on them, and the first ClientHello once it was
/// read.
pub struct FirstFlightReadState<T: Choices, V: VersionProtection<T::Crypto> = V1> {
    initial: InitialProgress<T>,
    // An ACK strategy need not implement Clone. Until the histories
    // diverge, feed both obligations the same records.
    fixed_ack: Option<AckObligationOf<T>>,
    keys: Box<LevelKeys<T::Crypto, V>>,
    start: FirstFlightStart<T, V>,
    max_ack_ranges: MaxAckRanges,
    max_held_inputs: usize,
    max_held_input_bytes: usize,
    /// Total length of the independently allocated 0-RTT packets.
    held_bytes: usize,
    max_retained_bytes: usize,
}

struct InitialProgress<T: Choices> {
    crypto: FirstFlightCrypto<CryptoReceiveBufferOf<T>>,
    // A failed set-only history can still be selected at startup.
    crypto_error: Option<CryptoFrameError>,
    first: Option<FirstClientHello>,
    journals: ReceiveJournals<InstantOf<T>>,
    ack: AckObligationOf<T>,
    source: Option<ConnectionId>,
    last: Option<InstantOf<T>>,
    received: Vec<FirstFlightPacket<InstantOf<T>>>,
    layout: Option<FirstFlightLayout>,
    retained_bytes: usize,
}

impl<T: Choices> InitialProgress<T> {
    fn fail_crypto(&mut self, error: CryptoFrameError) {
        self.crypto_error = Some(error);
        self.crypto.clear();
        self.first = None;
        self.layout = None;
        self.received = Vec::new();
        self.retained_bytes = 0;
    }

    fn message(&mut self) -> FirstMessage {
        match self.first.take() {
            Some(first) => FirstMessage::Read(first),
            None if self.crypto.was_read() => FirstMessage::ReadElsewhere,
            None => FirstMessage::NotRead,
        }
    }

    fn fork(&mut self, ack: AckObligationOf<T>) -> Box<Self> {
        Box::new(Self {
            crypto: self.crypto.fork(None),
            crypto_error: None,
            first: self.first.clone(),
            journals: self.journals.clone(),
            ack,
            source: self.source,
            last: self.last,
            received: self.received.clone(),
            layout: self.layout.clone(),
            retained_bytes: self.retained_bytes,
        })
    }
}

impl<T> FirstFlightReadState<T, V1>
where
    T: Choices<Side: ServerSide>,
{
    /// Nothing read yet from a first flight sent to `client_dcid`, the
    /// Destination Connection ID of the client's first Initial packet: the
    /// Initial keys derived from it with `crypto` (RFC 9001 §5.2), an
    /// empty Initial CRYPTO buffer bounded by `capacities`, nothing
    /// received and nothing held. The receive journals keep at most
    /// `max_ack_ranges`; at most `max_held_inputs` 0-RTT packets and
    /// `max_held_input_bytes` bytes of them are held, each counted as the
    /// size of its own allocation, and a later one that would pass either
    /// is dropped.
    pub fn new(
        crypto: &T::Crypto,
        client_dcid: &ConnectionId,
        capacities: &CryptoReceiveCapacities,
        max_ack_ranges: MaxAckRanges,
        max_held_inputs: usize,
        max_held_input_bytes: usize,
    ) -> Self {
        Self::new_for(
            V1,
            crypto,
            client_dcid,
            capacities,
            max_ack_ranges,
            max_held_inputs,
            max_held_input_bytes,
        )
    }
}

impl<T, V> FirstFlightReadState<T, V>
where
    T: Choices<Side: ServerSide>,
    V: VersionProtection<T::Crypto>,
{
    /// Nothing read yet from a first flight of QUIC version `version` sent
    /// to `client_dcid`. Only the Initial capacity is used here. The host
    /// can enlarge it at startup, when the later levels also take
    /// their capacities.
    pub fn new_for(
        version: V,
        crypto: &T::Crypto,
        client_dcid: &ConnectionId,
        capacities: &CryptoReceiveCapacities,
        max_ack_ranges: MaxAckRanges,
        max_held_inputs: usize,
        max_held_input_bytes: usize,
    ) -> Self {
        let keys = initial_level_keys::<T, V>(version, crypto, client_dcid);
        Self {
            initial: InitialProgress {
                crypto: FirstFlightCrypto::new(capacities),
                crypto_error: None,
                journals: ReceiveJournals::new(),
                ack: AckObligationOf::<T>::new(None),
                source: None,
                last: None,
                first: None,
                received: Vec::new(),
                layout: None,
                retained_bytes: 0,
            },
            fixed_ack: Some(AckObligationOf::<T>::new(None)),
            keys,
            start: FirstFlightStart::empty(client_dcid.length()),
            max_ack_ranges,
            max_held_inputs,
            max_held_input_bytes,
            held_bytes: 0,
            max_retained_bytes: DEFAULT_MAX_RETAINED_BYTES,
        }
    }

    /// Makes the reading keep a layout of the first flight from now on,
    /// which [`layout`](Self::layout) gives. This retains a record per
    /// processed datagram until handoff or disposal, within
    /// [its limit](Self::set_max_retained_bytes). It is independent of the
    /// limits on packets held for later decryption.
    pub fn keep_layout(&mut self) {
        for progress in self.histories() {
            progress
                .layout
                .get_or_insert_with(FirstFlightLayout::default);
        }
    }
}

impl<T: Choices, V: VersionProtection<T::Crypto>> FirstFlightReadState<T, V> {
    fn histories(&mut self) -> impl Iterator<Item = &mut InitialProgress<T>> {
        core::iter::once(&mut self.initial).chain(
            self.start
                .strict
                .as_deref_mut()
                .filter(|strict| strict.crypto_error.is_none()),
        )
    }

    fn retained_bytes(&self) -> usize {
        self.initial.retained_bytes
            + self
                .start
                .strict
                .as_ref()
                .map_or(0, |strict| strict.retained_bytes + strict.crypto.retained())
    }

    /// Pass the flight to a connection, optionally selecting only set
    /// packets. The returned state can resume prereading under that rule. Construction
    /// enforces the final receive policy even for a direct [`FirstFlight::Read`].
    pub fn into_first_flight(mut self, accepts_clear: bool) -> FirstFlight<T, V> {
        if !accepts_clear {
            self.fixed_ack = None;
            if let Some(strict) = self.start.strict.take() {
                self.initial = *strict;
            }
            self.start.filter_held(Some(&mut self.initial));
            self.held_bytes = self.start.held.iter().map(HeldInput::held_bytes).sum();
        }
        FirstFlight::Read(self)
    }

    /// Raise the Initial CRYPTO receive window in place. Returns whether
    /// the window grew. Read offsets, buffered fragments, datagram layout,
    /// receive journals and held input accounting stay with this flight.
    ///
    /// # Errors
    ///
    /// [`CryptoWindowError`] if the Initial level is no longer open.
    pub fn ensure_initial_window(
        &mut self,
        window: InitialWindow,
    ) -> Result<bool, CryptoWindowError> {
        let mut grew = false;
        for progress in self.histories() {
            grew |= progress.crypto.ensure_initial_window(window)?;
        }
        Ok(grew)
    }

    /// Makes the reading stop when it needs another datagram while it
    /// retains more than `max_retained_bytes`; at first the limit is
    /// [`DEFAULT_MAX_RETAINED_BYTES`].
    ///
    /// What counts is what grows with the datagrams read: the
    /// [layout](Self::keep_layout) and the plaintext of the Initial packets
    /// kept for the connection's events. Each datagram, packet and range of
    /// CRYPTO data in the layout counts its fixed size, and each packet kept
    /// for the events its bytes and a fixed size. The spare room of the lists
    /// they are in is not counted. After a clear Initial authenticates,
    /// the separate set-only history also counts its records and unread
    /// CRYPTO bytes plus a fixed charge for each unread range.
    /// No protected datagram is retained for replay.
    ///
    /// The limit is checked between datagrams, so the last one read can pass
    /// it. The datagrams a reading is given at its start are all read before
    /// the first check, and together can pass it by more. Datagrams already
    /// read stay counted; raising the limit lets the reading go on where it
    /// stopped.
    pub fn set_max_retained_bytes(&mut self, max_retained_bytes: usize) {
        self.max_retained_bytes = max_retained_bytes;
    }

    /// The first ClientHello, once it was read.
    pub fn first_client_hello(&self) -> Option<&FirstClientHello> {
        self.initial.first.as_ref()
    }

    /// Keep the first ClientHello read from this flight for the server
    /// handshake. The caller supplies the result of parsing this attempt's
    /// ordered Initial bytes. Once recorded, a later call leaves it intact
    /// and returns the original value by reference.
    ///
    /// Moving the state into [`FirstFlight::Read`] transfers the message and
    /// the receive progress together. No bytes are consumed here.
    pub fn record_first_client_hello(&mut self, first: FirstClientHello) -> &FirstClientHello {
        if self.initial.first.is_none()
            && let Some(strict) = self.start.strict.as_deref_mut()
            && strict.crypto_error.is_none()
            && strict.first.is_none()
        {
            let encoded = first.encoded().encoded();
            // Only the bytes consumed before the fork are known to
            // come from set Initials. Leave them readable if the rest
            // is missing or differs in the set-only history.
            if let Ok(offset) = usize::try_from(strict.crypto.offset())
                && let Some((prefix, rest)) = encoded.split_at_checked(offset)
            {
                let mut candidate = strict.crypto.fork(Some(prefix));
                let mut bytes = vec![0; rest.len()];
                let read = candidate.with_reader(|reader| reader.read_into(&mut &mut bytes[..]));
                if read == rest.len() && bytes == rest {
                    strict.crypto = candidate;
                    strict.first = Some(first.clone());
                }
            }
        }
        self.initial.first.get_or_insert(first)
    }

    /// The bytes the datagrams read so far held in all.
    pub fn received_bytes(&self) -> usize {
        self.start.received_bytes
    }

    /// The layout of the first flight read so far; `None` when the reading
    /// was not asked to [keep one](Self::keep_layout).
    pub fn layout(&self) -> Option<&FirstFlightLayout> {
        self.initial.layout.as_ref()
    }

    /// Ends the reading without making a connection of it, as a server that
    /// hands the connection off does: gives the first ClientHello once it
    /// was read, the 0-RTT packets held, in the order they arrived, and the
    /// layout when one was kept. The rest is dropped.
    ///
    /// It takes the state by value: a connection made from what is left
    /// would read the first ClientHello again from CRYPTO data already
    /// read.
    pub fn into_parts(self) -> FirstFlightReadParts<T, V> {
        FirstFlightReadParts {
            first_client_hello: self.initial.first,
            held: self.start.held,
            layout: self.initial.layout,
        }
    }
}

/// The handoff data extracted by [`FirstFlightReadState::into_parts`].
pub struct FirstFlightReadParts<T: Choices, V: VersionProtection<T::Crypto> = V1> {
    /// The first ClientHello, if reading it completed.
    pub first_client_hello: Option<FirstClientHello>,
    /// Held 0-RTT inputs in arrival order.
    pub held: Vec<HeldInputOf<T, V>>,
    /// The recorded packet layout, if requested.
    pub layout: Option<FirstFlightLayout>,
}

impl<T: Choices, V: VersionProtection<T::Crypto>> fmt::Debug for FirstFlightReadParts<T, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFlightReadParts")
            .field("first_client_hello", &self.first_client_hello.is_some())
            .field("held", &self.held.len())
            .field("layout", &self.layout.is_some())
            .finish()
    }
}

impl<T: Choices, V: VersionProtection<T::Crypto>> fmt::Debug for FirstFlightReadState<T, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFlightReadState")
            .field("received_bytes", &self.start.received_bytes)
            .field("held", &self.start.held.len())
            .field("first_client_hello", &self.initial.first.is_some())
            .field("layout", &self.initial.layout.is_some())
            .finish_non_exhaustive()
    }
}

/// What reading a first flight kept of it, to build its packets again:
/// each datagram's size and, in order, the packets of it that were read.
///
/// An Initial packet that opened and was not a duplicate is kept as an
/// [`InitialPacketLayout`]; a 0-RTT packet that was held is kept as its
/// place among the held packets ([`FirstFlightReadState::into_parts`]).
/// Packets that did not open, were dropped or were not held are not kept.
/// The CRYPTO data the Initial packets carried is not kept either: it is
/// the first ClientHello, which the reading keeps.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFlightLayout {
    token: Option<Bytes>,
    datagrams: Vec<DatagramLayout>,
}

impl FirstFlightLayout {
    /// The Token field of the first Initial packet that opened, which the
    /// client repeats in every Initial packet of the attempt (RFC 9000
    /// §17.2.2); `None` when none opened.
    pub fn token(&self) -> Option<&Bytes> {
        self.token.as_ref()
    }

    /// The datagrams read, in the order they arrived.
    pub fn datagrams(&self) -> &[DatagramLayout] {
        &self.datagrams
    }
}

/// One datagram of a [`FirstFlightLayout`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DatagramLayout {
    size: usize,
    packets: Vec<PacketLayout>,
}

impl DatagramLayout {
    /// The size of the datagram as it arrived.
    pub fn size(&self) -> usize {
        self.size
    }

    /// The packets kept of it, in the order they were in it.
    pub fn packets(&self) -> &[PacketLayout] {
        &self.packets
    }
}

/// A packet of a [`DatagramLayout`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PacketLayout {
    /// An Initial packet.
    Initial(InitialPacketLayout),
    /// A 0-RTT packet: the one at this index among the packets held.
    ZeroRtt(usize),
}

/// An Initial packet of a [`DatagramLayout`]: what it takes, with the
/// connection IDs of the attempt, the token and the first ClientHello, to
/// build it again with the same packet number, the same size and the same
/// CRYPTO data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitialPacketLayout {
    packet_number: PacketNumber,
    packet_number_length: PacketNumberLength,
    length: usize,
    crypto: Vec<Range<u64>>,
    ping: bool,
}

impl InitialPacketLayout {
    /// The packet number.
    pub fn packet_number(&self) -> PacketNumber {
        self.packet_number
    }

    /// The length of its Packet Number field.
    pub fn packet_number_length(&self) -> PacketNumberLength {
        self.packet_number_length
    }

    /// The length of the whole packet, from its first byte to the end of
    /// its AEAD tag.
    pub fn length(&self) -> usize {
        self.length
    }

    /// The ranges of the Initial CRYPTO stream its CRYPTO frames carried,
    /// in the order of the frames.
    pub fn crypto(&self) -> &[Range<u64>] {
        &self.crypto
    }

    /// Whether it carried a PING frame.
    pub fn ping(&self) -> bool {
        self.ping
    }
}

/// First-flight input accumulated while reading the first datagrams.
///
/// The initial send side takes the peer's handshake connection ID,
/// and the first link entry takes the received byte count. The initial
/// logical path receives this value with the unread datagrams, held
/// inputs, Initial receive journals, ACK obligation and packets to report.
/// Later paths start without it. The connection's idle timeout starts from
/// the arrival of the last packet read.
pub struct FirstFlightStart<T: Choices, V: VersionProtection<T::Crypto> = V1> {
    datagrams: Vec<DatagramOf<T::Link>>,
    dcid_len: ConnectionIdLength,
    held: Vec<HeldInputOf<T, V>>,
    strict: Option<Box<InitialProgress<T>>>,
    pub(super) crypto_error: Option<CryptoFrameError>,
    journals: Option<ReceiveJournals<InstantOf<T>>>,
    ack: Option<AckObligationOf<T>>,
    pub(super) last_processed_at: Option<InstantOf<T>>,
    received_bytes: usize,
    handshake_connection_id: Option<ConnectionId>,
    /// The attempt the first datagram belongs to, whether or not a packet of
    /// it opened.
    attempt: Option<AttemptIdentity<T::Link>>,
    /// The Initial packets read, for the connection's events; only when
    /// its receiver records anything.
    received: Vec<FirstFlightPacket<InstantOf<T>>>,
}

/// An Initial packet read with the first flight, in plaintext, kept for the
/// connection's events when its receiver records anything: they hear of it
/// when the first logical path starts receiving, after the connection
/// started.
#[derive(Clone)]
pub(super) struct FirstFlightPacket<I> {
    /// When it arrived.
    pub(super) at: I,
    /// Its full packet number.
    pub(super) number: u64,
    /// The header with header protection removed, and the payload, without
    /// the AEAD tag.
    pub(super) bytes: Bytes,
    /// Where the payload starts in `bytes`.
    pub(super) header_len: usize,
    /// Its size as it arrived, with the AEAD tag.
    pub(super) wire_len: usize,
}

impl<T: Choices, V: VersionProtection<T::Crypto>> FirstFlightStart<T, V> {
    fn filter_held(&mut self, progress: Option<&mut InitialProgress<T>>) {
        let mut indices = Vec::new();
        let mut next = 0;
        self.held.retain(|held| {
            let keep = !matches!(held, HeldInput::Packet(packet) if packet.packet().bytes()[0] & 0x40 == 0);
            if progress.is_some() {
                indices.push(keep.then_some(next));
                next += usize::from(keep);
            }
            keep
        });
        if let Some(progress) = progress
            && let Some(layout) = &mut progress.layout
        {
            for datagram in &mut layout.datagrams {
                datagram.packets.retain_mut(|packet| {
                    if let PacketLayout::ZeroRtt(index) = packet {
                        let Some(new) = indices[*index] else {
                            progress.retained_bytes -= size_of::<PacketLayout>();
                            return false;
                        };
                        *index = new;
                    }
                    true
                });
            }
        }
    }

    pub(crate) fn require_fixed_bit(
        &mut self,
        open: &mut super::connection_start::OpenStart<T>,
        source: &mut Option<ConnectionId>,
    ) {
        self.filter_held(None);
        if let Some(mut strict) = self.strict.take() {
            self.crypto_error = strict.crypto_error;
            open.first_message = strict.message();
            open.last_processed_at = strict.last;
            if let Some(receiver) = &mut open.crypto_receiver {
                strict.crypto.install(receiver);
            }
            *source = strict.source;
            self.journals = Some(strict.journals);
            self.ack = Some(strict.ack);
            self.received = strict.received;
        }
    }

    /// Nothing given; datagrams would be cut with `dcid_len`.
    fn empty(dcid_len: ConnectionIdLength) -> Self {
        Self {
            datagrams: Vec::new(),
            dcid_len,
            held: Vec::new(),
            strict: None,
            crypto_error: None,
            journals: None,
            ack: None,
            last_processed_at: None,
            received_bytes: 0,
            handshake_connection_id: None,
            attempt: None,
            received: Vec::new(),
        }
    }

    /// What tells the attempt the first datagram belongs to from others, the
    /// first time it is asked for; `None` afterwards, and when no datagram was
    /// given.
    pub(super) fn take_attempt(&mut self) -> Option<AttemptIdentity<T::Link>> {
        self.attempt.take()
    }

    /// The Source Connection ID of the first Initial packet read that
    /// opened, the client's handshake connection ID, the first time it is
    /// asked for; `None` afterwards, and when the first flight was not read
    /// or no Initial packet in it opened.
    pub fn take_handshake_connection_id(&mut self) -> Option<ConnectionId> {
        self.handshake_connection_id.take()
    }

    /// The first datagrams not read yet, in the order they arrived, the
    /// first time they are asked for; empty afterwards, and when the first
    /// flight was read.
    pub fn take_datagrams(&mut self) -> Vec<DatagramOf<T::Link>> {
        mem::take(&mut self.datagrams)
    }

    /// The length of a short header's Destination Connection ID the first
    /// datagrams are cut with: that of the client's first Destination
    /// Connection ID, under which routing delivers them.
    pub fn dcid_len(&self) -> ConnectionIdLength {
        self.dcid_len
    }

    /// The inputs held for the first logical path while the first flight
    /// was read, in the order of arrival, the first time they are asked
    /// for; empty afterwards, and when it was not read.
    pub fn take_held(&mut self) -> Vec<HeldInputOf<T, V>> {
        mem::take(&mut self.held)
    }

    /// The receive journals of the Initial space as read, the first time
    /// they are asked for; `None` afterwards, and when the first flight was
    /// not read.
    pub fn take_initial_journals(&mut self) -> Option<ReceiveJournals<InstantOf<T>>> {
        self.journals.take()
    }

    /// The ACK obligation of the Initial space as read, the first time it
    /// is asked for; `None` afterwards, and when the first flight was not
    /// read.
    pub fn take_initial_ack_obligation(&mut self) -> Option<AckObligationOf<T>> {
        self.ack.take()
    }

    /// The bytes received in the first datagrams read, the first time they
    /// are asked for; zero afterwards, and when the first flight was not
    /// read: datagrams not read yet are counted as they are received.
    pub fn take_received_bytes(&mut self) -> usize {
        mem::take(&mut self.received_bytes)
    }

    /// The Initial packets read with the first flight, for the connection's
    /// events, the first time they are asked for; empty afterwards, when it
    /// was not read, and when the connection's events record nothing.
    pub(super) fn take_received(&mut self) -> Vec<FirstFlightPacket<InstantOf<T>>> {
        mem::take(&mut self.received)
    }
}

impl<T: Choices, V: VersionProtection<T::Crypto>> fmt::Debug for FirstFlightStart<T, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFlightStart")
            .field("datagrams", &self.datagrams.len())
            .field("held", &self.held.len())
            .field("journals", &self.journals.is_some())
            .field("ack", &self.ack.is_some())
            .field("received_bytes", &self.received_bytes)
            .finish_non_exhaustive()
    }
}

/// Puts unread [`TakenDatagramDeliveries`] back into `receiver` when dropped,
/// whether [`read_initial_with_for`] finishes or is cancelled mid-flight.
struct PutBackOnDrop<'a, Lk: Link, R: LogicalPathDatagramReceiver<Lk>> {
    receiver: &'a mut R,
    taken: Option<TakenDatagramDeliveries<DatagramOf<Lk>, Lk, R::Handoff>>,
}

impl<Lk: Link, R: LogicalPathDatagramReceiver<Lk>> Drop for PutBackOnDrop<'_, Lk, R> {
    fn drop(&mut self) {
        if let Some(taken) = self.taken.take()
            && !taken.is_empty()
        {
            self.receiver.lock().put_back(taken);
        }
    }
}

/// A failure of reading the first flight before deciding; `E` is the
/// connection's error.
///
/// Reading sends nothing. The host decides whether to reply.
#[derive(Debug, Snafu)]
pub enum ReadFirstFlightError<E> {
    /// A packet causes a connection error, as it would in the connection:
    /// reserved bits set, a frame that does not read or is not permitted in
    /// an Initial packet (RFC 9000 §12.4), no frames, CRYPTO data beyond the
    /// buffer (§7.5), or an ACK frame, which acknowledges a packet not sent,
    /// as nothing was (§13.1).
    #[snafu(display("a packet of the first flight causes a connection error"))]
    Connection {
        /// The connection error.
        source: E,
    },
    /// The client closed the connection with a CONNECTION_CLOSE frame in an
    /// Initial packet.
    #[snafu(display("the client closed the connection"))]
    PeerClosed {
        /// The client's close.
        close: ImmediateClose,
    },
    /// An Initial packet carries a frame of an extension, which the first
    /// flight is read without; it is permitted there only if the extension
    /// says so, as none of this crate's do.
    #[snafu(display("an Initial packet carries a frame of an extension"))]
    ExtensionFrame,
    /// The reading needs more datagrams and already retains more of the
    /// first flight than
    /// [its limit](FirstFlightReadState::set_max_retained_bytes). Everything
    /// read so far is in the state, and the datagrams not read yet stay
    /// queued.
    #[snafu(display(
        "the first flight retains {retained_bytes} bytes, more than {max_retained_bytes}"
    ))]
    RetainedBytesExceeded {
        /// The bytes retained.
        retained_bytes: usize,
        /// The limit in effect.
        max_retained_bytes: usize,
    },
    /// The first ClientHello could not be read, or it offers TLS 1.3 with a
    /// legacy_session_id that is not empty (RFC 9001 §8.4).
    #[snafu(display("the first ClientHello could not be read"))]
    ClientHello {
        /// The failure.
        source: HandshakeError<ReadFirstClientHelloError, !>,
    },
}

#[cfg(test)]
mod tests;
