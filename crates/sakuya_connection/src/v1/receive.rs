//! Receiving one packet on a logical path: version 1's packet protection,
//! duplicate detection, the dispatch of each frame and the record of the
//! packet.
//!
//! The receiving call takes a packet cut from a datagram with its
//! arrival facts ([`ReceivedPacket`]). It handles the packet in this order.
//!
//! 1. The role of the link path the packet arrived on decides how far it is
//!    read. A packet with no link path in this logical path is dropped,
//!    except a server's 1-RTT packet, which is opened and checked for a
//!    duplicate and then handed back to wait for a link path
//!    ([`PacketOutcome::AwaitingLinkPath`]). Processing resumes at step 4
//!    after the link path is built. A packet on a draining link path is dropped;
//!    on a closing one it is only searched for a CONNECTION_CLOSE frame. A
//!    client drops an Initial packet that carries a token, which a server
//!    never sends (RFC 9000 §17.2.2). Once a packet
//!    from the peer opened, either side drops a long header packet from
//!    another Source Connection ID: a client must (RFC 9000 §7.2), and a
//!    server's comes from another connection attempt.
//! 2. The receive keys of the packet's level. A 0-RTT packet before a
//!    server decided whether it accepts 0-RTT, a Handshake packet before the
//!    Handshake keys, or a 1-RTT packet before the 1-RTT receive keys, is
//!    handed back to wait, unless the link path is closing: a closing link
//!    path only has the receive keys it had, and no more come. A packet of
//!    a level whose keys are gone is dropped, as is every 0-RTT packet a
//!    client receives (RFC 9001 §5.6) and every one a server receives once
//!    it rejected 0-RTT (§4.6.2).
//! 3. Header protection and the AEAD are removed in place, with the packet
//!    number decoded against the largest one processed in its space; a
//!    packet that does not open is dropped (RFC 9001 §5.4.2, §5.5), and
//!    one that fails authentication counts toward the integrity limit of
//!    its AEAD, past which the connection ends (§6.6). A 1-RTT packet is
//!    opened once, with the one receiving generation its Key Phase and
//!    packet number select, as [`key_phase`](super::key_phase) says. The
//!    first Initial packet a server opens tells the logical path's
//!    destination connection ID strategy the client's Source Connection
//!    ID, which the server sends with (RFC 9000 §7.2). The first 1-RTT
//!    packet a server opens while it reads 0-RTT makes its 0-RTT keys
//!    retire (RFC 9001 §4.9.3).
//! 4. Reserved bits set once both layers are removed end the connection
//!    (RFC 9000 §17.2, §17.3.1); a packet number already processed is
//!    dropped (§12.3). A 1-RTT packet that is not dropped notes its number
//!    for its generation; one opened with the next generation makes it
//!    current, and when the peer updated first, the sending generation
//!    moves with it, before anything acknowledges the packet (RFC 9001
//!    §6.2). A second update of the peer's before this side acknowledged
//!    the first with its keys ends the connection, as the
//!    [`key_update`](super::key_update) module says.
//! 5. The frames are read and dispatched one by one, each checked against
//!    the level and this side's role first; a failure ends the connection,
//!    and what follows it is not dispatched. A packet without frames ends
//!    it too (§12.4).
//! 6. Only once every frame was handled is the packet recorded: in the
//!    receive journals of its space, which then keep at most the configured
//!    number of ranges (§13.2.3), in the ACK obligation of its space
//!    (§13.1), and as a restart of the idle timeout (§10.1). A server
//!    discards its Initial keys when it first processes a Handshake packet
//!    (RFC 9001 §4.9.1).
//!
//! What follows from the record, such as an ACK frame becoming due, belongs
//! to sending and timing; so do the close packets a closing link path sends
//! back. The anti-amplification limit counts whole datagrams and is the
//! caller's. For [migration](super::migration) the receiving call tracks
//! the highest non-probing packet number in application data (§9.3). The
//! outcome also reports whether the number exceeds all packets in its
//! space, including probes, for a change of local address (§9.6.2).

use crate::protocol::{InitialKeysOf, OneRttKeyOf, ProtocolList, StreamResetsOf, VersionOf};
use crate::v1::state_choices::StateSide;
use core::{fmt, marker::PhantomData, ops::Range};

use nitori_crypto::AeadAlgorithm;
use nitori_hetero::sum::{Alternative, inject};
use sakuya_link::{ArrivalFacts, EcnCodepoint, Link};
use sakuya_packet_protection_v1::{
    backend::CryptoBackend,
    header_protection::HeaderProtection,
    packet_key::{OpenPacketError, SingleSpacePacketKey},
    version::VersionProtection,
};
use sakuya_recovery_v1::{
    ack_obligation::AckObligation,
    receive_journals::{Admission, MaxAckRanges, ReceiveJournals},
};
use sakuya_var_int::codec::read_var_int;
use sakuya_wire::parts::PartsError;
use sakuya_wire_v1::connection_id::ConnectionId;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{
        FrameType,
        set::{FrameSet, Frames, codec::ReadFrameError},
    },
    header::{KeyPhase, TypeFields, V1},
    packet_number::PacketNumber,
    protected_packet::ProtectedPacket,
    role::Role,
};

use super::{
    Choices, OwnZeroRttKeysOf,
    dispatch::permitted,
    error::{ConnectionError, V1ConnectionErrorOf},
    events::{ConnectionEventSink, ConnectionEvents, PacketEvents, PlainPacket},
    key_phase::KeyPhaseNumbers,
    keys::{
        DirectionKeys, HandshakeKeys, InitialKeyStore, OneRttKeys, OneRttKeysOf, OneRttProtection,
        OneRttReceiveKeys, SingleSpaceOneRtt, ZeroRttReceiveKeys,
    },
};
use crate::send_strategy::LinkPathRoleKind;
use crate::{
    clock::InstantOf,
    dispatch::{FrameFieldsErrors, PacketFacts, ReceivedProtection},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
};

#[doc(hidden)]
pub mod dispatch_driver;
#[doc(hidden)]
pub mod opened_driver;
#[doc(hidden)]
pub mod packet_driver;
#[doc(hidden)]
pub mod process_driver;
#[doc(hidden)]
pub mod record_driver;

/// A packet cut from a datagram, with its protection still on, and its own
/// copy of the facts of the datagram's arrival.
///
/// It is not a datagram: what counts whole datagrams, such as routing and
/// the anti-amplification limit, does not take it.
pub struct ReceivedPacket<P, Lk: Link, V = V1> {
    packet: ProtectedPacket<P, V>,
    arrival: ArrivalFacts<Lk>,
    /// Whether it names another source than the first long header packet of
    /// its datagram.
    of_other_source: bool,
}

impl<P, Lk: Link, V> ReceivedPacket<P, Lk, V> {
    /// The packet `packet`, cut from a datagram that arrived as `arrival`
    /// says.
    pub fn new(packet: ProtectedPacket<P, V>, arrival: ArrivalFacts<Lk>) -> Self {
        Self {
            packet,
            arrival,
            of_other_source: false,
        }
    }

    /// The packet names another source than the first long header packet of
    /// its datagram, or does not, as `of_other_source` says.
    pub(super) fn with_source_compared(mut self, of_other_source: bool) -> Self {
        self.of_other_source = of_other_source;
        self
    }

    /// The packet.
    pub fn packet(&self) -> &ProtectedPacket<P, V> {
        &self.packet
    }

    /// The facts of the datagram's arrival.
    pub fn arrival(&self) -> &ArrivalFacts<Lk> {
        &self.arrival
    }

    /// Takes the packet and the facts of its arrival.
    pub fn into_parts(self) -> (ProtectedPacket<P, V>, ArrivalFacts<Lk>) {
        (self.packet, self.arrival)
    }

    /// The same packet with its bytes copied into an allocation of exactly
    /// their size, which the buffer they were cut from does not outlive.
    pub fn copied(self) -> ReceivedPacket<Box<[u8]>, Lk, V>
    where
        P: AsRef<[u8]>,
    {
        let packet = match self.packet {
            ProtectedPacket::Initial(header, bytes) => {
                ProtectedPacket::Initial(header, Box::from(bytes.as_ref()))
            }
            ProtectedPacket::ZeroRtt(header, bytes) => {
                ProtectedPacket::ZeroRtt(header, Box::from(bytes.as_ref()))
            }
            ProtectedPacket::Handshake(header, bytes) => {
                ProtectedPacket::Handshake(header, Box::from(bytes.as_ref()))
            }
            ProtectedPacket::OneRtt(header, bytes) => {
                ProtectedPacket::OneRtt(header, Box::from(bytes.as_ref()))
            }
        };
        ReceivedPacket {
            packet,
            arrival: self.arrival,
            of_other_source: self.of_other_source,
        }
    }
}

impl<P: fmt::Debug, Lk: Link + fmt::Debug, V: fmt::Debug> fmt::Debug for ReceivedPacket<P, Lk, V>
where
    Lk::Instant: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceivedPacket")
            .field("packet", &self.packet)
            .field("arrival", &self.arrival)
            .finish()
    }
}

/// What came of a packet that did not end the connection.
// The held packet is handed back by value, as large as the packet cut from
// the datagram; boxing it would allocate once more for every packet that
// waits.
#[allow(clippy::large_enum_variant)]
pub enum PacketOutcome<Lk: Link, V = V1> {
    /// Every frame was handled and the packet is recorded.
    ///
    /// Both facts are required for a move to the preferred address
    /// (RFC 9000 §9.6.2). The receiving call separately tracks the highest
    /// non-probing packet for ordinary peer migration (§9.3).
    Processed {
        /// Whether the packet number is higher than any processed before in
        /// the packet's space.
        highest_numbered: bool,
        /// Whether the packet has a frame that is not a probing frame: it
        /// is a non-probing packet (RFC 9000 §9.1).
        non_probing: bool,
    },
    /// The link path is closing: the packet was read only for a
    /// CONNECTION_CLOSE frame, which was handled if there was one; nothing
    /// is recorded.
    Closing,
    /// The keys of the packet's level have not come yet: the packet is
    /// handed back, its bytes copied into an allocation of exactly their
    /// size, to wait for them. The buffer it was cut from is released when
    /// the datagram is done with.
    Held(ReceivedPacket<Box<[u8]>, Lk, V>),
    /// The packet opened and is no duplicate, but arrived over a logical
    /// link with no link path in this logical path: it waits, opened, for
    /// one to be built before processing resumes. Only a server's 1-RTT
    /// packets wait this way.
    AwaitingLinkPath(OpenedPacket<Box<[u8]>, Lk, V>),
    /// The packet is dropped without a trace.
    Dropped(DropReason),
}

/// A packet with both layers of protection removed, with its own copy of
/// the facts of the datagram's arrival.
///
/// `P` holds the packet's bytes: the buffer the packet was cut from while
/// the packet is processed in place, an allocation of exactly their size
/// when it waits for a link path over the logical link it arrived over
/// ([`PacketOutcome::AwaitingLinkPath`]).
pub struct OpenedPacket<P, Lk: Link, V = V1> {
    bytes: P,
    opened: Opened,
    level: EncryptionLevel,
    /// The wire version of an Initial packet, if this was an Initial packet.
    initial_version: Option<V>,
    /// The generation that opened a 1-RTT packet, the current one then and
    /// the lowest packet number received with the current one.
    one_rtt: Option<(ReceiveGeneration, u64, Option<PacketNumber>)>,
    initial_scid: Option<ConnectionId>,
    destination: ConnectionId,
    arrival: ArrivalFacts<Lk>,
}

impl<P, Lk: Link, V> OpenedPacket<P, Lk, V> {
    /// The same packet with its bytes copied into an allocation of exactly
    /// their size.
    pub(crate) fn copied(self) -> OpenedPacket<Box<[u8]>, Lk, V>
    where
        P: AsRef<[u8]>,
    {
        OpenedPacket {
            bytes: Box::from(self.bytes.as_ref()),
            opened: self.opened,
            level: self.level,
            initial_version: self.initial_version,
            one_rtt: self.one_rtt,
            initial_scid: self.initial_scid,
            destination: self.destination,
            arrival: self.arrival,
        }
    }

    /// The facts of the datagram's arrival.
    pub fn arrival(&self) -> &ArrivalFacts<Lk> {
        &self.arrival
    }

    /// The packet's Destination Connection ID; one longer than version 1
    /// allows stands for none of this side's, as the empty one.
    pub fn destination(&self) -> ConnectionId {
        self.destination
    }

    /// The packet number.
    pub fn number(&self) -> PacketNumber {
        self.opened.number
    }

    /// The level the packet is protected at.
    pub fn level(&self) -> EncryptionLevel {
        self.level
    }
}

impl<P, Lk: Link + fmt::Debug, V> fmt::Debug for OpenedPacket<P, Lk, V>
where
    Lk::Instant: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedPacket")
            .field("level", &self.level)
            .field("number", &self.opened.number)
            .field("arrival", &self.arrival)
            .finish_non_exhaustive()
    }
}

#[doc(hidden)]
pub use opening::Opening;

mod opening {
    use super::{Link, OpenedPacket, PacketOutcome, V1};

    /// What removing the protection of a packet came to: the packet opened,
    /// or what came of it otherwise.
    // as large as `PacketOutcome`, which it hands back by value
    #[allow(clippy::large_enum_variant)]
    pub enum Opening<P, Lk: Link, V = V1> {
        /// Both layers are removed.
        Opened(OpenedPacket<P, Lk, V>),
        /// The packet does not open, or waits for its keys.
        Done(PacketOutcome<Lk, V>),
    }
}

impl<Lk: Link + fmt::Debug, V: fmt::Debug> fmt::Debug for PacketOutcome<Lk, V>
where
    Lk::Instant: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Processed {
                highest_numbered,
                non_probing,
            } => f
                .debug_struct("Processed")
                .field("highest_numbered", highest_numbered)
                .field("non_probing", non_probing)
                .finish(),
            Self::Closing => f.write_str("Closing"),
            Self::Held(packet) => f.debug_tuple("Held").field(packet).finish(),
            Self::AwaitingLinkPath(packet) => {
                f.debug_tuple("AwaitingLinkPath").field(packet).finish()
            }
            Self::Dropped(reason) => f.debug_tuple("Dropped").field(reason).finish(),
        }
    }
}

pub use super::events::DropReason;

fn open_with_keys<'k, B, Lk, P, V, K, PathKey>(
    packet: ProtectedPacket<P, V>,
    arrival: ArrivalFacts<Lk>,
    path: &PathKey,
    keys: ReceiveKeys<'k, B, Lk::Instant, V, K>,
    pn_offset: usize,
    largest: Option<PacketNumber>,
    phases: impl FnOnce() -> &'k KeyPhaseNumbers,
) -> Result<OpenedPacket<P, Lk, V>, (DropReason, AeadAlgorithm)>
where
    B: CryptoBackend,
    Lk: Link,
    P: AsMut<[u8]>,
    V: VersionProtection<B> + Copy,
    K: OneRttProtection<B, V, PathKey>,
{
    let level = packet.level();
    let initial_version = match &packet {
        ProtectedPacket::Initial(long, _) => Some(long.version_tag()),
        ProtectedPacket::ZeroRtt(..)
        | ProtectedPacket::Handshake(..)
        | ProtectedPacket::OneRtt(..) => None,
    };
    let initial_scid = match &packet {
        ProtectedPacket::Initial(long, _) => Some(*long.scid()),
        ProtectedPacket::ZeroRtt(..)
        | ProtectedPacket::Handshake(..)
        | ProtectedPacket::OneRtt(..) => None,
    };
    let destination = destination_of(&packet);
    let mut bytes = packet.into_bytes();
    let (opened, one_rtt) = match keys {
        ReceiveKeys::Level(keys) => (
            open(keys, bytes.as_mut(), pn_offset, largest)
                .map_err(|reason| (reason, keys.aead()))?,
            None,
        ),
        ReceiveKeys::OneRtt(keys) => {
            let current = keys.current().generation();
            let phases = phases();
            let below = phases.previous_below(current);
            let (opened, generation) =
                open_one_rtt(keys, path, below, bytes.as_mut(), pn_offset, largest)
                    .map_err(|reason| (reason, keys.current().aead()))?;
            (
                opened,
                Some((generation, current, phases.lowest_received(current))),
            )
        }
    };
    Ok(OpenedPacket {
        bytes,
        opened,
        level,
        initial_version,
        one_rtt,
        initial_scid,
        destination,
        arrival,
    })
}

fn received_protection(
    level: EncryptionLevel,
    one_rtt: Option<(ReceiveGeneration, u64, Option<PacketNumber>)>,
) -> ReceivedProtection {
    match (one_rtt, level) {
        (Some((generation, current, _)), _) => ReceivedProtection::OneRtt {
            key_generation: match generation {
                // invariant: a previous generation is kept only after a
                // promotion, which made the current one at least 1
                ReceiveGeneration::Previous => current - 1,
                ReceiveGeneration::Current => current,
                ReceiveGeneration::Next => current + 1,
            },
        },
        (None, EncryptionLevel::Initial) => ReceivedProtection::Initial,
        (None, EncryptionLevel::ZeroRtt) => ReceivedProtection::ZeroRtt,
        (None, EncryptionLevel::Handshake) => ReceivedProtection::Handshake,
        // invariant: the 1-RTT keys open a packet with one of their
        // generations, which `one_rtt` holds
        (None, EncryptionLevel::OneRtt) => unreachable!("1-RTT keys open with a generation"),
    }
}

fn report_received<E, P, I>(
    sink: &mut ConnectionEventSink<E>,
    at: I,
    level: EncryptionLevel,
    opened: &Opened,
    bytes: &[u8],
) where
    E: ConnectionEvents<I> + PacketEvents<I, P>,
    I: Copy,
{
    let Some(events) = sink.active::<I>() else {
        return;
    };
    let packet = PlainPacket {
        level,
        number: opened.number.get(),
        bytes: &bytes[..opened.payload.end],
        header_len: opened.payload.start,
        wire_len: bytes.len(),
        pmtu_probe: false,
    };
    E::packet_received(events, at, &packet);
    sink.packet_of_level(at, level);
}

/// Read the frames of `payload`, the plaintext of a packet protected at
/// `level` that this side received, and hand each to `handle` with its
/// kind, after checking that the packet may carry it; return what the
/// frames make of the packet. A connection error of reading or of the
/// check becomes the error with `into`.
///
/// # Errors
///
/// A frame that does not read or is not permitted, no frames at all, or an
/// error of `handle`; the frames after it are not read.
pub(super) fn read_frames<L, Ie, E>(
    payload: &[u8],
    level: EncryptionLevel,
    role: Role,
    into: impl Fn(ConnectionErrorOf<L>) -> E,
    mut handle: impl FnMut(<L as FrameSet>::Kind, <L as FrameSet>::Run<&[u8]>) -> Result<(), E>,
) -> Result<PacketFacts, E>
where
    L: FrameFieldsErrors<L> + StreamResetsOf,
    <L as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<L>, Ie>,
{
    let mut packet_facts = PacketFacts::default();
    let mut frames = Frames::new(payload, PhantomData::<L>);
    loop {
        let start = frames.offset();
        let Some(run) = frames.next() else {
            break;
        };
        let run = run.map_err(|error| into(read_frame_error::<L, Ie>(error)))?;
        let kind = <L as FrameSet>::run_kind(&run);
        permitted(kind, level, role).map_err(|source| {
            // invariant: the run was read from this Frame Type on
            let frame_type = read_var_int(&mut &payload[start..])
                .expect("a frame that was read starts with its type");
            into(v1_error::<L, Ie>(ConnectionError::FrameNotPermitted {
                frame_type,
                source,
            }))
        })?;
        packet_facts.note(kind);
        handle(kind, run)?;
    }
    if packet_facts.is_empty() {
        return Err(into(v1_error::<L, Ie>(ConnectionError::EmptyPacket {
            level,
        })));
    }
    Ok(packet_facts)
}

/// Record the packet that `admission` admitted, arrived at `at` with
/// `ecn`, in `journals`, which keep at most `max_ranges`; return whether
/// its number is higher than any recorded before, and the lowest number of
/// the run received just below it, which its ACK obligation takes.
pub(super) fn record_received<I: Copy>(
    journals: &mut ReceiveJournals<I>,
    admission: Admission,
    at: I,
    ecn: Option<EcnCodepoint>,
    max_ranges: MaxAckRanges,
) -> (bool, Option<PacketNumber>) {
    let number = admission.number();
    // compared before the packet is recorded, which makes it the largest
    let highest_numbered = journals
        .largest()
        .is_none_or(|(largest, _)| number > largest);
    let run_below = journals.received_run_below(number);
    journals.record(admission, at, ecn);
    journals.limit(max_ranges);
    (highest_numbered, run_below)
}

/// Tell `obligation` of the packet `number`, arrived at `at` with `ecn`,
/// whose frames made `packet_facts`, recorded after `run_below` as
/// [`record_received`] returned it.
pub(super) fn owe_ack<I: Copy, X: AckObligation<I>>(
    obligation: &mut X,
    number: PacketNumber,
    at: I,
    ecn: Option<EcnCodepoint>,
    packet_facts: &PacketFacts,
    run_below: Option<PacketNumber>,
) {
    obligation.record(
        number,
        at,
        packet_facts.is_ack_eliciting(),
        ecn == Some(EcnCodepoint::Ce),
        run_below,
    );
}

/// The Destination Connection ID of `packet`.
pub(super) fn destination_of<P, V>(packet: &ProtectedPacket<P, V>) -> ConnectionId {
    match packet {
        ProtectedPacket::Initial(long, _)
        | ProtectedPacket::ZeroRtt(long, _)
        | ProtectedPacket::Handshake(long, _) => *long.dcid(),
        ProtectedPacket::OneRtt(short, _) => *short.dcid(),
    }
}

/// Reject packets that cannot belong to this path or peer before trying the keys.
///
/// `follows_peer` says, for a packet over a link the path has no link path
/// on, whether this client follows the peer to that link: the path's first
/// link path was asked for with
/// [`peer_address_may_change`](crate::kind::LinkPathStart::peer_address_may_change),
/// and the link's local end is that of one of the path's link paths.
///
/// `of_other_source` says that no source of the peer is chosen yet, and the
/// packet names another than the first long header packet of its datagram.
fn check_packet_route<P, V>(
    packet: &ProtectedPacket<P, V>,
    path: Option<LinkPathRoleKind>,
    side: Role,
    follows_peer: bool,
    peer: Option<ConnectionId>,
    of_other_source: bool,
) -> Result<bool, DropReason> {
    if matches!(path, Some(LinkPathRoleKind::Draining)) {
        return Err(DropReason::Draining);
    }
    // Only a 1-RTT packet can be from a peer on a new logical link: to a
    // server, or to a client on a path it follows the peer on.
    let new_link = side == Role::Server || follows_peer;
    if path.is_none() && (!new_link || packet.level() != EncryptionLevel::OneRtt) {
        return Err(DropReason::NoLinkPath);
    }
    if side == Role::Client && carries_token(packet) {
        return Err(DropReason::TokenFromServer);
    }
    if let Some(scid) = long_scid(packet)
        && peer.map_or(of_other_source, |chosen| scid != chosen)
    {
        return Err(DropReason::OtherSourceConnectionId { scid });
    }
    Ok(matches!(path, Some(LinkPathRoleKind::Closing)))
}

/// The Source Connection ID of a long header packet; `None` for a short
/// header.
pub(super) fn long_scid<P, V>(packet: &ProtectedPacket<P, V>) -> Option<ConnectionId> {
    match packet {
        ProtectedPacket::Initial(long, _)
        | ProtectedPacket::ZeroRtt(long, _)
        | ProtectedPacket::Handshake(long, _) => Some(*long.scid()),
        ProtectedPacket::OneRtt(..) => None,
    }
}

/// Whether `packet` is an Initial packet whose Token Length is not zero.
fn carries_token<P, V>(packet: &ProtectedPacket<P, V>) -> bool {
    match packet {
        ProtectedPacket::Initial(long, _) => {
            matches!(long.fields(), TypeFields::Initial { token, .. } if !token.is_empty())
        }
        ProtectedPacket::ZeroRtt(..)
        | ProtectedPacket::Handshake(..)
        | ProtectedPacket::OneRtt(..) => false,
    }
}

/// The receive keys of one level, as far as there are any.
pub(super) enum LevelReceiveKeys<K> {
    /// The keys to read the level's packets with.
    Ready(K),
    /// The handshake has not produced them yet; the packet waits.
    NotYet,
    /// None are to come.
    Gone,
}

/// The keys a level's packets are read with.
pub(super) enum ReceiveKeys<
    'k,
    B: CryptoBackend,
    I,
    V: VersionProtection<B> = V1,
    K = SingleSpaceOneRtt<B, V>,
> {
    /// Those of Initial or Handshake.
    Level(&'k DirectionKeys<B, V>),
    /// The generations of 1-RTT.
    OneRtt(&'k OneRttReceiveKeys<B, I, V, K>),
}

pub(super) type SelectedReceiveKeys<'k, T, P> = LevelReceiveKeys<
    ReceiveKeys<
        'k,
        <T as super::state_choices::StateMakerChoices>::Crypto,
        InstantOf<T>,
        VersionOf<P>,
        OneRttKeyOf<<T as super::state_choices::StateMakerChoices>::Crypto, P>,
    >,
>;

pub(super) fn select_receive_keys<'k, T: Choices, P: ProtocolList>(
    level: EncryptionLevel,
    long_header_version: Option<VersionOf<P>>,
    initial: impl FnOnce() -> &'k InitialKeysOf<T::Crypto, P>,
    handshake: impl FnOnce() -> &'k HandshakeKeys<T::Crypto, VersionOf<P>>,
    one_rtt: impl FnOnce() -> &'k OneRttKeysOf<T, P>,
    zero_rtt: impl FnOnce() -> &'k OwnZeroRttKeysOf<T, P>,
) -> SelectedReceiveKeys<'k, T, P>
where
    VersionOf<P>: VersionProtection<T::Crypto>,
{
    let level_keys = |keys: Option<_>| {
        keys.map_or(LevelReceiveKeys::Gone, |keys| {
            LevelReceiveKeys::Ready(ReceiveKeys::Level(keys))
        })
    };
    let matching_level_keys = |keys: Option<&'k DirectionKeys<T::Crypto, VersionOf<P>>>| {
        level_keys(keys.filter(|keys| long_header_version == Some(keys.version())))
    };
    match level {
        EncryptionLevel::Initial => {
            level_keys(long_header_version.and_then(|version| initial().receive_keys_for(version)))
        }
        EncryptionLevel::ZeroRtt => match <T::Side as StateSide>::zero_rtt_receive_keys(zero_rtt())
        {
            ZeroRttReceiveKeys::NotYet => LevelReceiveKeys::NotYet,
            ZeroRttReceiveKeys::Ready(keys) => matching_level_keys(Some(keys)),
            ZeroRttReceiveKeys::Gone => LevelReceiveKeys::Gone,
        },
        EncryptionLevel::Handshake => match handshake() {
            HandshakeKeys::NotYet => LevelReceiveKeys::NotYet,
            keys => matching_level_keys(keys.receive()),
        },
        EncryptionLevel::OneRtt => match select_one_rtt_receive_keys(one_rtt()) {
            LevelReceiveKeys::Ready(keys) => LevelReceiveKeys::Ready(ReceiveKeys::OneRtt(keys)),
            LevelReceiveKeys::NotYet => LevelReceiveKeys::NotYet,
            LevelReceiveKeys::Gone => LevelReceiveKeys::Gone,
        },
    }
}

pub(super) fn select_one_rtt_receive_keys<B: CryptoBackend, I: Copy, V: VersionProtection<B>, K>(
    keys: &OneRttKeys<B, I, V, K>,
) -> LevelReceiveKeys<&OneRttReceiveKeys<B, I, V, K>> {
    match keys {
        OneRttKeys::NotYet | OneRttKeys::SendOnly(..) => LevelReceiveKeys::NotYet,
        keys => keys
            .receive()
            .map_or(LevelReceiveKeys::Gone, LevelReceiveKeys::Ready),
    }
}

pub(super) use super::spaces::space_of;
/// Where the Packet Number field of `packet` starts: the start of the
/// protected range; `None` for a header of a Retry packet.
pub(super) fn packet_number_offset<P, V>(packet: &ProtectedPacket<P, V>) -> Option<usize> {
    match packet {
        ProtectedPacket::Initial(long, _)
        | ProtectedPacket::ZeroRtt(long, _)
        | ProtectedPacket::Handshake(long, _) => match long.fields() {
            TypeFields::Initial { protected, .. }
            | TypeFields::ZeroRtt { protected, .. }
            | TypeFields::Handshake { protected, .. } => Some(protected.start),
            TypeFields::Retry { .. } => None,
        },
        ProtectedPacket::OneRtt(short, _) => Some(short.packet_number_offset()),
    }
}

/// A packet with both layers of protection removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Opened {
    /// The packet number.
    pub(crate) number: PacketNumber,
    /// The first byte, unprotected.
    pub(crate) first_byte: u8,
    /// Where the plaintext payload lies in the packet.
    pub(crate) payload: Range<usize>,
}

/// Which receiving generation of the 1-RTT keys opened a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReceiveGeneration {
    /// The one before the current generation: the packet was delayed.
    Previous,
    /// The current generation.
    Current,
    /// The one after the current generation: the peer updated its keys.
    Next,
}

/// Remove header protection and the AEAD from `packet` in place, with the
/// Packet Number field at `pn_offset`, decoding the packet number against
/// `largest`, the largest one processed in its space.
pub(crate) fn open<B: CryptoBackend, V: VersionProtection<B>>(
    keys: &DirectionKeys<B, V>,
    packet: &mut [u8],
    pn_offset: usize,
    largest: Option<PacketNumber>,
) -> Result<Opened, DropReason> {
    let header = remove_header::<B, V, _>(&keys.header, packet, pn_offset, largest)?;
    open_payload::<B, V, _>(&keys.packet, packet, &header)
}

/// Remove header protection and the AEAD from the 1-RTT `packet` for `path`
/// in place, as [`open`] does, with the one receiving generation its Key Phase
/// and packet number select (RFC 9001 §6.5): the current one for the current
/// Key Phase; for the other, the previous one when it is kept and the
/// packet number is lower than `previous_below`, or that is `None`
/// ([`KeyPhaseNumbers::previous_below`]); the next one otherwise. The payload is opened once, with that generation only, as
/// the [`key_phase`](super::key_phase) module says.
///
/// # Errors
///
/// The packet does not open with the selected generation.
pub(crate) fn open_one_rtt<B, I, V, PathKey, K>(
    keys: &OneRttReceiveKeys<B, I, V, K>,
    path: &PathKey,
    previous_below: Option<PacketNumber>,
    packet: &mut [u8],
    pn_offset: usize,
    largest: Option<PacketNumber>,
) -> Result<(Opened, ReceiveGeneration), DropReason>
where
    B: CryptoBackend,
    I: Copy,
    V: VersionProtection<B>,
    K: OneRttProtection<B, V, PathKey>,
{
    let header = remove_header::<B, V, _>(keys.header(), packet, pn_offset, largest)?;
    let number = header.number;
    let key_phase = if packet[0] & KEY_PHASE_BIT == 0 {
        KeyPhase::Zero
    } else {
        KeyPhase::One
    };
    let (packet_key, generation) = if key_phase == keys.current().key_phase() {
        (keys.current().packet(), ReceiveGeneration::Current)
    } else {
        match keys.previous() {
            Some(previous) if previous_below.is_none_or(|below| number < below) => {
                (previous, ReceiveGeneration::Previous)
            }
            // the peer updated; or the previous generation is discarded,
            // and the next one fails authentication
            _ => (keys.next().packet(), ReceiveGeneration::Next),
        }
    };
    open_one_rtt_payload(packet_key, path, packet, &header).map(|opened| (opened, generation))
}

/// The Key Phase bit of the unprotected first byte of a short header (RFC
/// 9000 §17.3.1).
const KEY_PHASE_BIT: u8 = 0x04;

/// A packet with header protection removed.
struct Unprotected {
    /// The packet number.
    number: PacketNumber,
    /// The length of the header, up to the end of the Packet Number field.
    len: usize,
}

/// Remove header protection from `packet` in place with `header`, as
/// [`open`] says.
fn remove_header<B: CryptoBackend, V: VersionProtection<B>, H: HeaderProtection<B, V>>(
    header: &H,
    packet: &mut [u8],
    pn_offset: usize,
    largest: Option<PacketNumber>,
) -> Result<Unprotected, DropReason> {
    let truncated = header
        .remove(packet, pn_offset)
        .map_err(|source| DropReason::HeaderProtectionNotRemoved { source })?;
    Ok(Unprotected {
        number: truncated.decode(largest),
        len: pn_offset + truncated.encoded_len().get(),
    })
}

/// Remove the AEAD from `packet`, whose header protection is removed, in
/// place with `key`.
fn open_payload<B: CryptoBackend, V: VersionProtection<B>, P: SingleSpacePacketKey<B, V>>(
    key: &P,
    packet: &mut [u8],
    header: &Unprotected,
) -> Result<Opened, DropReason> {
    let payload_len = key
        .open(header.number, packet, header.len)
        .map_err(|source| DropReason::PayloadNotOpened { source })?
        .len();
    Ok(Opened {
        number: header.number,
        first_byte: packet[0],
        payload: header.len..header.len + payload_len,
    })
}

/// Remove the AEAD from a 1-RTT `packet` for `path` with `key`.
fn open_one_rtt_payload<
    B: CryptoBackend,
    V: VersionProtection<B>,
    PathKey,
    K: OneRttProtection<B, V, PathKey>,
>(
    key: &K,
    path: &PathKey,
    packet: &mut [u8],
    header: &Unprotected,
) -> Result<Opened, DropReason> {
    let payload_len = key
        .open(path, header.number, packet, header.len)
        .map_err(|source| DropReason::PayloadNotOpened { source })?
        .len();
    Ok(Opened {
        number: header.number,
        first_byte: packet[0],
        payload: header.len..header.len + payload_len,
    })
}

/// Whether the packet dropped for `reason` failed authentication, which
/// counts toward the integrity limit (RFC 9001 §6.6).
fn fails_authentication(reason: &DropReason) -> bool {
    matches!(
        reason,
        DropReason::PayloadNotOpened {
            source: OpenPacketError::Authentication { .. }
        }
    )
}

/// Whether a reserved bit of the unprotected first byte of a packet of
/// `level` is set: `0x0c` of a long header, `0x18` of a short header, the
/// header of 1-RTT packets.
pub(super) fn reserved_bits_set(level: EncryptionLevel, first_byte: u8) -> bool {
    let reserved = match level {
        EncryptionLevel::OneRtt => 0x18,
        EncryptionLevel::Initial | EncryptionLevel::ZeroRtt | EncryptionLevel::Handshake => 0x0c,
    };
    first_byte & reserved != 0
}

fn read_close_frame<L, Ik, E>(
    payload: &[u8],
    level: EncryptionLevel,
    role: Role,
    handle: impl FnOnce(L::Run<&[u8]>) -> Result<(), E>,
) -> Result<(), E>
where
    L: FrameSet + StreamResetsOf,
    L::Kind: Alternative<FrameType, Ik>,
{
    for run in Frames::new(payload, PhantomData::<L>) {
        let Ok(run) = run else { break };
        let kind = <L as FrameSet>::run_kind(&run);
        let close = matches!(
            Alternative::<FrameType, Ik>::get(&kind),
            Some(FrameType::ConnectionCloseTransport | FrameType::ConnectionCloseApplication)
        );
        if close && permitted(kind, level, role).is_ok() {
            return handle(run);
        }
    }
    Ok(())
}

/// Version 1's `error` as the connection's error.
pub(super) fn v1_error<L, Ie>(error: V1ConnectionErrorOf<L>) -> ConnectionErrorOf<L>
where
    L: ConnectionErrorsOf,
    L::ConnectionErrors: Alternative<V1ConnectionErrorOf<L>, Ie>,
{
    PartsError(inject::<_, Ie, _>(error))
}

/// The connection's error for a frame that could not be read: version 1's
/// for a Frame Type that failed, the part's that claims the frame for its
/// fields.
fn read_frame_error<L, Ie>(
    error: ReadFrameError<<L as FrameSet>::FieldsError>,
) -> ConnectionErrorOf<L>
where
    L: FrameFieldsErrors<L> + StreamResetsOf,
    L::ConnectionErrors: Alternative<V1ConnectionErrorOf<L>, Ie>,
{
    let source = match error {
        ReadFrameError::FrameType { source } => ReadFrameError::FrameType { source },
        ReadFrameError::LongerTypeEncoding { source } => {
            ReadFrameError::LongerTypeEncoding { source }
        }
        ReadFrameError::UnknownType { frame_type } => ReadFrameError::UnknownType { frame_type },
        ReadFrameError::Fields {
            source: PartsError(source),
        } => return PartsError(<L as FrameFieldsErrors<L>>::fields_error(source)),
    };
    v1_error::<L, Ie>(ConnectionError::ReadFrame { source })
}

#[cfg(test)]
mod tests {
    use core::time::Duration;
    use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;

    use kasen_handshake::schedule::TrafficSecret;
    use nitori_crypto::{AeadAlgorithm, HashAlgorithm};
    use nitori_crypto_aws_lc::AwsLcBackend;
    use sakuya_packet_protection_v1::{
        header_protection::HeaderProtectionKey,
        initial::{INITIAL_AEAD, InitialSecrets},
        packet_number::{PacketNumberLength, TruncatedPacketNumber},
    };
    use sakuya_wire_v1::{connection_id::ConnectionId, header::V1};

    use super::*;
    use crate::{share::SoleLogicalPath, v1::keys::SingleSpaceOneRtt};

    fn keys() -> DirectionKeys<AwsLcBackend> {
        let cid = ConnectionId::new(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]).unwrap();
        let secrets = InitialSecrets::derive(&AwsLcBackend, &cid).unwrap();
        DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client)
    }

    /// A short header packet of `number` in a 2-byte field, with a 1-byte
    /// destination connection ID, carrying `payload`, protected with
    /// `keys`; the first byte before protection is `first_byte` with the
    /// field length bits added.
    fn sealed(
        keys: &DirectionKeys<AwsLcBackend>,
        first_byte: u8,
        number: u64,
        payload: &[u8],
    ) -> Vec<u8> {
        let pn_len = PacketNumberLength::new(2).unwrap();
        let truncated = TruncatedPacketNumber::new(u32::try_from(number).unwrap(), pn_len).unwrap();
        let number = PacketNumber::new(number).unwrap();
        let mut packet = vec![first_byte | 0x01, 0x07];
        packet.extend_from_slice(truncated.as_bytes());
        packet.extend_from_slice(payload);
        packet.extend_from_slice(&[0; 16]);
        keys.packet.seal(number, &mut packet, 4).unwrap();
        keys.header.apply(&mut packet, 2).unwrap();
        packet
    }

    /// The packet [`sealed`] makes, protected with `packet` and `header`.
    fn sealed_with(
        packet_key: &SingleSpaceOneRtt<AwsLcBackend, V1>,
        header: &HeaderProtectionKey<AwsLcBackend>,
        first_byte: u8,
        number: u64,
        payload: &[u8],
    ) -> Vec<u8> {
        let pn_len = PacketNumberLength::new(2).unwrap();
        let truncated = TruncatedPacketNumber::new(u32::try_from(number).unwrap(), pn_len).unwrap();
        let number = PacketNumber::new(number).unwrap();
        let mut packet = vec![first_byte | 0x01, 0x07];
        packet.extend_from_slice(truncated.as_bytes());
        packet.extend_from_slice(payload);
        packet.extend_from_slice(&[0; 16]);
        packet_key
            .seal(&SoleLogicalPath, number, &mut packet, 4)
            .unwrap();
        header.apply(&mut packet, 2).unwrap();
        packet
    }

    /// 1-RTT keys whose receiving generation 1 is current, generation 0
    /// previous.
    fn promoted() -> OneRttKeys<AwsLcBackend, Duration> {
        let secret = |byte| TrafficSecret::new(HashAlgorithm::Sha256, &[byte; 32]).unwrap();
        let mut keys = OneRttKeys::NotYet;
        drop(keys.install(AwsLcBackend, AeadAlgorithm::Aes128Gcm, secret(1), secret(2)));
        drop(keys.promote_next().unwrap());
        keys
    }

    fn pn(number: u64) -> PacketNumber {
        PacketNumber::new(number).unwrap()
    }

    #[test]
    fn the_key_phase_and_the_packet_number_select_the_generation() {
        let keys = promoted();
        let receive = keys.receive().unwrap();
        let previous = receive.previous().unwrap();
        // generation 1 has Key Phase 1, generations 0 and 2 have 0
        let current = sealed_with(
            receive.current().packet(),
            receive.header(),
            0x44,
            7,
            &[1; 20],
        );
        let next = sealed_with(receive.next().packet(), receive.header(), 0x40, 9, &[1; 20]);
        let old = |number| sealed_with(previous, receive.header(), 0x40, number, &[1; 20]);
        let open = |mut packet: Vec<u8>, lowest| {
            open_one_rtt(
                receive,
                &SoleLogicalPath,
                lowest,
                &mut packet,
                2,
                Some(pn(5)),
            )
            .map(|(opened, generation)| (opened.number.get(), generation))
        };
        assert!(matches!(
            open(current, Some(pn(6))),
            Ok((7, ReceiveGeneration::Current))
        ));
        assert!(matches!(
            open(next, Some(pn(6))),
            Ok((9, ReceiveGeneration::Next))
        ));
        assert!(matches!(
            open(old(4), Some(pn(6))),
            Ok((4, ReceiveGeneration::Previous))
        ));
        // nothing received with the current generation is lower than any
        assert!(matches!(
            open(old(8), None),
            Ok((8, ReceiveGeneration::Previous))
        ));
        // old keys after newer ones are tried with the next generation only
        assert!(matches!(
            open(old(8), Some(pn(6))),
            Err(DropReason::PayloadNotOpened {
                source: OpenPacketError::Authentication { .. }
            })
        ));
        let mut forged = old(4);
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert!(matches!(
            open(forged, Some(pn(6))),
            Err(DropReason::PayloadNotOpened {
                source: OpenPacketError::Authentication { .. }
            })
        ));
    }

    #[test]
    fn a_discarded_previous_generation_leaves_the_next_one() {
        let mut keys = promoted();
        let old = {
            let receive = keys.receive().unwrap();
            sealed_with(
                receive.previous().unwrap(),
                receive.header(),
                0x40,
                4,
                &[1; 20],
            )
        };
        keys.discard_previous();
        let receive = keys.receive().unwrap();
        let mut packet = old;
        assert!(matches!(
            open_one_rtt(
                receive,
                &SoleLogicalPath,
                Some(pn(6)),
                &mut packet,
                2,
                Some(pn(5))
            ),
            Err(DropReason::PayloadNotOpened {
                source: OpenPacketError::Authentication { .. }
            })
        ));
    }

    #[test]
    fn numbers_of_an_older_generation_select_the_previous_one() {
        let keys = promoted();
        let receive = keys.receive().unwrap();
        let current = receive.current().generation();
        // this logical path received packet 3 with generation 0, then
        // another one promoted generation 1
        let mut numbers = KeyPhaseNumbers::new();
        numbers.received(current - 1, pn(3));
        let lowest = numbers.lowest_received(current);
        assert_eq!(lowest, None);
        let mut packet = sealed_with(
            receive.previous().unwrap(),
            receive.header(),
            0x40,
            8,
            &[1; 20],
        );
        assert!(matches!(
            open_one_rtt(
                receive,
                &SoleLogicalPath,
                lowest,
                &mut packet,
                2,
                Some(pn(5))
            ),
            Ok((opened, ReceiveGeneration::Previous)) if opened.number == pn(8)
        ));
        // the first packet of generation 1 starts its numbers afresh
        numbers.received(current, pn(9));
        assert_eq!(numbers.lowest_received(current), Some(pn(9)));
    }

    #[test]
    fn a_packet_opens_with_its_number_and_payload() {
        let keys = keys();
        let payload = [0x01; 20];
        let mut packet = sealed(&keys, 0x40, 3, &payload);
        let opened = open(&keys, &mut packet, 2, Some(PacketNumber::new(2).unwrap())).unwrap();
        assert_eq!(opened.number, PacketNumber::new(3).unwrap());
        assert_eq!(opened.first_byte, 0x41);
        assert_eq!(packet[opened.payload], payload);
    }

    #[test]
    fn a_changed_byte_fails_authentication() {
        let keys = keys();
        let mut packet = sealed(&keys, 0x40, 0, &[0x01; 20]);
        let last = packet.len() - 1;
        packet[last] ^= 1;
        assert!(matches!(
            open(&keys, &mut packet, 2, None),
            Err(DropReason::PayloadNotOpened {
                source: OpenPacketError::Authentication { .. }
            })
        ));
    }

    #[test]
    fn a_packet_too_short_for_the_sample_does_not_open() {
        let mut packet = [0x40, 0x07, 0, 0, 0, 0];
        assert!(matches!(
            open(&keys(), &mut packet, 2, None),
            Err(DropReason::HeaderProtectionNotRemoved { .. })
        ));
    }

    #[test]
    fn reserved_bits_are_those_of_the_header_form() {
        assert!(!reserved_bits_set(EncryptionLevel::Initial, 0xc3));
        assert!(reserved_bits_set(EncryptionLevel::Initial, 0xc4));
        assert!(reserved_bits_set(EncryptionLevel::Handshake, 0xe8));
        // the Key Phase bit and the Spin Bit are not reserved
        assert!(!reserved_bits_set(EncryptionLevel::OneRtt, 0x67));
        assert!(reserved_bits_set(EncryptionLevel::OneRtt, 0x48));
        assert!(reserved_bits_set(EncryptionLevel::OneRtt, 0x50));
    }

    #[test]
    fn a_packet_over_a_new_link_reaches_a_client_only_on_a_path_it_follows_the_peer_on() {
        use sakuya_wire_v1::{
            connection_id::ConnectionIdLength,
            protected_packet::{Packet, into_packets},
        };

        let datagram = bytes::BytesMut::from(&sealed(&keys(), 0x40, 0, &[0x01; 20])[..]);
        let Some(Ok(Packet::Protected(packet))) =
            into_packets(datagram, ConnectionIdLength::new(1).unwrap()).next()
        else {
            panic!("a 1-RTT packet")
        };
        let route =
            |side, follows_peer| check_packet_route(&packet, None, side, follows_peer, None, false);
        assert!(matches!(route(Role::Server, false), Ok(false)));
        assert!(matches!(
            route(Role::Client, false),
            Err(DropReason::NoLinkPath)
        ));
        assert!(matches!(route(Role::Client, true), Ok(false)));
    }

    #[test]
    fn zero_rtt_and_one_rtt_share_the_application_data_space() {
        assert_eq!(
            space_of(EncryptionLevel::ZeroRtt),
            PacketNumberSpaceKind::ApplicationData
        );
        assert_eq!(
            space_of(EncryptionLevel::OneRtt),
            PacketNumberSpaceKind::ApplicationData
        );
        assert_eq!(
            space_of(EncryptionLevel::Handshake),
            PacketNumberSpaceKind::Handshake
        );
    }
}
