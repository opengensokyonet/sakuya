//! Receive complete datagrams between short reads of the ordered Initial input.

use core::{
    future::poll_fn,
    mem::size_of,
    ops::Range,
    task::{Context, Poll},
};

use bytes::{BufMut, Bytes};
use sakuya_link::{ArrivalFacts, Link, MIN_DATAGRAM_SIZE};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_wire::parts::Alternative;
use sakuya_wire_v1::{
    connection_id::{ConnectionId, ConnectionIdLength},
    encryption_level::EncryptionLevel,
    frame::{FrameRun, set::FrameSet},
    header::{
        LongPacketType, TypeFields, VersionRecognizer, codec::read_long_header_identity_with,
    },
    packet_number::{PacketNumber, PacketNumberLength},
    protected_packet::{IntoPacketsError, Packet, PacketCursor, ProtectedPacket},
};

use super::{
    AttemptIdentity, DatagramLayout, DatagramOf, FirstFlightPacket, FirstFlightReadState,
    InitialPacketLayout, PacketLayout, PutBackOnDrop, ReadFirstFlightError,
    TakenDatagramDeliveries,
};
use crate::{
    clock::InstantOf,
    dispatch::FrameFieldsErrors,
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    protocol::StreamResetsOf,
    v1::{
        Choices, CryptoReceiveBufferOf, EventsOf, ServerSide,
        ack::check_largest_sent,
        crypto::{CryptoReceiveBuffer, CryptoReceiver},
        dispatch::immediate_close,
        error::{ConnectionError, V1ConnectionErrorOf},
        events::ConnectionEvents,
        input::{HeldInput, LogicalPathDatagramReceiver, short_dcid_len},
        receive::{
            ReceivedPacket, long_scid, open, owe_ack, packet_number_offset, read_frames,
            record_received, reserved_bits_set, v1_error,
        },
    },
};

/// One short loan of the Initial CRYPTO stream. The reader can consume
/// only contiguous bytes. Its borrow ends before receiving another datagram.
pub struct InitialReader<'a, B> {
    receiver: &'a mut CryptoReceiver<B>,
}

impl<B: CryptoReceiveBuffer> InitialReader<'_, B> {
    /// Copy as many contiguous bytes as fit into `output`. Returns the
    /// count copied, zero for an output with no space, or [`Poll::Pending`]
    /// when more input is needed. Propagate [`Poll::Pending`] to
    /// [`read_initial_with_for`] to receive more datagrams.
    pub fn poll_read<O: BufMut + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut O,
    ) -> Poll<usize> {
        self.receiver.poll_read(cx, output)
    }
}

/// Receive all datagrams in `taken`, then lend the ordered Initial stream
/// to `read` without holding the datagram queue lock. Nothing is sent.
/// Return the reader's output immediately on [`Poll::Ready`]. Return
/// [`Poll::Pending`] from the reader only when it needs more bytes, after
/// consuming the available prefix. Each such poll allows one more datagram
/// from `receiver`; an empty queue arranges the wake.
///
/// Keep parser progress in the caller. Cancelling this operation returns
/// unread records to the queue but does not rewind consumed CRYPTO bytes.
/// Before reading, the host can [raise the window](FirstFlightReadState::ensure_initial_window).
/// After decoding a complete ClientHello the host can
/// [record it](FirstFlightReadState::record_first_client_hello) for handover.
///
/// Each datagram counts toward the anti-amplification limit as a whole and
/// is cut into packets. An Initial packet is received as the receiving
/// call of a logical path receives it: dropped when it does not open, is a
/// duplicate or is in a datagram shorter than [`MIN_DATAGRAM_SIZE`] (RFC
/// 9000 §14.1); otherwise its frames are read and checked against the
/// packet type, its CRYPTO data goes into the CRYPTO receiver at Initial,
/// and it is recorded in the receive journals and the ACK obligation of the
/// Initial space. A 0-RTT packet is held. A Handshake or 1-RTT packet is
/// dropped: no keys for it can come before the connection is made. So is a
/// packet of another version or that names another Source Connection ID than
/// the first packet of its datagram (§7.2, §12.2). A
/// datagram delivered is judged in the receiver's receive area before it is
/// read: it is claimed when its first packet is an Initial or 0-RTT packet
/// of the attempt, as below, or of the first datagram read, and removed
/// unclaimed otherwise. Failures to open do not count toward the integrity
/// limit here. When `state` [keeps a layout](FirstFlightReadState::keep_layout),
/// each datagram read and the packets kept of it go into the layout.
///
/// Only the datagrams of the attempt the first datagram read belongs to
/// are read and counted: over the same link, with a first packet that is
/// an Initial or 0-RTT packet from the same Source Connection ID. Any
/// other is dropped and counts toward nothing, as the anti-amplification
/// limit is of what came from the client's address (RFC 9000 §8.1).
///
/// The composition `L` determines the two positions: `Ie` is the position
/// of version 1's error in the connection's error, and `Iv` is the position
/// of version 1's run in the frame set.
///
/// # Errors
///
/// A packet error or peer close from [`ReadFirstFlightError`]. The rest of the
/// datagram is not read; `state` holds what was read before. An ACK frame is a
/// packet error: nothing was sent, so it acknowledges a packet not sent
/// ([`AckError::UnsentPacketAcknowledged`](crate::v1::ack::AckError), RFC 9000
/// §13.1).
/// [`RetainedBytesExceeded`](ReadFirstFlightError::RetainedBytesExceeded)
/// comes between datagrams, when `read` needs more bytes, and loses nothing.
pub async fn read_initial_with_for<T, L, Ie, Iv, V, R, O>(
    state: &mut FirstFlightReadState<T, V>,
    recognizer: R,
    taken: impl IntoIterator<Item = DatagramOf<T::Link>>,
    receiver: &mut T::Receiver,
    mut read: impl FnMut(InitialReader<'_, CryptoReceiveBufferOf<T>>, &mut Context<'_>) -> Poll<O>,
) -> Result<O, ReadFirstFlightError<ConnectionErrorOf<L>>>
where
    T: Choices<Side: ServerSide>,
    L: FrameFieldsErrors<L> + StreamResetsOf,
    <L as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<L>, Ie>,
    for<'f> <L as FrameSet>::Run<&'f [u8]>: Alternative<FrameRun<&'f [u8]>, Iv>,
    V: VersionProtection<T::Crypto>,
    R: VersionRecognizer<Version = V> + Copy,
{
    if let Some(source) = state.initial.crypto_error {
        return Err(connection::<L, Ie>(ConnectionError::Crypto { source }));
    }
    for datagram in taken {
        let dcid_len = state.start.dcid_len;
        let (mut payload, arrival) = datagram.into_parts();
        let Some(scid) = of_attempt::<T, _>(
            state.start.attempt.as_ref(),
            state.keys.receive.version(),
            &payload,
            &arrival,
            &recognizer,
        ) else {
            continue;
        };
        receive_datagram::<T, L, Ie, Iv, V, R>(
            state,
            recognizer,
            &mut payload,
            &arrival,
            dcid_len,
            scid,
        )?;
    }

    // the records taken out of the receive area, read oldest first without
    // holding it; any unread records go back on drop (including cancellation)
    let mut records = PutBackOnDrop::<T::Link, T::Receiver> {
        receiver,
        taken: None,
    };
    let result = poll_fn(|cx| {
        loop {
            if let Poll::Ready(output) = state
                .initial
                .crypto
                .with_reader(|receiver| read(InitialReader { receiver }, cx))
            {
                return Poll::Ready(Ok(output));
            }
            let retained_bytes = state.retained_bytes();
            if retained_bytes > state.max_retained_bytes {
                return Poll::Ready(Err(ReadFirstFlightError::RetainedBytesExceeded {
                    retained_bytes,
                    max_retained_bytes: state.max_retained_bytes,
                }));
            }
            let taken = match &mut records.taken {
                Some(taken) if !TakenDatagramDeliveries::is_empty(taken) => taken,
                _ => {
                    let mut area = records.receiver.lock();
                    if area.poll_ready(cx).is_pending() {
                        return Poll::Pending;
                    }
                    // the area is held only while its records are taken out
                    let taken = area.take_all();
                    drop(area);
                    records.taken.insert(taken)
                }
            };
            // invariant: the records taken out are not all read, or were
            // just taken out of a ready receive area, which holds one
            let delivery = taken.front().expect("a record taken out is there");
            let scid = of_attempt::<T, _>(
                state.start.attempt.as_ref(),
                state.keys.receive.version(),
                delivery.bytes(),
                delivery.arrival(),
                &recognizer,
            );
            // a datagram of the attempt is claimed and read in its record,
            // in place
            let received = if let Some(scid) = scid {
                let dcid_len = short_dcid_len(delivery.route_match());
                let arrival = delivery.arrival().clone();
                receive_datagram::<T, L, Ie, Iv, V, R>(
                    state,
                    recognizer,
                    delivery.claim(),
                    &arrival,
                    dcid_len,
                    scid,
                )
            } else {
                Ok(())
            };
            // a candidate not claimed says, as it drops, that the datagram is
            // not wanted
            drop(taken.discard_front());
            if let Err(error) = received {
                return Poll::Ready(Err(error));
            }
        }
    })
    .await;
    drop(records);
    result
}

/// Receive the datagram `bytes`, which arrived as `arrival` says, into
/// `state`, as [`read_initial_with_for`] says, in place, cutting it with
/// `dcid_len` as the length of a short header's Destination Connection ID.
/// The caller checked the first packet's `scid` before claiming the datagram.
fn receive_datagram<T, L, Ie, Iv, V, R>(
    state: &mut FirstFlightReadState<T, V>,
    recognizer: R,
    bytes: &mut [u8],
    arrival: &ArrivalFacts<T::Link>,
    dcid_len: ConnectionIdLength,
    scid: ConnectionId,
) -> Result<(), ReadFirstFlightError<ConnectionErrorOf<L>>>
where
    T: Choices<Side: ServerSide>,
    L: FrameFieldsErrors<L> + StreamResetsOf,
    <L as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<L>, Ie>,
    for<'f> <L as FrameSet>::Run<&'f [u8]>: Alternative<FrameRun<&'f [u8]>, Iv>,
    V: VersionProtection<T::Crypto>,
    R: VersionRecognizer<Version = V> + Copy,
{
    if state.start.attempt.is_none() {
        state.start.attempt = Some(AttemptIdentity {
            link: arrival.link().id().clone(),
            source: scid,
        });
    }
    let size = bytes.len();
    let accepts_clear = arrival.allows_any_first_byte()
        && (state.fixed_ack.is_some() || state.start.strict.is_some());
    state.start.received_bytes = state.start.received_bytes.saturating_add(size);
    for progress in state.histories() {
        if let Some(layout) = progress.layout.as_mut() {
            layout.datagrams.push(DatagramLayout {
                size,
                packets: Vec::new(),
            });
            progress.retained_bytes += size_of::<DatagramLayout>();
        }
    }
    // a server takes no Initial packet from a datagram too short to have
    // carried a client's first flight (RFC 9000 §14.1)
    let initial_allowed = size >= MIN_DATAGRAM_SIZE;
    let mut cursor = PacketCursor::with_versions(dcid_len, recognizer)
        .with_quic_bit_reception(accepts_clear.into());
    while let Some(packet) = cursor.next_packet(bytes) {
        let packet = match packet {
            Ok(Packet::Protected(packet)) => packet,
            Ok(Packet::Retry(..) | Packet::VersionNegotiation(..)) => continue,
            Err(IntoPacketsError::DcidDiffersFromFirst | IntoPacketsError::FixedBitClear) => {
                continue;
            }
            Err(IntoPacketsError::UnreadableBoundary { .. }) => break,
        };
        // a client puts packets of one connection in a datagram (RFC 9000
        // §12.2): one after the first that names another source is not of
        // the attempt
        if long_scid(&packet).is_some_and(|source| source != scid) {
            continue;
        }
        match packet {
            ProtectedPacket::Initial(..) if initial_allowed => {
                receive_initial::<T, L, Ie, Iv, _, V>(state, packet, arrival.at(), arrival.ecn())?;
            }
            ProtectedPacket::ZeroRtt(ref long, _)
                if long.version_tag() == state.keys.receive.version() =>
            {
                let size = packet.bytes().as_ref().len();
                // invariant: what is held never passes the limit of bytes
                if state.start.held.len() < state.max_held_inputs
                    && size <= state.max_held_input_bytes - state.held_bytes
                {
                    state.held_bytes += size;
                    let index = state.start.held.len();
                    for progress in state.histories() {
                        if let Some(datagram) = progress
                            .layout
                            .as_mut()
                            .and_then(|layout| layout.datagrams.last_mut())
                        {
                            datagram.packets.push(PacketLayout::ZeroRtt(index));
                            progress.retained_bytes += size_of::<PacketLayout>();
                        }
                    }
                    // the packet leaves the datagram's buffer for an
                    // allocation of its own size
                    state.start.held.push(HeldInput::Packet(
                        ReceivedPacket::new(packet, arrival.clone()).copied(),
                    ));
                }
            }
            ProtectedPacket::Initial(..)
            | ProtectedPacket::ZeroRtt(..)
            | ProtectedPacket::Handshake(..)
            | ProtectedPacket::OneRtt(..) => {}
        }
    }
    for progress in state.histories() {
        if let Some(datagram) = progress
            .layout
            .as_mut()
            .and_then(|layout| layout.datagrams.last_mut())
        {
            // kept for long, at the size that was counted
            datagram.packets.shrink_to_fit();
        }
    }
    Ok(())
}

/// Return the first packet's Source Connection ID if it is an Initial
/// or 0-RTT packet of the expected version. Once the attempt is known,
/// both its link and its Source Connection ID must match.
fn of_attempt<T: Choices, R: VersionRecognizer>(
    attempt: Option<&AttemptIdentity<T::Link>>,
    expected_version: R::Version,
    bytes: &[u8],
    arrival: &ArrivalFacts<T::Link>,
    recognizer: &R,
) -> Option<ConnectionId> {
    let identity =
        read_long_header_identity_with(bytes, recognizer, arrival.allows_any_first_byte().into())?;
    if identity.version_tag() != expected_version
        || !matches!(
            identity.packet_type(),
            LongPacketType::Initial | LongPacketType::ZeroRtt
        )
    {
        return None;
    }
    let scid = identity.scid();
    match attempt {
        Some(first) if first.link != *arrival.link().id() || first.source != scid => None,
        _ => Some(scid),
    }
}

/// Receive the Initial packet `packet`, arrived at `at` with `ecn`, into
/// `state`, as [`read_initial_with_for`] says.
fn receive_initial<T, L, Ie, Iv, P, V>(
    state: &mut FirstFlightReadState<T, V>,
    packet: ProtectedPacket<P, V>,
    at: InstantOf<T>,
    ecn: Option<sakuya_link::EcnCodepoint>,
) -> Result<(), ReadFirstFlightError<ConnectionErrorOf<L>>>
where
    T: Choices<Side: ServerSide>,
    P: AsMut<[u8]>,
    L: FrameFieldsErrors<L> + StreamResetsOf,
    <L as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<L>, Ie>,
    for<'f> <L as FrameSet>::Run<&'f [u8]>: Alternative<FrameRun<&'f [u8]>, Iv>,
    V: VersionProtection<T::Crypto>,
{
    let keys = &state.keys;
    let Some(pn_offset) = packet_number_offset(&packet) else {
        return Ok(());
    };
    let ProtectedPacket::Initial(long, _) = &packet else {
        unreachable!("only Initial packets are received here")
    };
    if long.version_tag() != keys.receive.version() {
        return Ok(());
    }
    let scid = *long.scid();
    let token = match long.fields() {
        TypeFields::Initial { token, .. } => token.clone(),
        TypeFields::ZeroRtt { .. } | TypeFields::Handshake { .. } | TypeFields::Retry { .. } => {
            unreachable!("an Initial packet's fields are an Initial's")
        }
    };
    let mut bytes = packet.into_bytes();
    let bytes = bytes.as_mut();
    let set = bytes[0] & 0x40 != 0;
    // Only a mixed flight can require two packet-number decodings.
    // Open an independent copy for the set-only history in that case.
    let receive =
        |progress: &mut super::InitialProgress<T>, bytes: &mut [u8], opened, mirror, strict| {
            apply_initial::<T, L, Ie, Iv>(
                progress,
                bytes,
                opened,
                scid,
                token.clone(),
                at,
                ecn,
                state.max_ack_ranges,
                mirror,
                strict,
            )
        };
    if set
        && let Some(strict) = state.start.strict.as_deref_mut()
        && strict.crypto_error.is_none()
    {
        let mut copy = bytes.to_vec();
        if let Ok(opened) = open(
            &keys.receive,
            &mut copy,
            pn_offset,
            strict.journals.largest().map(|(pn, _)| pn),
        ) && let Err(error) = receive(strict, &mut copy, opened, None, true)
        {
            // The host advances only the permissive window. Its
            // progress remains valid if the other window fills.
            if let ReadFirstFlightError::Connection { source } = &error
                && let Some(ConnectionError::Crypto { source }) = source.0.get()
            {
                strict.fail_crypto(*source);
            } else {
                return Err(error);
            }
        }
    }
    let largest = state.initial.journals.largest().map(|(number, _)| number);
    let Ok(opened) = open(&keys.receive, bytes, pn_offset, largest) else {
        return Ok(());
    };
    if !set && let Some(ack) = state.fixed_ack.take() {
        let mut strict = state.initial.fork(ack);
        if strict.first.is_none()
            && let Err(error) = strict.crypto.check_from_zero(0)
        {
            strict.fail_crypto(error);
        }
        state.start.strict = Some(strict);
    }
    let mirror = state.fixed_ack.as_mut();
    receive(&mut state.initial, bytes, opened, mirror, false)
}

#[allow(clippy::too_many_arguments)]
fn apply_initial<T, L, Ie, Iv>(
    state: &mut super::InitialProgress<T>,
    bytes: &[u8],
    opened: crate::v1::receive::Opened,
    scid: ConnectionId,
    token: Range<usize>,
    at: InstantOf<T>,
    ecn: Option<sakuya_link::EcnCodepoint>,
    max_ack_ranges: sakuya_recovery_v1::receive_journals::MaxAckRanges,
    mirror: Option<&mut crate::v1::AckObligationOf<T>>,
    strict: bool,
) -> Result<(), ReadFirstFlightError<ConnectionErrorOf<L>>>
where
    T: Choices<Side: ServerSide>,
    L: FrameFieldsErrors<L> + StreamResetsOf,
    <L as ConnectionErrorsOf>::ConnectionErrors: Alternative<V1ConnectionErrorOf<L>, Ie>,
    for<'f> <L as FrameSet>::Run<&'f [u8]>: Alternative<FrameRun<&'f [u8]>, Iv>,
{
    let level = EncryptionLevel::Initial;
    let length = bytes.len();
    let token = state
        .layout
        .as_ref()
        .is_some_and(|layout| layout.token.is_none())
        .then(|| Bytes::copy_from_slice(&bytes[token]));
    // the first Initial packet that opens sets the connection ID the
    // server sends with (RFC 9000 §7.2)
    state.source.get_or_insert(scid);
    if reserved_bits_set(level, opened.first_byte) {
        return Err(connection::<L, Ie>(ConnectionError::ReservedBitsSet {
            level,
        }));
    }
    let Some(admission) = state.journals.admit(opened.number) else {
        return Ok(());
    };
    // kept as the receiving call of a logical path gives it, before its
    // frames are read
    if <EventsOf<T, L> as ConnectionEvents<InstantOf<T>>>::ENABLED {
        state.received.push(FirstFlightPacket {
            at,
            number: admission.number().get(),
            bytes: Bytes::copy_from_slice(&bytes[..opened.payload.end]),
            header_len: opened.payload.start,
            wire_len: length,
        });
        state.retained_bytes += size_of::<FirstFlightPacket<InstantOf<T>>>() + opened.payload.end;
    }
    let payload = &bytes[opened.payload];
    let crypto = &mut state.crypto;
    let mut closed = None;
    // only the layout keeps them
    let mut crypto_ranges = state.layout.is_some().then(Vec::new);
    let mut ping = false;
    let packet_facts = read_frames::<L, Ie, _>(
        payload,
        level,
        sakuya_wire_v1::role::Role::Server,
        |source| ReadFirstFlightError::Connection { source },
        |_, run| {
            let Some(run) = run.take() else {
                return Err(ReadFirstFlightError::ExtensionFrame);
            };
            match run {
                FrameRun::Padding(_) => Ok(()),
                FrameRun::Ping(_) => {
                    ping = true;
                    Ok(())
                }
                // nothing is sent before the connection is made, so every
                // ACK frame acknowledges a packet not sent
                FrameRun::Ack(frame) => {
                    check_largest_sent(&frame, PacketNumberSpaceKind::Initial, PacketNumber::ZERO)
                        .map_err(|source| connection::<L, Ie>(ConnectionError::Ack { source }))
                }
                FrameRun::Crypto(frame) => {
                    let offset = frame.offset().into_inner();
                    let start = u64::from(offset);
                    // the frame read, its end is within the stream's
                    // limit of 2^62 (RFC 9000 §19.6)
                    if let Some(ranges) = &mut crypto_ranges {
                        ranges.push(start..start + frame.data().len() as u64);
                    }
                    if strict && state.first.is_none() {
                        crypto
                            .check_from_zero(start + frame.data().len() as u64)
                            .map_err(|source| {
                                connection::<L, Ie>(ConnectionError::Crypto { source })
                            })?;
                    }
                    crypto
                        .receive_frame(offset, frame.into_data())
                        .map_err(|source| connection::<L, Ie>(ConnectionError::Crypto { source }))
                }
                FrameRun::ConnectionClose(frame) => {
                    closed.get_or_insert(immediate_close(frame));
                    Ok(())
                }
                // invariant: `read_frames` lets through only the frames an
                // Initial packet can carry (RFC 9000 §12.4), which are those above
                other => unreachable!("{:?} in an Initial packet", other.frame_type()),
            }
        },
    )?;
    if let Some(close) = closed {
        return Err(ReadFirstFlightError::PeerClosed { close });
    }
    if let (Some(layout), Some(mut crypto_ranges)) = (state.layout.as_mut(), crypto_ranges) {
        if let Some(token) = token {
            state.retained_bytes += token.len();
            layout.token.get_or_insert(token);
        }
        // An empty CRYPTO frame has a range too, and hundreds fit in a
        // packet: the ranges can be many times the packet's own size.
        crypto_ranges.shrink_to_fit();
        state.retained_bytes +=
            size_of::<PacketLayout>() + crypto_ranges.len() * size_of::<Range<u64>>();
        if let Some(datagram) = layout.datagrams.last_mut() {
            datagram
                .packets
                .push(PacketLayout::Initial(InitialPacketLayout {
                    packet_number: opened.number,
                    packet_number_length: PacketNumberLength::from_first_byte(opened.first_byte),
                    length,
                    crypto: crypto_ranges,
                    ping,
                }));
        }
    }
    let number = admission.number();
    let (_, run_below) = record_received(&mut state.journals, admission, at, ecn, max_ack_ranges);
    owe_ack(&mut state.ack, number, at, ecn, &packet_facts, run_below);
    if let Some(ack) = mirror {
        owe_ack(ack, number, at, ecn, &packet_facts, run_below);
    }
    state.last = state.last.max(Some(at));
    Ok(())
}

/// Version 1's `error` as a failure of reading the first flight of the
/// composition `L`.
fn connection<L, Ie>(error: V1ConnectionErrorOf<L>) -> ReadFirstFlightError<ConnectionErrorOf<L>>
where
    L: ConnectionErrorsOf,
    L::ConnectionErrors: Alternative<V1ConnectionErrorOf<L>, Ie>,
{
    ReadFirstFlightError::Connection {
        source: v1_error::<L, Ie>(error),
    }
}
