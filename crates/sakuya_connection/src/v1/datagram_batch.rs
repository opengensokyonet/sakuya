//! The datagrams a link path's sending call has sealed and not yet handed
//! to the link, and the writer of the one being filled.
//!
//! A [`DatagramBatch`] keeps every sealed datagram twice over, in two lists
//! of the same order: where the datagram's bytes lie in the batch's one
//! buffer, with its ECN marking, which the link is lent as
//! [`OutgoingDatagram`]s, and one entry ([`BatchedDatagram`]) with its size
//! and the sealed packet of each packet number space it carries
//! ([`BatchedPacket`]). Each entry is settled once: taken out when the link
//! accepts it, when it is given up, or when it carries a level whose keys
//! were discarded before it was handed over. A close packet sent again is
//! an entry without packets: settling it touches nothing.
//!
//! A [`DatagramWriter`] writes one datagram into the batch's buffer, one
//! packet after the other ([`PacketWriter`]), every packet with the one
//! destination connection ID it was started with (RFC 9000 §12.2). It
//! knows the datagram's floor, which follows from what it carries (RFC 9000
//! §14.1, §8.2.1, §8.2.2), and the last packet is padded to it. Finished
//! ([`DatagramWriter::finish`]) or dropped with a packet sealed, it charges
//! the end of the datagram once: each packet that counts in flight to the
//! link path's congestion controller, which gives what it keeps for the
//! packet; the bytes in flight, the probe permit and pacing to the link
//! path's congestion state; the whole datagram to the anti-amplification
//! limit. Then its bytes stay in the buffer as the payload of an outgoing
//! datagram, with the ECN marking it was started with, which each of its
//! packets records too, and the datagram joins the batch; finishing
//! gives the datagram's size, for the use of its connection ID. Finished or
//! dropped empty, nothing happened. Dropped while a panic unwinds, it does
//! nothing at all.
//!
//! A candidate without a recovery layer writes uncharged datagrams
//! ([`DatagramBatch::start_uncharged_datagram`]): their packets count in no
//! congestion control and nothing in flight (RFC 9000 §9.4), they are
//! Not-ECT, and only the anti-amplification limit is charged; [`UnchargedCongestion`] stands in
//! for the controller they are charged to none of, and for its ECN policy.

use core::{fmt, marker::PhantomData, num::NonZeroUsize, ops::Deref};
use std::collections::VecDeque;

use bytes::{Bytes, BytesMut};
use sakuya_link::{EcnMarking, OutgoingDatagram};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_packet_protection_v1::{backend::CryptoBackend, packet_number::EncodePacketNumberError};
use sakuya_recovery_v1::{
    congestion::{
        CongestionContext, CongestionController, InFlightPacket, RemovedPacket, SealedPacket,
        SpuriouslyLostPacket,
    },
    ecn::{EcnContext, EcnPolicy},
    loss_detection::InFlightCharge,
    pacing::{Pacer, PacingInput},
    packet_number_space::PacketNumberSpaceKind,
    send_journals::PacketSendAttempt,
};
use sakuya_wire_v1::connection_id::{ConnectionId, ConnectionIdLength};
use sakuya_wire_v1::{header::V1, packet_number::PacketNumber, role::Role};

use super::{
    aead_usage::AeadUsage,
    amplification::AntiAmplification,
    events::{PlainPacketSnapshot, SealObserver},
    keys::{DirectionKeys, OneRttProtection, OneRttSendKeys, SingleSpaceOneRtt},
    packet_writer::{AttemptRoom, PacketStart, PacketWriter},
    recovery::{
        LinkPathCongestionState,
        driver::RecoveryLayerId,
        held_charges::{DatagramCharges, HeldCharges},
    },
    sending::accepted::UntrackedPackets,
};
use crate::{feedback::InjectSummary, share::SoleLogicalPath, write::PaddingSummary};

/// One sealed packet waiting in a [`DatagramBatch`]: the send journals'
/// sealed packet `S` and, for a packet that counts in flight, what it was
/// charged with when it was sealed, with what the congestion controller
/// gave for it (`C`). The link's acceptance hands both on together.
#[derive(Debug, PartialEq, Eq)]
pub struct BatchedPacket<S, C> {
    /// The sealed packet, to hand back to its send journals.
    pub sealed: S,
    /// What the packet counts in flight; `None` for a packet with only ACK
    /// frames, and while its recovery layer keeps the charge.
    pub in_flight: Option<InFlightCharge<C>>,
}

/// One sealed datagram waiting in a [`DatagramBatch`]: its size and the
/// sealed packet of each packet number space it carries.
///
/// `Si`, `Sh` and `Sa` are the sealed packets of the send journals of the
/// Initial, Handshake and application data spaces; `C` is what the
/// congestion controller keeps for each packet in flight.
#[derive(Debug, PartialEq, Eq)]
pub struct BatchedDatagram<Si, Sh, Sa, C> {
    len: usize,
    initial_goes_out: bool,
    /// Whether its application data packet is a 0-RTT packet.
    zero_rtt: bool,
    /// The recovery layer it was sealed under.
    layer: Option<RecoveryLayerId>,
    /// Its size, when it is a datagram size probe that awaits its result at
    /// that layer.
    pmtu_probe: Option<usize>,
    /// The sealed Initial packet.
    pub initial: Option<BatchedPacket<Si, C>>,
    /// The sealed Handshake packet.
    pub handshake: Option<BatchedPacket<Sh, C>>,
    /// The sealed 0-RTT or 1-RTT packet.
    pub application_data: Option<BatchedPacket<Sa, C>>,
}

impl<Si, Sh, Sa, C> BatchedDatagram<Si, Sh, Sa, C> {
    /// A datagram with one 1-RTT packet.
    #[cfg(test)]
    pub(super) fn with_application_data(packet: BatchedPacket<Sa, C>) -> Self {
        Self {
            len: 40,
            initial_goes_out: false,
            zero_rtt: false,
            layer: None,
            pmtu_probe: None,
            initial: None,
            handshake: None,
            application_data: Some(packet),
        }
    }

    /// The size of the datagram in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the datagram is empty; a batched datagram never is.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether its Initial packet goes out although the Initial keys are
    /// discarded: this side discarded them when it sealed its first
    /// Handshake packet, in this datagram or in a later one (RFC 9001
    /// §4.9.1).
    pub fn initial_goes_out(&self) -> bool {
        self.initial_goes_out
    }

    /// Whether its sealed application data packet is a 0-RTT packet rather
    /// than a 1-RTT one.
    pub fn carries_zero_rtt(&self) -> bool {
        self.zero_rtt && self.application_data.is_some()
    }

    /// The recovery layer it was sealed under, which counts its packets in
    /// flight; `None` when its link path had none, and for a copy of the
    /// close packet.
    pub(crate) fn layer(&self) -> Option<RecoveryLayerId> {
        self.layer
    }
}

/// The datagrams a link path has sealed, waiting to be handed to its
/// link, at most a given number of them.
///
/// All of them lie one after the other in one buffer, the datagram being
/// written at the end of it; once a datagram is sealed it stays there, and
/// the batch only notes where it lies and how it is marked, until it is
/// settled.
///
/// A batch holds no memory until its first datagram starts. The first
/// datagram of a round asks for room for itself, in the buffer and in both
/// lists; the second asks at once for room for every datagram the round may
/// still take. The memory stays with the batch for good (one buffer is used
/// again and again, no pool beside it): once the link has accepted every
/// datagram the buffer is emptied but keeps its room, so a later round
/// writes into it without asking for more. While some datagrams wait on
/// after the link took only a part, the bytes of the taken ones stay in the
/// buffer until they outweigh the waiting ones, which are then moved to the
/// start of it: the buffer does not grow without bound.
///
/// A batch can also keep an empty allocation for the next packet's send
/// attempt. No attempt or frame summary is shared between packets.
#[derive(Debug)]
pub struct DatagramBatch<Si, Sh, Sa, C> {
    buffer: BytesMut,
    outgoing: VecDeque<SealedSlot>,
    datagrams: VecDeque<BatchedDatagram<Si, Sh, Sa, C>>,
    /// Plaintext snapshots for each queued datagram, kept aligned from the
    /// front only when connection events are active; empty otherwise.
    event_packets: VecDeque<Vec<PlainPacketSnapshot>>,
    /// The list [`outgoing`](Self::outgoing) lends, between two hand-overs:
    /// empty, only its room is kept.
    lent: Vec<OutgoingDatagram<'static>>,
    // Empty between packets. Keep room for at most one ordinary attempt.
    attempt_room: AttemptRoom,
    /// The packets of settled datagrams that no loss detection has.
    untracked: UntrackedPackets,
    max_datagrams: NonZeroUsize,
}

/// Where a sealed datagram lies in the batch's buffer, and the ECN marking
/// it is sent with.
#[derive(Debug, Clone, Copy)]
struct SealedSlot {
    start: usize,
    len: usize,
    ecn: EcnMarking,
}

impl SealedSlot {
    fn end(&self) -> usize {
        self.start + self.len
    }
}

/// The waiting datagrams of a [`DatagramBatch`] as the link is handed
/// them, in order, their payloads lent from the batch's buffer; it dereferences
/// to the slice [`Link::send`](sakuya_link::Link::send) takes.
///
/// The list of datagrams is the batch's own, lent for as long as this value
/// lives and given back, emptied, when it is dropped: handing a batch over
/// again allocates nothing.
pub struct LentDatagrams<'a> {
    list: Vec<OutgoingDatagram<'a>>,
    home: &'a mut Vec<OutgoingDatagram<'static>>,
}

impl<'a> Deref for LentDatagrams<'a> {
    type Target = [OutgoingDatagram<'a>];

    fn deref(&self) -> &Self::Target {
        &self.list
    }
}

impl fmt::Debug for LentDatagrams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(&self.list).finish()
    }
}

impl Drop for LentDatagrams<'_> {
    fn drop(&mut self) {
        *self.home = forget_lifetime(core::mem::take(&mut self.list));
    }
}

/// The room of `list`, with nothing in it, for any lifetime.
///
/// Rebuilding a vector through an iterator that yields nothing lets the
/// standard library reuse its allocation (as it does for an in-place
/// collect, which it does not promise); without that, the next hand-over
/// allocates again, and nothing else is different.
fn forget_lifetime(list: Vec<OutgoingDatagram<'_>>) -> Vec<OutgoingDatagram<'static>> {
    list.into_iter().map_while(|_| None).collect()
}

impl<Si, Sh, Sa, C> DatagramBatch<Si, Sh, Sa, C> {
    /// An empty batch of at most `max_datagrams` datagrams.
    pub fn new(max_datagrams: NonZeroUsize) -> Self {
        Self {
            buffer: BytesMut::new(),
            outgoing: VecDeque::new(),
            datagrams: VecDeque::new(),
            event_packets: VecDeque::new(),
            lent: Vec::new(),
            attempt_room: AttemptRoom::default(),
            untracked: UntrackedPackets::default(),
            max_datagrams,
        }
    }

    /// The packets of settled datagrams that no loss detection has, to be put
    /// back once more are settled.
    pub(in crate::v1) fn untracked_mut(&mut self) -> &mut UntrackedPackets {
        &mut self.untracked
    }

    /// How many datagrams the batch holds at most.
    pub fn max_datagrams(&self) -> NonZeroUsize {
        self.max_datagrams
    }

    /// How many datagrams wait in the batch.
    pub fn len(&self) -> usize {
        self.datagrams.len()
    }

    /// Whether no datagram waits.
    pub fn is_empty(&self) -> bool {
        self.datagrams.is_empty()
    }

    /// Whether the batch holds as many datagrams as it may: the filling
    /// stops.
    pub fn is_full(&self) -> bool {
        self.datagrams.len() >= self.max_datagrams.get()
    }

    /// The waiting datagrams as the link is handed them, in order: their
    /// payloads are lent from the batch, which cannot change while they are
    /// lent.
    pub fn outgoing(&mut self) -> LentDatagrams<'_> {
        let mut list: Vec<OutgoingDatagram<'_>> = core::mem::take(&mut self.lent);
        let buffer = &self.buffer[..];
        list.extend(self.outgoing.iter().map(|slot| OutgoingDatagram {
            payload: &buffer[slot.start..slot.end()],
            ecn: slot.ecn,
        }));
        LentDatagrams {
            list,
            home: &mut self.lent,
        }
    }

    /// The bytes of each waiting datagram, in order.
    pub fn datagrams(&self) -> impl Iterator<Item = &[u8]> {
        self.outgoing
            .iter()
            .map(|slot| &self.buffer[slot.start..slot.end()])
    }

    /// The entries of the waiting datagrams, in order.
    pub fn entries(&self) -> impl Iterator<Item = &BatchedDatagram<Si, Sh, Sa, C>> {
        self.datagrams.iter()
    }

    /// Where the waiting datagrams end in the buffer: what lies beyond is
    /// a datagram being written, or nothing.
    fn sealed_end(&self) -> usize {
        self.outgoing.back().map_or(0, SealedSlot::end)
    }

    /// Give back the room the settled datagrams took at the start of the
    /// buffer: all of it once no datagram waits, and, while some do, as soon
    /// as the settled ones' bytes outweigh the waiting ones', by moving the
    /// waiting ones to the start (each byte is moved only once for
    /// as many bytes settled, so the cost per datagram stays constant).
    fn reclaim(&mut self) {
        let Some(head) = self.outgoing.front().map(|slot| slot.start) else {
            self.buffer.clear();
            return;
        };
        let end = self.sealed_end();
        self.buffer.truncate(end);
        if head > end - head {
            self.buffer[..].copy_within(head..end, 0);
            self.buffer.truncate(end - head);
            for slot in &mut self.outgoing {
                slot.start -= head;
            }
        }
    }

    /// Add `payload`, the datagram of a sealed close packet sent again, at
    /// the end: it carries no packet of the send journals and counts
    /// nothing in flight, and what it was charged with is the caller's. Its
    /// bytes are copied into the batch's buffer.
    ///
    /// The batch must not be full.
    pub fn push_close_packet(&mut self, payload: &[u8]) {
        debug_assert!(!self.is_full(), "a full batch takes no more datagrams");
        let start = self.sealed_end();
        self.buffer.truncate(start);
        self.buffer.extend_from_slice(payload);
        self.datagrams.push_back(BatchedDatagram {
            len: payload.len(),
            initial_goes_out: false,
            zero_rtt: false,
            layer: None,
            pmtu_probe: None,
            initial: None,
            handshake: None,
            application_data: None,
        });
        self.outgoing.push_back(SealedSlot {
            start,
            len: payload.len(),
            ecn: EcnMarking::NotEct,
        });
    }

    /// Attach plaintext packet snapshots to the datagram most recently pushed
    /// into this batch.
    pub(crate) fn record_last_packets(&mut self, packets: Vec<PlainPacketSnapshot>) {
        if packets.is_empty() || self.datagrams.is_empty() {
            return;
        }
        while self.event_packets.len() + 1 < self.datagrams.len() {
            self.event_packets.push_back(Vec::new());
        }
        debug_assert!(self.event_packets.len() < self.datagrams.len());
        self.event_packets.push_back(packets);
    }

    /// The datagram most recently pushed was sealed under `layer`, as a
    /// datagram size probe of `pmtu_probe` bytes when it is one.
    pub(crate) fn record_last_layer(&mut self, layer: RecoveryLayerId, pmtu_probe: Option<usize>) {
        if let Some(datagram) = self.datagrams.back_mut() {
            datagram.layer = Some(layer);
            datagram.pmtu_probe = pmtu_probe;
        }
    }

    /// Take what each waiting datagram sealed under `layer` counts at it, in
    /// order, for the layer to keep until
    /// [`put_back_charges`](Self::put_back_charges).
    pub(in crate::v1) fn take_charges(
        &mut self,
        layer: RecoveryLayerId,
    ) -> impl Iterator<Item = DatagramCharges<C>> + '_ {
        fn take<S, C>(packet: &mut Option<BatchedPacket<S, C>>) -> Option<InFlightCharge<C>> {
            packet.as_mut()?.in_flight.take()
        }
        self.under_layer(layer).map(|datagram| DatagramCharges {
            in_flight: [
                take(&mut datagram.initial),
                take(&mut datagram.handshake),
                take(&mut datagram.application_data),
            ],
            pmtu_probe: datagram.pmtu_probe,
        })
    }

    /// Give the waiting datagrams sealed under `layer` what they count at it
    /// back, as [`take_charges`](Self::take_charges) took it and `held`
    /// kept it for `link`: none of them was taken out since.
    pub(in crate::v1) fn put_back_charges<Id: Clone + PartialEq>(
        &mut self,
        layer: RecoveryLayerId,
        link: &Id,
        held: &mut HeldCharges<Id, C>,
    ) {
        fn put_back<S, C>(
            packet: &mut Option<BatchedPacket<S, C>>,
            charge: Option<InFlightCharge<C>>,
        ) {
            if let Some(packet) = packet {
                packet.in_flight = charge;
            }
        }
        // Another logical path can send over the same link: what `held` keeps
        // is its batch's when this one has no datagram of the layer.
        if self.under_layer(layer).next().is_none() {
            return;
        }
        for (datagram, charges) in self.under_layer(layer).zip(held.take_back(link)) {
            let [initial, handshake, application_data] = charges.in_flight;
            put_back(&mut datagram.initial, initial);
            put_back(&mut datagram.handshake, handshake);
            put_back(&mut datagram.application_data, application_data);
        }
    }

    fn under_layer(
        &mut self,
        layer: RecoveryLayerId,
    ) -> impl Iterator<Item = &mut BatchedDatagram<Si, Sh, Sa, C>> {
        self.datagrams
            .iter_mut()
            .filter(move |datagram| datagram.layer == Some(layer))
    }

    /// How many of the first `limit` waiting datagrams, from the first on,
    /// were sealed under the same recovery layer as the first, and that
    /// layer.
    pub(crate) fn first_of_one_layer(
        &self,
        limit: usize,
    ) -> Option<(Option<RecoveryLayerId>, NonZeroUsize)> {
        let layer = self.datagrams.front()?.layer;
        let count = self
            .datagrams
            .iter()
            .take(limit)
            .take_while(|datagram| datagram.layer == layer)
            .count();
        Some((layer, NonZeroUsize::new(count)?))
    }

    /// Take out the first `count` datagrams, or all if fewer wait: the
    /// link accepted them. Taking them all ends the round: the buffer is
    /// emptied and kept for the next one.
    pub fn take_accepted(
        &mut self,
        count: usize,
    ) -> impl Iterator<Item = BatchedDatagram<Si, Sh, Sa, C>> + '_ {
        let count = count.min(self.datagrams.len());
        let event_count = count.min(self.event_packets.len());
        drop(self.event_packets.drain(..event_count));
        drop(self.outgoing.drain(..count));
        // the link took a part: the rest stays for the next hand-over
        self.reclaim();
        self.datagrams.drain(..count)
    }

    /// Take out the first `count` accepted datagrams together with any recorded
    /// plaintext packet snapshots for those datagrams, in send order.
    pub(crate) fn take_accepted_with_events(
        &mut self,
        count: usize,
    ) -> (
        impl Iterator<Item = BatchedDatagram<Si, Sh, Sa, C>> + '_,
        Vec<PlainPacketSnapshot>,
    ) {
        let count = count.min(self.datagrams.len());
        let event_count = count.min(self.event_packets.len());
        let packets = if event_count == 0 {
            Vec::new()
        } else {
            self.event_packets.drain(..event_count).flatten().collect()
        };
        drop(self.outgoing.drain(..count));
        self.reclaim();
        (self.datagrams.drain(..count), packets)
    }

    /// Take out the first datagram, if any: the link gave it up.
    pub fn take_first(&mut self) -> Option<BatchedDatagram<Si, Sh, Sa, C>> {
        let first = self.datagrams.pop_front()?;
        self.outgoing.pop_front();
        if !self.event_packets.is_empty() {
            self.event_packets.pop_front();
        }
        self.reclaim();
        Some(first)
    }

    /// Take out the datagrams `discarded` picks, keeping the others in
    /// order: those carrying a packet of a level whose keys were discarded
    /// before the batch was handed to the link.
    pub fn take_discarded(
        &mut self,
        mut discarded: impl FnMut(&BatchedDatagram<Si, Sh, Sa, C>) -> bool,
    ) -> std::vec::IntoIter<BatchedDatagram<Si, Sh, Sa, C>> {
        let mut taken = Vec::new();
        // one pass: each datagram goes from the front to the back of the
        // lists again, or out; the kept ones' bytes move down to where the
        // kept ones before them end
        let mut end = 0;
        let mut remaining_events = self.event_packets.len();
        for _ in 0..self.datagrams.len() {
            // invariant: both lists hold one entry per datagram
            let datagram = self
                .datagrams
                .pop_front()
                .expect("every datagram has its entry");
            let slot = self
                .outgoing
                .pop_front()
                .expect("every datagram has its place in the buffer");
            let packets = if remaining_events > 0 {
                remaining_events -= 1;
                self.event_packets.pop_front()
            } else {
                None
            };
            if discarded(&datagram) {
                taken.push(datagram);
                continue;
            }
            if slot.start != end {
                self.buffer[..].copy_within(slot.start..slot.end(), end);
            }
            self.outgoing.push_back(SealedSlot { start: end, ..slot });
            self.datagrams.push_back(datagram);
            if let Some(packets) = packets {
                self.event_packets.push_back(packets);
            }
            end += slot.len;
        }
        self.buffer.truncate(end);
        taken.into_iter()
    }

    /// Start writing a datagram at `now` with the destination connection ID
    /// `dcid`, sent by a side of `role` that asks the peer to send with
    /// connection IDs of `local_id_length`, of at most `max_len` bytes, of
    /// which packets that count in flight take at most `in_flight_room`; `probe` when it may go past
    /// the congestion window on a permit of `congestion`, which it uses if
    /// it carries anything that counts in flight. It is sent marked `ecn`.
    /// When it is sealed it is charged to `congestion`, `controller` and
    /// `anti_amplification`.
    #[allow(clippy::too_many_arguments)]
    pub fn start_datagram<'b, K, I>(
        &'b mut self,
        now: I,
        dcid: ConnectionId,
        role: Role,
        local_id_length: ConnectionIdLength,
        max_len: usize,
        in_flight_room: usize,
        probe: bool,
        ecn: EcnMarking,
        congestion: &'b mut LinkPathCongestionState<I>,
        controller: &'b mut K,
        anti_amplification: &'b mut AntiAmplification,
    ) -> DatagramWriter<'b, Si, Sh, Sa, K, I>
    where
        K: CongestionController<I, SentState = C> + Pacer<I>,
        I: Copy,
    {
        self.start_observed_datagram(
            now,
            dcid,
            role,
            local_id_length,
            max_len,
            in_flight_room,
            probe,
            ecn,
            congestion,
            controller,
            anti_amplification,
            (),
        )
    }

    /// Start a datagram as [`start_datagram`](Self::start_datagram) does,
    /// whose packets `observer` sees in plaintext just before each is
    /// sealed.
    #[allow(clippy::too_many_arguments)]
    pub fn start_observed_datagram<'b, K, I, O>(
        &'b mut self,
        now: I,
        dcid: ConnectionId,
        role: Role,
        local_id_length: ConnectionIdLength,
        max_len: usize,
        in_flight_room: usize,
        probe: bool,
        ecn: EcnMarking,
        congestion: &'b mut LinkPathCongestionState<I>,
        controller: &'b mut K,
        anti_amplification: &'b mut AntiAmplification,
        observer: O,
    ) -> DatagramWriter<'b, Si, Sh, Sa, K, I, O>
    where
        K: CongestionController<I, SentState = C> + Pacer<I>,
        I: Copy,
    {
        self.start_charged(
            now,
            dcid,
            role,
            local_id_length,
            max_len,
            in_flight_room,
            probe,
            ecn,
            congestion,
            controller,
            anti_amplification,
            observer,
            true,
        )
    }

    /// Start an uncharged datagram, of a candidate without a recovery
    /// layer, as [`start_observed_datagram`](Self::start_observed_datagram)
    /// does: when it is sealed its packets count nothing in flight, and
    /// `congestion` and `controller` hear of nothing; only
    /// `anti_amplification` is charged. It may go past nothing: it uses no
    /// probe permit. It is Not-ECT: a candidate's probes are not marked.
    #[allow(clippy::too_many_arguments)]
    pub fn start_uncharged_datagram<'b, K, I, O>(
        &'b mut self,
        now: I,
        dcid: ConnectionId,
        role: Role,
        local_id_length: ConnectionIdLength,
        max_len: usize,
        congestion: &'b mut LinkPathCongestionState<I>,
        controller: &'b mut K,
        anti_amplification: &'b mut AntiAmplification,
        observer: O,
    ) -> DatagramWriter<'b, Si, Sh, Sa, K, I, O>
    where
        K: CongestionController<I, SentState = C> + Pacer<I>,
        I: Copy,
    {
        self.start_charged(
            now,
            dcid,
            role,
            local_id_length,
            max_len,
            max_len,
            false,
            EcnMarking::NotEct,
            congestion,
            controller,
            anti_amplification,
            observer,
            false,
        )
    }

    /// Start a datagram, `charged` to congestion control or not.
    #[allow(clippy::too_many_arguments)]
    fn start_charged<'b, K, I, O>(
        &'b mut self,
        now: I,
        dcid: ConnectionId,
        role: Role,
        local_id_length: ConnectionIdLength,
        max_len: usize,
        in_flight_room: usize,
        probe: bool,
        ecn: EcnMarking,
        congestion: &'b mut LinkPathCongestionState<I>,
        controller: &'b mut K,
        anti_amplification: &'b mut AntiAmplification,
        observer: O,
        charged: bool,
    ) -> DatagramWriter<'b, Si, Sh, Sa, K, I, O>
    where
        K: CongestionController<I, SentState = C> + Pacer<I>,
        I: Copy,
    {
        // the datagram being written starts where the sealed ones end
        let sealed_end = self.sealed_end();
        self.buffer.truncate(sealed_end);
        // the first datagram of a round asks for itself; a second asks for
        // the rest of the round at once; later rounds find the room there
        let datagrams = if self.datagrams.is_empty() {
            1
        } else {
            self.max_datagrams
                .get()
                .saturating_sub(self.datagrams.len())
                .max(1)
        };
        if self.buffer.capacity() - self.buffer.len() < max_len {
            self.buffer.reserve(max_len.saturating_mul(datagrams));
        }
        if self.datagrams.len() == self.datagrams.capacity() {
            self.datagrams.reserve_exact(datagrams);
        }
        if self.outgoing.len() == self.outgoing.capacity() {
            self.outgoing.reserve_exact(datagrams);
        }
        let state = DatagramState {
            dcid,
            role,
            local_id_length,
            start: self.buffer.len(),
            max_len,
            in_flight_room,
            in_flight: 0,
            floor: 0,
            packets: 0,
            ends_with_short_header: false,
            ecn,
        };
        DatagramWriter {
            buffer: &mut self.buffer,
            attempt_room: &mut self.attempt_room,
            outgoing: &mut self.outgoing,
            datagrams: &mut self.datagrams,
            state,
            initial: None,
            handshake: None,
            application_data: None,
            initial_goes_out: false,
            zero_rtt: false,
            now,
            probe,
            path_challenge: false,
            charged,
            congestion,
            controller,
            anti_amplification,
            observer,
        }
    }
}

/// A packet sealed in the datagram being written: the send journals'
/// sealed packet, its size if it counts in flight, and whether it is
/// ack-eliciting.
#[derive(Debug)]
pub(super) struct SealedInDatagram<S> {
    pub(super) sealed: S,
    pub(super) in_flight: Option<usize>,
    pub(super) ack_eliciting: bool,
}

/// What a datagram being written knows of itself; its packet writers read
/// and change it.
#[derive(Debug)]
pub(super) struct DatagramState {
    /// The destination connection ID of every packet.
    pub(super) dcid: ConnectionId,
    /// The side that sends it.
    pub(super) role: Role,
    /// The length of the connection IDs the side asks the peer to send
    /// with.
    pub(super) local_id_length: ConnectionIdLength,
    /// Where it starts in the buffer.
    pub(super) start: usize,
    /// Its largest size.
    pub(super) max_len: usize,
    /// The most its packets that count in flight may take.
    pub(super) in_flight_room: usize,
    /// The bytes of its sealed packets that count in flight.
    pub(super) in_flight: usize,
    /// The size its last packet pads it to.
    pub(super) floor: usize,
    /// How many packets are sealed in it.
    pub(super) packets: usize,
    /// Whether a packet with a short header is sealed in it: it is the
    /// last (RFC 9000 §12.2).
    pub(super) ends_with_short_header: bool,
    /// Its ECN marking, which each of its packets records.
    pub(super) ecn: EcnMarking,
}

impl DatagramState {
    /// The floor rises to `floor`, as far as the datagram can grow.
    pub(super) fn raise_floor(&mut self, floor: usize) {
        self.floor = self.floor.max(floor.min(self.max_len));
    }
}

/// One datagram being written into a [`DatagramBatch`].
///
/// `C` is the congestion controller and pacer of the link path, `I` the
/// type of instants.
pub struct DatagramWriter<'b, Si, Sh, Sa, C, I, O = ()>
where
    C: CongestionController<I> + Pacer<I>,
    I: Copy,
{
    buffer: &'b mut BytesMut,
    attempt_room: &'b mut AttemptRoom,
    outgoing: &'b mut VecDeque<SealedSlot>,
    datagrams: &'b mut VecDeque<BatchedDatagram<Si, Sh, Sa, C::SentState>>,
    state: DatagramState,
    initial: Option<SealedInDatagram<Si>>,
    handshake: Option<SealedInDatagram<Sh>>,
    application_data: Option<SealedInDatagram<Sa>>,
    initial_goes_out: bool,
    /// Whether the application data packet started last is a 0-RTT packet.
    zero_rtt: bool,
    now: I,
    probe: bool,
    /// Whether it goes in the window of a PATH_CHALLENGE.
    path_challenge: bool,
    /// Whether its packets are charged to congestion control: those of an
    /// uncharged datagram count nothing in flight.
    charged: bool,
    congestion: &'b mut LinkPathCongestionState<I>,
    controller: &'b mut C,
    anti_amplification: &'b mut AntiAmplification,
    /// Sees each packet just before it is sealed.
    observer: O,
}

impl<Si, Sh, Sa, C, I, O> fmt::Debug for DatagramWriter<'_, Si, Sh, Sa, C, I, O>
where
    C: CongestionController<I> + Pacer<I>,
    I: Copy,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramWriter")
            .field("state", &self.state)
            .field("probe", &self.probe)
            .finish_non_exhaustive()
    }
}

impl<Si, Sh, Sa, C, I, O> DatagramWriter<'_, Si, Sh, Sa, C, I, O>
where
    C: CongestionController<I> + Pacer<I>,
    I: Copy,
{
    /// Have the datagram go in the window of a PATH_CHALLENGE, if
    /// `path_challenge`
    /// ([`LinkPathCongestionState::path_challenge_window_left`]): when it is
    /// sealed with more in flight than the window has left, it counts among
    /// those that went past it.
    pub(in crate::v1) fn in_path_challenge_window(mut self, path_challenge: bool) -> Self {
        self.path_challenge = path_challenge;
        self
    }

    /// The bytes written so far.
    pub fn len(&self) -> usize {
        self.buffer.len() - self.state.start
    }

    /// Whether no packet is sealed in the datagram.
    pub fn is_empty(&self) -> bool {
        self.state.packets == 0
    }

    /// The size the last packet pads the datagram to, so far.
    pub fn floor(&self) -> usize {
        self.state.floor
    }

    /// The last packet pads the datagram to at least `floor` bytes, as far
    /// as the datagram can grow: as a datagram size probe is padded to its
    /// size.
    pub fn raise_floor(&mut self, floor: usize) {
        self.state.raise_floor(floor);
    }

    /// Whether a packet of `space` is sealed in the datagram.
    pub fn carries(&self, space: PacketNumberSpaceKind) -> bool {
        match space {
            PacketNumberSpaceKind::Initial => self.initial.is_some(),
            PacketNumberSpaceKind::Handshake => self.handshake.is_some(),
            PacketNumberSpaceKind::ApplicationData => self.application_data.is_some(),
        }
    }

    /// The ECN marking of the datagram.
    pub(crate) fn marking(&self) -> EcnMarking {
        self.state.ecn
    }

    /// Whether an ack-eliciting packet of `space` is sealed in the
    /// datagram.
    pub(crate) fn carries_ack_eliciting(&self, space: PacketNumberSpaceKind) -> bool {
        fn ack_eliciting<S>(packet: &Option<SealedInDatagram<S>>) -> bool {
            packet.as_ref().is_some_and(|packet| packet.ack_eliciting)
        }
        match space {
            PacketNumberSpaceKind::Initial => ack_eliciting(&self.initial),
            PacketNumberSpaceKind::Handshake => ack_eliciting(&self.handshake),
            PacketNumberSpaceKind::ApplicationData => ack_eliciting(&self.application_data),
        }
    }

    /// This side discarded its Initial keys as it sealed its first
    /// Handshake packet, in this datagram (RFC 9001 §4.9.1): the Initial
    /// packets sealed before, in this datagram and in those already in the
    /// batch, still go out.
    pub fn keep_initial_packets(&mut self) {
        self.initial_goes_out = true;
        for datagram in self.datagrams.iter_mut() {
            datagram.initial_goes_out = true;
        }
    }

    /// Start an Initial packet with `attempt`, protected with `keys`, its
    /// packet number encoded against `largest_acked`, with the source
    /// connection ID `scid` and `token`.
    ///
    /// # Errors
    ///
    /// The packet number cannot be encoded against `largest_acked`.
    ///
    /// # Panics
    ///
    /// The datagram already has an Initial packet, or a packet with a short
    /// header: the filling writes one packet of each space, the short one
    /// last.
    pub fn start_initial_packet<'d, A, B, Ipd>(
        &'d mut self,
        attempt: A,
        keys: &'d DirectionKeys<B>,
        largest_acked: Option<PacketNumber>,
        scid: ConnectionId,
        token: Bytes,
    ) -> Result<PacketWriter<'d, A, B, O>, EncodePacketNumberError>
    where
        O: SealObserver,
        A: PacketSendAttempt<Sealed = Si>,
        A::Summary: InjectSummary<PaddingSummary, Ipd>,
        B: CryptoBackend,
    {
        self.start_initial_packet_for::<A, B, Ipd, V1, SingleSpaceOneRtt<B, V1>, SoleLogicalPath>(
            attempt,
            keys,
            largest_acked,
            scid,
            token,
        )
    }

    /// Start an Initial packet for version `V`.
    ///
    /// # Errors
    ///
    /// The packet number cannot be encoded against `largest_acked`.
    ///
    /// # Panics
    ///
    /// The datagram already has an Initial packet, or a packet with a short
    /// header.
    pub fn start_initial_packet_for<'d, A, B, Ipd, V, K, PathKey>(
        &'d mut self,
        attempt: A,
        keys: &'d DirectionKeys<B, V>,
        largest_acked: Option<PacketNumber>,
        scid: ConnectionId,
        token: Bytes,
    ) -> Result<PacketWriter<'d, A, B, O, V, K, PathKey>, EncodePacketNumberError>
    where
        O: SealObserver,
        A: PacketSendAttempt<Sealed = Si>,
        A::Summary: InjectSummary<PaddingSummary, Ipd>,
        B: CryptoBackend,
        V: VersionProtection<B>,
        K: OneRttProtection<B, V, PathKey>,
    {
        self.start_initial_packet_for_selecting(|_| true, attempt, keys, largest_acked, scid, token)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_initial_packet_for_selecting<'d, A, B, Ipd, V, K, PathKey>(
        &'d mut self,
        select: impl FnOnce(V) -> bool,
        attempt: A,
        keys: &'d DirectionKeys<B, V>,
        largest_acked: Option<PacketNumber>,
        scid: ConnectionId,
        token: Bytes,
    ) -> Result<PacketWriter<'d, A, B, O, V, K, PathKey>, EncodePacketNumberError>
    where
        O: SealObserver,
        A: PacketSendAttempt<Sealed = Si>,
        A::Summary: InjectSummary<PaddingSummary, Ipd>,
        B: CryptoBackend,
        V: VersionProtection<B>,
        K: OneRttProtection<B, V, PathKey>,
    {
        open_slot(&self.state, &self.initial);
        PacketWriter::start_in_batch(
            select,
            &mut *self.buffer,
            Some(self.attempt_room),
            &mut self.state,
            &mut self.initial,
            attempt,
            PacketStart::Initial { keys, scid, token },
            largest_acked,
            || <A::Summary as InjectSummary<PaddingSummary, Ipd>>::inject_summary(PaddingSummary),
            &mut self.observer,
        )
    }

    /// Start a Handshake packet, as
    /// [`start_initial_packet`](Self::start_initial_packet) does.
    ///
    /// # Errors
    ///
    /// The packet number cannot be encoded against `largest_acked`.
    ///
    /// # Panics
    ///
    /// The datagram already has a Handshake packet, or a packet with a
    /// short header.
    pub fn start_handshake_packet<'d, A, B, Ipd>(
        &'d mut self,
        attempt: A,
        keys: &'d DirectionKeys<B>,
        largest_acked: Option<PacketNumber>,
        scid: ConnectionId,
    ) -> Result<PacketWriter<'d, A, B, O>, EncodePacketNumberError>
    where
        O: SealObserver,
        A: PacketSendAttempt<Sealed = Sh>,
        A::Summary: InjectSummary<PaddingSummary, Ipd>,
        B: CryptoBackend,
    {
        self.start_handshake_packet_for::<A, B, Ipd, V1, SingleSpaceOneRtt<B, V1>, SoleLogicalPath>(
            attempt,
            keys,
            largest_acked,
            scid,
        )
    }

    /// Start a Handshake packet for version `V`.
    ///
    /// # Errors
    ///
    /// The packet number cannot be encoded against `largest_acked`.
    ///
    /// # Panics
    ///
    /// The datagram already has a Handshake packet, or a packet with a
    /// short header.
    pub fn start_handshake_packet_for<'d, A, B, Ipd, V, K, PathKey>(
        &'d mut self,
        attempt: A,
        keys: &'d DirectionKeys<B, V>,
        largest_acked: Option<PacketNumber>,
        scid: ConnectionId,
    ) -> Result<PacketWriter<'d, A, B, O, V, K, PathKey>, EncodePacketNumberError>
    where
        O: SealObserver,
        A: PacketSendAttempt<Sealed = Sh>,
        A::Summary: InjectSummary<PaddingSummary, Ipd>,
        B: CryptoBackend,
        V: VersionProtection<B>,
        K: OneRttProtection<B, V, PathKey>,
    {
        self.start_handshake_packet_for_selecting(|_| true, attempt, keys, largest_acked, scid)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_handshake_packet_for_selecting<'d, A, B, Ipd, V, K, PathKey>(
        &'d mut self,
        select: impl FnOnce(V) -> bool,
        attempt: A,
        keys: &'d DirectionKeys<B, V>,
        largest_acked: Option<PacketNumber>,
        scid: ConnectionId,
    ) -> Result<PacketWriter<'d, A, B, O, V, K, PathKey>, EncodePacketNumberError>
    where
        O: SealObserver,
        A: PacketSendAttempt<Sealed = Sh>,
        A::Summary: InjectSummary<PaddingSummary, Ipd>,
        B: CryptoBackend,
        V: VersionProtection<B>,
        K: OneRttProtection<B, V, PathKey>,
    {
        open_slot(&self.state, &self.handshake);
        PacketWriter::start_in_batch(
            select,
            &mut *self.buffer,
            Some(self.attempt_room),
            &mut self.state,
            &mut self.handshake,
            attempt,
            PacketStart::Handshake { keys, scid },
            largest_acked,
            || <A::Summary as InjectSummary<PaddingSummary, Ipd>>::inject_summary(PaddingSummary),
            &mut self.observer,
        )
    }

    /// Start a 0-RTT packet, as
    /// [`start_initial_packet`](Self::start_initial_packet) does.
    ///
    /// # Errors
    ///
    /// The packet number cannot be encoded against `largest_acked`.
    ///
    /// # Panics
    ///
    /// The datagram already has a 0-RTT or 1-RTT packet.
    pub fn start_zero_rtt_packet<'d, A, B, Ipd>(
        &'d mut self,
        attempt: A,
        keys: &'d DirectionKeys<B>,
        largest_acked: Option<PacketNumber>,
        scid: ConnectionId,
    ) -> Result<PacketWriter<'d, A, B, O>, EncodePacketNumberError>
    where
        O: SealObserver,
        A: PacketSendAttempt<Sealed = Sa>,
        A::Summary: InjectSummary<PaddingSummary, Ipd>,
        B: CryptoBackend,
    {
        self.start_zero_rtt_packet_for::<A, B, Ipd, V1, SingleSpaceOneRtt<B, V1>, SoleLogicalPath>(
            attempt,
            keys,
            largest_acked,
            scid,
        )
    }

    /// Start a 0-RTT packet for version `V`.
    ///
    /// # Errors
    ///
    /// The packet number cannot be encoded against `largest_acked`.
    ///
    /// # Panics
    ///
    /// The datagram already has a 0-RTT or 1-RTT packet.
    pub fn start_zero_rtt_packet_for<'d, A, B, Ipd, V, K, PathKey>(
        &'d mut self,
        attempt: A,
        keys: &'d DirectionKeys<B, V>,
        largest_acked: Option<PacketNumber>,
        scid: ConnectionId,
    ) -> Result<PacketWriter<'d, A, B, O, V, K, PathKey>, EncodePacketNumberError>
    where
        O: SealObserver,
        A: PacketSendAttempt<Sealed = Sa>,
        A::Summary: InjectSummary<PaddingSummary, Ipd>,
        B: CryptoBackend,
        V: VersionProtection<B>,
        K: OneRttProtection<B, V, PathKey>,
    {
        self.start_zero_rtt_packet_for_selecting(|_| true, attempt, keys, largest_acked, scid)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_zero_rtt_packet_for_selecting<'d, A, B, Ipd, V, K, PathKey>(
        &'d mut self,
        select: impl FnOnce(V) -> bool,
        attempt: A,
        keys: &'d DirectionKeys<B, V>,
        largest_acked: Option<PacketNumber>,
        scid: ConnectionId,
    ) -> Result<PacketWriter<'d, A, B, O, V, K, PathKey>, EncodePacketNumberError>
    where
        O: SealObserver,
        A: PacketSendAttempt<Sealed = Sa>,
        A::Summary: InjectSummary<PaddingSummary, Ipd>,
        B: CryptoBackend,
        V: VersionProtection<B>,
        K: OneRttProtection<B, V, PathKey>,
    {
        open_slot(&self.state, &self.application_data);
        self.zero_rtt = true;
        PacketWriter::start_in_batch(
            select,
            &mut *self.buffer,
            Some(self.attempt_room),
            &mut self.state,
            &mut self.application_data,
            attempt,
            PacketStart::ZeroRtt { keys, scid },
            largest_acked,
            || <A::Summary as InjectSummary<PaddingSummary, Ipd>>::inject_summary(PaddingSummary),
            &mut self.observer,
        )
    }

    /// Start a 1-RTT packet with `attempt`, protected with the current
    /// sending generation of `keys`, whose use is counted in `usage`, its
    /// packet number encoded against `largest_acked`. It has a short header:
    /// no packet follows it in the datagram.
    ///
    /// # Errors
    ///
    /// The packet number cannot be encoded against `largest_acked`.
    ///
    /// # Panics
    ///
    /// The datagram already has a 0-RTT or 1-RTT packet.
    pub fn start_one_rtt_packet<'d, A, B, Ipd>(
        &'d mut self,
        attempt: A,
        keys: &'d OneRttSendKeys<B>,
        usage: &'d mut AeadUsage,
        largest_acked: Option<PacketNumber>,
    ) -> Result<PacketWriter<'d, A, B, O>, EncodePacketNumberError>
    where
        O: SealObserver,
        A: PacketSendAttempt<Sealed = Sa>,
        A::Summary: InjectSummary<PaddingSummary, Ipd>,
        B: CryptoBackend,
    {
        self.start_one_rtt_packet_for(attempt, keys, usage, SoleLogicalPath, largest_acked)
    }

    /// Start a 1-RTT packet for version `V`, key `K`, and logical path key
    /// `path`.
    ///
    /// # Errors
    ///
    /// The packet number cannot be encoded against `largest_acked`.
    ///
    /// # Panics
    ///
    /// The datagram already has a 0-RTT or 1-RTT packet.
    pub fn start_one_rtt_packet_for<'d, A, B, Ipd, V, K, PathKey>(
        &'d mut self,
        attempt: A,
        keys: &'d OneRttSendKeys<B, V, K>,
        usage: &'d mut AeadUsage,
        path: PathKey,
        largest_acked: Option<PacketNumber>,
    ) -> Result<PacketWriter<'d, A, B, O, V, K, PathKey>, EncodePacketNumberError>
    where
        O: SealObserver,
        A: PacketSendAttempt<Sealed = Sa>,
        A::Summary: InjectSummary<PaddingSummary, Ipd>,
        B: CryptoBackend,
        V: VersionProtection<B>,
        K: OneRttProtection<B, V, PathKey>,
    {
        self.start_one_rtt_packet_for_selecting(|_| true, attempt, keys, usage, path, largest_acked)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_one_rtt_packet_for_selecting<'d, A, B, Ipd, V, K, PathKey>(
        &'d mut self,
        select: impl FnOnce(V) -> bool,
        attempt: A,
        keys: &'d OneRttSendKeys<B, V, K>,
        usage: &'d mut AeadUsage,
        path: PathKey,
        largest_acked: Option<PacketNumber>,
    ) -> Result<PacketWriter<'d, A, B, O, V, K, PathKey>, EncodePacketNumberError>
    where
        O: SealObserver,
        A: PacketSendAttempt<Sealed = Sa>,
        A::Summary: InjectSummary<PaddingSummary, Ipd>,
        B: CryptoBackend,
        V: VersionProtection<B>,
        K: OneRttProtection<B, V, PathKey>,
    {
        open_slot(&self.state, &self.application_data);
        self.zero_rtt = false;
        PacketWriter::start_in_batch(
            select,
            &mut *self.buffer,
            Some(self.attempt_room),
            &mut self.state,
            &mut self.application_data,
            attempt,
            PacketStart::OneRtt { keys, usage, path },
            largest_acked,
            || <A::Summary as InjectSummary<PaddingSummary, Ipd>>::inject_summary(PaddingSummary),
            &mut self.observer,
        )
    }
}

/// Check that a packet can start in `slot` of the datagram of `state`.
fn open_slot<S>(state: &DatagramState, slot: &Option<S>) {
    assert!(
        slot.is_none(),
        "a datagram carries at most one packet of each packet number space"
    );
    assert!(
        !state.ends_with_short_header,
        "a packet with a short header is the last of its datagram"
    );
}

impl<Si, Sh, Sa, C, I, O> DatagramWriter<'_, Si, Sh, Sa, C, I, O>
where
    C: CongestionController<I> + Pacer<I>,
    I: Copy,
{
    /// Seal the datagram into the batch: its size once it carries a
    /// packet, for the use of its connection ID; `None` when it is empty,
    /// and nothing happened. Dropping the writer seals it the same way,
    /// without the size.
    #[must_use = "a datagram sealed with content reports the use of its connection ID"]
    pub fn finish(mut self) -> Option<usize> {
        self.seal()
    }

    /// Charge the end of the datagram and move it into the batch, once: the
    /// writer is empty afterwards.
    fn seal(&mut self) -> Option<usize> {
        if self.state.packets == 0 {
            return None;
        }
        let len = self.len();
        if !self.charged {
            return Some(self.batch_uncharged(len));
        }
        let app_limited = self.congestion.app_limited();
        let past_window = self.path_challenge
            && self.state.in_flight > self.congestion.window_left(&*self.controller);
        let (controller, now) = (&mut *self.controller, self.now);
        // the datagram's bytes come in flight when it is charged below;
        // each packet is told of those sealed before it and of itself
        let mut bytes_in_flight = self.congestion.bytes_in_flight();
        let mut charge = |bytes: usize| {
            bytes_in_flight = bytes_in_flight.saturating_add(bytes);
            InFlightCharge {
                bytes,
                app_limited,
                path_challenge_past_window: past_window,
                sent_state: controller.on_packet_sealed(&SealedPacket {
                    bytes,
                    app_limited,
                    bytes_in_flight,
                    now,
                }),
            }
        };
        let initial = self.initial.take().map(|packet| BatchedPacket {
            sealed: packet.sealed,
            in_flight: packet.in_flight.map(&mut charge),
        });
        let handshake = self.handshake.take().map(|packet| BatchedPacket {
            sealed: packet.sealed,
            in_flight: packet.in_flight.map(&mut charge),
        });
        let application_data = self.application_data.take().map(|packet| BatchedPacket {
            sealed: packet.sealed,
            in_flight: packet.in_flight.map(&mut charge),
        });
        // Charge the permit here for a datagram going past the window.
        // The sender accounts for probes that fit inside it.
        let probe = self.probe && self.state.in_flight > 0;
        self.congestion
            .on_datagram_sealed(self.controller, self.state.in_flight, probe);
        if past_window {
            self.congestion
                .on_challenge_past_window(self.state.in_flight);
        }
        // the packets above were marked with the state before this datagram
        // ended (RFC 9002 §7.8)
        self.congestion.leave_app_limited(&*self.controller);
        self.anti_amplification.sent(len);
        self.outgoing.push_back(SealedSlot {
            start: self.state.start,
            len,
            ecn: self.state.ecn,
        });
        self.datagrams.push_back(BatchedDatagram {
            len,
            initial_goes_out: self.initial_goes_out,
            zero_rtt: self.zero_rtt,
            layer: None,
            pmtu_probe: None,
            initial,
            handshake,
            application_data,
        });
        self.state.packets = 0;
        Some(len)
    }
}

impl<Si, Sh, Sa, C, I, O> DatagramWriter<'_, Si, Sh, Sa, C, I, O>
where
    C: CongestionController<I> + Pacer<I>,
    I: Copy,
{
    /// Move the uncharged datagram of `len` bytes into the batch, charged
    /// to the anti-amplification limit only.
    fn batch_uncharged(&mut self, len: usize) -> usize {
        let initial = self.initial.take().map(uncharged);
        let handshake = self.handshake.take().map(uncharged);
        let application_data = self.application_data.take().map(uncharged);
        self.anti_amplification.sent(len);
        debug_assert_eq!(
            self.state.ecn,
            EcnMarking::NotEct,
            "an uncharged datagram is not marked"
        );
        self.outgoing.push_back(SealedSlot {
            start: self.state.start,
            len,
            ecn: EcnMarking::NotEct,
        });
        self.datagrams.push_back(BatchedDatagram {
            len,
            initial_goes_out: self.initial_goes_out,
            zero_rtt: self.zero_rtt,
            layer: None,
            pmtu_probe: None,
            initial,
            handshake,
            application_data,
        });
        self.state.packets = 0;
        len
    }
}

/// The packet of an uncharged datagram, which counts nothing in flight.
fn uncharged<S, C>(packet: SealedInDatagram<S>) -> BatchedPacket<S, C> {
    BatchedPacket {
        sealed: packet.sealed,
        in_flight: None,
    }
}

/// What an uncharged datagram is written with in place of a link path's
/// congestion controller and pacer: a window and an allowance without
/// bounds, and nothing to hear. `S` is what the link path's controller
/// would keep for a packet in flight, which an uncharged datagram has none
/// of.
pub struct UnchargedCongestion<S>(PhantomData<fn() -> S>);

impl<S> UnchargedCongestion<S> {
    /// The stand-in.
    pub fn new() -> Self {
        Self(PhantomData)
    }
}

impl<S> Default for UnchargedCongestion<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> fmt::Debug for UnchargedCongestion<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnchargedCongestion")
    }
}

impl<I, S> CongestionController<I> for UnchargedCongestion<S> {
    type SentState = S;
    type LossState = ();

    fn window(&self) -> usize {
        usize::MAX
    }

    fn on_packet_sealed(&mut self, _: &SealedPacket<I>) -> S {
        // invariant: only an uncharged datagram is written with it, and its
        // packets are sealed without a charge
        unreachable!("an uncharged datagram charges no packet")
    }

    fn on_spurious_loss(
        &mut self,
        (): (),
        _: impl Iterator<Item = SpuriouslyLostPacket<I>>,
        _: &CongestionContext<I>,
    ) {
    }

    fn on_ce(&mut self, _: u64, _: I, _: &CongestionContext<I>) {}

    fn on_lost(&mut self, _: impl Iterator<Item = InFlightPacket<I, S>>, _: &CongestionContext<I>) {
    }

    fn on_persistent_congestion(&mut self, _: &CongestionContext<I>) {}

    fn wants_recovery_send(&mut self) -> bool {
        false
    }

    fn on_acked(
        &mut self,
        _: impl Iterator<Item = InFlightPacket<I, S>>,
        _: &CongestionContext<I>,
    ) {
    }

    fn on_removed(&mut self, _: impl Iterator<Item = RemovedPacket<S>>, _: &CongestionContext<I>) {}

    fn on_max_datagram_size_changed(&mut self, _: usize, _: bool, _: &CongestionContext<I>) {}
}

/// A candidate's probes are never marked: nothing asks it, and it would
/// give Not-ECT.
impl<I, S> EcnPolicy<I> for UnchargedCongestion<S> {
    fn marking(&mut self, _: &EcnContext<I>) -> EcnMarking {
        EcnMarking::NotEct
    }

    fn wants_revalidation(&mut self, _: &EcnContext<I>) -> bool {
        false
    }
}

impl<I, S> Pacer<I> for UnchargedCongestion<S> {
    fn next_release(&self) -> Option<I> {
        None
    }

    fn allowance(&self) -> usize {
        usize::MAX
    }

    fn refill(&mut self, _: I, _: PacingInput) -> bool {
        false
    }

    fn on_charged(&mut self, _: usize) {}
}

impl<Si, Sh, Sa, C, I, O> Drop for DatagramWriter<'_, Si, Sh, Sa, C, I, O>
where
    C: CongestionController<I> + Pacer<I>,
    I: Copy,
{
    fn drop(&mut self) {
        // a panic ends the whole connection: nothing is charged or batched
        if std::thread::panicking() {
            return;
        }
        let _ = self.seal();
    }
}

#[cfg(test)]
pub(super) mod tests;
