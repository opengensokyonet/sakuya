//! What a link path sends: the call that fills its batch of datagrams by
//! the plans of its send planner, hands the batch to its link and settles
//! what the link did with it.
//!
//! Each link path has a sending call. It keeps one
//! [`DatagramBatch`] of at most
//! [`max_datagrams_per_send`](LinkPathSendingLimits::max_datagrams_per_send)
//! datagrams, the one thing it keeps across waiting, and goes round three
//! steps:
//!
//! 1. Waiting and filling, in the poll that finds a plan: with nothing in
//!    the batch the call waits until the planner has one. Each datagram
//!    starts by
//!    refilling the link path's pacer to the instant of the poll and
//!    reading afresh what the link path can send ([`DatagramLimits`](crate::send_strategy::DatagramLimits)) and
//!    what each kind of packet takes beyond its frames ([`PacketOverheads`]),
//!    which the planner is told before it is asked for the plan; the
//!    request carries what the driver's own components have to send on the
//!    link path then
//!    ([`DriverContent`](crate::send_strategy::DriverContent)), gathered
//!    afresh for each datagram. The connection ID is the first one offered for the link
//!    path with which the content planned first fits, chosen by reading the
//!    destination connection ID strategy only; each planned packet then
//!    gets a packet of its kind, opened with the keys of its level, and its
//!    planned items go in order to their frame sources, which find their
//!    components in what filling left of the lineage, the logical path's
//!    connection IDs among them. Whether an item fits is what its source
//!    writes: one whose least room does not fit is not given to its source
//!    and counts as having written nothing. An item that wrote nothing ends
//!    the datagram when it holds its place, and is passed over when it does
//!    not. One datagram carries one connection ID (RFC 9000 §12.2), and a
//!    0-RTT packet is never written, as no keys to send one with are kept.
//!    Once the datagram is sealed with content, the
//!    strategy is told that the connection ID was used, with the
//!    datagram's size and the link path's reset token registrar; a datagram
//!    left empty used nothing.
//!    Before a packet is sealed, the plan says what the
//!    next packet leads with: the packet is the last of the datagram, and
//!    padded to its floor, when that does not fit after it. A datagram the
//!    content left empty is filled again from the start, up to a bound of
//!    empty datagrams in one poll. Filling ends when the batch is full,
//!    when the planner has nothing to plan or asks for the close packet
//!    again before one is sealed, when the bound of empty datagrams is
//!    reached, or when the plan names content that cannot go now: no
//!    connection ID fits it, its level has no keys to send with, or some of
//!    it did not fit its packet and the datagram was left empty. With
//!    nothing in the batch the call then
//!    waits for the planner. In the last case it wakes itself first, so
//!    that what the lend published is handled before it plans again; blocked
//!    again while nothing the planner is told has changed, it waits until
//!    something does. What the batch still holds from the last round is
//!    handed over with what is filled.
//! 2. Handing over. The datagrams that carry a packet of a level whose
//!    keys to send with are gone by now are taken out, and their packets
//!    are given up; then the batch goes to [`Link::send`](sakuya_link::Link::send), whose future
//!    borrows the batch only. Until the call goes on, the recovery layers
//!    the datagrams were sealed under keep what they count in flight: a
//!    layer can move to another link path meanwhile, and the end of this
//!    one then releases it.
//! 3. Settling. The datagrams the link accepted have their packets marked
//!    sent at the instant the link gives. Unless already acknowledged,
//!    they enter loss detection at the recovery layer they were sealed
//!    under even if it is at another link path by then. An ack-eliciting
//!    packet restarts the idle timeout (RFC 9000 §10.1). The first datagram a link
//!    accepts is noted in the connection's [`DatagramAcceptance`]. When the
//!    link gives the first datagram up, its packets are given up; the rest
//!    wait for the next round. When the link has given up every datagram of one filling
//!    and accepted none, the call sends nothing for 25 ms, ACK frames
//!    included: what was given up is owed again at once, so a link that
//!    refuses everything would otherwise keep the call from ever returning.
//!
//! An ACK can precede the link's answer. Whether accepted or given up,
//! such a packet is delivered at settlement and leaves flight without a
//! congestion signal. The receipt cannot supply a send time for RTT or
//! delivery rate sampling.
//!
//! An unacknowledged packet given up counts as declared lost: it leaves the bytes in
//! flight without a congestion signal, its record is kept as long as one of
//! a packet declared lost, and the summaries of its frames go back to their
//! frame sources as lost. What the datagram was charged with when it was
//! sealed stays charged. A packet of a packet number space retired after it
//! was sealed ([`space_retirement`](super::space_retirement)) leaves the bytes
//! in flight without a signal at retirement. Its record and frame summaries
//! go then too, even if the link has yet to answer.
//!
//! Before each filling, the call initiates a 1-RTT key update when one is
//! due and may be initiated, as the [`key_update`](super::key_update) module
//! says, and notes the next packet number of the Application Data space as
//! sent with the current sending generation. Filling stops at a 1-RTT
//! packet that would leave the current keys only the closing packet within
//! their AEAD's confidentiality limit, and the next filling initiates the
//! update; when none may be initiated, the call writes AEAD_LIMIT_REACHED
//! into the record of why the connection closed and fills nothing more
//! (RFC 9001 §6.6).
//!
//! A client discards its Initial keys once it seals its first Handshake
//! packet (RFC 9001 §4.9.1); the Initial packets it sealed before still go
//! out. A server's Initial packets are always padded when they elicit an
//! acknowledgment, and a client's always (RFC 9000 §14.1); content planned
//! first in an Initial packet that counts in flight is taken to elicit one.
//!
//! Each datagram is marked as the link path's ECN state says at its start
//! ([`ecn`](super::ecn)): an active link path over a link that may mark
//! asks its ECN policy, with the probe timeout without backoff of the
//! Application Data space, unless it holds, another link path of its
//! logical path having marked packets outstanding, or its validation
//! failed; every other datagram is Not-ECT. A marked datagram sealed counts
//! its QUIC packets toward the test and the packet number space's sent
//! counts. At acceptance, only marked packets still unacknowledged become
//! outstanding in the link path's ECN state.
//!
//! A link path without a recovery layer sends nothing new, and its call is
//! woken when its layer is built, except a candidate's: it sends its
//! probes in uncharged datagrams of 1200 bytes, which count in no
//! congestion control and nothing in flight (RFC 9000 §9.4), held by the
//! anti-amplification limit alone, with no datagram size probing; path
//! validation times its challenges. A datagram sealed with
//! a PATH_CHALLENGE tells the link path's path validation whether it was
//! expanded to 1200 bytes.
//!
//! Once the link path's close packet is sealed, the call fills nothing:
//! each time the planner asks for the close packet to go again, the sealed
//! datagram joins the batch as it is, charged first to the
//! anti-amplification limit of the logical link; a copy the credit
//! does not allow is skipped (see the [close packet](super::close_packet)
//! module). It enters no send journal and counts nothing in flight. A send in flight when the link path began
//! closing is still settled; once the link path is `Draining`, the call is
//! dropped, with what its link still holds (RFC 9000 §10.2.2).

use crate::v1::state_choices::StateHostChoices;
pub(in crate::v1) mod accepted;
#[doc(hidden)]
pub mod accepted_driver;
pub(in crate::v1) mod close_copies;
#[doc(hidden)]
pub mod close_copies_driver;
#[doc(hidden)]
pub mod conditions_driver;
#[doc(hidden)]
pub mod fill_datagram_driver;
mod fill_packet;
#[doc(hidden)]
pub mod fill_packet_driver;
mod give_up;
#[doc(hidden)]
pub mod give_up_driver;
#[doc(hidden)]
pub mod handover_driver;
#[doc(hidden)]
pub mod key_update_driver;
#[doc(hidden)]
pub mod packet_plans;
#[doc(hidden)]
pub mod planned_batch;
#[doc(hidden)]
pub mod send_path;
mod start_datagram;

use core::num::NonZeroUsize;

use sakuya_recovery_v1::{
    congestion::RemovedPacket, loss_detection::InFlightCharge,
    packet_number_space::PacketNumberSpaceKind, send_journals::SendJournals,
};

use super::{
    datagram_batch::{BatchedDatagram, BatchedPacket, DatagramBatch},
    events::{ConnectionEvents, PacketEvents, PlainPacket, SealObserver},
    send_planning::SendKeyLevels,
};
use crate::v1::HostOf;
use crate::{
    clock::InstantOf,
    feedback::FeedbackSummaryOf,
    send_strategy::{LeadingContent, PacketOverheads},
    share::LinkPathIdentifierOf,
    write::{ClassOfSource, PacketWriting, Supplied},
};

/// The limits of the sending call of every link path of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, nitori_driver::id::Numbered)]
pub struct LinkPathSendingLimits {
    /// How many datagrams the call fills before it hands them to the link
    /// at once: as many as one call of [`Link::send`](sakuya_link::Link::send) takes well, such as
    /// the segments of one generic segmentation offload, or one.
    pub max_datagrams_per_send: NonZeroUsize,
}

pub use super::close_request::DatagramAcceptance;

/// The sealed packet of the send journals of the choices `T` and the list
/// of parts `L`.
pub type SealedPacketOf<T, L> = <<HostOf<T> as StateHostChoices<T>>::SendJournals<
    FeedbackSummaryOf<T, L>,
    LinkPathIdentifierOf<T, L>,
> as SendJournals<
    FeedbackSummaryOf<T, L>,
    InstantOf<T>,
    LinkPathIdentifierOf<T, L>,
>>::SealedPacket;

/// The batch of a link path of the choices `T` and the list of parts `L`,
/// whose congestion controller keeps `S` for each packet in flight.
pub type DatagramBatchOf<T, L, S> =
    DatagramBatch<SealedPacketOf<T, L>, SealedPacketOf<T, L>, SealedPacketOf<T, L>, S>;

// ---- filling ----

#[cfg(not(feature = "test-util"))]
use observation::PacketSent;
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub use observation::PacketSent;

mod observation {
    use super::{ConnectionEvents, PacketEvents, PlainPacket, SealObserver};
    use crate::v1::events::PlainPacketSnapshot;

    type ObservationMarker<X, I, L> = core::marker::PhantomData<fn() -> (X, I, L)>;

    /// Record each plaintext packet the datagram seals when events are
    /// active, so the connection emits `packet_sent` once the link accepts it.
    pub struct PacketSent<'e, X, I, L> {
        pub(super) packets: &'e mut Vec<PlainPacketSnapshot>,
        pub(super) record: bool,
        pub(super) marker: ObservationMarker<X, I, L>,
    }

    impl<X, I, L> SealObserver for PacketSent<'_, X, I, L>
    where
        X: ConnectionEvents<I> + PacketEvents<I, L>,
        I: Copy,
    {
        const ENABLED: bool = X::ENABLED;

        fn sealing(&mut self, packet: &PlainPacket<'_>) {
            if self.record {
                self.packets.push(PlainPacketSnapshot::from_plain(packet));
            }
        }
    }
}

/// Whether the content `next` leads the next packet with fits after the
/// packet `current`: its packet's overhead and its least room as the last
/// frame of that packet, since its position is not known yet, in what is
/// left of the datagram for its class. After a packet that counts in flight,
/// one led by an ACK frame is held to the room of the congestion window as
/// well; when it does not fit, it leads the next datagram.
fn next_fits<Id, W: PacketWriting, P>(
    next: &LeadingContent<Id>,
    current: &Supplied<W, ClassOfSource, P>,
    overheads: &PacketOverheads,
    fill: &W::FillToken,
) -> bool {
    overheads
        .of(next.packet)
        .is_some_and(|overhead| current.room(fill, next.class) >= overhead + next.min.as_last)
}

// ---- settling ----

fn discard_before_handover<P, S>(
    batch: &mut DatagramBatch<P, P, P, S>,
    keys: SendKeyLevels,
) -> std::vec::IntoIter<BatchedDatagram<P, P, P, S>> {
    // Once 1-RTT keys come, no queued 0-RTT packet goes out (RFC 9001 §4.9.3).
    batch.take_discarded(|datagram| {
        (!keys.initial && datagram.initial.is_some() && !datagram.initial_goes_out())
            || (!keys.handshake && datagram.handshake.is_some())
            || (datagram.application_data.is_some()
                && if datagram.carries_zero_rtt() {
                    !keys.zero_rtt
                } else {
                    !keys.one_rtt
                })
    })
}

/// The packets `datagram` carries, with their spaces, in the order
/// Initial, Handshake, application data.
fn packets_of<P, C>(
    datagram: BatchedDatagram<P, P, P, C>,
) -> impl Iterator<Item = (PacketNumberSpaceKind, BatchedPacket<P, C>)> {
    let BatchedDatagram {
        initial,
        handshake,
        application_data,
        ..
    } = datagram;
    [
        (PacketNumberSpaceKind::Initial, initial),
        (PacketNumberSpaceKind::Handshake, handshake),
        (PacketNumberSpaceKind::ApplicationData, application_data),
    ]
    .into_iter()
    .filter_map(|(space, packet)| packet.map(|packet| (space, packet)))
}

/// What leaves the bytes in flight of a packet that counted with `charge`,
/// as its controller hears of it.
pub(in crate::v1) fn removed_packet<S>(charge: InFlightCharge<S>) -> RemovedPacket<S> {
    RemovedPacket {
        bytes: charge.bytes,
        sent_state: charge.sent_state,
    }
}

// ---- the call ----

/// The kind of the sending call of a link path. It subscribes to the link
/// path's recovery layer built and to its close packet changed, once it is
/// sealed. Everything else that lets it send more, the datagram size probe
/// to send and what the probing policy concludes among it, is the send
/// planner's to wake it for.
///
/// It subscribes to the link path's role changed too: once the link path is
/// `Draining`, it sends nothing again (RFC 9000 §10.2.2), and the call is
/// not needed any more. What it handed to its link is sent; what its batch
/// still holds is not, and goes with the call.
#[derive(Debug)]
pub struct LinkPathSendingKind;

/// The most datagrams one poll fills again because the content planned for
/// them left them empty. A frame source that writes nothing for an item
/// has updated or withdrawn its intent already, so each empty datagram
/// takes planned content away and the filling settles; past the bound a
/// source broke that contract, and the filling ends.
const EMPTY_DATAGRAMS_PER_POLL: usize = 1024;
