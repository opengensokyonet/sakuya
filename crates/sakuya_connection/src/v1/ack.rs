//! Receiving an ACK frame: what it settles of what a logical path sent.
//!
//! An ACK frame acknowledges packet numbers of the packet number space of
//! the packet it came in. The logical path and its recovery layers
//! handle the frame before feedback goes to the frame sources (RFC 9002 §6.1,
//! Appendix A.7):
//!
//! 1. The logical path checks that the frame acknowledges no packet number
//!    the space has not sent yet; such a frame ends the connection with
//!    PROTOCOL_VIOLATION (RFC 9000 §13.1). It takes the records of the
//!    acknowledged ranges out of the space's send journals, dropping first
//!    what is past its retention: a record still sent is newly
//!    acknowledged, one declared lost is acknowledged late. The active
//!    link path keeps the latest arrival time of an acknowledgment of
//!    any newly acknowledged packet sent on it, even if the acknowledgment
//!    came back over a different link path. The logical path moves the
//!    space's largest and smallest acknowledged packet numbers outward. In
//!    the Application Data space the frame is checked against the 1-RTT
//!    key generations first, and may confirm the current sending one, as
//!    the [`key_update`](super::key_update) module says.
//! 2. Each link path of the logical path with a recovery layer then takes
//!    its own packets out of its loss detection state for the space. The
//!    layer that took out the largest acknowledged packet gets an RTT
//!    sample when a newly acknowledged packet is ack-eliciting (RFC 9002
//!    §5.1), from the arrival of the datagram, with the acknowledgment
//!    delay decoded by the peer's `ack_delay_exponent`. A layer that moved
//!    to another link path since it sent the packet still gets it.
//!    Its lent congestion controller then hears, in order, of the packets
//!    declared lost before and acknowledged late, as one call for each
//!    batch they were declared lost in; of the packets the frame declares
//!    lost, by the packet and time thresholds, as one congestion event, with
//!    persistent congestion, which the RTT estimate hears of too; and of the
//!    packets newly acknowledged, each step once what it settles left the
//!    bytes in flight. A link path whose packets were newly acknowledged has
//!    its permits past the window cleared, and its probe timeout's backoff
//!    too, except at a client not yet sure the server has validated its
//!    address (RFC 9002 §6.2.1); the pacer of each is refilled to the
//!    arrival.
//! 3. Last, every summary of the acknowledged packets goes back to its
//!    frame source as delivered, the data of STREAM frames that continue one
//!    another as one range, and then every summary of the packets
//!    declared lost as lost, except of those that were not ack-eliciting:
//!    a packet with only ACK frames is not answered for by another (RFC 9000
//!    §13.2.1); those packets go back to the send journals,
//!    which keep their records for three probe timeouts of the space for a
//!    late acknowledgment.
//!
//! A frame that newly acknowledges nothing only acknowledges late: no RTT
//! sample, no ECN counts, no loss detection, no backoff cleared (Appendix
//! A.7).
//!
//! The ECN counts of a frame that newly acknowledges a packet and increases
//! the largest acknowledged packet number of the space are compared with the
//! base of the space, kept at the logical path, and the link path
//! that has marked packets outstanding in the space validates them before its
//! losses are detected, an increase of the CE count being a congestion event of its
//! lent controller, as the [`ecn`](super::ecn) module says. Each link path
//! then counts its newly acknowledged marked packets, by the packets its
//! own loss detection state had, and, once they go back to the send
//! journals, the marked packets it declared lost.
//!
//! Not here yet: an acknowledgment of a packet number the send journals
//! skipped, which they cannot tell yet.

use core::{ops::RangeInclusive, time::Duration};

use sakuya_recovery_v1::{
    congestion::InFlightPacket, loss_detection::Outstanding,
    packet_number_space::PacketNumberSpaceKind, receive_journals::ReceivedEcnCounts,
};
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::parameters::ParametersOf;
use sakuya_wire_v1::{
    frame::ack::{AckFrame, EcnCounts},
    packet_number::PacketNumber,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace, integer::AckDelayExponent,
    },
};
use snafu::ensure;

mod congestion;
mod error;
mod packets;
pub(crate) mod stream_data;
pub use error::AckError;
#[doc(hidden)]
pub mod driver;
#[doc(hidden)]
pub mod recovery_driver;
use error::{RejectedZeroRttPacketAcknowledgedSnafu, UnsentPacketAcknowledgedSnafu};

use super::{
    parameters::PeerTransportParameters, recovery::LinkPathCongestionState,
    zero_rtt_rejection::ZeroRttRejection,
};

/// Fails for a frame of `space` that acknowledges a packet number not sent
/// yet, `next` being the number of the next packet sent there (RFC 9000
/// §13.1).
pub(super) fn check_largest_sent(
    frame: &AckFrame,
    space: PacketNumberSpaceKind,
    next: PacketNumber,
) -> Result<(), AckError> {
    let largest = frame.largest_acknowledged().get();
    ensure!(
        largest < next,
        UnsentPacketAcknowledgedSnafu {
            space,
            largest,
            next,
            ecn_counts: frame.ecn_counts().is_some(),
        }
    );
    Ok(())
}

fn check_acknowledged_ranges<'a>(
    frame: &AckFrame,
    space: PacketNumberSpaceKind,
    next: PacketNumber,
    ranges: &[RangeInclusive<PacketNumber>],
    rejection: impl FnOnce() -> &'a ZeroRttRejection,
) -> Result<(), AckError> {
    check_largest_sent(frame, space, next)?;
    // A server that rejected 0-RTT processed none of its packets.
    if space == PacketNumberSpaceKind::ApplicationData {
        let rejection = rejection();
        if let Some(acknowledged) = ranges.iter().find_map(|range| rejection.rejected_in(range)) {
            return RejectedZeroRttPacketAcknowledgedSnafu {
                acknowledged,
                ecn_counts: frame.ecn_counts().is_some(),
            }
            .fail();
        }
    }
    Ok(())
}

/// Take the bytes in flight of the newly acknowledged packets `acked` out
/// of `state`; whether any counted.
fn acked_in_flight<I: Copy, S>(
    acked: &[Outstanding<I, S>],
    state: &mut LinkPathCongestionState<I>,
) -> bool {
    let mut any = false;
    for packet in acked {
        if let Some(charge) = &packet.in_flight {
            state.remove_charge(charge);
            any = true;
        }
    }
    any
}

/// A newly acknowledged packet as its controller hears of it, if it counted
/// in the bytes in flight.
fn in_flight_packet<I, S>(packet: Outstanding<I, S>) -> Option<InFlightPacket<I, S>> {
    let charge = packet.in_flight?;
    Some(InFlightPacket {
        bytes: charge.bytes,
        sent_at: packet.sent_at,
        app_limited: charge.app_limited,
        sent_state: charge.sent_state,
    })
}

/// The ECN counts of an ACK frame as numbers.
fn reported_counts(counts: EcnCounts) -> ReceivedEcnCounts {
    ReceivedEcnCounts {
        ect0: counts.ect0.get().get(),
        ect1: counts.ect1.get().get(),
        ce: counts.ce.get().get(),
    }
}

/// The peer's `ack_delay_exponent`: its default, 3, while its transport
/// parameters are not known or when it left it out (RFC 9000 §18.2).
fn peer_ack_delay_exponent<L, I>(peer: &PeerTransportParameters<TransportParameterSlots<L>>) -> u64
where
    L: ParametersOf<TransportParameterSpace>,
    TransportParameterSlots<L>: Lookup<Option<AckDelayExponent>, I>,
{
    let exponent = peer
        .known()
        .and_then(|slots| *Lookup::<Option<AckDelayExponent>, I>::get(slots))
        .unwrap_or_default();
    exponent.get().get()
}

/// The ACK Delay of `frame` as a duration: the field times 2 to the power
/// of `exponent`, in microseconds (RFC 9000 §19.3); a delay beyond what a
/// `u64` of microseconds holds saturates.
fn ack_delay(frame: &AckFrame, exponent: u64) -> Duration {
    let field = frame.ack_delay().get().get();
    // the exponent is at most 20 (RFC 9000 §18.2), which the parameter
    // checks when it is read
    let scale = 1u64.checked_shl(u32::try_from(exponent).unwrap_or(u32::MAX));
    Duration::from_micros(scale.map_or(u64::MAX, |scale| field.saturating_mul(scale)))
}
