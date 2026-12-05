//! What a logical path keeps of a rejected 0-RTT (RFC 9001 §4.6.2, RFC
//! 9002 §6.4).
//!
//! [`ZeroRttRejection`] is a component of each logical path that
//! subscribes to [`ZeroRttRejected`](super::component_events::ZeroRttRejected), which a client's advancing call
//! publishes when its handshake completes and the server had rejected its
//! 0-RTT. Its handler, once:
//!
//! 1. Notes the packet number the Application Data space numbers its next
//!    packet with. Every packet below it is a 0-RTT packet: the 1-RTT keys
//!    to send with are installed in the same lend as the event is
//!    published, so no 1-RTT packet was sealed yet, and none of them was
//!    processed by the server.
//! 2. Takes the records of those packets out of the space's send journals,
//!    on each link path of the logical path, those sealed but not handed
//!    to their link yet among them. The frames whose sources are outside
//!    the established layer, such as NEW_CONNECTION_ID, go back to them as
//!    lost, unless they went back already: the server never processed
//!    them. The frames of the established layer go with the records: their
//!    sources were in the layer that ended for the rejection, and the one
//!    built in its place starts anew (RFC 9001 §4.6.2). The default send
//!    strategy puts nothing but the established layer's frames and PING in
//!    a 0-RTT packet; another may put more there.
//! 3. On each link path with a recovery layer, the outstanding packets of
//!    the space leave the bytes in flight, and the lent congestion
//!    controller hears of them as removed without a signal; the loss time
//!    of the space goes, and its marked packets are no longer outstanding
//!    in the ECN state. The probe timeout's backoff stays: neither RFC
//!    resets it here.
//!
//! A 0-RTT packet sealed before the rejection and handed to its link, or
//! given up, after it has no record any more, and its frames went back
//! with the records: the sending call removes it from the bytes in flight
//! without a signal, as a packet of a retired space.
//!
//! Afterwards an ACK frame that acknowledges a packet below the noted
//! number is [`AckError::RejectedZeroRttPacketAcknowledged`], a
//! PROTOCOL_VIOLATION (RFC 9001 §4.6.2, SHOULD).
//!
//! [`AckError::RejectedZeroRttPacketAcknowledged`]: super::ack::AckError::RejectedZeroRttPacketAcknowledged

use core::ops::RangeInclusive;

use sakuya_wire_v1::packet_number::PacketNumber;

pub(super) mod driver;
#[doc(hidden)]
pub use driver::{
    __nitori_Reaction_RejectEarlyDataOnPaths, __nitori_Reaction_RejectEarlyPacketRecords,
    __nitori_Reaction_ReturnEarlyPacketFrames, EarlyPacketContentsLost, EarlyPacketFeedback,
    RejectEarlyDataOnPaths, RejectEarlyPacketRecords, RejectPathEarlyData, RejectedEarlyPackets,
    ReturnEarlyPacketFrames, take_rejected_early_packets,
};

/// Whether the server rejected this client's 0-RTT, as a logical path
/// keeps it (`ZeroRttRejection`); see the [module documentation](self).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ZeroRttRejection {
    /// No 0-RTT was rejected: a server's logical path, or a client's that
    /// sent no 0-RTT, or whose 0-RTT was accepted, or whose handshake has
    /// not completed yet.
    #[default]
    NotRejected,
    /// The server rejected 0-RTT: every packet number of the Application
    /// Data space below `first_after` was a 0-RTT packet.
    Rejected {
        /// The packet number of the first packet sealed after the
        /// rejection.
        first_after: PacketNumber,
    },
}

impl ZeroRttRejection {
    /// Whether the server rejected 0-RTT.
    pub fn is_rejected(&self) -> bool {
        matches!(self, Self::Rejected { .. })
    }

    /// The smallest packet number of `range` that was a rejected 0-RTT
    /// packet; `None` when the range has none, or no 0-RTT was rejected.
    pub fn rejected_in(&self, range: &RangeInclusive<PacketNumber>) -> Option<PacketNumber> {
        match self {
            Self::Rejected { first_after } if range.start() < first_after => Some(*range.start()),
            Self::NotRejected | Self::Rejected { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn number(n: u32) -> PacketNumber {
        PacketNumber::new(n.into()).unwrap()
    }

    #[test]
    fn a_range_starting_below_the_first_packet_after_the_rejection_acknowledges_0_rtt() {
        let rejected = ZeroRttRejection::Rejected {
            first_after: number(4),
        };
        assert_eq!(
            rejected.rejected_in(&(number(2)..=number(9))),
            Some(number(2))
        );
        assert_eq!(
            rejected.rejected_in(&(number(3)..=number(3))),
            Some(number(3))
        );
        assert_eq!(rejected.rejected_in(&(number(4)..=number(9))), None);
        assert_eq!(
            ZeroRttRejection::NotRejected.rejected_in(&(number(0)..=number(9))),
            None
        );
    }
}
