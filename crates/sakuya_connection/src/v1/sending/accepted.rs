//! Enter the packets the link accepted into the journals and loss detection.

use core::{ops::Add, time::Duration};

use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    congestion::RemovedPacket,
    loss_detection::LossDetectionState,
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaceState, PacketNumberSpaces},
    send_journals::SendJournals,
};

use crate::v1::{datagram_batch::BatchedDatagram, ecn::LinkPathEcnState};

use super::{packets_of, removed_packet};

type Flight<Sealed, State> = BatchedDatagram<Sealed, Sealed, Sealed, State>;

pub(super) struct Accepted<S> {
    pub(super) sent: bool,
    pub(super) ack_eliciting: bool,
    pub(super) retired: Vec<RemovedPacket<S>>,
    marked: Vec<(PacketNumberSpaceKind, EcnMarking)>,
}

impl<S> Accepted<S> {
    pub(super) fn mark_numbers(&self, numbers: &mut PacketNumberSpaces<PacketNumberSpaceState>) {
        for &(space, marking) in &self.marked {
            if let Some(numbers) = numbers.get_mut(space) {
                numbers.marked_sent(marking);
            }
        }
    }
}

pub(super) fn accept_records<I, J, Summary, Link, S, Ls>(
    journals: &mut PacketNumberSpaces<J>,
    mut detections: Option<&mut PacketNumberSpaces<LossDetectionState<I, S, Ls>>>,
    mut ecn: Option<&mut LinkPathEcnState<I>>,
    datagrams: impl IntoIterator<Item = Flight<J::SealedPacket, S>>,
    at: I,
    zero_rtt_rejected: bool,
) -> Accepted<S>
where
    I: Ord + Copy + Add<Duration, Output = I>,
    J: SendJournals<Summary, I, Link>,
{
    let mut accepted = Accepted {
        sent: false,
        ack_eliciting: false,
        retired: Vec::new(),
        marked: Vec::new(),
    };
    for datagram in datagrams {
        accepted.sent = true;
        let early_rejected = zero_rtt_rejected && datagram.carries_zero_rtt();
        for (space, packet) in packets_of(datagram) {
            let journal = journals
                .get_mut(space)
                .filter(|_| !(early_rejected && space == PacketNumberSpaceKind::ApplicationData));
            let Some(journal) = journal else {
                accepted
                    .retired
                    .extend(packet.in_flight.map(removed_packet));
                continue;
            };
            let record = journal.sent(packet.sealed, at);
            accepted.ack_eliciting |= record.ack_eliciting;
            if record.ecn != EcnMarking::NotEct {
                accepted.marked.push((space, record.ecn));
            }
            if let Some(detection) = detections.as_mut().and_then(|spaces| spaces.get_mut(space)) {
                detection.accept(
                    record.number,
                    at,
                    record.ack_eliciting,
                    record.pmtu_probe,
                    packet.in_flight,
                );
                if let Some(ecn) = ecn.as_mut() {
                    ecn.on_accepted(space, record.ecn);
                }
            }
        }
    }
    accepted
}
