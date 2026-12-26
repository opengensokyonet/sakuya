//! Enter the packets the link accepted into the journals and loss detection.

use core::{ops::Add, time::Duration};
use std::collections::VecDeque;

use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    loss_detection::InFlightCharge,
    loss_detection::LossDetectionState,
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaceState, PacketNumberSpaces},
    send_journals::SendJournals,
};
use sakuya_wire_v1::packet_number::PacketNumber;

use crate::v1::{
    datagram_batch::BatchedDatagram, ecn::LinkPathEcnState,
    spaces::send_journals_driver::HandoverJournals,
};

use super::packets_of;

type Flight<Sealed, State> = BatchedDatagram<Sealed, Sealed, Sealed, State>;

pub(super) struct Accepted<S> {
    pub(super) sent: bool,
    pub(super) ack_eliciting: bool,
    pub(super) retired: Vec<InFlightCharge<S>>,
    /// The packets sealed under a recovery layer that is gone: no loss
    /// detection has them.
    pub(super) unwatched: Vec<(PacketNumberSpaceKind, PacketNumber)>,
}

/// The application data packets a link path sent under no recovery layer, as a
/// candidate does, the newest of them. No loss detection has them, so only an
/// acknowledgment or the end of the link path would take their records out,
/// and the peer decides how many there are: each PATH_CHALLENGE it sends is
/// answered with one.
#[derive(Debug, Default)]
pub(in crate::v1) struct UntrackedPackets(VecDeque<PacketNumber>);

impl UntrackedPackets {
    /// How many keep their records. By the default timing a validation
    /// usually sends two challenges of each of its two sizes, and the peer's
    /// own asks for as many answers: eight. The rest is room for a
    /// validation that lasts longer because the active link path is slower.
    /// A validation keeps its challenges itself, so a dropped record costs it
    /// little: only that the acknowledgment of the packet does not let the
    /// validation of the path's ability to carry 1200 bytes go on.
    const LIMIT: usize = 16;

    /// The link accepted `number`. The packet it leaves no room for.
    fn accepted(&mut self, number: PacketNumber) -> Option<PacketNumber> {
        self.0.push_back(number);
        (self.0.len() > Self::LIMIT)
            .then(|| self.0.pop_front())
            .flatten()
    }
}

/// Drop the record of `number`, unless it was settled. A probe that is lost
/// is not sent again for that, so its sources hear nothing; a late
/// acknowledgment finds no record.
fn drop_record<I, J, Summary, Link>(journal: &mut J, number: PacketNumber)
where
    J: SendJournals<Summary, I, Link>,
{
    drop(journal.take_acknowledged(&(number..=number)));
}

/// Take the packet that loss detection forgets, if it does, out of the
/// journals and the marked packets outstanding too. Returns what leaves the
/// bytes in flight with it.
///
/// The packet had only ACK frames, or PADDING with them, and their sources
/// hear nothing of it. The newer packets repeat what it reported, except for
/// an ACK sent for another logical path: if that one is lost, the peer's
/// probes bring it again.
fn forget_excess_non_ack_eliciting<I, J, Summary, Link, S, Ls>(
    journal: &mut J,
    detection: &mut LossDetectionState<I, S, Ls>,
    ecn: Option<&mut LinkPathEcnState<I>>,
    space: PacketNumberSpaceKind,
) -> Option<InFlightCharge<S>>
where
    I: Ord + Copy + Add<Duration, Output = I>,
    J: SendJournals<Summary, I, Link>,
{
    let packet = detection.forget_excess_non_ack_eliciting()?;
    let marked = journal
        .take_acknowledged(&(packet.number..=packet.number))
        .filter(|record| record.ecn != EcnMarking::NotEct)
        .count();
    if let Some(ecn) = ecn {
        ecn.on_left_without_signal(space, u64::try_from(marked).unwrap_or(u64::MAX));
    }
    packet.in_flight
}

/// What the recovery layer that datagrams were sealed under keeps of their
/// packets: loss detection for each packet number space, and ECN.
type LayerRecords<'a, I, S, Ls> = (
    &'a mut PacketNumberSpaces<LossDetectionState<I, S, Ls>>,
    &'a mut LinkPathEcnState<I>,
);

/// Enter a packet that is acknowledged already. Its sequence number separates
/// the packets sent around it, so that their losses are not taken for
/// persistent congestion across an acknowledged packet (RFC 9002 §7.6.2).
pub(in crate::v1) fn accept_acknowledged<I: Ord + Copy + Add<Duration, Output = I>, S, Ls>(
    detection: &mut LossDetectionState<I, S, Ls>,
    number: PacketNumber,
    sent_at: I,
    ack_eliciting: bool,
) {
    detection.accept(number, sent_at, ack_eliciting, false, None);
    drop(detection.take_acknowledged(&(number..=number)));
}

pub(super) fn accept_records<I, J, Summary, Link, S, Ls, Id>(
    journals: &mut HandoverJournals<J, I, Id, Summary, Link>,
    layer: Option<LayerRecords<'_, I, S, Ls>>,
    untracked: &mut UntrackedPackets,
    numbers: &PacketNumberSpaces<PacketNumberSpaceState>,
    datagrams: impl IntoIterator<Item = Flight<J::SealedPacket, S>>,
    at: I,
    zero_rtt_rejected: bool,
) -> Accepted<S>
where
    I: Ord + Copy + Add<Duration, Output = I>,
    J: SendJournals<Summary, I, Link>,
{
    let (mut detections, mut ecn) = layer.unzip();
    let mut accepted = Accepted {
        sent: false,
        ack_eliciting: false,
        retired: Vec::new(),
        unwatched: Vec::new(),
    };
    for datagram in datagrams {
        accepted.sent = true;
        let early_rejected = zero_rtt_rejected && datagram.carries_zero_rtt();
        let layer = datagram.layer();
        let under_layer = layer.is_some();
        for (space, packet) in packets_of(datagram) {
            let journal = journals
                .spaces
                .get_mut(space)
                .filter(|_| !(early_rejected && space == PacketNumberSpaceKind::ApplicationData));
            let Some(journal) = journal else {
                accepted.retired.extend(packet.in_flight);
                continue;
            };
            if under_layer && space == PacketNumberSpaceKind::ApplicationData {
                // The candidate became active, even if its first packet
                // under recovery was already acknowledged.
                for probe in untracked.0.drain(..) {
                    drop_record(journal, probe);
                }
            }
            let record = journal.sent(packet.sealed, at);
            accepted.ack_eliciting |= record.ack_eliciting;
            let number = record.number;
            let largest_acked = numbers
                .get(space)
                .and_then(PacketNumberSpaceState::largest_acked);
            if largest_acked.is_some_and(|largest| number <= largest) {
                if let Some(ecn) = ecn.as_mut() {
                    ecn.on_accepted_after_ack(space, number);
                }
                if let Some(ack_at) = journals.early.ack_at(space, number) {
                    // The receipt gives no usable send time. Release the charge
                    // without a rate sample or a marked packet outstanding.
                    if let Some(detection) =
                        detections.as_mut().and_then(|spaces| spaces.get_mut(space))
                    {
                        accept_acknowledged(detection, number, at, record.ack_eliciting);
                    }
                    journals.early.settle(journal, space, number, ack_at, layer);
                    accepted.retired.extend(packet.in_flight);
                    continue;
                }
            }
            if let Some(detection) = detections.as_mut().and_then(|spaces| spaces.get_mut(space)) {
                detection.accept(
                    number,
                    at,
                    record.ack_eliciting,
                    record.pmtu_probe,
                    packet.in_flight,
                );
                if let Some(ecn) = ecn.as_mut() {
                    ecn.on_accepted(space, record.ecn);
                }
                let forgotten =
                    forget_excess_non_ack_eliciting(journal, detection, ecn.as_deref_mut(), space);
                accepted.retired.extend(forgotten);
            } else if under_layer {
                accepted.unwatched.push((space, number));
            }
            if !under_layer
                && space == PacketNumberSpaceKind::ApplicationData
                && let Some(oldest) = untracked.accepted(number)
            {
                drop_record(journal, oldest);
            }
        }
    }
    accepted
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::datagram_batch::BatchedPacket;
    use crate::v1::spaces::send_journals_driver::PathSendJournals;
    use sakuya_recovery_v1::{
        loss_detection::InFlightCharge,
        send_journals::{DequeSendJournals, PacketSendAttempt},
    };

    /// The link accepts packets with only ACK frames: every other one is
    /// marked, every fourth padded, and none is acknowledged.
    #[test]
    fn a_forgotten_packet_leaves_everything_that_counts_it() {
        let mut journals = PathSendJournals::<_, _, u8, _>::new(PacketNumberSpaces {
            initial: None,
            handshake: None,
            application_data: DequeSendJournals::<Duration, (), u8>::new(),
        });
        let mut detections = PacketNumberSpaces {
            initial: None,
            handshake: None,
            application_data: LossDetectionState::<Duration, (), ()>::new(),
        };
        let mut ecn = LinkPathEcnState::new();
        let marking = |n: u64| match n % 2 {
            0 => EcnMarking::Ect0,
            _ => EcnMarking::NotEct,
        };
        let bytes = |n: u64| (n % 4 == 0).then_some(40 + usize::try_from(n).unwrap());
        let (mut accepted, mut retired) = (0, Vec::new());
        while accepted < 10_000 {
            // the link takes several datagrams at once
            let datagrams: Vec<_> = (accepted..accepted + 10)
                .map(|n| {
                    let mut attempt = journals.spaces.application_data.start_attempt(1);
                    attempt.record_frame((), false, false);
                    BatchedDatagram::with_application_data(BatchedPacket {
                        sealed: attempt.seal(40, false, marking(n)).unwrap(),
                        in_flight: bytes(n).map(|bytes| InFlightCharge {
                            bytes,
                            app_limited: false,
                            path_challenge_past_window: false,
                            sent_state: (),
                        }),
                    })
                })
                .collect();
            accepted += 10;
            let settled = accept_records(
                &mut journals,
                Some((&mut detections, &mut ecn)),
                &mut UntrackedPackets::default(),
                &PacketNumberSpaces {
                    initial: None,
                    handshake: None,
                    application_data: PacketNumberSpaceState::new(),
                },
                datagrams,
                Duration::ZERO,
                false,
            );
            retired.extend(settled.retired.into_iter().map(|packet| packet.bytes));
        }

        let detection = detections.application_data;
        let outstanding: Vec<_> = detection.outstanding().map(|p| p.number.get()).collect();
        let first = outstanding[0];
        assert!(first > 0, "the oldest are forgotten");
        assert_eq!(outstanding, Vec::from_iter(first..accepted));
        let mut journal = journals.spaces.application_data;
        let recorded: Vec<_> = journal.take_link_path(&1).map(|r| r.number.get()).collect();
        assert_eq!(recorded, outstanding);
        let marked = outstanding
            .iter()
            .filter(|n| marking(**n) != EcnMarking::NotEct);
        assert_eq!(ecn.marked_outstanding(), marked.count() as u64);
        assert_eq!(retired, Vec::from_iter((0..first).filter_map(bytes)));
    }

    #[test]
    fn a_packet_acknowledged_early_separates_the_losses_around_it() {
        let mut journals = PathSendJournals::<_, _, u8, _>::new(PacketNumberSpaces {
            initial: None,
            handshake: None,
            application_data: DequeSendJournals::<Duration, (), u8>::new(),
        });
        let mut detections = PacketNumberSpaces {
            initial: None,
            handshake: None,
            application_data: LossDetectionState::<Duration, (), ()>::new(),
        };
        let mut ecn = LinkPathEcnState::new();
        let datagrams: Vec<_> = (0..3)
            .map(|_| {
                let mut attempt = journals.spaces.application_data.start_attempt(1);
                attempt.record_frame((), true, true);
                BatchedDatagram::with_application_data(BatchedPacket {
                    sealed: attempt.seal(40, false, EcnMarking::NotEct).unwrap(),
                    in_flight: Some(InFlightCharge {
                        bytes: 40,
                        app_limited: false,
                        path_challenge_past_window: false,
                        sent_state: (),
                    }),
                })
            })
            .collect();
        let acknowledged = PacketNumber::new(1).unwrap();
        let mut numbers = PacketNumberSpaceState::new();
        numbers.on_ack(acknowledged, acknowledged);
        journals.early.hold(&1);
        journals.early.remember(
            PacketNumberSpaceKind::ApplicationData,
            &[acknowledged..=acknowledged],
            Duration::ZERO,
        );
        let settled = accept_records(
            &mut journals,
            Some((&mut detections, &mut ecn)),
            &mut UntrackedPackets::default(),
            &PacketNumberSpaces {
                initial: None,
                handshake: None,
                application_data: numbers,
            },
            datagrams,
            Duration::ZERO,
            false,
        );
        assert_eq!(settled.retired.len(), 1);
        assert_eq!(journals.early.delivered.len(), 1);
        let detection = detections.application_data;
        let outstanding: Vec<_> = detection
            .outstanding()
            .map(|p| (p.number.get(), p.seq))
            .collect();
        assert_eq!(outstanding, [(0, 0), (2, 2)]);
        assert_eq!(detection.largest_acked_seq(), Some(1));
    }
}
