//! Enter unaccepted datagrams as packets whose send result is unknown.

use sakuya_recovery_v1::{
    loss_detection::InFlightCharge, packet_number_space::PacketNumberSpaceKind,
    send_journals::SendJournals,
};

use crate::v1::{
    datagram_batch::{BatchedDatagram, BatchedPacket},
    spaces::send_journals_driver::HandoverJournals,
};

use super::packets_of;

type Flight<Sealed, State> = BatchedDatagram<Sealed, Sealed, Sealed, State>;

pub(super) struct Unaccepted<S> {
    pub(super) removed: Vec<InFlightCharge<S>>,
    pub(super) unsent_probes: Vec<usize>,
}

pub(super) fn give_up_records<I, J, Summary, Link, S, Id>(
    journals: &mut HandoverJournals<J, I, Id, Summary, Link>,
    datagrams: impl IntoIterator<Item = Flight<J::SealedPacket, S>>,
    now: I,
    retain_until: impl Fn(PacketNumberSpaceKind) -> I,
    early_rejected: bool,
    mut lost: impl FnMut(PacketNumberSpaceKind, &[Summary]),
) -> Unaccepted<S>
where
    I: Copy,
    J: SendJournals<Summary, I, Link>,
{
    let mut unaccepted = Unaccepted {
        removed: Vec::new(),
        unsent_probes: Vec::new(),
    };
    // A link that goes on refusing brings neither an ACK nor a loss timeout
    // to drop the records of the datagrams it refused before.
    for (_, journal) in journals.spaces.iter_mut() {
        journal.discard_expired(now);
    }
    for datagram in datagrams {
        let layer = datagram.layer();
        let rejected = early_rejected && datagram.carries_zero_rtt();
        for (space, packet) in packets_of(datagram) {
            let BatchedPacket { sealed, in_flight } = packet;
            unaccepted.removed.extend(in_flight);
            if rejected && space == PacketNumberSpaceKind::ApplicationData {
                continue;
            }
            let Some(journal) = journals.spaces.get_mut(space) else {
                continue;
            };
            let record = journal.send_result_unknown(sealed, retain_until(space));
            let number = record.number;
            if let Some(at) = journals.early.ack_at(space, number) {
                journals.early.settle(journal, space, number, at, layer);
                continue;
            }
            if record.pmtu_probe {
                unaccepted.unsent_probes.push(record.bytes);
            }
            lost(space, &record.summaries);
        }
    }
    unaccepted
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::spaces::send_journals_driver::PathSendJournals;
    use sakuya_link::EcnMarking;
    use sakuya_recovery_v1::packet_number_space::PacketNumberSpaces;
    use sakuya_recovery_v1::send_journals::{DequeSendJournals, PacketSendAttempt};
    use sakuya_wire_v1::packet_number::PacketNumber;

    #[test]
    fn records_do_not_outlive_their_retention_while_every_datagram_is_given_up() {
        let mut journals = PathSendJournals::<_, _, u8, _>::new(PacketNumberSpaces {
            initial: None,
            handshake: None,
            application_data: DequeSendJournals::<u64, (), u8>::new(),
        });
        for now in [0, 50, 100] {
            let mut attempt = journals.spaces.application_data.start_attempt(1);
            attempt.record_frame((), false, false);
            let datagram = BatchedDatagram::with_application_data(BatchedPacket::<_, ()> {
                sealed: attempt.seal(40, false, EcnMarking::NotEct).unwrap(),
                in_flight: None,
            });
            give_up_records(
                &mut journals,
                [datagram],
                now,
                |_| now + 75,
                false,
                |_, _| {},
            );
        }
        let [first, last] = [0, 2].map(|number| PacketNumber::new(number).unwrap());
        let kept: Vec<_> = journals
            .spaces
            .application_data
            .take_acknowledged(&(first..=last))
            .map(|record| record.number.get())
            .collect();
        assert_eq!(kept, [1, 2]);
    }
}
