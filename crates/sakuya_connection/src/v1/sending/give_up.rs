//! Enter unaccepted datagrams as packets whose send result is unknown.

use sakuya_recovery_v1::{
    congestion::RemovedPacket,
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaces},
    send_journals::SendJournals,
};

use crate::v1::datagram_batch::{BatchedDatagram, BatchedPacket};

use super::{packets_of, removed_packet};

type Flight<Sealed, State> = BatchedDatagram<Sealed, Sealed, Sealed, State>;

pub(super) struct Unaccepted<S> {
    pub(super) removed: Vec<RemovedPacket<S>>,
    pub(super) unsent_probes: Vec<usize>,
}

pub(super) fn give_up_records<I, J, Summary, Link, S>(
    journals: &mut PacketNumberSpaces<J>,
    datagrams: impl IntoIterator<Item = Flight<J::SealedPacket, S>>,
    retain_until: impl Fn(PacketNumberSpaceKind) -> I,
    early_rejected: bool,
    mut lost: impl FnMut(PacketNumberSpaceKind, &[Summary]),
) -> Unaccepted<S>
where
    J: SendJournals<Summary, I, Link>,
{
    let mut unaccepted = Unaccepted {
        removed: Vec::new(),
        unsent_probes: Vec::new(),
    };
    for datagram in datagrams {
        let rejected = early_rejected && datagram.carries_zero_rtt();
        for (space, packet) in packets_of(datagram) {
            let BatchedPacket { sealed, in_flight } = packet;
            unaccepted.removed.extend(in_flight.map(removed_packet));
            if rejected && space == PacketNumberSpaceKind::ApplicationData {
                continue;
            }
            let Some(journal) = journals.get_mut(space) else {
                continue;
            };
            let record = journal.send_result_unknown(sealed, retain_until(space));
            if record.pmtu_probe {
                unaccepted.unsent_probes.push(record.bytes);
            }
            lost(space, &record.summaries);
        }
    }
    unaccepted
}
