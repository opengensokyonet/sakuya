//! Record accepted packets, after their frames have been handled.

use nitori_driver::need::{Mut, Pos, Ref, View, WakerOf};
use nitori_driver_timer::TimerTable;
use sakuya_recovery_v1::{
    ack_obligation::{AckDue, AckObligation},
    packet_number_space::PacketNumberSpaceKind,
    receive_journals::{Admission, ReceiveJournals},
};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    dispatch::PacketFacts,
    kind::ConnectionPriority,
    v1::{
        Choices,
        send::shortest_ack_frame,
        spaces::{
            ack_driver::PathAckObligationsOf,
            receive_journals_driver::{AckRangeLimit, PathReceiveJournals},
        },
    },
};

use super::{DropReason, OpenedPacket, owe_ack, record_received, space_of};

/// Inspect arrivals in the logical path's packet number spaces.
pub type AdmitPacketNeeds<T> = Ref<PathReceiveJournals<InstantOf<T>>>;

/// Check the logical path's journals before dispatching a packet's frames.
pub fn admit_packet<I: Copy, V>(
    journals: &PathReceiveJournals<I>,
    packet: &OpenedPacket<impl Sized, impl sakuya_link::Link, V>,
) -> Result<Admission, DropReason> {
    let number = packet.number();
    journals
        .0
        .get(space_of(packet.level()))
        .and_then(|journals| journals.admit(number))
        .ok_or(DropReason::Duplicate { number })
}

/// The path journals and ACK timer needed for recording arrivals.
#[doc(hidden)]
pub type JournalNeeds<T> = ::nitori_driver::nitori_hetero::List![
    Mut<PathReceiveJournals<InstantOf<T>>>,
    Ref<AckRangeLimit>,
    Mut<PathAckObligationsOf<T>>,
    ::nitori_driver::nitori_hetero::List![
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<PathAckObligationsOf<T>>
    ],
];

/// The facts to publish after recording a packet has released the journals.
#[doc(hidden)]
pub struct RecordedPacket {
    pub highest_numbered: bool,
    pub ack_pending_changed: bool,
}

/// Record a packet whose frames all passed dispatch.
pub fn record_packet<T, I, V>(
    fields: View<'_, JournalNeeds<T>, I>,
    packet: &OpenedPacket<impl Sized, T::Link, V>,
    admission: Admission,
    facts: &PacketFacts,
) -> RecordedPacket
where
    T: Choices<Clock: 'static>,
    I: Pos,
{
    record_packet_for_migration::<T, I, V>(fields, packet, admission, facts).recorded
}

/// The journal result and the additional case where only a probe has
/// a higher number. Only a peer move at the same local end can use it.
pub(in crate::v1) struct MigrationRecord {
    pub(in crate::v1) recorded: RecordedPacket,
    pub(in crate::v1) reordered_move: bool,
}

impl MigrationRecord {
    pub(in crate::v1) const UNRECORDED: Self = Self {
        recorded: RecordedPacket {
            highest_numbered: false,
            ack_pending_changed: false,
        },
        reordered_move: false,
    };
}

pub(in crate::v1) fn record_packet_for_migration<T, I, V>(
    ::nitori_driver::nitori_hetero::list_pat![path, max_ranges, acks, timer]: View<
        '_,
        JournalNeeds<T>,
        I,
    >,
    packet: &OpenedPacket<impl Sized, T::Link, V>,
    admission: Admission,
    facts: &PacketFacts,
) -> MigrationRecord
where
    T: Choices<Clock: 'static>,
    I: Pos,
{
    let at = packet.arrival().at();
    let ecn = packet.arrival().ecn();
    let space = space_of(packet.level());
    let Some(journals) = path.0.get_mut(space) else {
        return MigrationRecord::UNRECORDED;
    };
    // A due ACK in this space is the same planning input while its minimum
    // length stays the same. Its ranges still change in the journals.
    let before = acks
        .spaces
        .get(space)
        .and_then(|ack| due_ack_len(ack, journals));
    let (highest_numbered, run_below) = record_received(journals, admission, at, ecn, max_ranges.0);
    let ack_pending_changed = acks.spaces.get_mut(space).is_some_and(|ack| {
        owe_ack(ack, packet.number(), at, ecn, facts, run_below);
        due_ack_len(ack, journals) != before
    });
    acks.update_timer::<<T as ConnectionChoices>::Clock>(timer);
    let highest_non_probing = space == PacketNumberSpaceKind::ApplicationData
        && facts.is_non_probing()
        && path.record_non_probing(packet.number());
    MigrationRecord {
        recorded: RecordedPacket {
            highest_numbered,
            ack_pending_changed,
        },
        reordered_move: highest_non_probing && !highest_numbered,
    }
}

fn due_ack_len<I: Copy>(
    ack: &impl AckObligation<I>,
    journals: &ReceiveJournals<I>,
) -> Option<usize> {
    if matches!(ack.due(), AckDue::Now) {
        shortest_ack_frame(journals)
    } else {
        None
    }
}
