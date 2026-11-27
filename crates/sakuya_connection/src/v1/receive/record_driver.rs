//! Record accepted packets, after their frames have been handled.

use frunk_core::{HList, hlist_pat};
use nitori_driver::need::{Cap, Mut, Plus, Pos, Ref, View, WakerOf};
use nitori_driver_timer::TimerTable;
use sakuya_recovery_v1::{
    ack_obligation::{AckDue, AckObligation},
    receive_journals::Admission,
};
use sakuya_wire_v1::{encryption_level::EncryptionLevel, role::Role};

use crate::{
    clock::{ConnectionChoices, InstantOf},
    dispatch::PacketFacts,
    error::ConnectionErrorsOf,
    kind::ConnectionPriority,
    v1::{
        Choices, EventsOf,
        common_choices::CommonSide,
        component_events::AckPendingChanged,
        idle::{IdleTimeout, driver::IdleDeadlineChanged},
        keys::driver::{DiscardInitial, discard_initial},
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
pub fn admit_packet<I: Copy>(
    journals: &PathReceiveJournals<I>,
    packet: &OpenedPacket<impl sakuya_link::Link>,
) -> Result<Admission, DropReason> {
    let number = packet.number();
    journals
        .0
        .get(space_of(packet.level()))
        .and_then(|journals| journals.admit(number))
        .ok_or(DropReason::Duplicate { number })
}

type JournalNeeds<T> = HList![
    Mut<PathReceiveJournals<InstantOf<T>>>,
    Ref<AckRangeLimit>,
    Mut<PathAckObligationsOf<T>>,
    HList![
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<PathAckObligationsOf<T>>
    ],
];

/// The path's journals and ACK obligations, and the shared idle and
/// protection state affected by receiving a packet.
pub type RecordPacketNeeds<T, P> = Plus<
    HList![
        JournalNeeds<T>,
        Cap<AckPendingChanged>,
        Mut<IdleTimeout<InstantOf<T>>>,
        Cap<IdleDeadlineChanged>,
        DiscardInitial<T, P>
    ],
>;

/// Record a packet whose frames all passed dispatch. Returns whether its
/// packet number is higher than any yet processed in its space.
pub fn record_packet<T, P, I>(
    mut needs: View<'_, RecordPacketNeeds<T, P>, I>,
    packet: &OpenedPacket<T::Link>,
    admission: Admission,
    facts: &PacketFacts,
) -> bool
where
    T: Choices<Clock: 'static>,
    P: ConnectionErrorsOf + 'static,
    EventsOf<T, P>: 'static,
    I: Pos,
{
    let at = packet.arrival().at();
    let ecn = packet.arrival().ecn();
    let space = space_of(packet.level());
    let (highest, ack_changed) = {
        let hlist_pat![journals, max_ranges, acks, timer] = needs.take::<JournalNeeds<T>, _>();
        if let Some(journals) = journals.0.get_mut(space) {
            let (highest, run_below) = record_received(journals, admission, at, ecn, max_ranges.0);
            let ack_changed = acks.spaces.get_mut(space).is_some_and(|ack| {
                let due_before = ack.due() == AckDue::Now;
                owe_ack(ack, packet.number(), at, ecn, facts, run_below);
                due_before || ack.due() == AckDue::Now
            });
            acks.update_timer::<<T as ConnectionChoices>::Clock>(timer);
            (highest, ack_changed)
        } else {
            (false, false)
        }
    };
    if ack_changed {
        needs.take::<Cap<AckPendingChanged>, _>().fire(());
    }
    needs
        .take::<Mut<IdleTimeout<InstantOf<T>>>, _>()
        .packet_processed(at);
    needs.take::<Cap<IdleDeadlineChanged>, _>().fire(());
    if <T::Side as CommonSide>::ROLE == Role::Server && packet.level() == EncryptionLevel::Handshake
    {
        discard_initial::<T, P, _>(needs.take::<DiscardInitial<T, P>, _>(), at);
    }
    highest
}
