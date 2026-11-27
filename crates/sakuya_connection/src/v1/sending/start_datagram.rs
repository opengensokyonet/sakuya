//! Choose a destination ID and the room available to the datagram's plan.

use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_wire_v1::frame::write::FlightClass;

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::datagram::DatagramConnectionId,
    send_strategy::{DatagramLimits, LeadingContent, PacketOverheads, PlannedPacketKind},
    v1::{
        DestinationConnectionIdsOf,
        connection_ids::{ConnectionIdsOf, ResetTokenRegistrarOf},
        state_choices::StateChoices,
    },
};

type Chosen<T> = DatagramConnectionId<
    DestinationConnectionIdsOf<T>,
    ResetTokenRegistrarOf<T>,
    LinkIdOf<T>,
    InstantOf<T>,
>;

pub(super) struct DatagramStart<T: StateChoices> {
    pub chosen: Chosen<T>,
    pub max_len: usize,
    pub in_flight_room: usize,
    pub pmtu_probe: Option<usize>,
    pub probe: bool,
}

pub(super) fn choose_datagram_start<T: StateChoices, Id>(
    ids: &ConnectionIdsOf<T>,
    link: &LinkIdOf<T>,
    limits: DatagramLimits,
    overheads: PacketOverheads,
    shortest: Option<usize>,
    leading: LeadingContent<Id>,
    pending_probe: Option<usize>,
) -> Option<DatagramStart<T>> {
    let leading_overhead = overheads.of(leading.packet)?;
    let pmtu_probe = if leading.leads_probe {
        Some(pending_probe.filter(|&size| size <= limits.pmtu_probe_capacity())?)
    } else {
        None
    };
    let (max_len, in_flight_room) = match pmtu_probe {
        Some(size) => (size, size),
        None => (
            limits.capacity_for(FlightClass::AckOnly),
            limits.capacity_for(FlightClass::InFlight),
        ),
    };
    let shortest = shortest.unwrap_or(0);
    let padded = leading.packet == PlannedPacketKind::Initial
        && (overheads.expands_every_initial || leading.class == FlightClass::InFlight);
    let capacity = pmtu_probe.unwrap_or_else(|| limits.capacity_for(leading.class));
    let chosen = Chosen::<T>::choose_first(ids.destination(), link, |offered| {
        let overhead = leading_overhead + offered.id.len().saturating_sub(shortest);
        (!padded || in_flight_room >= MIN_DATAGRAM_SIZE)
            && capacity >= overhead + leading.min.as_last
    })?;
    let probe = pmtu_probe.is_none()
        && limits.probe_permits > 0
        && limits.congestion_window_left.min(limits.pacing_allowance) < max_len;
    Some(DatagramStart {
        chosen,
        max_len,
        in_flight_room,
        pmtu_probe,
        probe,
    })
}
