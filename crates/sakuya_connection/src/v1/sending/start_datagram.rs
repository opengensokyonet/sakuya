//! Choose a destination ID and the room available to the datagram's plan.

use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_wire_v1::frame::write::FlightClass;

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::datagram::{DatagramConnectionId, kept_for_active},
    send_strategy::{DatagramLimits, LeadingContent, PacketOverheads, PlannedPacketKind},
    v1::{
        DestinationConnectionIdStrategyOf, connection_ids::ResetTokenRegistrarOf,
        state_choices::StateChoices,
    },
};

type Chosen<T> = DatagramConnectionId<
    DestinationConnectionIdStrategyOf<T>,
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
    /// Whether it goes in the window of a PATH_CHALLENGE.
    pub as_path_challenge: bool,
}

/// Choose the destination connection ID of the next datagram, and the room
/// its plan has: the plan starts with `leading`, and goes in the window of a
/// PATH_CHALLENGE, without a probe permit, if `as_path_challenge`. `None`
/// when no offered ID leaves room for it. The one
/// [kept for the active link path](kept_for_active), `active`, is not taken
/// for another.
#[allow(
    clippy::too_many_arguments,
    reason = "each is a separate fact read elsewhere"
)]
pub(super) fn choose_datagram_start<T: StateChoices, Id>(
    destination: &DestinationConnectionIdStrategyOf<T>,
    link: &LinkIdOf<T>,
    active: Option<&LinkIdOf<T>>,
    limits: DatagramLimits,
    overheads: PacketOverheads,
    shortest: Option<usize>,
    leading: LeadingContent<Id>,
    as_path_challenge: bool,
    pending_probe: Option<usize>,
) -> Option<DatagramStart<T>> {
    let leading_overhead = overheads.of(leading.packet)?;
    let pmtu_probe = if leading.leads_probe {
        Some(pending_probe.filter(|&size| size <= limits.pmtu_probe_capacity())?)
    } else {
        None
    };
    let max_len = match pmtu_probe {
        Some(size) => size,
        None => limits.capacity_for(FlightClass::AckOnly),
    };
    let (in_flight_room, probe) = match pmtu_probe {
        Some(size) => (size, false),
        // the permits are left to what cannot go without one
        None if as_path_challenge => (
            limits.without_probe_permits().room_beside_path_challenge(),
            false,
        ),
        None => (
            limits.capacity_for(FlightClass::InFlight),
            limits.probe_permits > 0
                && limits.congestion_window_left.min(limits.pacing_allowance) < max_len,
        ),
    };
    let shortest = shortest.unwrap_or(0);
    let padded = leading.packet == PlannedPacketKind::Initial
        && (overheads.expands_every_initial || leading.class == FlightClass::InFlight);
    let capacity = match leading.class {
        FlightClass::AckOnly => max_len,
        FlightClass::InFlight => in_flight_room,
    };
    let kept =
        kept_for_active::<_, ResetTokenRegistrarOf<T>, _, InstantOf<T>>(destination, link, active);
    let chosen = Chosen::<T>::choose_first(destination, link, |offered| {
        if kept == Some(offered.sequence) {
            return false;
        }
        let overhead = leading_overhead + offered.id.len().saturating_sub(shortest);
        (!padded || in_flight_room >= MIN_DATAGRAM_SIZE)
            && capacity >= overhead + leading.min.as_last
    })?;
    Some(DatagramStart {
        chosen,
        max_len,
        in_flight_room,
        pmtu_probe,
        probe,
        as_path_challenge: as_path_challenge && pmtu_probe.is_none(),
    })
}
