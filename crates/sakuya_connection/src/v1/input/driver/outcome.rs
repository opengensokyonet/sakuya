//! Apply the result of a received packet to the logical path.

use std::sync::Arc;

use sakuya_link::Link;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::encryption_level::EncryptionLevel;

use crate::{
    clock::{ConnectionChoices, InstantOf},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    protocol::{ProtocolList, VersionOf},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        close::LocalCloseCause,
        receive::{DropReason, OpenedPacket, PacketOutcome, ReceivedPacket},
    },
};

type ArrivalLink<T> = <T as ConnectionChoices>::Link;

pub(super) type ReceiveResult<T, P> =
    Result<PacketOutcome<ArrivalLink<T>, VersionOf<P>>, ConnectionErrorOf<P>>;

/// The queue, event sink and separate close phases used to finish a receive.
#[doc(hidden)]
pub trait ReceiveOutcomePhases<T, P>
where
    T: Choices,
    P: ProtocolList + ConnectionErrorsOf,
{
    fn receive_is_closing(&mut self) -> bool;
    fn report_drop(&mut self, at: InstantOf<T>, level: EncryptionLevel, reason: &DropReason);
    fn hold_packet(&mut self, packet: ReceivedPacket<Box<[u8]>, T::Link, VersionOf<P>>);
    fn write_receive_close(&mut self, reason: CloseReason<CloseCauseOf<T, P>>) -> bool;
    fn notify_receive_close(&mut self);
    fn begin_receive_close(&mut self);
    fn stop_input(&mut self);
}

/// What a datagram's receiving call does after settling one packet.
#[allow(clippy::large_enum_variant)] // the opened packet keeps ownership in the call
pub enum ReceiveProgress<L: Link, V = sakuya_wire_v1::header::V1> {
    /// Take the next packet.
    Next,
    /// Apply connection migration rules to the packet that was processed.
    Processed {
        /// The packet is non-probing and has the highest received number
        /// including probes. The receiving loan also knows when only probes
        /// have higher numbers, enough to move at the same local end.
        may_move_peer: bool,
    },
    /// Ask whether to build the path and resume with the opened packet.
    AwaitingLinkPath(OpenedPacket<Box<[u8]>, L, V>),
    /// Stop the current datagram after recording a connection error.
    Stop,
}

/// Keep packets waiting for keys, report drops, and put the connection
/// into closing immediately after an error.
pub fn finish_receive<T, P>(
    phases: &mut impl ReceiveOutcomePhases<T, P>,
    outcome: ReceiveResult<T, P>,
    level: EncryptionLevel,
    at: InstantOf<T>,
    may_build: bool,
) -> ReceiveProgress<T::Link, VersionOf<P>>
where
    T: Choices<Clock: 'static>,
    P: ProtocolList + LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    let outcome = match outcome {
        Err(error) => {
            close_for_receive::<T, P>(
                phases,
                CloseReason::Local(Arc::new(LocalCloseCause::Connection(error))),
            );
            return ReceiveProgress::Stop;
        }
        Ok(PacketOutcome::AwaitingLinkPath(_)) if !may_build || phases.receive_is_closing() => {
            PacketOutcome::Dropped(DropReason::NoLinkPath)
        }
        Ok(outcome) => outcome,
    };
    match outcome {
        PacketOutcome::Dropped(reason) => {
            phases.report_drop(at, level, &reason);
            ReceiveProgress::Next
        }
        PacketOutcome::Held(packet) => {
            phases.hold_packet(packet);
            ReceiveProgress::Next
        }
        PacketOutcome::Closing => ReceiveProgress::Next,
        PacketOutcome::AwaitingLinkPath(opened) => ReceiveProgress::AwaitingLinkPath(opened),
        PacketOutcome::Processed {
            highest_numbered,
            non_probing,
        } => ReceiveProgress::Processed {
            may_move_peer: highest_numbered && non_probing,
        },
    }
}

pub(super) fn close_for_receive<T, P>(
    phases: &mut impl ReceiveOutcomePhases<T, P>,
    reason: CloseReason<CloseCauseOf<T, P>>,
) where
    T: Choices<Clock: 'static>,
    P: ProtocolList + LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    if phases.write_receive_close(reason) {
        phases.notify_receive_close();
        phases.begin_receive_close();
    }
    phases.stop_input();
}

/// Report a dropped packet to its connection sink, if packet events are active.
#[doc(hidden)]
pub fn report_receive_drop<T, P>(
    sink: &mut crate::v1::events::ConnectionEventSink<crate::v1::EventsOf<T, P>>,
    at: InstantOf<T>,
    level: EncryptionLevel,
    reason: &DropReason,
) where
    T: Choices,
    crate::v1::EventsOf<T, P>: crate::v1::events::PacketEvents<InstantOf<T>, P>,
{
    use crate::v1::events::ConnectionEvents;
    if <crate::v1::EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED
        && let Some(events) = sink.active::<InstantOf<T>>()
    {
        events.packet_dropped(at, Some(level), reason);
    }
}
