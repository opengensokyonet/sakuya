//! Report and park the results of receiving one packet.

use std::sync::Arc;

use frunk_core::HList;
use nitori_driver::need::{Cap, Mut, Plus, PlusView, Pos, Ref};
use sakuya_link::Link;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::encryption_level::EncryptionLevel;

use crate::{
    clock::{ConnectionChoices, InstantOf},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf,
        close::{
            CloseReasonRecord, LocalCloseCause,
            roles_driver::{BeginClosing, begin_closing},
        },
        component_events::CloseReasonWritten,
        events::{ConnectionEventSink, ConnectionEvents, PacketEvents},
        receive::{DropReason, OpenedPacket, PacketOutcome},
    },
};

use super::{HeldInput, PathInput};

type Record<T, P> = CloseReasonRecord<CloseCauseOf<T, P>>;
type Sink<T, P> = Mut<ConnectionEventSink<EventsOf<T, P>>>;
type ArrivalLink<T> = <T as ConnectionChoices>::Link;
type ReceiveResult<T, P> =
    Result<PacketOutcome<<ArrivalLink<T> as Link>::Payload, ArrivalLink<T>>, ConnectionErrorOf<P>>;
type Finish<T, P> = HList![Mut<PathInput<T>>, Sink<T, P>, Ref<Record<T, P>>, Mut<Record<T, P>>, Cap<CloseReasonWritten>, BeginClosing<T, P>];

/// The input queue, connection's event sink and close state.
pub type FinishReceive<T, P> = Plus<Finish<T, P>>;

/// What a datagram's receiving call does after settling one packet.
#[allow(clippy::large_enum_variant)] // the opened packet keeps ownership in the call
pub enum ReceiveProgress<L: Link> {
    /// Take the next packet.
    Next,
    /// Apply connection migration rules to the packet that was processed.
    Processed {
        /// The packet is non-probing and has the highest received number.
        may_move_peer: bool,
    },
    /// Ask whether to build the path and resume with the opened packet.
    AwaitingLinkPath(OpenedPacket<L>),
    /// Stop the current datagram after recording a connection error.
    Stop,
}

/// Keep packets waiting for keys, report drops, and put the connection
/// into closing immediately after an error.
pub fn finish_receive<T, P, I: Pos>(
    mut needs: PlusView<'_, Finish<T, P>, I>,
    outcome: ReceiveResult<T, P>,
    level: EncryptionLevel,
    at: InstantOf<T>,
    may_build: bool,
) -> ReceiveProgress<T::Link>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
{
    let outcome = match outcome {
        Err(error) => {
            close_for_receive::<T, P, I>(
                needs,
                CloseReason::Local(Arc::new(LocalCloseCause::Connection(error))),
            );
            return ReceiveProgress::Stop;
        }
        Ok(PacketOutcome::AwaitingLinkPath(_))
            if !may_build || needs.take::<Ref<Record<T, P>>, _>().is_written() =>
        {
            PacketOutcome::Dropped(DropReason::NoLinkPath)
        }
        Ok(outcome) => outcome,
    };
    match outcome {
        PacketOutcome::Dropped(reason) => {
            if <EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED
                && let Some(events) = needs.take::<Sink<T, P>, _>().active::<InstantOf<T>>()
            {
                events.packet_dropped(at, Some(level), &reason);
            }
            ReceiveProgress::Next
        }
        PacketOutcome::Held(packet) => {
            needs
                .take::<Mut<PathInput<T>>, _>()
                .hold(HeldInput::Packet(packet));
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

pub(super) fn close_for_receive<T, P, I: Pos>(
    mut needs: PlusView<'_, Finish<T, P>, I>,
    reason: CloseReason<CloseCauseOf<T, P>>,
) where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + 'static,
    EventsOf<T, P>: 'static,
{
    if needs
        .take::<Mut<Record<T, P>>, _>()
        .record(reason)
        .is_some()
    {
        needs.take::<Cap<CloseReasonWritten>, _>().fire(());
        begin_closing::<T, P, _>(needs.take::<BeginClosing<T, P>, _>());
    }
    needs.take::<Mut<PathInput<T>>, _>().use_up();
}
