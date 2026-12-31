//! The driver contribution that writes planned frames.

use core::sync::atomic::{AtomicU8, Ordering};

use nitori_driver::{capability::BranchParts, id::Numbered};

use crate::{
    feedback::InjectSummary,
    send_strategy::PlannedPacketKind,
    write::{ClassOfSource, OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

use super::FrameSource;

/// The contributions that write a composition's planned frames.
#[derive(Numbered)]
pub struct FrameWriters;

/// Pending content that a version 1 frame source consumed.
#[derive(Clone, Copy)]
pub(crate) enum FrameWriteEvent {
    Ack,
    RetireConnectionId,
    HandshakeDone,
    NewConnectionId,
    PathResponse,
    PathChallenge,
    NewToken,
    OneRttPing,
}

#[derive(Clone, Copy)]
pub(crate) struct FrameWriteEvents(u8);

/// Records changes while the plan holds the planner. The atomic byte
/// keeps the packet argument's existing thread-safety bounds.
#[derive(Default)]
pub(crate) struct FrameWriteRecorder(AtomicU8);

#[derive(Clone, Copy)]
pub(crate) struct PacketFrameWrites<'a> {
    recorder: &'a FrameWriteRecorder,
    kind: PlannedPacketKind,
}

impl FrameWriteRecorder {
    pub(crate) fn for_packet(&self, kind: PlannedPacketKind) -> PacketFrameWrites<'_> {
        PacketFrameWrites {
            recorder: self,
            kind,
        }
    }

    fn record(&self, event: FrameWriteEvent) {
        self.0.fetch_or(1 << event as u8, Ordering::Relaxed);
    }

    fn has(&self, event: FrameWriteEvent) -> bool {
        FrameWriteEvents(self.0.load(Ordering::Relaxed)).contains(event)
    }

    pub(crate) fn into_events(self) -> FrameWriteEvents {
        FrameWriteEvents(self.0.into_inner())
    }
}

impl FrameWriteEvents {
    pub(crate) fn contains(self, event: FrameWriteEvent) -> bool {
        self.0 & (1 << event as u8) != 0
    }
}

/// The open packet in the position the filling code chose for an item.
/// Giving it to a source sets that source's class and keeps its position.
///
/// ```compile_fail,E0599
/// use sakuya_connection::{
///     frame_source::driver::PacketForFrameSource,
///     write::{NotLast, PacketWriting},
/// };
///
/// fn move_to_last<W: PacketWriting>(packet: PacketForFrameSource<'_, W, NotLast>) {
///     let _ = packet.make_last();
/// }
/// ```
pub struct PacketForFrameSource<'a, W: PacketWriting, P> {
    packet: OpenPacket<W, ClassOfSource, P>,
    token: &'a W::FillToken,
    events: Option<PacketFrameWrites<'a>>,
}

impl<'a, W: PacketWriting, P: PacketPosition> PacketForFrameSource<'a, W, P> {
    pub(crate) fn new(packet: OpenPacket<W, ClassOfSource, P>, token: &'a W::FillToken) -> Self {
        Self {
            packet,
            token,
            events: None,
        }
    }

    pub(crate) fn recording(mut self, events: Option<PacketFrameWrites<'a>>) -> Self {
        self.events = events;
        self
    }

    pub(crate) fn recording_one_rtt(&self) -> bool {
        self.events
            .is_some_and(|events| events.kind == PlannedPacketKind::OneRtt)
    }

    /// Whether a frame of the kind of `event` was already written into the
    /// datagram.
    pub(crate) fn has_recorded(&self, event: FrameWriteEvent) -> bool {
        self.events.is_some_and(|events| events.recorder.has(event))
    }

    /// Remember a written frame's change until the plan lends its planner back.
    pub(crate) fn supply_reporting<S: FrameSource + ?Sized, I>(
        self,
        source: &mut S,
        item: S::Item<'_>,
        event: FrameWriteEvent,
    ) -> Supplied<W, ClassOfSource, P>
    where
        SummaryOf<W>: InjectSummary<S::Summary, I>,
    {
        let before = self.packet.buffer_len();
        let events = self.events;
        let supplied = self.supply::<S, I>(source, item);
        if let Some(events) = events
            && supplied.buffer_len() > before
        {
            events.recorder.record(event);
        }
        supplied
    }

    /// Give the packet to its frame source with the class of that source.
    pub fn supply<S: FrameSource + ?Sized, I>(
        self,
        source: &mut S,
        item: S::Item<'_>,
    ) -> Supplied<W, ClassOfSource, P>
    where
        SummaryOf<W>: InjectSummary<S::Summary, I>,
    {
        source
            .supply::<W, P, I>(item, self.packet.into_source_class(self.token))
            .into_class_of_source(self.token)
    }

    /// Give the packet back when its source is absent.
    pub fn unchanged(self) -> Supplied<W, ClassOfSource, P> {
        Supplied::Open(self.packet)
    }
}

/// Frame-writing fields and branches declared by the native composition.
#[doc(hidden)]
pub trait FrameWritePlans<P>: 'static {
    type Loan<'a>;
    type Branches: BranchParts<Parts = P>;
}
