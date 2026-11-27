//! The driver contribution that writes planned frames.

use core::sync::atomic::{AtomicU8, Ordering};

use nitori_driver::{
    capability::{Contributed, ContributionNeeds, DispatchSum},
    id::Numbered,
    need::{Pos, View},
};

use crate::{
    feedback::InjectSummary,
    send_strategy::FrameSourceSet,
    write::{ClassOfSource, OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

use super::{FrameSource, PartsFrameSources};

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
}

#[cfg(feature = "test-util")]
#[derive(Clone, Copy)]
pub(crate) struct FrameWriteEvents(u8);

/// Records changes while the plan holds the planner. The atomic byte
/// keeps the packet argument's existing thread-safety bounds.
#[derive(Default)]
pub(crate) struct FrameWriteRecorder(AtomicU8);

impl FrameWriteRecorder {
    fn record(&self, event: FrameWriteEvent) {
        self.0.fetch_or(1 << event as u8, Ordering::Relaxed);
    }

    #[cfg(feature = "test-util")]
    pub(crate) fn into_events(self) -> FrameWriteEvents {
        FrameWriteEvents(self.0.into_inner())
    }
}

#[cfg(feature = "test-util")]
impl FrameWriteEvents {
    pub(crate) fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub(crate) fn contains(self, event: FrameWriteEvent) -> bool {
        self.0 & (1 << event as u8) != 0
    }
}

/// The open packet in the position the filling code chose for an item.
/// Giving it to a source sets that source's class and keeps its position.
///
/// ```compile_fail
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
    events: Option<&'a FrameWriteRecorder>,
}

impl<'a, W: PacketWriting, P: PacketPosition> PacketForFrameSource<'a, W, P> {
    pub(crate) fn new(packet: OpenPacket<W, ClassOfSource, P>, token: &'a W::FillToken) -> Self {
        Self {
            packet,
            token,
            events: None,
        }
    }

    #[cfg(feature = "test-util")]
    pub(crate) fn recording(mut self, events: Option<&'a FrameWriteRecorder>) -> Self {
        self.events = events;
        self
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
            events.record(event);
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

/// The parts' frame writers at the node filling a packet.
pub type SupplyFrameNeeds<Q> = Contributed<FrameWriters, Q>;

/// Give a planned frame item to its part, preserving the filling code's
/// packet position.
pub fn supply_frame<'a, P, Q, K, W, Position, I>(
    mut writers: View<'_, SupplyFrameNeeds<Q>, I>,
    item: <PartsFrameSources<K, P> as FrameSourceSet>::Item<'a>,
    packet: OpenPacket<W, ClassOfSource, Position>,
    token: &W::FillToken,
) -> Supplied<W, ClassOfSource, Position>
where
    PartsFrameSources<K, P>: FrameSourceSet,
    Q: ContributionNeeds<FrameWriters>,
    W: PacketWriting,
    Position: PacketPosition,
    I: Pos,
    Q: for<'f> DispatchSum<
            FrameWriters,
            <PartsFrameSources<K, P> as FrameSourceSet>::Item<'a>,
            PacketForFrameSource<'f, W, Position>,
            Supplied<W, ClassOfSource, Position>,
        >,
{
    writers.dispatch_sum(item, PacketForFrameSource::new(packet, token))
}
