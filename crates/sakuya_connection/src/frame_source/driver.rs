//! The driver contribution that writes planned frames.

use nitori_driver::{
    capability::{Contributed, DispatchSum, PieceList, PiecesOf},
    id::Numbered,
    need::{Pos, View},
};

use crate::{
    feedback::InjectSummary,
    part::ProtocolContributions,
    send_strategy::FrameSourceSet,
    write::{ClassOfSource, OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

use super::{FrameSource, PartsFrameSources};

/// The contributions that write a composition's planned frames.
#[derive(Numbered)]
pub struct FrameWriters;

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
}

impl<'a, W: PacketWriting, P: PacketPosition> PacketForFrameSource<'a, W, P> {
    pub(crate) fn new(packet: OpenPacket<W, ClassOfSource, P>, token: &'a W::FillToken) -> Self {
        Self { packet, token }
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
    pieces: View<'_, SupplyFrameNeeds<Q>, I>,
    item: <PartsFrameSources<K, P> as FrameSourceSet>::Item<'a>,
    packet: OpenPacket<W, ClassOfSource, Position>,
    token: &W::FillToken,
) -> Supplied<W, ClassOfSource, Position>
where
    PartsFrameSources<K, P>: FrameSourceSet,
    Q: PieceList<FrameWriters>,
    W: PacketWriting,
    Position: PacketPosition,
    I: Pos,
    for<'p, 'f> PiecesOf<'p, Q, FrameWriters>: ProtocolContributions<
            P,
            Protocol: DispatchSum<
                FrameWriters,
                <PartsFrameSources<K, P> as FrameSourceSet>::Item<'a>,
                PacketForFrameSource<'f, W, Position>,
                Supplied<W, ClassOfSource, Position>,
            >,
        >,
{
    pieces
        .into_protocol()
        .dispatch_sum(item, PacketForFrameSource::new(packet, token))
}
