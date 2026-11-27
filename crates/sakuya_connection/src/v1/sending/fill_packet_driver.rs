//! Fill a packet using the frame sources contributed by the composition.

use nitori_driver::capability::{DispatchSum, PieceList, PiecesOf};

use crate::{
    frame_source::{
        PartsFrameSources,
        driver::{FrameWriters, PacketForFrameSource},
    },
    part::ProtocolContributions,
    send_strategy::{FrameSourceCursor, FrameSourceSet},
    write::{ClassOfSource, Last, NotLast, OpenPacket, PacketWriting, Supplied},
};

pub use super::fill_packet::PacketItems;
use super::fill_packet::fill_packet_items;

type FrameItem<'a, K, P> = <PartsFrameSources<K, P> as FrameSourceSet>::Item<'a>;

/// Hand each item of the plan to the part that supplied it, using the same
/// position, room, and leading-probe rules as the packet writer.
pub fn fill_contributed_packet<P, Q, K, C, W>(
    open: OpenPacket<W, ClassOfSource, NotLast>,
    fill: &W::FillToken,
    cursor: &mut C,
    writers: PiecesOf<'_, Q, FrameWriters>,
    requires_leading_probe: impl FnMut(bool) -> bool,
) -> (Supplied<W, ClassOfSource, Last>, PacketItems)
where
    Q: PieceList<FrameWriters>,
    PartsFrameSources<K, P>: FrameSourceSet,
    C: FrameSourceCursor<PartsFrameSources<K, P>>,
    W: PacketWriting,
    for<'p, 'a, 'f> PiecesOf<'p, Q, FrameWriters>: ProtocolContributions<
            P,
            Protocol: DispatchSum<
                FrameWriters,
                FrameItem<'a, K, P>,
                PacketForFrameSource<'f, W, NotLast>,
                Supplied<W, ClassOfSource, NotLast>,
            > + DispatchSum<
                FrameWriters,
                FrameItem<'a, K, P>,
                PacketForFrameSource<'f, W, Last>,
                Supplied<W, ClassOfSource, Last>,
            >,
        >,
{
    let mut sources = writers.into_protocol();
    fill_packet_items::<PartsFrameSources<K, P>, _, _, _>(
        open,
        fill,
        cursor,
        &mut sources,
        requires_leading_probe,
        |sources, item, packet| sources.dispatch_sum(item, PacketForFrameSource::new(packet, fill)),
        |sources, item, packet| sources.dispatch_sum(item, PacketForFrameSource::new(packet, fill)),
    )
}
