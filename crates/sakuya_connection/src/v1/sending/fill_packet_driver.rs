//! Fill a packet using the frame sources contributed by the composition.

use nitori_driver::capability::DispatchByPart;
use nitori_hetero::sum::Sum;

use crate::{
    frame_source::{
        PartsFrameSources,
        driver::{FrameWritePlans, FrameWriteRecorder, PacketForFrameSource},
    },
    send_strategy::{FrameSourceCursor, FrameSourceSet},
    write::{ClassOfSource, Last, NotLast, OpenPacket, PacketWriting, Supplied},
};

#[cfg(not(feature = "test-util"))]
use super::fill_packet::PacketItems;
#[cfg(feature = "test-util")]
pub use super::fill_packet::PacketItems;
use super::fill_packet::fill_packet_items;

type FrameItem<'a, K, P> = <PartsFrameSources<K, P> as FrameSourceSet>::Item<'a>;

/// Hand each item of the plan to the part that supplied it, using the same
/// position, room, and leading-probe rules as the packet writer.
#[cfg(feature = "test-util")]
pub fn fill_contributed_packet<P, Q, K, C, W>(
    open: OpenPacket<W, ClassOfSource, NotLast>,
    fill: &W::FillToken,
    cursor: &mut C,
    mut writers: Q::Loan<'_>,
    requires_leading_probe: impl FnMut(bool) -> bool,
) -> (Supplied<W, ClassOfSource, Last>, PacketItems)
where
    Q: WritePacket<P, K, W>,
    for<'a> PartsFrameSources<K, P>: FrameSourceSet<Item<'a>: Sum>,
    C: FrameSourceCursor<PartsFrameSources<K, P>>,
    W: PacketWriting,
{
    fill_from_sources::<P, K, C, W, Q>(
        open,
        fill,
        cursor,
        &mut writers,
        requires_leading_probe,
        None,
    )
}

/// Frame sources able to use both permitted packet positions.
pub trait WritePacket<P, K, W: PacketWriting>: FrameWritePlans<P>
where
    for<'a> PartsFrameSources<K, P>: FrameSourceSet<Item<'a>: Sum>,
{
    fn write_not_last(
        sources: &mut Self::Loan<'_>,
        item: FrameItem<'_, K, P>,
        packet: PacketForFrameSource<'_, W, NotLast>,
    ) -> Supplied<W, ClassOfSource, NotLast>;

    fn write_last(
        sources: &mut Self::Loan<'_>,
        item: FrameItem<'_, K, P>,
        packet: PacketForFrameSource<'_, W, Last>,
    ) -> Supplied<W, ClassOfSource, Last>;
}

impl<P, K, W, Q> WritePacket<P, K, W> for Q
where
    for<'a> PartsFrameSources<K, P>: FrameSourceSet<Item<'a>: Sum>,
    W: PacketWriting,
    Q: FrameWritePlans<P>,
    Q::Branches: for<'l, 'a, 'f> DispatchByPart<
            Q::Loan<'l>,
            FrameItem<'a, K, P>,
            PacketForFrameSource<'f, W, NotLast>,
            Supplied<W, ClassOfSource, NotLast>,
        > + for<'l, 'a, 'f> DispatchByPart<
            Q::Loan<'l>,
            FrameItem<'a, K, P>,
            PacketForFrameSource<'f, W, Last>,
            Supplied<W, ClassOfSource, Last>,
        >,
{
    fn write_not_last(
        sources: &mut Self::Loan<'_>,
        item: FrameItem<'_, K, P>,
        packet: PacketForFrameSource<'_, W, NotLast>,
    ) -> Supplied<W, ClassOfSource, NotLast> {
        Q::Branches::dispatch(sources, item, packet)
    }

    fn write_last(
        sources: &mut Self::Loan<'_>,
        item: FrameItem<'_, K, P>,
        packet: PacketForFrameSource<'_, W, Last>,
    ) -> Supplied<W, ClassOfSource, Last> {
        Q::Branches::dispatch(sources, item, packet)
    }
}

pub(super) fn fill_from_sources<P, K, C, W, Q>(
    open: OpenPacket<W, ClassOfSource, NotLast>,
    fill: &W::FillToken,
    cursor: &mut C,
    sources: &mut Q::Loan<'_>,
    requires_leading_probe: impl FnMut(bool) -> bool,
    events: Option<&FrameWriteRecorder>,
) -> (Supplied<W, ClassOfSource, Last>, PacketItems)
where
    for<'a> PartsFrameSources<K, P>: FrameSourceSet<Item<'a>: Sum>,
    C: FrameSourceCursor<PartsFrameSources<K, P>>,
    W: PacketWriting,
    Q: WritePacket<P, K, W>,
{
    fill_packet_items::<PartsFrameSources<K, P>, _, _, _>(
        open,
        fill,
        cursor,
        sources,
        requires_leading_probe,
        |sources, item, packet| {
            Q::write_not_last(
                sources,
                item,
                PacketForFrameSource::new(packet, fill).recording(events),
            )
        },
        |sources, item, packet| {
            Q::write_last(
                sources,
                item,
                PacketForFrameSource::new(packet, fill).recording(events),
            )
        },
    )
}
