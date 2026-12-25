//! Run the packet filling rules against the planner's cursor.

use crate::{
    send_strategy::{FrameSourceCursor, FrameSourceSet},
    write::{ClassOfSource, Last, NotLast, OpenPacket, PacketWriting, Supplied},
};

/// How the planned items of one packet went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PacketItems {
    /// An item that holds its place wrote nothing: nothing after it goes
    /// into the datagram.
    pub held_place: bool,
    /// An item was not given to its source because its least room did not
    /// fit.
    pub unfit: bool,
}

/// Fill the open packet from the cursor until its frames are settled. The
/// datagram writer can then decide whether another packet will follow.
///
/// An item is the last of the packet when the plan says so, or when what
/// is left takes it as the last frame and no longer with a Length field;
/// it then may close the packet. An item whose least room for its position
/// does not fit is not given to its source: it counts as having written
/// nothing. An item that wrote nothing ends the datagram when it holds its
/// place; one that does not is passed over, and the next goes where it
/// would have, the last position included.
pub(super) fn fill_packet_items<F, C, W, R>(
    mut open: OpenPacket<W, ClassOfSource, NotLast>,
    fill: &W::FillToken,
    cursor: &mut C,
    sources: &mut R,
    mut requires_leading_probe: impl FnMut(bool) -> bool,
    mut supply_not_last: impl for<'a> FnMut(
        &mut R,
        F::Item<'a>,
        OpenPacket<W, ClassOfSource, NotLast>,
    ) -> Supplied<W, ClassOfSource, NotLast>,
    mut supply_last: impl for<'a> FnMut(
        &mut R,
        F::Item<'a>,
        OpenPacket<W, ClassOfSource, Last>,
    ) -> Supplied<W, ClassOfSource, Last>,
) -> (Supplied<W, ClassOfSource, Last>, PacketItems)
where
    F: FrameSourceSet,
    C: FrameSourceCursor<F>,
    W: PacketWriting,
{
    let mut items = PacketItems::default();
    loop {
        let Some(item) = cursor.next() else {
            return (Supplied::Open(open.make_last(fill)), items);
        };
        // If the leading probe writes nothing, neither later content nor
        // padding may be mistaken for a probe of this size.
        let mut probe = requires_leading_probe(item.leads_probe());
        let min = item.min();
        let holds_place = probe || item.holds_place();
        let room = open.room(fill, item.class());
        let last = item.last_in_packet() || (room < min.with_length && room >= min.as_last);
        if !last {
            if room < min.with_length {
                drop(item);
                items.unfit = true;
                if holds_place {
                    items.held_place = true;
                    return (Supplied::Open(open.make_last(fill)), items);
                }
                cursor.pass_over(room);
                continue;
            }
            let before = open.buffer_len();
            let supplied = item.supply(open, |item, packet| supply_not_last(sources, item, packet));
            match supplied {
                Supplied::Open(packet) => {
                    let wrote = packet.buffer_len() > before;
                    open = packet;
                    if !wrote && holds_place {
                        items.held_place = true;
                        return (Supplied::Open(open.make_last(fill)), items);
                    }
                }
                // only a packet in the last position can be closed, so this
                // is not reached; the closed packet is the last all the
                // same
                Supplied::Closed(packet) => return (Supplied::Closed(packet), items),
            }
            continue;
        }
        // the last position: this item, and after it each next one while
        // the one before wrote nothing and did not hold its place
        let mut open = open.make_last(fill);
        let mut item = item;
        loop {
            let min = item.min();
            let holds_place = probe || item.holds_place();
            if open.room(fill, item.class()) >= min.as_last {
                let before = open.buffer_len();
                let supplied = item.supply(open, |item, packet| supply_last(sources, item, packet));
                if supplied.buffer_len() > before {
                    return (supplied, items);
                }
                open = match supplied {
                    Supplied::Open(packet) => packet,
                    Supplied::Closed(packet) => return (Supplied::Closed(packet), items),
                };
            } else {
                drop(item);
                items.unfit = true;
            }
            if holds_place {
                items.held_place = true;
                return (Supplied::Open(open), items);
            }
            let Some(next) = cursor.next() else {
                return (Supplied::Open(open), items);
            };
            probe = requires_leading_probe(next.leads_probe());
            item = next;
        }
    }
}
