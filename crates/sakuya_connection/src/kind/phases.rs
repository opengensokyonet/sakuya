//! The connection's nested lifetimes, kept apart from the paths that
//! can still receive or answer a close after the open node has ended.

use nitori_driver::{
    driver::{Edit, HandlerFor},
    structure::{AtMostOne, KeyAddress, NodeKind},
};
use nitori_hetero::{List, list::List0};

use super::{BeforeDraining, Connection, ConnectionPriority, Established, Handshake, Open};
use crate::{
    clock::ConnectionChoices, layer::EstablishedEnd, share::LogicalPathKeys, start::PartStarts,
};

impl<T: ConnectionChoices, L: LogicalPathKeys + PartStarts<T, L> + 'static> NodeKind
    for BeforeDraining<T, L>
{
    type Children = List![AtMostOne<Open<T, L>>];
}

impl<T: ConnectionChoices, L: LogicalPathKeys + PartStarts<T, L> + 'static> NodeKind
    for Open<T, L>
{
    type Start = L::OpenStarts;
    type Children = List![AtMostOne<Handshake<T, L>>, AtMostOne<Established<T, L>>];
}

impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for Handshake<T, L> {
    type Children = List0;
}

impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for Established<T, L> {
    type Children = List0;
    type EndReason = EstablishedEnd;
}

impl<T, L> Open<T, L>
where
    T: ConnectionChoices,
    L: LogicalPathKeys + PartStarts<T, L> + 'static,
{
    /// The open node's address, absent after closing or draining begins.
    pub fn at() -> KeyAddress<Connection<T, L>, Self> {
        KeyAddress::below::<BeforeDraining<T, L>, _, _>((), KeyAddress::child::<Self, _>(()))
    }
}

impl<T, L> Established<T, L>
where
    T: ConnectionChoices,
    L: LogicalPathKeys + PartStarts<T, L> + 'static,
{
    /// Where the current established layer lives. A handle must also
    /// check the layer ID, since rejecting 0-RTT replaces it at this address.
    pub fn at() -> KeyAddress<Connection<T, L>, Self> {
        KeyAddress::below::<BeforeDraining<T, L>, _, _>(
            (),
            KeyAddress::below::<Open<T, L>, _, _>((), KeyAddress::child::<Self, _>(())),
        )
    }
}

pub(super) fn start<T, L, P>(
    edit: &mut Edit<'_, Connection<T, L>, P>,
    start: <Open<T, L> as NodeKind>::Start,
) where
    T: ConnectionChoices,
    L: LogicalPathKeys + PartStarts<T, L> + 'static,
    P: HandlerFor<Connection<T, L>, Connection<T, L>, ConnectionPriority>,
{
    edit.add_at::<BeforeDraining<T, L>, _>((), (), ConnectionPriority::Normal)
        .expect("the phases start once");
    let mut sending = edit
        .child::<BeforeDraining<T, L>, _>(&())
        .expect("the connection just started its first child");
    sending
        .add_at::<Open<T, L>, _>((), start, ConnectionPriority::Normal)
        .expect("a new connection has no open node yet");
    let mut open = sending
        .child::<Open<T, L>, _>(&())
        .expect("the open node was just added");
    open.add_at::<Handshake<T, L>, _>((), (), ConnectionPriority::Normal)
        .expect("a new open node has no handshake yet");
}

pub(super) enum OpenRequest {
    EndHandshake,
    AddEstablished,
    RebuildEstablished,
    EndEstablished,
}

pub(super) fn apply<T, L, P>(edit: &mut Edit<'_, Connection<T, L>, P>, request: OpenRequest)
where
    T: ConnectionChoices,
    L: LogicalPathKeys + PartStarts<T, L> + 'static,
    P: HandlerFor<Connection<T, L>, Connection<T, L>, ConnectionPriority>,
{
    // A close can overtake a request made in the same loan. Nothing
    // after it may recreate an open node or any of its children.
    let Some(mut sending) = edit.child::<BeforeDraining<T, L>, _>(&()) else {
        return;
    };
    let Some(mut open) = sending.child::<Open<T, L>, _>(&()) else {
        return;
    };
    match request {
        OpenRequest::EndHandshake => open.end::<Handshake<T, L>, _>(&(), ()),
        OpenRequest::AddEstablished => open
            .add_at::<Established<T, L>, _>((), (), ConnectionPriority::Normal)
            .expect("established layer already exists"),
        OpenRequest::EndEstablished => {
            open.end::<Established<T, L>, _>(&(), EstablishedEnd::ConnectionClosed);
        }
        OpenRequest::RebuildEstablished => {
            open.replace_at::<Established<T, L>, _>(
                (),
                (),
                EstablishedEnd::ZeroRttRejected,
                ConnectionPriority::Normal,
            )
            .expect("a rebuild request needs the established layer it replaces");
        }
    }
}
