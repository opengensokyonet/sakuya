//! The kinds of node of a connection's tree as the nitori driver runs it,
//! and the requests each kind handles.
//!
//! The connection is the root. Under it are the established layer (at most
//! one), the entries of the logical links by link and the logical paths by
//! key; under a logical path are its link paths by link, each linked to
//! the connection's entry of its own link; under a link path is its
//! recovery layer (at most one). The entry of a logical link is built with
//! the first link path over it and ends after the last
//! ([`ByOwnKey`]).
//!
//! Every kind is generic over the choices `T` and the list of parts `L`:
//! the key of a logical path follows from the parts
//! ([`PathKey`](crate::share::PathKey)), the identity of a link and the
//! instants of a link path's role from the choices.
//!
//! A kind handles the requests for its own subtree: the connection adds
//! and ends the established layer and the logical paths, and ends itself;
//! a logical path adds and ends its link paths and moves a recovery layer
//! between them; a link path adds and ends its recovery layer. A request
//! that does not fit the structure, such as one for a link path whose
//! logical path is gone, is dropped.
//!
//! This module is the structure of the nitori driver; it stands beside
//! [`layer`](crate::layer) and [`request`](crate::request), the old
//! driver's, until the connection moves.
use core::{marker::PhantomData, time::Duration};

use frunk_core::{HList, hlist::HNil};
use nitori_driver::{
    request::{Edit, Editor, Request},
    structure::{AtMostOne, ByOwnKey, Child, LinkedStart, NodeKind, SlotVec},
};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    layer::EstablishedEnd,
    role::LinkPathRole,
    share::{LogicalPathKeys, PathKey},
};

/// The connection: the root.
pub struct Connection<T, L>(PhantomData<fn() -> (T, L)>);
/// The entry of a logical link: one for each logical link the connection
/// uses, built with its first link path and ended after its last.
pub struct LinkEntry<T, L>(PhantomData<fn() -> (T, L)>);
/// A logical path.
pub struct LogicalPath<T, L>(PhantomData<fn() -> (T, L)>);
/// A link path: a logical path over one logical link.
pub struct LinkPath<T, L>(PhantomData<fn() -> (T, L)>);
/// The established layer: a child of the connection, at most one, with
/// what the connection has once the peer's transport parameters are
/// known, until it starts closing.
pub struct Established<T, L>(PhantomData<fn() -> (T, L)>);
/// The recovery layer: a child of a link path, at most one, with the link
/// path's loss recovery while the link path is in use.
pub struct Recovery<T, L>(PhantomData<fn() -> (T, L)>);

impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for Connection<T, L> {
    type Children = HList![
        Child<Established<T, L>, AtMostOne>,
        Child<LinkEntry<T, L>, SlotVec<LinkIdOf<T>>>,
        Child<LogicalPath<T, L>, SlotVec<PathKey<L>>>,
    ];
    type Linked = HNil;
    type Request = ConnectionRequest<PathKey<L>>;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for LinkEntry<T, L> {
    type Children = HNil;
    type Linked = HNil;
    /// The connection's clone of the logical link, from the first link
    /// path over it.
    type Start = T::Link;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for LogicalPath<T, L> {
    type Children = HList![Child<LinkPath<T, L>, SlotVec<LinkIdOf<T>>>];
    type Linked = HNil;
    type Request = LogicalPathRequest<LinkIdOf<T>, T::Link, InstantOf<T>>;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for LinkPath<T, L> {
    type Children = HList![Child<Recovery<T, L>, AtMostOne>];
    type Linked = HList![ByOwnKey<LinkEntry<T, L>>];
    type Start = LinkPathStart<T::Link, InstantOf<T>>;
    type Request = LinkPathRequest;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> LinkedStart<LinkEntry<T, L>>
    for LinkPath<T, L>
{
    fn linked_start(start: &mut LinkPathStart<T::Link, InstantOf<T>>) -> T::Link {
        // Invariant: the entry is built once, with the first link path over
        // its link, from that link path's start, which carries the clone.
        start
            .link
            .take()
            .expect("the first link path over a link carries the link's clone")
    }
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for Established<T, L> {
    type Children = HNil;
    type Linked = HNil;
    type EndReason = EstablishedEnd;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for Recovery<T, L> {
    type Children = HNil;
    type Linked = HNil;
    type Start = RecoveryStart;
}

/// What a link path starts from, which whoever asks for it gives; its
/// logical path and its logical link are its keys.
///
/// `Lk` is the link type, `I` an instant of the connection's clock.
#[derive(Clone, Debug)]
pub struct LinkPathStart<Lk, I> {
    /// The connection's clone of the logical link, moved into the entry of
    /// the logical link when this link path is the first over it, and
    /// dropped when the entry is there already.
    pub link: Option<Lk>,
    /// The role the link path starts in: [`LinkPathRole::Active`] for the
    /// connection's first link path, which the handshake runs over.
    pub role: LinkPathRole<I>,
    /// Whether the peer, on this link path, uses another of this side's
    /// connection IDs than on the link path it came from; when it does
    /// not, RFC 9000 §9.5 lets this side keep its connection ID towards the
    /// new remote address. `false` for the connection's first link path.
    pub peer_switched_local_id: bool,
}

/// What the recovery layer of a link path starts from.
#[derive(Clone, Debug, Default)]
pub struct RecoveryStart {
    /// The RTT measured before the layer is built: for a link path whose
    /// new address was validated, the interval between sending a
    /// PATH_CHALLENGE and receiving its PATH_RESPONSE on it (RFC 9002
    /// §6.2.2); `None` for the connection's first link path.
    pub initial_rtt: Option<Duration>,
}

/// What the connection is asked: its logical paths and its established
/// layer added and ended, or itself ended. `K` is the key of a logical
/// path.
#[derive(Clone, Debug)]
pub enum ConnectionRequest<K> {
    /// Build the logical path kept under the key.
    AddLogicalPath(K),
    /// End the logical path kept under the key, and its link paths.
    EndLogicalPath(K),
    /// Build the established layer.
    AddEstablished,
    /// End the established layer: the connection closes, drains or ends.
    EndEstablished,
    /// The server rejected the client's 0-RTT: end the established layer,
    /// whose end actions are told [`EstablishedEnd::ZeroRttRejected`], and
    /// build a new one in its place at once, so that nothing in between
    /// sees the handshake completed with the rejected layer still there.
    /// Without an established layer it builds none.
    RebuildEstablished,
    /// End the connection: every node, from the bottom up, at once.
    EndConnection,
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> Request<Connection<T, L>>
    for ConnectionRequest<PathKey<L>>
{
    fn apply<E: Editor<Connection<T, L>>>(self, mut edit: Edit<'_, E, Connection<T, L>>) {
        // A request that does not fit the structure is dropped.
        let _ = match self {
            Self::AddLogicalPath(key) => edit.add::<LogicalPath<T, L>, _>(key, ()).is_ok(),
            Self::EndLogicalPath(key) => edit.end::<LogicalPath<T, L>, _>(&key, ()).is_ok(),
            Self::AddEstablished => edit.add::<Established<T, L>, _>((), ()).is_ok(),
            Self::EndEstablished => edit
                .end::<Established<T, L>, _>(&(), EstablishedEnd::ConnectionClosed)
                .is_ok(),
            Self::RebuildEstablished => edit
                .replace::<Established<T, L>, _>((), (), EstablishedEnd::ZeroRttRejected)
                .is_ok(),
            Self::EndConnection => edit.end_self(()).is_ok(),
        };
    }
}

/// What a logical path is asked: its link paths added and ended, and a
/// recovery layer moved between them. `Id` is the identity of a link
/// ([`LinkIdOf`]), `Lk` the link type, `I` an instant of the connection's
/// clock.
#[derive(Clone, Debug)]
pub enum LogicalPathRequest<Id, Lk, I> {
    /// Build the link path over the link, starting from the start; the
    /// entry of its logical link is built with the first link path over
    /// it, and takes the clone of the link from the start.
    AddLinkPath(Id, LinkPathStart<Lk, I>),
    /// End the link path over the link; the entry of its logical link ends
    /// after the last link path over it.
    EndLinkPath(Id),
    /// Move the recovery layer of the link path over `from`, by value, to
    /// the link path over `to`, which has none.
    MoveRecovery {
        /// The logical link of the link path it is on.
        from: Id,
        /// The logical link of the link path it goes to.
        to: Id,
    },
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> Request<LogicalPath<T, L>>
    for LogicalPathRequest<LinkIdOf<T>, T::Link, InstantOf<T>>
{
    fn apply<E: Editor<LogicalPath<T, L>>>(self, mut edit: Edit<'_, E, LogicalPath<T, L>>) {
        // A request that does not fit the structure is dropped.
        let _ = match self {
            Self::AddLinkPath(link, start) => edit.add::<LinkPath<T, L>, _>(link, start).is_ok(),
            Self::EndLinkPath(link) => edit.end::<LinkPath<T, L>, _>(&link, ()).is_ok(),
            Self::MoveRecovery { from, to } => edit
                .move_grandchild::<LinkPath<T, L>, _, Recovery<T, L>, _>(&from, &(), &to)
                .is_ok(),
        };
    }
}

/// What a link path is asked: its recovery layer added and ended.
#[derive(Clone, Debug)]
pub enum LinkPathRequest {
    /// Build the recovery layer, starting from the start.
    AddRecovery(RecoveryStart),
    /// End the recovery layer.
    EndRecovery,
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> Request<LinkPath<T, L>>
    for LinkPathRequest
{
    fn apply<E: Editor<LinkPath<T, L>>>(self, mut edit: Edit<'_, E, LinkPath<T, L>>) {
        // A request that does not fit the structure is dropped.
        let _ = match self {
            Self::AddRecovery(start) => edit.add::<Recovery<T, L>, _>((), start).is_ok(),
            Self::EndRecovery => edit.end::<Recovery<T, L>, _>(&(), ()).is_ok(),
        };
    }
}
