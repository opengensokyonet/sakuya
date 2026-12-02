//! The kinds of node of a connection's tree as the nitori driver runs it,
//! and the requests each kind handles.
//!
//! The connection is the root. Under it are the established layer (at most
//! one), the entries of the logical links by link and the logical paths by
//! key. A logical path keeps its link paths by link, and a link path keeps
//! at most one recovery layer. The connection creates a logical link's
//! entry before the first path over that link and releases the entry when
//! no path uses it.
//!
//! Every kind is generic over the choices `T` and the list of parts `L`:
//! the key of a logical path follows from the parts
//! ([`PathKey`]), the identity of a link and the
//! instants of a link path's role from the choices.
//!
//! A kind handles the requests for its own subtree: the connection adds
//! and ends the established layer and logical paths, adds link paths,
//! releases unused link entries, and ends itself. A logical path ends
//! its link paths and moves a recovery layer
//! between them; a link path adds and ends its recovery layer. A request
//! that does not fit the structure, such as one for a link path whose
//! logical path is gone, is dropped. A new logical path starts its calls
//! at receive priority; other children start at normal priority.
//!
//! This module is the structure of the nitori driver; it stands beside
//! [`layer`](crate::layer) and [`request`](crate::request), the old
//! driver's, until the connection moves.
use core::{marker::PhantomData, time::Duration};

use nitori_driver::{
    driver::{Edit, HandlerFor},
    id::Numbered,
    need::{OwnKey, Pos, Requests, View},
    react::{NodeEnding, Reaction},
    request::{HandleRequest, NodeRequest},
    structure::{AtMostOne, Child, KeyAddress, NodeKind, SlotVec},
};
use nitori_driver_timer::TimerCallPriority;
#[cfg(feature = "test-util")]
use sakuya_link::Link;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    layer::EstablishedEnd,
    role::LinkPathRole,
    share::{LogicalPathKeys, PathKey},
    start::{ConnectionStartOf, PartStarts},
};

/// The order in which a connection's driver handles ready work.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConnectionPriority {
    /// Sending, advancing the handshake, and other ordinary work.
    Normal,
    /// The root's timer call and components woken for their deadlines.
    Timer,
    /// Processing received datagrams, which can move a deadline.
    Receive,
}

impl TimerCallPriority for ConnectionPriority {
    const TIMER_CALL: Self = Self::Timer;
}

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

mod numbers {
    use super::Numbered;

    // A composition uses the same choices and parts for all six kinds.
    // Each of its kinds has a number independent of those parameters.
    macro_rules! number_kinds {
        ($($kind:ident),* $(,)?) => {$(
            #[derive(Numbered)]
            pub struct $kind;

            impl<T, L> Numbered for super::$kind<T, L> {
                type Number = <$kind as Numbered>::Number;
            }
        )*};
    }

    number_kinds!(
        Connection,
        LinkEntry,
        LogicalPath,
        LinkPath,
        Established,
        Recovery
    );
}

impl<T: ConnectionChoices, L: LogicalPathKeys + PartStarts<T, L> + 'static> NodeKind
    for Connection<T, L>
{
    type Children = ::nitori_driver::nitori_hetero::List![
        Child<Established<T, L>, AtMostOne>,
        Child<LinkEntry<T, L>, SlotVec<LinkIdOf<T>>>,
        Child<LogicalPath<T, L>, SlotVec<PathKey<L>>>,
    ];
    type Start = ConnectionStartOf<T, L>;
    type Request = ConnectionRequest<PathKey<L>, LinkIdOf<T>, T::Link, InstantOf<T>>;
    type Handler = Self;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for LinkEntry<T, L> {
    type Children = ::nitori_driver::nitori_hetero::list::List0;
    /// The connection's clone of the logical link, from the first link
    /// path over it, taken once by the entry's link component.
    type Start = Option<T::Link>;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for LogicalPath<T, L> {
    type Children =
        ::nitori_driver::nitori_hetero::List![Child<LinkPath<T, L>, SlotVec<LinkIdOf<T>>>];
    type Request = LogicalPathRequest<LinkIdOf<T>>;
    type Handler = Self;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for LinkPath<T, L> {
    type Children = ::nitori_driver::nitori_hetero::List![Child<Recovery<T, L>, AtMostOne>];
    type Start = LinkPathStart<T::Link, InstantOf<T>>;
    type Request = LinkPathRequest;
    type Handler = Self;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for Established<T, L> {
    type Children = ::nitori_driver::nitori_hetero::list::List0;
    type EndReason = EstablishedEnd;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for Recovery<T, L> {
    type Children = ::nitori_driver::nitori_hetero::list::List0;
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

/// Structural changes handled by the connection. `K` is the key of a
/// logical path, `Id` identifies a logical link, `Lk` is the type of the
/// link and `I` is an instant of the connection's clock.
#[derive(Clone, Debug)]
pub enum ConnectionRequest<K, Id, Lk, I> {
    /// Build the logical path kept under the key.
    AddLogicalPath(K),
    /// End the logical path kept under the key, and its link paths.
    EndLogicalPath(K),
    /// Build a link path, creating its logical link entry first if needed.
    AddLinkPath {
        /// The logical path under which to build the link path.
        path: K,
        /// The logical link that carries the path.
        link: Id,
        /// The link clone, if needed, and the link path's initial state.
        start: LinkPathStart<Lk, I>,
    },
    /// End the link's entry if no remaining link path uses it.
    ReleaseEntryIfUnused(Id),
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
/// The link entries used by the connection's existing link paths.
#[doc(hidden)]
pub struct LinkPathEntries<Id>(PhantomData<fn() -> Id>);

impl<Id: 'static> nitori_driver::need::Need for LinkPathEntries<Id> {
    type View<'a, P: Pos> = Vec<&'a Id>;
}

impl<T: ConnectionChoices, L: LogicalPathKeys + PartStarts<T, L> + 'static>
    HandleRequest<Self, ConnectionPriority> for Connection<T, L>
{
    type Needs = LinkPathEntries<LinkIdOf<T>>;

    fn handle<P: HandlerFor<Self, Self, ConnectionPriority>>(
        mut edit: Edit<'_, Self, P>,
        request: <Self as NodeKind>::Request,
    ) {
        match request {
            ConnectionRequest::AddLogicalPath(key) => {
                let _ = edit.add::<LogicalPath<T, L>, _>(key, (), ConnectionPriority::Receive);
            }
            ConnectionRequest::EndLogicalPath(key) => {
                let _ = edit.end::<LogicalPath<T, L>, _>(&key, ());
            }
            ConnectionRequest::AddLinkPath { path, link, start } => {
                add_link_path(&mut edit, path, link, start);
            }
            ConnectionRequest::ReleaseEntryIfUnused(link) => {
                let in_use = edit.lend(|paths| paths.contains(&&link));
                if !in_use {
                    let _ = edit.end::<LinkEntry<T, L>, _>(&link, ());
                }
            }
            ConnectionRequest::AddEstablished => {
                let _ = edit.add::<Established<T, L>, _>((), (), ConnectionPriority::Normal);
            }
            ConnectionRequest::EndEstablished => {
                let _ = edit.end::<Established<T, L>, _>(&(), EstablishedEnd::ConnectionClosed);
            }
            ConnectionRequest::RebuildEstablished => {
                let _ = edit.replace::<Established<T, L>, _>(
                    (),
                    (),
                    EstablishedEnd::ZeroRttRejected,
                    ConnectionPriority::Normal,
                );
            }
            ConnectionRequest::EndConnection => edit.end_self(()),
        }
    }
}

fn add_link_path<T, L, P>(
    edit: &mut Edit<'_, Connection<T, L>, P>,
    path: PathKey<L>,
    link: LinkIdOf<T>,
    mut start: LinkPathStart<T::Link, InstantOf<T>>,
) where
    T: ConnectionChoices,
    L: LogicalPathKeys + PartStarts<T, L> + 'static,
    P: HandlerFor<Connection<T, L>, Connection<T, L>, ConnectionPriority>,
{
    let Some(mut parent) = edit.child::<LogicalPath<T, L>, _>(&path) else {
        return;
    };
    if parent.child::<LinkPath<T, L>, _>(&link).is_some() {
        return;
    }

    let logical_link = start.link.take();
    if edit.child::<LinkEntry<T, L>, _>(&link).is_none() {
        let Some(logical_link) = logical_link else {
            return;
        };
        if edit
            .add::<LinkEntry<T, L>, _>(link.clone(), Some(logical_link), ConnectionPriority::Normal)
            .is_err()
        {
            return;
        }
    }
    if let Some(mut parent) = edit.child::<LogicalPath<T, L>, _>(&path) {
        let _ = parent.add::<LinkPath<T, L>, _>(link, start, ConnectionPriority::Normal);
    }
}

/// The connection's reaction to a link path ending. The release request
/// runs after the edit, when the connection can check which paths remain.
pub struct ReleaseLinkEntry<T, L>(PhantomData<fn() -> (T, L)>);

impl<T: ConnectionChoices, L: LogicalPathKeys + PartStarts<T, L> + 'static>
    Reaction<NodeEnding<LinkPath<T, L>>> for ReleaseLinkEntry<T, L>
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        OwnKey<LinkIdOf<T>>,
        Requests<NodeRequest<Connection<T, L>, Connection<T, L>>>
    ];

    fn run<P: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![link, requests]: View<'_, Self::Needs, P>,
        _: (),
    ) {
        requests.push(NodeRequest::new(
            KeyAddress::here(),
            ConnectionRequest::ReleaseEntryIfUnused(link),
        ));
    }
}

/// What a logical path is asked: its link paths ended, and a recovery
/// layer moved between them. `Id` identifies a logical link.
#[derive(Clone, Debug)]
pub enum LogicalPathRequest<Id> {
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
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> HandleRequest<Self, ConnectionPriority>
    for LogicalPath<T, L>
{
    type Needs = nitori_hetero::list::List0;

    fn handle<P: HandlerFor<Self, Self, ConnectionPriority>>(
        mut edit: Edit<'_, Self, P>,
        request: LogicalPathRequest<LinkIdOf<T>>,
    ) {
        match request {
            LogicalPathRequest::EndLinkPath(link) => {
                let _ = edit.end::<LinkPath<T, L>, _>(&link, ());
            }
            LogicalPathRequest::MoveRecovery { from, to } => {
                let _ =
                    edit.move_grandchild::<LinkPath<T, L>, _, Recovery<T, L>, _>(&from, &(), &to);
            }
        }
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

/// Requests to build the initial logical path, its active link and recovery.
#[doc(hidden)]
pub type StartInitialPath<T, P> = ::nitori_driver::nitori_hetero::List![
    Requests<NodeRequest<Connection<T, P>, Connection<T, P>>>,
    Requests<NodeRequest<Connection<T, P>, LinkPath<T, P>>>,
];

/// Build the first path and recovery before the driver is first polled.
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub fn start_initial_path<T, P, I: Pos>(
    ::nitori_driver::nitori_hetero::list_pat![root_requests, link_requests]: View<
        '_,
        StartInitialPath<T, P>,
        I,
    >,
    path: PathKey<P>,
    link: T::Link,
) where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    let id = link.id().clone();
    let root = KeyAddress::<Connection<T, P>, Connection<T, P>>::here();
    let active = KeyAddress::<Connection<T, P>, Connection<T, P>>::below::<LogicalPath<T, P>, _, _>(
        path.clone(),
        KeyAddress::<LogicalPath<T, P>, LogicalPath<T, P>>::child::<LinkPath<T, P>, _>(id.clone()),
    );
    root_requests.push(NodeRequest::new(
        root.clone(),
        ConnectionRequest::AddLogicalPath(path.clone()),
    ));
    root_requests.push(NodeRequest::new(
        root,
        ConnectionRequest::AddLinkPath {
            path,
            link: id,
            start: LinkPathStart {
                link: Some(link),
                role: LinkPathRole::Active,
                peer_switched_local_id: false,
            },
        },
    ));
    link_requests.push(NodeRequest::new(
        active,
        LinkPathRequest::AddRecovery(RecoveryStart::default()),
    ));
}

impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> HandleRequest<Self, ConnectionPriority>
    for LinkPath<T, L>
{
    type Needs = nitori_hetero::list::List0;

    fn handle<P: HandlerFor<Self, Self, ConnectionPriority>>(
        mut edit: Edit<'_, Self, P>,
        request: LinkPathRequest,
    ) {
        match request {
            LinkPathRequest::AddRecovery(start) => {
                let _ = edit.add::<Recovery<T, L>, _>((), start, ConnectionPriority::Normal);
            }
            LinkPathRequest::EndRecovery => {
                let _ = edit.end::<Recovery<T, L>, _>(&(), ());
            }
        }
    }
}
