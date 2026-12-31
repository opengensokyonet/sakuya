//! The path entry's kinds: the entry itself and its send side, retention and
//! local abandonment, with the key the entry keeps and the helpers that
//! build and end entries.

use core::marker::PhantomData;

use nitori_driver::{
    component::ArgsOf,
    driver::{Edit, HandlerFor},
    id::Numbered,
    need::{Members, OwnKey, Pos, View},
    structure::{AtMostOne, KeyAddress, NodeKind},
};
use sakuya_wire_v1::transport_error::TransportErrorCode;

use super::{Connection, ConnectionPriority, InitialLogicalPath, LogicalPath, numbers};
use crate::{
    clock::{ConnectionChoices, InstantOf},
    share::{LogicalPathKeys, PathAdmission, PathKey},
    start::PartStarts,
};

/// The connection's persistent entry for a logical path key. Its peer
/// connection IDs can arrive before a receiver is needed. The logical
/// path, once prepared, and the send side are its children; each has the
/// unit key.
pub struct PathEntry<T, L>(PhantomData<fn() -> (T, L)>);

/// The send side of a path entry, beside its logical path: the peer's
/// connection IDs for the path and their deadlines. It exists from the
/// peer's first connection ID or the local preparation, whichever comes
/// first, until the path is abandoned. The path can send only while it
/// exists, and it is never built again for the same key.
pub struct SendSide<T, L>(PhantomData<fn() -> (T, L)>);
/// The retention of a logical path the peer abandoned: a child of the
/// logical path, at most one, built on the peer's first PATH_ABANDON with
/// the end of the retention interval. Once the interval has passed, the
/// logical path ends with its last link path, and the entry with it when
/// its send side has ended too.
pub struct Retention<T, L>(PhantomData<fn() -> (T, L)>);
/// This endpoint's abandonment of a path entry's path: a child of the
/// entry, at most one, from the decision to abandon the path, its own or
/// in answer to the peer's, until the packet carrying its PATH_ABANDON is
/// acknowledged. It starts with the error code of the frame. The entry
/// stays while it, the logical path or the send side does.
pub struct LocalAbandon<T, L>(PhantomData<fn() -> (T, L)>);

/// The path key on the permanent entry. A prepared logical path has the
/// unit key and borrows this component from its parent.
pub struct PathEntryKey<P: LogicalPathKeys>(pub PathKey<P>);

/// `key` as the key type that an `EachChild` scope over the connection's
/// path entries looks a child up with.
///
/// This works around a nitori limit: `Scope::with_key` takes the key type
/// of the scope's lend position, `<<I as Pos>::Scope as ScopeSource>::Key`,
/// and the needs that call it are generic over that position `I`. nitori
/// gives no bound that equates the position's key type with the key of the
/// child store the scope walks, so `PathKey<P>` cannot be passed as it is.
///
/// The keys agree by construction: the connection keeps its `PathEntry`
/// children in a `SlotVec<PathKey<P>, _>`, whatever path the loan is lent
/// from, and every caller scopes those children. A scope over another
/// store fails the downcast on its first lookup, which every caller's
/// tests reach.
///
/// It goes once nitori lets a need state its scope's key type, for example
/// with a bound `<I::Scope as ScopeSource>::Key = PathKey<P>` that the
/// lend position satisfies, or a `with_key` that takes the child store's
/// key: the callers then pass `key` itself.
pub(crate) fn entry_key<P: LogicalPathKeys, K: 'static>(key: &PathKey<P>) -> &K {
    (key as &dyn core::any::Any)
        .downcast_ref()
        .expect("the path-entry scope uses logical path keys")
}

impl<P: LogicalPathKeys> Numbered for PathEntryKey<P> {
    type Number = <numbers::PathEntryKey as Numbered>::Number;
}

impl<P: LogicalPathKeys + 'static> nitori_driver::need::AtTarget for PathEntryKey<P> {
    type Count = nitori_driver::need::ExactlyOne;
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, P> nitori_driver::component::Build<O, L, PathEntry<T, P>> for PathEntryKey<P>
where
    O: nitori_driver::component::Part<L>,
    L: nitori_driver::component::PartList<L>,
    T: ConnectionChoices,
    P: LogicalPathKeys + crate::start::PartStarts<T, P> + 'static,
{
    type BuildNeeds = OwnKey<PathKey<P>>;
    fn build<I: Pos>(
        _: &mut (),
        _: &O::Args,
        _: &ArgsOf<L>,
        key: View<'_, Self::BuildNeeds, I>,
    ) -> Self {
        Self(key)
    }
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, P> nitori_driver::component::Component<O, L, PathEntry<T, P>> for PathEntryKey<P>
where
    O: nitori_driver::component::Part<L>,
    L: nitori_driver::component::PartList<L>,
    T: ConnectionChoices,
    P: LogicalPathKeys + crate::start::PartStarts<T, P> + 'static,
{
}

impl<T, P> SendSide<T, P>
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    /// The send side belonging to this path key.
    pub fn at(key: PathKey<P>) -> KeyAddress<Connection<T, P>, Self> {
        KeyAddress::below::<PathEntry<T, P>, _, _>(key, KeyAddress::child::<Self, _>(()))
    }
}

impl<T, P> Retention<T, P>
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    /// The retention of the logical path belonging to this path key.
    pub fn at(key: PathKey<P>) -> KeyAddress<Connection<T, P>, Self> {
        LogicalPath::<T, P>::below(key, KeyAddress::child::<Self, _>(()))
    }
}

impl<T, P> LocalAbandon<T, P>
where
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    /// The local abandonment of the path kept under this key.
    pub fn at(key: PathKey<P>) -> KeyAddress<Connection<T, P>, Self> {
        KeyAddress::below::<PathEntry<T, P>, _, _>(key, KeyAddress::child::<Self, _>(()))
    }
}

impl<T: ConnectionChoices, L: LogicalPathKeys + PartStarts<T, L> + 'static> NodeKind
    for PathEntry<T, L>
{
    type Children = ::nitori_driver::nitori_hetero::List![
        AtMostOne<LogicalPath<T, L>>,
        AtMostOne<SendSide<T, L>>,
        AtMostOne<LocalAbandon<T, L>>,
    ];
}
impl<T: ConnectionChoices, L: LogicalPathKeys + PartStarts<T, L> + 'static> NodeKind
    for SendSide<T, L>
{
    type Start = crate::start::InitialSendSideStartOf<T, L>;
    type Children = ::nitori_driver::nitori_hetero::list::List0;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for LocalAbandon<T, L> {
    type Children = ::nitori_driver::nitori_hetero::list::List0;
    /// The error code of the PATH_ABANDON frame.
    type Start = TransportErrorCode;
}
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> NodeKind for Retention<T, L> {
    type Children = ::nitori_driver::nitori_hetero::list::List0;
    type Start = RetentionStart<InstantOf<T>>;
}

/// What a [`Retention`] starts with: the end of its interval and the
/// error code of the peer's PATH_ABANDON that began it. A component of
/// the retention reads it when the node is built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionStart<I> {
    /// The end of the retention interval; `None` if the clock cannot
    /// represent it, and the interval does not pass.
    pub until: Option<I>,
    /// The error code of the peer's PATH_ABANDON frame (RFC 10069
    /// §4.2.1).
    pub error: TransportErrorCode,
}

// An entry ends once it keeps none of its children.
pub(super) fn end_entry_if_empty<T, L, P>(
    edit: &mut Edit<'_, Connection<T, L>, P>,
    key: &PathKey<L>,
) where
    T: ConnectionChoices,
    L: LogicalPathKeys + PartStarts<T, L> + 'static,
    P: HandlerFor<Connection<T, L>, Connection<T, L>, ConnectionPriority>,
{
    let Some(mut entry) = edit.child::<PathEntry<T, L>, _>(key) else {
        return;
    };
    if entry.child::<LogicalPath<T, L>, _>(&()).is_none()
        && entry.child::<SendSide<T, L>, _>(&()).is_none()
        && entry.child::<LocalAbandon<T, L>, _>(&()).is_none()
    {
        edit.end::<PathEntry<T, L>, _>(key, ());
    }
}

// A new entry starts with its send side. An existing entry keeps the send
// side it has: one that ended is not built again.
pub(super) fn ensure_path_entry<T, L, P>(
    edit: &mut Edit<'_, Connection<T, L>, P>,
    key: &PathKey<L>,
    initial: Option<L::InitialSendSideStarts>,
) where
    T: ConnectionChoices,
    L: LogicalPathKeys + PartStarts<T, L> + 'static,
    P: HandlerFor<Connection<T, L>, Connection<T, L>, ConnectionPriority>,
{
    if edit.child::<PathEntry<T, L>, _>(key).is_some() {
        return;
    }
    edit.add::<PathEntry<T, L>, _>(key.clone(), ())
        .expect("the entry was vacant in this edit");
    let mut entry = edit
        .child::<PathEntry<T, L>, _>(key)
        .expect("the path entry was just built in this edit");
    entry
        .add_at::<SendSide<T, L>, _>((), initial, ConnectionPriority::Normal)
        .expect("a new path entry has no send side");
}

pub(super) fn add_logical_path<T, L, P>(
    edit: &mut Edit<'_, Connection<T, L>, P>,
    key: PathKey<L>,
    initial: Option<InitialLogicalPath<T, L>>,
) where
    T: ConnectionChoices,
    L: LogicalPathKeys + PartStarts<T, L> + 'static,
    P: HandlerFor<Connection<T, L>, Connection<T, L>, ConnectionPriority>,
{
    if !edit.lend(|steps| {
        steps
            .next(|mut open| {
                let Some((_, admissions)) = open.iter_mut().next() else {
                    return false;
                };
                let Some(keys) = &mut admissions.installations else {
                    return false;
                };
                if !admissions.paths.admit(&key) {
                    return false;
                }
                // Preparation may precede the queued installation. The
                // entry's build takes the same staged strategy either way.
                keys.remove(&key);
                true
            })
            .0
    }) {
        return;
    }
    let (send_side, path) = match initial {
        Some(inputs) => (Some(inputs.send_side), Some(inputs.path)),
        None => (None, None),
    };
    ensure_path_entry(edit, &key, send_side);
    let mut entry = edit
        .child::<PathEntry<T, L>, _>(&key)
        .expect("the path entry was just ensured in this edit");
    entry
        .add_at::<LogicalPath<T, L>, _>((), path, ConnectionPriority::Receive)
        .expect("logical path key is already occupied");
}
