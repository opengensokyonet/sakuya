//! The link path's start inputs and requests, the connection's reaction to a
//! link path ending, and the building of a link path under a logical path.

use core::{marker::PhantomData, time::Duration};

use nitori_driver::{
    driver::{Edit, HandlerFor},
    need::{At, Members, Mut, OwnKey, Pos, Ref, Requests, Under, View},
    react::{NodeEnding, Reaction},
    request::{HandleRequest, NodeRequest, UndeliveredReason},
    structure::{KeyAddress, NodeKind},
};

use super::{
    Connection, ConnectionPriority, ConnectionRequest, LinkEntry, LinkPath, LogicalPath,
    LogicalPathAdmissions, PathEntry, PathEntryKey, PathValidation, Recovery, SendSide,
    added_or_present, entry_key,
};
use crate::{
    clock::{ConnectionChoices, LinkIdOf},
    kind,
    role::{ActiveLinkPath, LinkPathInitialRole},
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{amplification::AddressValidation, close_request::DatagramAcceptance, link::LinkClone},
};

/// What a link path starts from, which whoever asks for it gives; its
/// logical path and its logical link are its keys.
///
/// `Lk` is the link type.
#[derive(Clone, Debug)]
pub struct LinkPathStart<Lk> {
    /// The connection's clone of the logical link. A new entry takes its
    /// own clone when this is the first path over the link. The start value
    /// is dropped after the path starts, including when the entry already exists.
    pub link: Lk,
    /// The role the link path starts in: [`LinkPathInitialRole::Active`] for
    /// the connection's first link path, which the handshake runs over.
    pub role: LinkPathInitialRole,
    /// Whether the peer, on this link path, uses another of this side's
    /// connection IDs than on the link path it came from; when it does
    /// not, RFC 9000 §9.5 lets this side keep its connection ID towards the
    /// new remote address. `false` for the connection's first link path.
    pub peer_switched_local_id: bool,
    /// The anti-amplification credit, in bytes, prepaid to the logical
    /// link: before anything arrives from its address, this side may send
    /// it up to this much, and the bytes received from it times the factor
    /// add to it (RFC 9000 §8 counts only those). Nothing limits a validated
    /// address.
    ///
    /// The prepayment goes to the entry of the logical link: a new entry
    /// starts with it, and an entry already there, which other link paths
    /// over the same logical link share, has it added to its credit. A
    /// probe that the prepayment does not cover up to 1200 bytes is not
    /// expanded to 1200 (RFC 9000 §8.2.1). `0` for an ordinary link path.
    pub amplification_prepayment: u64,
    /// Whether the address of the logical link is validated when its entry
    /// is made: `None` takes this side's default for a link after the first,
    /// which is validated for a client and not for a server.
    ///
    /// [`AddressValidation::NotValidated`] limits what a client sends over a
    /// new link too, to the prepayment and the factor times what it
    /// received. It applies only when the request makes the entry; an entry
    /// already there keeps its state. `None` for an ordinary link path.
    pub validation: Option<AddressValidation>,
    /// Whether, on this link path's logical path, a client accepts packets
    /// from a new address of the peer at the same local end: it builds a
    /// link path for that address, validates it, and only then switches to
    /// it. It is a property of the logical path, which only the request for
    /// its first link path sets; later requests for the same logical path
    /// do not change it, whatever they give. A server, which follows the
    /// peer's address on every logical path, ignores it. `false` for an
    /// ordinary link path.
    pub peer_address_may_change: bool,
}

/// What the entry of a logical link starts from: what the link path that
/// makes it was asked for.
///
/// `Lk` is the link type.
#[derive(Clone, Debug)]
pub struct LinkEntryStart<Lk, Initial = ()> {
    /// Inputs of the first logical link, absent for subsequent entries.
    pub initial: Option<Initial>,
    /// The connection's clone of the logical link, from the first link
    /// path over it, taken once by the entry's link component.
    pub link: Option<Lk>,
    /// The anti-amplification credit prepaid to the logical link, from
    /// [`LinkPathStart::amplification_prepayment`].
    pub amplification_prepayment: u64,
    /// Whether the address of the logical link is validated, from
    /// [`LinkPathStart::validation`]; `None` leaves it to the default.
    pub validation: Option<AddressValidation>,
}

/// Inputs prepared by the connection before building a link path.
///
/// The request handler sets the private path key from the parent it edits.
/// Builders consume the request's initial state without choosing that key.
#[doc(hidden)]
pub struct LinkPathBuildStart<K, Lk> {
    path: K,
    /// The prepayment to add to the entry of the logical link, which was
    /// already there; `0` when the request made the entry, which started
    /// with it.
    prepayment_for_existing_entry: u64,
    /// Starting link and state from the request.
    pub initial: LinkPathStart<Lk>,
}

impl<K, Lk> LinkPathBuildStart<K, Lk> {
    /// The key of the parent that creates this path.
    pub fn path(&self) -> &K {
        &self.path
    }

    /// The anti-amplification prepayment of the request that the entry of
    /// the logical link has not taken: all of it when the entry was already
    /// there, `0` when the request made the entry.
    pub fn prepayment_for_existing_entry(&self) -> u64 {
        self.prepayment_for_existing_entry
    }
}

/// The construction input for a link path of this connection.
///
/// This type is internal to driver construction. Callers supply
/// [`LinkPathStart`] in [`ConnectionRequest::AddLinkPath`].
#[doc(hidden)]
pub type LinkPathBuildStartOf<T, P> =
    LinkPathBuildStart<PathKey<P>, <T as ConnectionChoices>::Link>;

/// Inputs prepared by a link path before building its recovery layer.
///
/// The handler obtains the private link from the entry that matches the
/// path's key. Builders can read that link and consume the supplied RTT.
/// Callers supply a [`RecoveryStart`] in [`LinkPathRequest::AddRecovery`].
#[doc(hidden)]
pub struct RecoveryBuildStart<Lk> {
    link: Lk,
    /// RTT measured before construction, if available.
    pub initial_rtt: Option<Duration>,
}

impl<Lk> RecoveryBuildStart<Lk> {
    /// The link held by the entry at the link path's key.
    pub fn link(&self) -> &Lk {
        &self.link
    }
}

/// The payload of [`LinkPathRequest::AddRecovery`].
#[derive(Clone, Debug, Default)]
pub struct RecoveryStart {
    /// The RTT measured before the layer is built: for a link path whose
    /// new address was validated, the interval between sending a
    /// PATH_CHALLENGE and receiving its PATH_RESPONSE on it (RFC 9002
    /// §6.2.2); `None` for the connection's first link path.
    pub initial_rtt: Option<Duration>,
}

pub(super) fn add_link_path<T, L, P>(
    edit: &mut Edit<'_, Connection<T, L>, P>,
    path: PathKey<L>,
    link: LinkIdOf<T>,
    start: LinkPathStart<T::Link>,
    initial: Option<L::InitialLinkStarts>,
) where
    T: ConnectionChoices,
    L: LogicalPathKeys + PartStarts<T, L> + 'static,
    P: HandlerFor<Connection<T, L>, Connection<T, L>, ConnectionPriority>,
{
    // The logical path outlives the open phase. A close can overtake
    // either the initial link or a later request in the same batch.
    if edit.lend(|steps| steps.next(|open| open.is_empty()).0) {
        return;
    }
    let Some(mut entry) = edit.child::<PathEntry<T, L>, _>(&path) else {
        return;
    };
    if entry.child::<SendSide<T, L>, _>(&()).is_none() {
        return;
    }
    let Some(mut parent) = entry.child::<LogicalPath<T, L>, _>(&()) else {
        return;
    };
    if parent.child::<LinkPath<T, L>, _>(&link).is_some() {
        return;
    }
    if start.role.is_active() {
        let has_active = edit.lend(|steps| {
            steps
                .skip()
                .skip()
                .skip()
                .next(|mut entries| {
                    entries
                        .with_key(entry_key::<L, _>(&path), |sides| {
                            sides
                                .iter()
                                .next()
                                .is_some_and(|(_, active)| active.link().is_some())
                        })
                        .unwrap_or(false)
                })
                .0
        });
        if has_active {
            return;
        }
    }

    let entry_exists = edit.child::<LinkEntry<T, L>, _>(&link).is_some();
    if !entry_exists {
        let entry_start = LinkEntryStart {
            initial,
            link: Some(start.link.clone()),
            amplification_prepayment: start.amplification_prepayment,
            validation: start.validation,
        };
        edit.add_at::<LinkEntry<T, L>, _>(link.clone(), entry_start, ConnectionPriority::Normal)
            .expect("link entry key must remain vacant until the entry is added");
    }
    if start.role.is_active() {
        edit.lend(|steps| {
            steps.skip().skip().skip().next(|mut entries| {
                entries.with_key(entry_key::<L, _>(&path), |mut sides| {
                    if let Some((_, active)) = sides.iter_mut().next() {
                        active.set(Some(link.clone()));
                    }
                });
            });
        });
    }
    // Adding the sibling entry can enqueue requests, but the driver
    // applies them after this edit. The same parent and vacant key remain.
    let mut entry = edit
        .child::<PathEntry<T, L>, _>(&path)
        .expect("cannot add a link path without its logical path (missing entry)");
    let mut parent = entry
        .child::<LogicalPath<T, L>, _>(&())
        .expect("the logical path must remain present while adding its link entry");
    parent
        .add_at::<LinkPath<T, L>, _>(
            link,
            LinkPathBuildStart {
                path,
                prepayment_for_existing_entry: if entry_exists {
                    start.amplification_prepayment
                } else {
                    0
                },
                initial: start,
            },
            ConnectionPriority::Normal,
        )
        .expect("link path key is already occupied");
}

/// The connection's reaction to a link path ending. Clears any active link
/// record pointing to it and schedules releasing the link entry if unused.
pub struct ReleaseLinkEntry<T, L>(PhantomData<fn() -> (T, L)>);

#[nitori_driver::export_needs(export)]
impl<T: ConnectionChoices, L: LogicalPathKeys + PartStarts<T, L> + 'static>
    Reaction<NodeEnding<LinkPath<T, L>>> for ReleaseLinkEntry<T, L>
{
    type Needs = ::nitori_driver::nitori_hetero::List![
        OwnKey<LinkIdOf<T>>,
        Under<PathEntryKey<L>, Mut<ActiveLinkPath<LinkIdOf<T>>>>,
        Requests<NodeRequest<kind::Connection<T, L>, kind::Connection<T, L>>>
    ];

    fn run<P: Pos>(
        ::nitori_driver::nitori_hetero::list_pat![link, mut sides, requests]: View<
            '_,
            Self::Needs,
            P,
        >,
        _: (),
    ) {
        if let Some((_, active)) = sides.iter_mut().next() {
            active.clear_if(&link);
        }
        requests.push(NodeRequest::new(
            KeyAddress::here(),
            ConnectionRequest::ReleaseEntryIfUnused(link),
        ));
    }
}

/// What a link path is asked: its recovery layer and path validation added and ended.
#[derive(Clone, Debug)]
pub enum LinkPathRequest {
    /// Build the recovery layer with the supplied initial RTT, if any.
    AddRecovery(RecoveryStart),
    /// End the recovery layer.
    EndRecovery,
    /// Build the path validation node, with an initial challenge due.
    AddPathValidation,
    /// End the path validation node.
    EndPathValidation,
}

#[nitori_driver::export_needs(export)]
impl<T: ConnectionChoices, L: LogicalPathKeys + 'static> HandleRequest<Self, ConnectionPriority>
    for LinkPath<T, L>
{
    #[rustfmt::skip]
    type Needs = nitori_hetero::List![
        Under<DatagramAcceptance, Ref<LogicalPathAdmissions<L>>>,
        At<LinkClone<<T as ConnectionChoices>::Link>, Ref<LinkClone<<T as ConnectionChoices>::Link>>>,
    ];

    fn handle<P: HandlerFor<Self, Self, ConnectionPriority>>(
        mut edit: Edit<'_, Self, P>,
        request: LinkPathRequest,
    ) {
        match request {
            LinkPathRequest::AddRecovery(start) => {
                // Link paths keep their same-key entry live until they end.
                // Closing can overtake a migration while leaving the link
                // path alive. Its recovery layer must not start then.
                let Some(link) = edit.lend(|nitori_hetero::list_pat![open, entry]| {
                    (!open.is_empty()).then(|| entry.0.clone())
                }) else {
                    return;
                };
                let start = RecoveryBuildStart {
                    link,
                    initial_rtt: start.initial_rtt,
                };
                added_or_present(edit.add_at::<Recovery<T, L>, _>(
                    (),
                    start,
                    ConnectionPriority::Normal,
                ));
            }
            LinkPathRequest::EndRecovery => {
                // An earlier recovery move can already have removed the
                // layer. The closing path can continue without recovery.
                edit.end::<Recovery<T, L>, _>(&(), ());
            }
            LinkPathRequest::AddPathValidation => {
                // Closing can overtake a migration while leaving the link path
                // alive. Its path validation must not start once open has ended.
                let open = edit.lend(|nitori_hetero::list_pat![open, _]| !open.is_empty());
                if !open {
                    return;
                }
                added_or_present(edit.add_at::<PathValidation<T, L>, _>(
                    (),
                    (),
                    ConnectionPriority::Normal,
                ));
            }
            LinkPathRequest::EndPathValidation => {
                edit.end::<PathValidation<T, L>, _>(&(), ());
            }
        }
    }

    fn undelivered<R: NodeKind>(request: NodeRequest<R, Self>, reason: UndeliveredReason) {
        match reason {
            UndeliveredReason::EndedThisBatch => match request.request {
                LinkPathRequest::AddRecovery(_)
                | LinkPathRequest::EndRecovery
                | LinkPathRequest::AddPathValidation
                | LinkPathRequest::EndPathValidation => {
                    // Validation or shutdown already ended the link path and
                    // its children. There is no recovery layer or path validation to add or end.
                }
            },
            UndeliveredReason::NoNode => match request.request {
                LinkPathRequest::AddRecovery(_) => {
                    // `add_link_path` can legitimately skip creating the link path
                    // (closing connection, ended send side, or an existing active
                    // link path); any companion `AddRecovery` queued in the same
                    // batch is ignored alongside it.
                }
                LinkPathRequest::EndRecovery => {
                    panic!("recovery end request targets a nonexistent link path")
                }
                LinkPathRequest::AddPathValidation => {
                    panic!("path validation add request targets a nonexistent link path")
                }
                LinkPathRequest::EndPathValidation => {
                    panic!("path validation end request targets a nonexistent link path")
                }
            },
            UndeliveredReason::DriverDropped => {
                // The driver will deliver no further requests.
            }
            reason => panic!("unhandled undelivered reason for a link path request: {reason:?}"),
        }
    }
}
