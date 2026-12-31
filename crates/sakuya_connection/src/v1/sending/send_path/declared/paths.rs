//! Every path's columns that the fill phase holds, split once per loan.
//!
//! The fill phase takes the columns of every logical path and its link
//! paths in one collection, so that a frame for another path writes into
//! that path's columns. A datagram's plan borrows the filled link path's
//! planner while the writers borrow the other columns, so the loan splits
//! the collection once: the filled path's columns as they are, and the
//! other paths: the logical paths where the view left them without
//! allocating, the send sides borrowed into a small collection that
//! spills to the heap past a few of them.

use alloc::vec::Vec;
use nitori_driver::{
    need::{ComponentWaker, KeyedView, OwnSplit},
    nitori_hetero::{List, list, list_pat},
};
use smallvec::SmallVec;

use crate::{
    clock::{InstantOf, LinkIdOf},
    role::{ActiveLinkPath, derive_link_path_role, driver::LinkPathExpiry, has_usable_active_link},
    send_strategy::{DatagramLimits, LinkPathRoleKind},
    share::{LogicalPathKeys, PathKey},
    v1::{
        Choices,
        close_packet::ClosePacket,
        connection_ids::{
            LinkPathResetTokenRegistrar, PathDestinationConnectionIdsOf, PathLocalConnectionIdsOf,
            ResetTokenRegistrarOf,
        },
        key_phase::KeyPhaseNumbers,
        path_response::PendingPathResponse,
        pmtu_probe::PendingPmtuProbe,
        recovery::congestion_driver::CongestionPeer,
        send::{
            LogicalPathColumns, LogicalPathReading, OtherLogicalPaths, OtherPaths, OtherSendSides,
            PendingProbePings, SendTypes,
        },
        send_planning::{DriverLinkPathPlannerOf, HostSendStrategyTypes},
        sending::conditions_driver::SendRecoveryMember,
        spaces::{ack_driver::PathAckObligationsOf, receive_journals_driver::PathReceiveJournals},
    },
};

/// One link path's columns in the fill phase's paths.
pub(super) type FillLinkPath<'a, T, P> = List![
    &'a mut DriverLinkPathPlannerOf<T, P>,
    &'a LinkPathExpiry<InstantOf<T>>,
    &'a mut PendingPathResponse,
    &'a mut PendingProbePings,
    &'a mut PendingPmtuProbe,
    &'a ClosePacket,
    &'a mut LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>,
    Option<SendRecoveryMember<'a, T, P>>,
];

/// One logical path's columns in the fill phase's paths, with its link paths.
pub(super) type FillLogicalPath<'a, T, P> = List![
    &'a mut PathLocalConnectionIdsOf<T>,
    &'a mut PathReceiveJournals<InstantOf<T>>,
    &'a mut PathAckObligationsOf<T>,
    &'a mut KeyPhaseNumbers,
    ComponentWaker,
    KeyedView<'a, LinkIdOf<T>, FillLinkPath<'a, T, P>>,
];

/// The logical paths by path key.
pub(super) type FillLogicalPaths<'a, T, P> = KeyedView<'a, PathKey<P>, FillLogicalPath<'a, T, P>>;

/// The send sides by path key.
pub(super) type FillSendSides<'a, T, P> = KeyedView<
    'a,
    PathKey<P>,
    List![
        &'a mut PathDestinationConnectionIdsOf<T>,
        &'a mut ActiveLinkPath<LinkIdOf<T>>,
    ],
>;

/// The recovery of the link path being filled, and the others' as its peers.
pub(super) type TakenRecoveries<'a, T, P> =
    (SendRecoveryMember<'a, T, P>, Vec<CongestionPeer<'a, T, P>>);

/// The columns of the link path being filled and of its logical path.
pub(super) struct OwnPath<'s, T: Choices, P>
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    pub(super) planner: &'s mut DriverLinkPathPlannerOf<T, P>,
    pub(super) role: LinkPathRoleKind,
    pub(super) active_link: &'s ActiveLinkPath<LinkIdOf<T>>,
    pub(super) response: &'s mut PendingPathResponse,
    pub(super) probe_pings: &'s mut PendingProbePings,
    pub(super) pmtu_probe: &'s mut PendingPmtuProbe,
    pub(super) close: &'s ClosePacket,
    pub(super) registrar: &'s mut LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>,
    pub(super) local_ids: &'s mut PathLocalConnectionIdsOf<T>,
    pub(super) journals: &'s mut PathReceiveJournals<InstantOf<T>>,
    pub(super) obligations: &'s mut PathAckObligationsOf<T>,
    pub(super) key_phase: &'s mut KeyPhaseNumbers,
    pub(super) ack_waker: ComponentWaker,
    pub(super) ids: &'s mut PathDestinationConnectionIdsOf<T>,
}

/// Whether another link path of the logical path `path` than `link` still
/// has ECN-marked packets in flight.
pub(super) fn sibling_marks_outstanding<T: Choices, P: LogicalPathKeys>(
    logical: &FillLogicalPaths<'_, T, P>,
    path: &PathKey<P>,
    link: &LinkIdOf<T>,
) -> bool
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    logical
        .get(path)
        .is_some_and(|list_pat![_, _, _, _, _, links]| {
            links
                .iter()
                .any(|(other, list_pat![_, _, _, _, _, _, _, recovery])| {
                    other != link
                        && recovery
                            .as_ref()
                            .is_some_and(|list_pat![_, _, _, _, ecn, _]| {
                                ecn.marked_outstanding() > 0
                            })
                })
        })
}

/// Takes every recovery out of the paths for the loan, once the link path
/// `link` of the logical path `path` has one: its own, and the others' as
/// its peers in tree order. The paths keep none afterwards.
pub(super) fn take_recoveries<'t, T: Choices, P: LogicalPathKeys>(
    logical: &mut FillLogicalPaths<'t, T, P>,
    path: &PathKey<P>,
    link: &LinkIdOf<T>,
) -> Option<TakenRecoveries<'t, T, P>>
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    let list_pat![_, _, _, _, _, links] = logical.get(path)?;
    let list_pat![_, _, _, _, _, _, _, recovery] = links.get(link)?;
    recovery.as_ref()?;
    let mut current = None;
    let mut peers = Vec::new();
    for (key, list_pat![_, _, _, _, _, links]) in logical.iter_mut() {
        for (other, list_pat![_, _, _, _, _, _, _, recovery]) in links.iter_mut() {
            let Some(member) = recovery.take() else {
                continue;
            };
            if key == path && other == link {
                current = Some(member);
            } else {
                let list_pat![part, rtt, _, _, _, _] = member;
                peers.push(CongestionPeer {
                    path: key.clone(),
                    link: other.clone(),
                    part,
                    rtt,
                });
            }
        }
    }
    current.map(|current| (current, peers))
}

/// Splits the paths once for a fill loan: the columns of the link path
/// `link` of the logical path `path`, and the other paths. `None` once the
/// path's send side has ended.
///
/// The other logical paths stay in the view they were split from
/// ([`KeyedView::split_own`]), which nothing is allocated for. A send side
/// is of a kind beside the logical path's, so the view cannot cut it by
/// the own branch: one walk over the send sides takes the filled path's
/// and borrows the others into a [`BorrowedSides`], which keeps up to
/// [`INLINE_SIDES`] of them inline and allocates once past that. The stack
/// depth does not grow with the number of paths. Each datagram's walk over
/// the other paths ([`OtherPaths::each_other`]) looks every send side up
/// among the logical paths by key, which is linear for each, so the walk
/// is quadratic in the number of paths; a large path budget that the peer
/// fills makes that the cost to watch.
pub(super) fn split_paths<'s, 't, T, P, R>(
    logical: &'s mut FillLogicalPaths<'t, T, P>,
    sides: &'s mut FillSendSides<'t, T, P>,
    path: &PathKey<P>,
    link: &LinkIdOf<T>,
    limits: Option<&DatagramLimits>,
    run: impl for<'o, 'c> FnOnce(OwnPath<'o, T, P>, OtherPaths<'c, T, P>) -> R,
) -> Option<R>
where
    T: Choices,
    P: LogicalPathKeys,
    SendTypes<T, P>: HostSendStrategyTypes,
{
    let mut found = None;
    let mut others_sides = BorrowedSides::new();
    for (key, value) in sides.iter_mut() {
        if key == path {
            let list_pat![ids, active] = value;
            found = Some(list![&mut **ids, &mut **active]);
        } else {
            others_sides.sides.push((key, value));
        }
    }
    let list_pat![ids, active_link] = found?;
    let OwnSplit {
        mut own,
        mut others,
    } = logical.split_own();
    // The loan is lent from the link path, below its logical path.
    let (_, member) = own
        .iter_mut()
        .next()
        .expect("the filled link path's logical path is among the paths");
    let list_pat![
        local_ids,
        journals,
        obligations,
        key_phase,
        ack_waker,
        links
    ] = member;
    let list_pat![
        planner,
        expiry,
        response,
        probe_pings,
        pmtu_probe,
        close,
        registrar,
        recovery
    ] = links
        .get_mut(link)
        .expect("the filled link path is among its logical path's");
    let role = derive_link_path_role(
        link,
        active_link.link(),
        true,
        recovery.is_some(),
        expiry.is_settling(),
        true,
        true,
    );
    // A drop below the minimum ends the inner batch loop before the
    // next plan. Only the first plan of a loan can lose the minimum.
    if role == LinkPathRoleKind::Active
        && let Some(limits) = limits
        && active_link.note_minimum(limits.supports_minimum())
    {
        // An ACK may already be due, with no further timer to wake a carrier.
        let mut batch = crate::shared::writer_wakes::WakeBatch::default();
        for (_, list_pat![_, _, _, _, _, links]) in others.iter_mut() {
            for (_, list_pat![planner, _, _, _, _, _, _, _]) in links.iter_mut() {
                batch.run(|| planner.wake());
            }
        }
    }
    Some(run(
        OwnPath {
            planner,
            role,
            active_link,
            response,
            probe_pings,
            pmtu_probe,
            close,
            registrar,
            local_ids,
            journals,
            obligations,
            key_phase,
            ack_waker: *ack_waker,
            ids,
        },
        OtherPaths::new(
            Some(&mut others as &mut dyn OtherLogicalPaths<T, P>),
            Some(&mut others_sides as &mut dyn OtherSendSides<T, P>),
        )
        .with_carrier(link),
    ))
}

type SendSideItem<'t, T> = List![
    &'t mut PathDestinationConnectionIdsOf<T>,
    &'t mut ActiveLinkPath<LinkIdOf<T>>,
];

/// How many other send sides [`BorrowedSides`] keeps inline.
const INLINE_SIDES: usize = 4;

/// The send sides of the paths but the filled one's, borrowed from their
/// view in tree order.
struct BorrowedSides<'s, 't, T: Choices, P: LogicalPathKeys> {
    sides: SmallVec<[(&'s PathKey<P>, &'s mut SendSideItem<'t, T>); INLINE_SIDES]>,
}

impl<T: Choices, P: LogicalPathKeys> BorrowedSides<'_, '_, T, P> {
    fn new() -> Self {
        Self {
            sides: SmallVec::new(),
        }
    }
}

impl<T: Choices, P: LogicalPathKeys> OtherSendSides<T, P> for BorrowedSides<'_, '_, T, P> {
    fn find(&mut self, path: &PathKey<P>) -> Option<&mut PathDestinationConnectionIdsOf<T>>
    where
        P: LogicalPathKeys,
    {
        self.sides
            .iter_mut()
            .find(|(key, _)| *key == path)
            .map(|(_, side)| &mut *side.0)
    }

    fn find_two(
        &mut self,
        first: &PathKey<P>,
        second: &PathKey<P>,
    ) -> [Option<&mut PathDestinationConnectionIdsOf<T>>; 2]
    where
        P: LogicalPathKeys,
    {
        let mut found = [None, None];
        for (key, side) in self.sides.iter_mut() {
            if *key == first {
                found[0] = Some(&mut *side.0);
            } else if *key == second {
                found[1] = Some(&mut *side.0);
            }
        }
        found
    }

    fn get(&self, path: &PathKey<P>) -> Option<&PathDestinationConnectionIdsOf<T>>
    where
        P: LogicalPathKeys,
    {
        self.sides
            .iter()
            .find(|(key, _)| *key == path)
            .map(|(_, side)| &*side.0)
    }

    fn each(&self, read: &mut dyn FnMut(&PathKey<P>, &PathDestinationConnectionIdsOf<T>))
    where
        P: LogicalPathKeys,
    {
        for (key, side) in &self.sides {
            read(key, &*side.0);
        }
    }

    fn has_active(&self, path: &PathKey<P>) -> bool
    where
        P: LogicalPathKeys,
    {
        self.sides
            .iter()
            .find(|(key, _)| *key == path)
            .is_some_and(|(_, side)| has_usable_active_link(&*side.1))
    }
}

fn logical_columns<'a, T: Choices, P: LogicalPathKeys>(
    list_pat![local_ids, journals, obligations, key_phase, ack_waker, _]: &'a mut FillLogicalPath<
        '_,
        T,
        P,
    >,
) -> LogicalPathColumns<'a, T>
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    LogicalPathColumns {
        local_ids,
        journals,
        obligations,
        key_phase,
        ack_waker: *ack_waker,
        ids: None,
    }
}

fn logical_reading<'a, T: Choices, P: LogicalPathKeys>(
    list_pat![local_ids, journals, obligations, _, _, _]: &'a FillLogicalPath<'_, T, P>,
) -> LogicalPathReading<'a, T>
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    LogicalPathReading {
        local_ids,
        journals,
        obligations,
        active: false,
    }
}

impl<T: Choices, P: LogicalPathKeys> OtherLogicalPaths<T, P>
    for KeyedView<'_, PathKey<P>, FillLogicalPath<'_, T, P>>
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    fn find(&mut self, path: &PathKey<P>) -> Option<LogicalPathColumns<'_, T>>
    where
        P: LogicalPathKeys,
    {
        self.get_mut(path).map(logical_columns)
    }

    fn find_two(
        &mut self,
        first: &PathKey<P>,
        second: &PathKey<P>,
    ) -> [Option<LogicalPathColumns<'_, T>>; 2]
    where
        P: LogicalPathKeys,
    {
        let mut found = [None, None];
        for (key, member) in self.iter_mut() {
            if key == first {
                found[0] = Some(logical_columns(member));
            } else if key == second {
                found[1] = Some(logical_columns(member));
            }
        }
        found
    }

    fn contains(&self, path: &PathKey<P>) -> bool
    where
        P: LogicalPathKeys,
    {
        self.get(path).is_some()
    }

    fn each(&self, read: &mut dyn FnMut(&PathKey<P>, LogicalPathReading<'_, T>))
    where
        P: LogicalPathKeys,
    {
        for (key, member) in self.iter() {
            read(key, logical_reading(member));
        }
    }
}
