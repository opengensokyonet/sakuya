//! Every path's columns that a fill loan lends the extension writers.
//!
//! The filled path's columns are lent as they are; the others are found by
//! key, exclusive while a frame is written and shared while the next
//! datagram is planned, so that a frame for another path is planned from,
//! and written into, that path's own state.

use nitori_driver::need::ComponentWaker;
use nitori_driver_timer::TimerTable;
use sakuya_recovery_v1::{
    ack_obligation::{AckDue, AckObligation},
    packet_number_space::PacketNumberSpaceKind::ApplicationData,
};
use sakuya_wire_v1::{frame::ack::AckFrame, packet_number::PacketNumber};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    connection_id::local::NewConnectionIdSummary,
    connection_id::{
        DestinationConnectionIdStrategy,
        local::{LocalConnectionIdStrategy, NewConnectionIdIntent},
    },
    frame_source::FrameSource,
    kind::ConnectionPriority,
    share::{LogicalPathKeys, PathKey},
    v1::{
        AckObligationOf, Choices, DestinationConnectionIdStrategyOf, LocalConnectionIdStrategyOf,
        confirmation::HandshakeConfirmation,
        connection_ids::{
            LocalConnectionIdRegistrationOf, PathDestinationConnectionIdsOf,
            PathLocalConnectionIdsOf,
        },
        feedback::{AckSummary, driver::restore_ack_fields},
        key_phase::KeyPhaseNumbers,
        send::{
            AckFrameState, RetireConnectionIdIntent, RetireConnectionIdSummary, SendingPath,
            shortest_frame,
        },
        spaces::{
            ack_driver::{DriverAckFrameState, PathAckObligationsOf},
            receive_journals_driver::PathReceiveJournals,
        },
    },
};

/// One logical path's columns that a fill loan holds, exclusive.
#[doc(hidden)]
pub struct LogicalPathColumns<'a, T: Choices> {
    pub local_ids: &'a mut PathLocalConnectionIdsOf<T>,
    pub journals: &'a mut PathReceiveJournals<InstantOf<T>>,
    pub obligations: &'a mut PathAckObligationsOf<T>,
    pub key_phase: &'a mut KeyPhaseNumbers,
    /// The waker of the path's ACK timer.
    pub ack_waker: ComponentWaker,
    /// The path's send side; `None` once it has ended.
    pub ids: Option<&'a mut PathDestinationConnectionIdsOf<T>>,
}

/// What a written application ACK frame of a path settles: the path's
/// receive journals, ACK obligation and key phase, as for the path's own
/// ACK frames.
#[doc(hidden)]
pub struct PathAckState<'s, T: Choices>(DriverAckFrameState<'s, InstantOf<T>, AckObligationOf<T>>);

impl<T: Choices> AckFrameState<InstantOf<T>> for PathAckState<'_, T> {
    fn journals(
        &self,
        space: sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
    ) -> Option<&sakuya_recovery_v1::receive_journals::ReceiveJournals<InstantOf<T>>> {
        self.0.journals(space)
    }

    fn ack_written(
        &mut self,
        space: sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
        largest: PacketNumber,
        ranges: usize,
    ) -> AckDue<InstantOf<T>> {
        self.0.ack_written(space, largest, ranges)
    }

    fn ack_delivered(
        &mut self,
        space: sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
        largest: PacketNumber,
    ) {
        self.0.ack_delivered(space, largest);
    }

    fn ack_lost(
        &mut self,
        space: sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind,
        before: AckDue<InstantOf<T>>,
    ) {
        self.0.ack_lost(space, before);
    }
}

impl<T: Choices> LogicalPathColumns<'_, T> {
    /// The same columns, for a shorter loan.
    pub fn reborrow(&mut self) -> LogicalPathColumns<'_, T> {
        LogicalPathColumns {
            local_ids: &mut *self.local_ids,
            journals: &mut *self.journals,
            obligations: &mut *self.obligations,
            key_phase: &mut *self.key_phase,
            ack_waker: self.ack_waker,
            ids: self.ids.as_deref_mut(),
        }
    }
}

impl<T: Choices<Clock: 'static>> LogicalPathColumns<'_, T> {
    /// Whether the path's application data space still wants an ACK frame:
    /// one is due, or wanted in a packet sent anyway.
    pub fn wants_application_ack(&self) -> bool {
        self.obligations
            .spaces
            .get(ApplicationData)
            .is_some_and(|obligation| {
                obligation.due() == AckDue::Now || obligation.wants_piggyback()
            })
    }

    /// Lends the path's ACK state to `write`; once an ACK frame was written,
    /// rearms the path's ACK timer in `timers`.
    pub fn write_ack<R>(
        &mut self,
        timers: &mut TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>,
        write: impl FnOnce(&mut PathAckState<'_, T>) -> R,
    ) -> R {
        let mut written = false;
        let output = write(&mut PathAckState(DriverAckFrameState {
            journals: &mut self.journals.0,
            obligations: &mut self.obligations.spaces,
            key_phase: self.key_phase,
            written: &mut written,
        }));
        if written {
            self.obligations
                .update_timer::<T::Clock>(nitori_driver::nitori_hetero::list![
                    timers,
                    self.ack_waker
                ]);
        }
        output
    }

    /// An application ACK frame of the path was delivered or lost; a lost
    /// one makes the obligation owe it again. Returns whether an ACK frame
    /// is wanted again.
    pub fn settle_ack(
        &mut self,
        timers: &mut TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>,
        summary: AckSummary<InstantOf<T>>,
        lost: bool,
    ) -> bool {
        if lost {
            return restore_ack_fields::<T>(
                self.obligations,
                timers,
                self.ack_waker,
                ApplicationData,
                summary.before,
            );
        }
        if let Some(journal) = self.journals.0.get_mut(ApplicationData) {
            journal.acknowledged_up_to(summary.largest);
        }
        false
    }

    /// A NEW_CONNECTION_ID-like frame of the path was delivered or lost.
    pub fn settle_new_id(&mut self, summary: NewConnectionIdSummary, lost: bool) {
        let local = self.local_ids.local_strategy_mut();
        if lost {
            local.lost(ApplicationData, &summary);
        } else {
            local.delivered(ApplicationData, summary);
        }
    }
}

/// A RETIRE_CONNECTION_ID-like frame of a path's send side was delivered or
/// lost.
#[doc(hidden)]
pub fn settle_retirement<T: Choices>(
    ids: &mut PathDestinationConnectionIdsOf<T>,
    summary: RetireConnectionIdSummary,
    lost: bool,
) {
    let destination = ids.destination_mut();
    if lost {
        destination.lost(ApplicationData, &summary);
    } else {
        destination.delivered(ApplicationData, summary);
    }
}

/// One logical path's columns that a fill loan holds, as the planner of
/// another path's datagram reads them.
#[doc(hidden)]
pub struct LogicalPathReading<'a, T: Choices> {
    pub local_ids: &'a PathLocalConnectionIdsOf<T>,
    pub journals: &'a PathReceiveJournals<InstantOf<T>>,
    pub obligations: &'a PathAckObligationsOf<T>,
    /// Whether its active link path can carry ordinary packets.
    pub active: bool,
}

/// An application ACK frame a path wants.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WantedAck {
    /// The shortest ACK frame the receive journals give.
    pub shortest: AckFrame,
    /// Whether it only rides along in a packet sent anyway.
    pub piggyback: bool,
}

/// A path other than the filled one, as the planner reads it: its logical
/// path, absent before it is created and after it ends, and its send side,
/// absent before the peer's IDs arrive and after it is abandoned.
#[doc(hidden)]
pub struct PathReading<'a, T: Choices> {
    pub logical: Option<LogicalPathReading<'a, T>>,
    pub ids: Option<&'a PathDestinationConnectionIdsOf<T>>,
}

impl<T: Choices> PathReading<'_, T> {
    /// Whether its active link path can carry ordinary packets.
    pub fn has_active_link_path(&self) -> bool {
        self.logical.as_ref().is_some_and(|logical| logical.active)
    }

    /// The application ACK frame the path wants, as the path's own sender
    /// gathers it.
    pub fn wanted_ack(&self) -> Option<WantedAck> {
        let logical = self.logical.as_ref()?;
        let obligation = logical.obligations.spaces.get(ApplicationData)?;
        let piggyback = if obligation.due() == AckDue::Now {
            false
        } else if obligation.wants_piggyback() {
            true
        } else {
            return None;
        };
        let shortest = shortest_frame(logical.journals.0.get(ApplicationData)?)?;
        Some(WantedAck {
            shortest,
            piggyback,
        })
    }

    /// The path's local strategy, while its logical path is there.
    pub fn local_strategy(&self) -> Option<&LocalConnectionIdStrategyOf<T>> {
        Some(self.logical.as_ref()?.local_ids.local_strategy())
    }

    /// The path's destination strategy, while its send side is there.
    pub fn destination(&self) -> Option<&DestinationConnectionIdStrategyOf<T>> {
        Some(self.ids?.destination())
    }

    /// The disclosures waiting to be written.
    pub fn waiting_disclosures(&self) -> impl Iterator<Item = NewConnectionIdIntent> + '_ {
        self.local_strategy().into_iter().flat_map(|local| {
            LocalConnectionIdStrategy::<
                LinkIdOf<T>,
                InstantOf<T>,
                LocalConnectionIdRegistrationOf<T>,
            >::waiting_disclosures(local)
        })
    }

    /// The retirements waiting to be written.
    pub fn waiting_retirements(&self) -> impl Iterator<Item = RetireConnectionIdIntent> + '_ {
        self.destination().into_iter().flat_map(|destination| {
            DestinationConnectionIdStrategy::<
                LinkIdOf<T>,
                InstantOf<T>,
                crate::v1::connection_ids::ResetTokenRegistrarOf<T>,
            >::waiting_retirements(destination)
        })
    }
}

/// The logical-path columns of the paths other than the filled one.
#[doc(hidden)]
pub trait OtherLogicalPaths<T: Choices, P> {
    /// The columns under `path`, without its send side.
    fn find(&mut self, path: &PathKey<P>) -> Option<LogicalPathColumns<'_, T>>
    where
        P: LogicalPathKeys;

    /// The columns under `first` and `second`, both at once, without their
    /// send sides; the second is `None` when it names the first.
    fn find_two(
        &mut self,
        first: &PathKey<P>,
        second: &PathKey<P>,
    ) -> [Option<LogicalPathColumns<'_, T>>; 2]
    where
        P: LogicalPathKeys;

    /// Whether `path` is among them.
    fn contains(&self, path: &PathKey<P>) -> bool
    where
        P: LogicalPathKeys;

    /// Reads each of them, in tree order.
    fn each(&self, read: &mut dyn FnMut(&PathKey<P>, LogicalPathReading<'_, T>))
    where
        P: LogicalPathKeys;
}

/// The send sides of the paths other than the filled one.
#[doc(hidden)]
pub trait OtherSendSides<T: Choices, P> {
    /// The send side under `path`.
    fn find(&mut self, path: &PathKey<P>) -> Option<&mut PathDestinationConnectionIdsOf<T>>
    where
        P: LogicalPathKeys;

    /// The send sides under `first` and `second`, both at once; the second
    /// is `None` when it names the first.
    fn find_two(
        &mut self,
        first: &PathKey<P>,
        second: &PathKey<P>,
    ) -> [Option<&mut PathDestinationConnectionIdsOf<T>>; 2]
    where
        P: LogicalPathKeys;

    /// The send side under `path`, shared.
    fn get(&self, path: &PathKey<P>) -> Option<&PathDestinationConnectionIdsOf<T>>
    where
        P: LogicalPathKeys;

    /// Reads each of them, in tree order.
    fn each(&self, read: &mut dyn FnMut(&PathKey<P>, &PathDestinationConnectionIdsOf<T>))
    where
        P: LogicalPathKeys;

    /// Whether `path` has an active link path that can carry ordinary packets.
    fn has_active(&self, path: &PathKey<P>) -> bool
    where
        P: LogicalPathKeys;
}

/// The columns of the paths other than the filled one, found by key.
///
/// The fill loan splits its paths once: the filled path's columns go to
/// the writers as they are, and the others stay where the split left them
/// (the logical paths, in their view) or are borrowed into a small
/// collection of the split (the send sides, which allocates once when
/// there are more than a few).
///
/// The trait objects erase the lifetime of the loan's views, which a
/// reborrow cannot shorten, so the writer loans keep a single lifetime.
/// Finding a path walks the others in tree order, linearly; the walk over
/// every other path ([`each_other`](Self::each_other)) looks each up by key
/// and so is quadratic in the number of paths.
#[doc(hidden)]
pub struct OtherPaths<'a, T: Choices, P> {
    carrier: Option<&'a LinkIdOf<T>>,
    logical: Option<&'a mut (dyn OtherLogicalPaths<T, P> + 'a)>,
    sides: Option<&'a mut (dyn OtherSendSides<T, P> + 'a)>,
}

impl<'a, T: Choices, P> OtherPaths<'a, T, P> {
    /// The other paths' logical-path columns and send sides.
    pub fn new(
        logical: Option<&'a mut (dyn OtherLogicalPaths<T, P> + 'a)>,
        sides: Option<&'a mut (dyn OtherSendSides<T, P> + 'a)>,
    ) -> Self {
        Self {
            logical,
            sides,
            carrier: None,
        }
    }

    pub(in crate::v1) fn with_carrier(mut self, link: &'a LinkIdOf<T>) -> Self {
        self.carrier = Some(link);
        self
    }

    /// Link carrying this fill, if supplied by the sender. Borrowing it
    /// avoids creating a separate owned key in every extension slot.
    pub fn carrier(&self) -> Option<&LinkIdOf<T>> {
        self.carrier
    }

    /// The same paths, for a shorter loan.
    pub fn reborrow(&mut self) -> OtherPaths<'_, T, P> {
        OtherPaths {
            carrier: self.carrier,
            logical: match &mut self.logical {
                Some(logical) => Some(&mut **logical),
                None => None,
            },
            sides: match &mut self.sides {
                Some(sides) => Some(&mut **sides),
                None => None,
            },
        }
    }

    /// The columns under `path`, with its send side.
    pub fn path_mut(&mut self, path: &PathKey<P>) -> Option<LogicalPathColumns<'_, T>>
    where
        P: LogicalPathKeys,
    {
        let mut columns = self.logical.as_deref_mut()?.find(path)?;
        columns.ids = self.sides.as_deref_mut().and_then(|sides| sides.find(path));
        Some(columns)
    }

    /// The send side under `path`, whether or not its logical path is there.
    pub fn send_side_mut(
        &mut self,
        path: &PathKey<P>,
    ) -> Option<&mut PathDestinationConnectionIdsOf<T>>
    where
        P: LogicalPathKeys,
    {
        self.sides.as_deref_mut()?.find(path)
    }

    /// The columns under `first` and `second`, both at once, with their
    /// send sides; the second is `None` when it names the first.
    pub fn paths_mut(
        &mut self,
        first: &PathKey<P>,
        second: &PathKey<P>,
    ) -> [Option<LogicalPathColumns<'_, T>>; 2]
    where
        P: LogicalPathKeys,
    {
        let Some(logical) = self.logical.as_deref_mut() else {
            return [None, None];
        };
        let mut found = logical.find_two(first, second);
        if let Some(sides) = self.sides.as_deref_mut() {
            for (columns, ids) in found.iter_mut().zip(sides.find_two(first, second)) {
                if let Some(columns) = columns {
                    columns.ids = ids;
                }
            }
        }
        found
    }

    /// Reads each other path: those with a logical path in tree order, then
    /// those with only a send side.
    pub fn each_other(&self, mut read: impl FnMut(&PathKey<P>, PathReading<'_, T>))
    where
        P: LogicalPathKeys,
    {
        let logical = self.logical.as_deref();
        let sides = self.sides.as_deref();
        if let Some(logical) = logical {
            logical.each(&mut |path, mut columns| {
                columns.active = sides.is_some_and(|sides| sides.has_active(path));
                read(
                    path,
                    PathReading {
                        logical: Some(columns),
                        ids: sides.and_then(|sides| sides.get(path)),
                    },
                );
            });
        }
        if let Some(sides) = sides {
            sides.each(&mut |path, ids| {
                if !logical.is_some_and(|logical| logical.contains(path)) {
                    read(
                        path,
                        PathReading {
                            logical: None,
                            ids: Some(ids),
                        },
                    );
                }
            });
        }
    }
}

/// Every path a fill loan holds, as the extension planners of the filled
/// path's next datagram read them.
#[doc(hidden)]
pub struct GatherPaths<'a, T: Choices, P: LogicalPathKeys> {
    /// The filled path's key.
    pub own_key: &'a PathKey<P>,
    /// The filled path: its logical path and its send side are both there.
    pub own: PathReading<'a, T>,
    /// The other paths.
    pub others: OtherPaths<'a, T, P>,
    /// Whether the handshake is confirmed.
    pub confirmation: HandshakeConfirmation,
}

/// Every path's columns that a fill loan lends an extension writer.
#[doc(hidden)]
pub struct SendPaths<'a, T: Choices, P> {
    /// The filled path's.
    pub own: LogicalPathColumns<'a, T>,
    /// The other paths'.
    pub others: OtherPaths<'a, T, P>,
    /// The connection's timers, where a path's ACK timer is armed.
    pub timers: &'a mut TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>,
    /// The time the frames are written at.
    pub now: InstantOf<T>,
}

impl<T: Choices, P: LogicalPathKeys> SendPaths<'_, T, P> {
    /// The columns of `path`, with its send side: the filled path's when
    /// `sending` fills it, another's otherwise.
    pub fn path_mut(
        &mut self,
        sending: SendingPath<'_, PathKey<P>>,
        path: &PathKey<P>,
    ) -> Option<LogicalPathColumns<'_, T>> {
        if sending.is(path) {
            Some(self.own.reborrow())
        } else {
            self.others.path_mut(path)
        }
    }

    /// The send side of `path`, as [`path_mut`](Self::path_mut) finds it,
    /// whether or not another path's logical path is there.
    pub fn send_side_mut(
        &mut self,
        sending: SendingPath<'_, PathKey<P>>,
        path: &PathKey<P>,
    ) -> Option<&mut PathDestinationConnectionIdsOf<T>> {
        if sending.is(path) {
            self.own.ids.as_deref_mut()
        } else {
            self.others.send_side_mut(path)
        }
    }
}
