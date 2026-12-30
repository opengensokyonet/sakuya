//! What the host's path capabilities keep at the connection node
//! ([`PathHandleStates`]), and the reactions that wake the tasks waiting
//! on it.

use super::wait::{WaitSlot, Waiter, Waiters};
use alloc::collections::BTreeMap;
use core::{marker::PhantomData, task::Waker};

use nitori_driver::{
    component::{ArgsOf, Build, Component, Part as DriverPart, PartList},
    need::{
        ComponentWaker, Defer, Members, Mut, OwnKey, Pos, Ref, Requests, SequentialNeeds, Under,
        View, WakerOf,
    },
    nitori_hetero::{List, list::List0, list_pat},
    react::{NodeEnding, NodeStarted, Point, Reaction},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::{InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    kind::{self, ConnectionRequest, PathEntryKey},
    role::ActiveLinkPath,
    share::LogicalPathKeys,
    start::{ConnectionStartOf, PartStarts},
    v1::{
        Choices, CloseCauseOf, LocalConnectionIdStrategyOf,
        close::CloseReasonRecord,
        close_request::DatagramAcceptance,
        component_events::{HandshakeConfirmed, LocalConnectionIdsChanged},
        connection_ids::{LocalConnectionIdRegistrationOf, PathLocalConnectionIdsOf},
        driver_declarations::{LinkPathExpiry, PacketNumbers, PendingProbePings},
        path_validation::{PathValidationOf, PathValidationOutcome, ValidationOutcomeReached},
    },
};
use sakuya_wire_multipath::{error::PATH_UNSTABLE_OR_POOR, path_id::PathId};

use crate::{
    MultipathChoices, blocked::MultipathLocalConnectionIdStrategy, paths::State,
    preparation::PathTableOf, sending::PathControlPending,
};

/// What the host's path capabilities keep at the connection node
/// (`PathHandleStates`): the tasks that wait to open a path, how an open
/// has the sender write a hint it left pending, and a record of each path,
/// by its ID, with the tasks that wait on it.
///
/// A task that waits to open a path is woken whenever what blocked it may
/// have changed: an additional path's logical path started, so that a
/// prepared path is there or the one there is ready; a prepared path got
/// the peer's first connection ID or was claimed by ID;
/// a higher peer limit crossed only abandoned IDs, allowing a new hint;
/// the peer's transport parameters arrived
/// and may forbid the requested address; the handshake was confirmed, which
/// also ends the negotiation; a path was abandoned, by either side; the
/// connection began to close; and as this ends with the connection's tree,
/// so that the task learns that it ended. Each wait has its own registration.
///
/// A path's record is made as its logical path starts, and dropped as its
/// entry ends. It holds what the path's validation established, whether this endpoint stopped sending on the path,
/// and the tasks waiting for either; they are woken as either changes, as
/// the record is dropped, as the connection begins to close, and as this
/// ends with the connection's tree.
pub struct PathHandleStates {
    // The pending opens, one registration per future.
    openers: Waiters,
    // The record of each path, by its ID.
    paths: BTreeMap<PathId, PathRecord>,
    // The waker of this component, kept as the connection node starts: a
    // loan from outside the tree has no other way to run its wake.
    waker: Option<ComponentWaker>,
    // An open left a hint pending for the sender (PATHS_BLOCKED,
    // MAX_PATH_ID, PATH_CIDS_BLOCKED), or a status set left its frame
    // pending: the wake has the senders write it.
    hint_pending: bool,
}

impl nitori_driver::driver::ExternalAuthority for PathHandleStates {
    type Authority = crate::MultipathAuth;
}

/// What a path's validation established, as its record keeps it
/// (`PathValidity`): both its address and its ability to carry 1200 bytes
/// have to be validated for it to be validated (RFC 9000 §8.2.4, §14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathValidity {
    /// Not concluded yet.
    Pending,
    /// The address and the ability to carry 1200 bytes are validated. A
    /// later validation of the path, such as a migration's, changes
    /// nothing.
    Validated,
    /// The validation of the address gave up before the path was
    /// validated.
    AddressFailed,
    /// The validation of the ability to carry 1200 bytes gave up before the
    /// path was validated.
    MinimumUnsupported,
    /// The path was abandoned, by either side, before it was validated.
    Abandoned,
}

/// The record of a path (`PathRecord`): what its validation established,
/// whether this endpoint stopped sending on it, and the tasks waiting for
/// either, each once.
#[derive(Debug)]
struct PathRecord {
    validity: PathValidity,
    sending_stopped: bool,
    // A part that claims a path itself decides when to abandon it.
    opened_by_host: bool,
    waiters: Waiters,
}

impl PathRecord {
    fn new() -> Self {
        Self {
            validity: PathValidity::Pending,
            sending_stopped: false,
            opened_by_host: false,
            waiters: Waiters::default(),
        }
    }

    fn wake(&mut self) {
        self.waiters.wake();
    }
}

/// What a path's record says, as a task waiting on the path reads it
/// (`PathView`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PathView {
    pub(crate) validity: PathValidity,
    pub(crate) sending_stopped: bool,
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PathHandleStates;
}

impl nitori_driver::id::Numbered for PathHandleStates {
    type Number = <number::PathHandleStates as nitori_driver::id::Numbered>::Number;
}

impl PathHandleStates {
    fn new() -> Self {
        Self {
            openers: Waiters::default(),
            paths: BTreeMap::new(),
            waker: None,
            hint_pending: false,
        }
    }

    /// What the record of `path` says, `None` without one.
    pub(crate) fn path(&self, path: PathId) -> Option<PathView> {
        self.paths.get(&path).map(|record| PathView {
            validity: record.validity,
            sending_stopped: record.sending_stopped,
        })
    }

    pub(super) fn keep_path_waiter(&mut self, path: PathId, waiter: Waiter<'_>) {
        if let Some(record) = self.paths.get_mut(&path) {
            record.waiters.keep(waiter);
        }
    }

    /// Withdraw the wait in `slot`, and give the waker that still waited.
    #[must_use = "the waker is dropped once the connection is let go"]
    pub(super) fn cancel_wait(&mut self, path: Option<PathId>, slot: WaitSlot) -> Option<Waker> {
        match path {
            Some(path) => self.paths.get_mut(&path)?.waiters.cancel(slot),
            None => self.openers.cancel(slot),
        }
    }

    /// The logical path of `path` started: its record, unless it has one,
    /// with what its validation established so far.
    fn path_started(&mut self, path: PathId) {
        self.paths.entry(path).or_insert_with(PathRecord::new);
    }

    /// A validation of a link path of `path` concluded with `outcome`: the
    /// path is validated once both its address and its ability to carry
    /// 1200 bytes are, and not validated once either gave up first. A
    /// path validated, failed or abandoned keeps that.
    pub(crate) fn validation_concluded(&mut self, path: PathId, outcome: PathValidationOutcome) {
        let Some(record) = self.paths.get_mut(&path) else {
            return;
        };
        if record.validity != PathValidity::Pending {
            return;
        }
        record.validity = match outcome {
            PathValidationOutcome::AddressValidated => return,
            PathValidationOutcome::Validated => PathValidity::Validated,
            PathValidationOutcome::AddressFailed => PathValidity::AddressFailed,
            PathValidationOutcome::MinimumUnsupported => PathValidity::MinimumUnsupported,
        };
        record.wake();
    }

    /// The host claimed `path`, whether its first link starts active or as a candidate.
    pub(super) fn opened_by_host(&mut self, path: PathId) {
        if let Some(record) = self.paths.get_mut(&path) {
            record.opened_by_host = true;
        }
    }

    /// This endpoint stopped sending on `path`: its send side ended, as it
    /// sent its PATH_ABANDON or received the peer's. A path still to be
    /// validated is abandoned.
    fn sending_stopped(&mut self, path: PathId) {
        let Some(record) = self.paths.get_mut(&path) else {
            return;
        };
        record.sending_stopped = true;
        if record.validity == PathValidity::Pending {
            record.validity = PathValidity::Abandoned;
        }
        record.wake();
    }

    /// The entry of `path` ends: its record is dropped, and its tasks
    /// learn that it is gone.
    fn path_ended(&mut self, path: PathId) {
        if let Some(mut record) = self.paths.remove(&path) {
            record.wake();
        }
    }

    /// Wake every task waiting on a path.
    fn wake_path_waiters(&mut self) {
        for record in self.paths.values_mut() {
            record.wake();
        }
    }

    pub(super) fn keep_opener(&mut self, waiter: Waiter<'_>) {
        self.openers.keep(waiter);
    }

    fn refresh_local_ids(
        &mut self,
        table: &mut crate::preparation::PathTable<impl crate::paths::budget::PathLimitPolicy>,
        path: PathId,
        exhausted: bool,
    ) {
        if table.update_local_ids(path, exhausted) {
            self.wake_openers();
        }
    }

    /// Wake every task waiting to open a path.
    pub(crate) fn wake_openers(&mut self) {
        self.openers.wake();
    }

    /// An open left a hint pending for the sender, or a status set left its
    /// frame pending: the waker to wake this component with, which has the
    /// senders write it; `None` before the connection node started.
    pub(crate) fn hint_pending(&mut self) -> Option<ComponentWaker> {
        self.hint_pending = true;
        self.waker
    }
}

/// The tasks still waiting learn that the connection ended.
impl Drop for PathHandleStates {
    fn drop(&mut self) {
        self.wake_openers();
        self.wake_path_waiters();
    }
}

impl core::fmt::Debug for PathHandleStates {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PathHandleStates")
            .field("openers", &self.openers)
            .field("paths", &self.paths)
            .field("hint_pending", &self.hint_pending)
            .finish_non_exhaustive()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Build<O, L, kind::Connection<T, P>> for PathHandleStates
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: DriverPart<L>,
    L: PartList<L>,
{
    fn build<I: Pos>(
        _: &mut ConnectionStartOf<T, P>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self::new()
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Component<O, L, kind::Connection<T, P>> for PathHandleStates
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
    O: DriverPart<L>,
    L: PartList<L>,
{
    type Needs = List![Mut<PathHandleStates>, Defer<PathControlPending>];

    fn wake<I: Pos>(list_pat![states, pending]: View<'_, Self::Needs, I>) {
        if core::mem::take(&mut states.hint_pending) {
            pending.defer();
        }
    }
}

/// Keep the waker of [`PathHandleStates`] in it as the connection starts.
#[doc(hidden)]
pub struct KeepPathHandleWaker<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::Connection<T, P>>> for KeepPathHandleWaker<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    type Needs = List![Mut<PathHandleStates>, WakerOf<PathHandleStates>];

    fn run<I: Pos>(list_pat![states, waker]: View<'_, Self::Needs, I>, (): ()) {
        states.waker = Some(waker);
    }
}

/// Create the record before the host can wait on the logical path.
/// Neither the handshake nor an additional path's probes have finished.
#[doc(hidden)]
pub struct NotePreparedPath<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LogicalPath<T, P>>> for NotePreparedPath<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: sakuya_connection::start::PartStarts<T, P> + LogicalPathKeys<Key = PathId> + 'static,
    LocalConnectionIdStrategyOf<T>:
        MultipathLocalConnectionIdStrategy<LocalConnectionIdRegistrationOf<T>>,
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        Ref<PathLocalConnectionIdsOf<T>>,
        Under<DatagramAcceptance, Mut<PathTableOf<T>>>,
        Mut<PathHandleStates>,
    ];

    fn run<I: Pos>(list_pat![key, ids, mut tables, states]: View<'_, Self::Needs, I>, (): ()) {
        let path = key.0;
        states.path_started(path);
        if path != PathId::ZERO {
            if let Some((_, table)) = tables.iter_mut().next() {
                table.update_local_ids(path, exhausted::<T>(ids));
            }
            states.wake_openers();
        }
    }
}

fn exhausted<T: Choices>(ids: &PathLocalConnectionIdsOf<T>) -> bool
where
    LocalConnectionIdStrategyOf<T>:
        MultipathLocalConnectionIdStrategy<LocalConnectionIdRegistrationOf<T>>,
{
    MultipathLocalConnectionIdStrategy::<LocalConnectionIdRegistrationOf<T>>::issuance_exhausted(
        ids.local_strategy(),
    )
}

/// A retirement may use up a prepared path's last local ID if issuance
/// stopped. An open waiting for the peer then needs to look again.
#[doc(hidden)]
pub struct RefreshPathIds<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<LocalConnectionIdsChanged> for RefreshPathIds<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId> + 'static,
    LocalConnectionIdStrategyOf<T>:
        MultipathLocalConnectionIdStrategy<LocalConnectionIdRegistrationOf<T>>,
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        Ref<PathLocalConnectionIdsOf<T>>,
        Under<DatagramAcceptance, Mut<PathTableOf<T>>>,
        Mut<PathHandleStates>,
    ];

    fn run<I: Pos>(list_pat![key, ids, mut tables, states]: View<'_, Self::Needs, I>, (): ()) {
        if key.0 != PathId::ZERO
            && let Some((_, table)) = tables.iter_mut().next()
        {
            states.refresh_local_ids(table, key.0, exhausted::<T>(ids));
        }
    }
}

/// The confirmed handshake establishes the initial path's address and
/// minimum datagram size (RFC 9000 §8.1, §14.1).
#[doc(hidden)]
pub struct ConfirmInitialPath;

#[nitori_driver::export_needs(export)]
impl Reaction<HandshakeConfirmed> for ConfirmInitialPath {
    type Needs = Mut<PathHandleStates>;

    fn run<I: Pos>(states: View<'_, Self::Needs, I>, (): ()) {
        states.validation_concluded(PathId::ZERO, PathValidationOutcome::Validated);
        states.wake_openers();
    }
}

/// Wake the tasks waiting to open a path at the point `E`.
#[doc(hidden)]
pub struct WakePathOpeners<E>(PhantomData<fn() -> E>);

#[nitori_driver::export_needs(export)]
impl<E> Reaction<E> for WakePathOpeners<E>
where
    E: for<'a> Point<Payload<'a> = ()>,
{
    type Needs = List![Mut<PathHandleStates>];

    fn run<I: Pos>(list_pat![states]: View<'_, Self::Needs, I>, (): ()) {
        states.wake_openers();
    }
}

/// Wake every task waiting on the path capabilities at the point `E`: those
/// waiting to open a path, and those waiting on one.
#[doc(hidden)]
pub struct WakePathTasks<E>(PhantomData<fn() -> E>);

#[nitori_driver::export_needs(export)]
impl<E> Reaction<E> for WakePathTasks<E>
where
    E: for<'a> Point<Payload<'a> = ()>,
{
    type Needs = List![Mut<PathHandleStates>];

    fn run<I: Pos>(list_pat![states]: View<'_, Self::Needs, I>, (): ()) {
        states.wake_openers();
        states.wake_path_waiters();
    }
}

/// With several links the migration rules can revert, await a candidate,
/// or abandon the path. A single failure then says nothing about the path
/// until those rules decide, unless its last candidate just gave up.
#[doc(hidden)]
pub struct NoteValidationOutcome<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<ValidationOutcomeReached> for NoteValidationOutcome<T, P>
where
    T: Choices,
    P: LogicalPathKeys<Key = PathId> + 'static,
{
    type Needs = SequentialNeeds<
        List![
            Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
            Under<
                PacketNumbers,
                List![
                    OwnKey<LinkIdOf<T>>,
                    Ref<LinkPathExpiry<InstantOf<T>>>,
                    Under<PendingProbePings, Ref<PathValidationOf<T>>>,
                ],
            >,
            List![Ref<PathEntryKey<P>>, Mut<PathHandleStates>],
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, outcome: PathValidationOutcome) {
        let next = match outcome {
            PathValidationOutcome::AddressValidated => return,
            PathValidationOutcome::Validated => steps.skip().skip(),
            PathValidationOutcome::AddressFailed | PathValidationOutcome::MinimumUnsupported => {
                let (active_link, steps) = steps.next(|sides| {
                    sides
                        .iter()
                        .next()
                        .and_then(|(_, active)| active.link().cloned())
                });
                let (wait, next) = steps.next(|links| {
                    links.iter().nth(1).is_some()
                        && links
                            .iter()
                            .any(|(_, list_pat![link, expiry, validation])| {
                                active_link.as_ref() == Some(link)
                                    || (!expiry.is_settling()
                                        && !expiry.is_closing()
                                        && validation
                                            .iter()
                                            .next()
                                            .is_some_and(|(_, v)| v.is_validating()))
                            })
                });
                if wait {
                    return;
                }
                next
            }
        };
        next.next(|list_pat![key, states]| {
            if key.0 != PathId::ZERO {
                states.validation_concluded(key.0, outcome);
            }
        });
    }
}

/// Abandon a path the host opened if its last link ends before validation
/// (RFC 10069 §3.1). A link can already be active while still validating.
#[doc(hidden)]
pub struct AbandonUnvalidatedPath<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::LinkPath<T, P>>> for AbandonUnvalidatedPath<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + ConnectionErrorsOf + 'static,
{
    type Needs = List![
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
        OwnKey<LinkIdOf<T>>,
        Ref<PathEntryKey<P>>,
        Under<DatagramAcceptance, Ref<PathTableOf<T>>>,
        Under<PacketNumbers, List![OwnKey<LinkIdOf<T>>, Ref<PendingProbePings>]>,
        Mut<PathHandleStates>,
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
    ];

    fn run<I: Pos>(
        list_pat![reason, ending, key, tables, links, states, requests]: View<'_, Self::Needs, I>,
        (): (),
    ) {
        let path = key.0;
        let Some(record) = states.paths.get_mut(&path) else {
            return;
        };
        if reason.is_written()
            || !record.opened_by_host
            || links.iter().any(|(_, list_pat![link, _])| *link != ending)
        {
            return;
        }
        let state = tables
            .iter()
            .next()
            .and_then(|(_, table)| table.paths())
            .and_then(|paths| paths.state(path));
        match (state, record.validity) {
            (Some(State::Claimed | State::Open), PathValidity::Pending) => {
                // The validation timer ends with the link. A congested path
                // may delay PATH_ABANDON, but validation cannot continue.
                record.validity = PathValidity::Abandoned;
                record.wake();
            }
            // A candidate can give up before activation, or as the last
            // surviving link after an active link ended before validation.
            // Keep the failure already reported to validation waiters.
            (
                Some(State::Claimed | State::Open),
                PathValidity::AddressFailed | PathValidity::MinimumUnsupported,
            ) => {}
            _ => return,
        }
        requests.push(NodeRequest::new(
            KeyAddress::here(),
            ConnectionRequest::AbandonPath {
                path,
                error: PATH_UNSTABLE_OR_POOR,
            },
        ));
    }
}

/// Note in its path's record that this endpoint stopped sending on the path
/// as its send side ends: it sent its PATH_ABANDON, or received the peer's.
#[doc(hidden)]
pub struct NoteSendingStopped<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::SendSide<T, P>>> for NoteSendingStopped<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + 'static,
{
    type Needs = List![Ref<PathEntryKey<P>>, Mut<PathHandleStates>];

    fn run<I: Pos>(list_pat![key, states]: View<'_, Self::Needs, I>, (): ()) {
        states.sending_stopped(key.0);
    }
}

/// Drop a path's record as its entry ends, waking the tasks waiting on it.
#[doc(hidden)]
pub struct DropPathRecord<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeEnding<kind::PathEntry<T, P>>> for DropPathRecord<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId> + PartStarts<T, P> + 'static,
{
    type Needs = List![Ref<PathEntryKey<P>>, Mut<PathHandleStates>];

    fn run<I: Pos>(list_pat![key, states]: View<'_, Self::Needs, I>, (): ()) {
        states.path_ended(key.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        paths::{
            PathAdmissions, Paths,
            budget::{OnePathAtATime, PathBudget},
            claim::{OpenPathError, PathConnectionIdsExhaustedError},
        },
        preparation::PathTable,
    };
    use core::{num::NonZeroU64, task::Waker, time::Duration};
    use sakuya_connection::{
        connection_id::{
            factory::LocalConnectionIdStart,
            local::{
                ConnectionIdGenerationError, ConnectionIdIssuer, IssuedConnectionId,
                LocalConnectionIdStrategy, SequenceMapLocalConnectionIdStrategy,
            },
        },
        share::PathAdmission,
        v1::confirmation::HandshakeConfirmation::Confirmed,
    };
    use sakuya_wire_multipath::transport_parameter::InitialMaxPathId;
    use sakuya_wire_v1::connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken};
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::Wake,
    };

    struct OneId(Option<IssuedConnectionId<()>>);
    impl ConnectionIdIssuer for OneId {
        type Registration = ();
        fn issue(&mut self) -> Result<IssuedConnectionId<()>, ConnectionIdGenerationError> {
            self.0.take().ok_or(ConnectionIdGenerationError::Exhausted)
        }
    }

    #[derive(Default)]
    struct Waiting(AtomicBool);

    impl Wake for Waiting {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    #[test]
    fn retiring_the_last_local_id_wakes_an_open_waiting_for_the_peer() {
        let peer_limit = PathId::new(1);
        let budget = PathBudget::new(NonZeroU64::new(2).unwrap(), None).unwrap();
        let cid = ConnectionId::new(b"initial").unwrap();
        let paths = Paths::negotiate(
            Some(budget),
            OnePathAtATime,
            Some(InitialMaxPathId::new(peer_limit)),
            cid,
            cid,
            12,
        )
        .unwrap()
        .unwrap();
        let mut table = PathTable::from_negotiated(paths, peer_limit);
        let mut admissions = PathAdmissions::default();
        let path = table.prepare(Confirmed, &mut admissions).unwrap();
        assert!(admissions.admit(&path));
        let mut states = PathHandleStates::new();
        let mut issuer = OneId(Some(IssuedConnectionId {
            id: NonEmptyCid::new(ConnectionId::new(b"spare").unwrap()).unwrap(),
            token: StatelessResetToken::new([0x42; 16]),
            registration: (),
        }));
        let mut local = SequenceMapLocalConnectionIdStrategy::<(), Duration>::new(
            LocalConnectionIdStart::Additional,
        );
        assert!(
            LocalConnectionIdStrategy::<(), Duration, ()>::on_handshake_confirmed(
                &mut local,
                &mut issuer
            )
        );
        assert_eq!(
            local.issuance_error(),
            Some(ConnectionIdGenerationError::Exhausted)
        );
        assert!(!local.issuance_exhausted(), "one usable ID remains");
        states.refresh_local_ids(&mut table, path, local.issuance_exhausted());
        assert!(matches!(
            table.claim_next(Confirmed, &admissions, || ()),
            Err(OpenPathError::Blocked { .. })
        ));
        let task = Arc::new(Waiting::default());
        let waker = Waker::from(Arc::clone(&task));
        let mut slot = None;
        let mut given_up = None;
        states.keep_opener(Waiter::new(&mut slot, &waker, &mut given_up));
        assert!(given_up.is_none(), "nothing waited in the slot before");
        assert!(local.mark_written(0));
        assert!(
            LocalConnectionIdStrategy::<(), Duration, ()>::on_retired_by_peer(
                &mut local,
                &mut issuer,
                0,
                &cid,
                Duration::ZERO,
                Duration::from_millis(10),
            )
            .unwrap()
        );
        assert!(local.issuance_exhausted());
        states.refresh_local_ids(&mut table, path, local.issuance_exhausted());
        assert!(task.0.load(Ordering::Relaxed));
        assert_eq!(
            table.claim_next(Confirmed, &admissions, || ()),
            Err(PathConnectionIdsExhaustedError.into())
        );
    }
}
