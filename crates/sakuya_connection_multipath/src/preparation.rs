//! Open-phase preparation of the logical paths of a negotiated connection.

use core::marker::PhantomData;
use nitori_driver::{
    component::{ArgsOf, Build, Component, EndCause, Part as DriverPart, PartList},
    id::Numbered,
    need::{
        At, Cap, Defer, Members, Mut, OwnKey, Pos, Ref, Requests, SequentialNeeds, Under, View,
    },
    nitori_hetero::{List, list::List0, list_pat},
    react::{Deferred, NodeStarted, Reaction, ReactionPoint},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::LinkIdOf,
    error::ConnectionErrorsOf,
    kind::{self, ConnectionRequest, LogicalPathAdmissions, PathEntryKey},
    role::{ActiveLinkPath, ActiveLinkPathChanged},
    share::LogicalPathKeys,
    start::{FindPartStart, OpenStartOf, PartStarts},
    v1::{
        Choices, CloseCauseOf,
        close::CloseReasonRecord,
        close_request::DatagramAcceptance,
        component_events::HandshakeConfirmed,
        confirmation::HandshakeConfirmation,
        connection_ids::{ConnectionIdFactoryOf, ConnectionIdFactoryStateOf},
    },
};
use sakuya_wire_multipath::{
    frame::{
        FrameTypeValue,
        path_limits::{MaxPathIdFrame, PathsBlockedFrame},
    },
    path_id::PathId,
    transport_parameter::InitialMaxPathId,
};
use sakuya_wire_v1::connection_id::ConnectionId;

use crate::{
    MultipathChoices, Part, PathLimitPolicyOf,
    error::ConnectionError,
    paths::{
        MultipathConnectionIdFactory, PathAdmissions, Paths,
        budget::{PathBudget, PathLimitPolicy},
        handshake_address::HandshakeAddressOf,
    },
    sending::PathControlPending,
};

/// The handshake consumes the local policy once. Remembered parameters
/// never create a path table or grant any path IDs.
pub struct PathTable<F>(PathTableState<F>);

enum PathTableState<F> {
    /// Waiting for both sides' parameters of this handshake.
    Negotiating {
        budget: Option<PathBudget>,
        policy: F,
    },
    /// At least one side omitted the parameter.
    SinglePath,
    /// Both sides advertised the parameter, possibly with value zero.
    Negotiated {
        paths: Paths<F>,
        prepare_through: PathId,
    },
}

impl<F> nitori_driver::driver::ExternalAuthority for PathTable<F> {
    type Authority = crate::MultipathAuth;
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PathTable;
}

impl<F> Numbered for PathTable<F> {
    type Number = <number::PathTable as Numbered>::Number;
}

impl<F> PathTable<F> {
    /// Returns the negotiated [`Paths`] table, or `None` while negotiating
    /// or after falling back to single-path mode.
    pub fn paths(&self) -> Option<&Paths<F>> {
        match &self.0 {
            PathTableState::Negotiated { paths, .. } => Some(paths),
            PathTableState::Negotiating { .. } | PathTableState::SinglePath => None,
        }
    }

    /// Returns whether multipath negotiation succeeded.
    pub fn is_negotiated(&self) -> bool {
        matches!(self.0, PathTableState::Negotiated { .. })
    }

    /// Returns whether negotiation settled into single-path mode.
    pub fn is_single_path(&self) -> bool {
        matches!(self.0, PathTableState::SinglePath)
    }

    /// Whether the connection has path zero only and keeps it so: the
    /// negotiation settled on that, or this endpoint does not offer
    /// multipath.
    pub(crate) fn stays_single_path(&self) -> bool {
        matches!(
            self.0,
            PathTableState::SinglePath | PathTableState::Negotiating { budget: None, .. }
        )
    }

    pub(crate) fn paths_mut(&mut self) -> Option<&mut Paths<F>> {
        match &mut self.0 {
            PathTableState::Negotiated { paths, .. } => Some(paths),
            PathTableState::Negotiating { .. } | PathTableState::SinglePath => None,
        }
    }

    pub(crate) fn negotiated_state_mut(&mut self) -> Option<(&mut Paths<F>, &mut PathId)> {
        match &mut self.0 {
            PathTableState::Negotiated {
                paths,
                prepare_through,
            } => Some((paths, prepare_through)),
            PathTableState::Negotiating { .. } | PathTableState::SinglePath => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn new_negotiating(budget: Option<PathBudget>, policy: F) -> Self {
        Self(PathTableState::Negotiating { budget, policy })
    }

    #[cfg(test)]
    pub(crate) fn single_path() -> Self {
        Self(PathTableState::SinglePath)
    }

    #[cfg(test)]
    pub(crate) fn from_negotiated(paths: Paths<F>, prepare_through: PathId) -> Self {
        Self(PathTableState::Negotiated {
            paths,
            prepare_through,
        })
    }
}

impl<F: PathLimitPolicy> PathTable<F> {
    /// Apply the parameters once. The source and destination are the
    /// connection IDs used by the packet carrying the peer's parameter.
    ///
    /// # Errors
    ///
    /// Returns the handshake violation detected by the path table.
    pub fn negotiate(
        &mut self,
        sent: Option<InitialMaxPathId>,
        peer: Option<InitialMaxPathId>,
        source: ConnectionId,
        destination: ConnectionId,
    ) -> Result<(), ConnectionError> {
        if !matches!(self.0, PathTableState::Negotiating { .. }) {
            return Ok(());
        }
        let PathTableState::Negotiating { budget, policy } =
            core::mem::replace(&mut self.0, PathTableState::SinglePath)
        else {
            unreachable!("only a negotiating table can reach this transition")
        };
        let advertised = budget.filter(|budget| Some(budget.initial()) == sent);
        if let Some(paths) = Paths::negotiate(
            advertised,
            policy,
            peer,
            source,
            destination,
            sakuya_packet_protection_v1::backend::AEAD_NONCE_LEN,
        )? {
            self.0 = PathTableState::Negotiated {
                paths,
                prepare_through: PathId::ZERO,
            };
        }
        Ok(())
    }

    pub(crate) fn not_negotiated(value: sakuya_var_int::VarInt) -> ConnectionError {
        ConnectionError::NotNegotiated {
            frame_type: FrameTypeValue::of(value)
                .expect("the supplied type belongs to a decoded multipath frame"),
        }
    }

    pub(crate) fn negotiated(
        &self,
        value: sakuya_var_int::VarInt,
    ) -> Result<&Paths<F>, ConnectionError> {
        match &self.0 {
            PathTableState::Negotiated { paths, .. } => Ok(paths),
            _ => Err(Self::not_negotiated(value)),
        }
    }

    pub(crate) fn negotiated_mut(
        &mut self,
        value: sakuya_var_int::VarInt,
    ) -> Result<&mut Paths<F>, ConnectionError> {
        match &mut self.0 {
            PathTableState::Negotiated { paths, .. } => Ok(paths),
            _ => Err(Self::not_negotiated(value)),
        }
    }

    /// A peer limit actually increasing is a new preparation event. A
    /// duplicate, a reordered smaller frame or an unsent local proposal
    /// grants no additional permission.
    pub fn receive_limit(
        &mut self,
        frame: &MaxPathIdFrame,
        confirmation: HandshakeConfirmation,
        admissions: &mut PathAdmissions,
        factory: &mut impl MultipathConnectionIdFactory,
    ) -> Result<Option<PathId>, ConnectionError> {
        if !self
            .negotiated_mut(frame.type_value())?
            .receive_max_path_id(frame)?
        {
            return Ok(None);
        }
        self.refresh(confirmation, factory);
        Ok(self.prepare(confirmation, admissions))
    }

    /// A client has no unused path ID for an open. Return whether it
    /// should wake senders for new limit frames.
    pub fn request_path_id(&mut self, confirmation: HandshakeConfirmation) -> bool {
        if let PathTableState::Negotiated { paths, .. } = &mut self.0
            && confirmation == HandshakeConfirmation::Confirmed
        {
            return paths.request_path_id();
        }
        false
    }

    /// Report a prepared path that lacks its first destination ID. An
    /// open never raises either path ID limit for this shortage.
    pub fn request_first_peer_id(&mut self, path: PathId) -> bool {
        match &mut self.0 {
            PathTableState::Negotiated { paths, .. } => paths.need_first_peer_id(path),
            _ => false,
        }
    }

    /// A current hint can prompt a local increase. Preparation waits
    /// until that increase has actually been advertised.
    pub fn receive_blocked(&mut self, frame: &PathsBlockedFrame) -> Result<bool, ConnectionError> {
        self.negotiated_mut(frame.type_value())?
            .receive_paths_blocked(frame)
    }

    /// Refresh only on confirmation or an actual change of a sent or
    /// received limit. Each construction requests at most one successor.
    pub fn refresh(
        &mut self,
        confirmation: HandshakeConfirmation,
        factory: &mut impl MultipathConnectionIdFactory,
    ) {
        if let PathTableState::Negotiated {
            paths,
            prepare_through,
        } = &mut self.0
        {
            *prepare_through = paths.preparation_limit(confirmation, factory);
        }
    }

    /// Return one key at a time. The driver's edit still has to consume
    /// the permission before any resource is allocated.
    pub fn prepare(
        &mut self,
        confirmation: HandshakeConfirmation,
        admissions: &mut PathAdmissions,
    ) -> Option<PathId> {
        let PathTableState::Negotiated {
            paths,
            prepare_through,
        } = &mut self.0
        else {
            return None;
        };
        if admissions.pending_path().is_some() {
            return None;
        }
        let Ok(key) = paths.prepare_next(confirmation, *prepare_through, admissions, |_| {
            Ok::<_, !>(())
        });
        key
    }
}

/// The open node's multipath table.
pub type PathTableOf<T> = PathTable<PathLimitPolicyOf<T>>;

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Build<O, L, kind::Open<T, P>> for PathTableOf<T>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + 'static,
    O: DriverPart<L, Args = Option<PathBudget>>,
    L: PartList<L>,
{
    fn build<I: Pos>(
        start: &mut OpenStartOf<T, P>,
        own: &Option<PathBudget>,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        let policy = <P as FindPartStart<Part, T, P>>::open_start(start)
            .take()
            .expect("the open node builds its multipath table once");
        Self(PathTableState::Negotiating {
            budget: *own,
            policy,
        })
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Component<O, L, kind::Open<T, P>> for PathTableOf<T>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys + FindPartStart<Part, T, P> + 'static,
    O: DriverPart<L, Args = Option<PathBudget>>,
    L: PartList<L>,
{
}

trait PreparationPoint: for<'a> ReactionPoint<Payload<'a> = ()> {
    const CONFIRMS_HANDSHAKE: bool;
}
impl PreparationPoint for HandshakeConfirmed {
    const CONFIRMS_HANDSHAKE: bool = true;
}
impl PreparationPoint for crate::sending::PathLimitSent {
    const CONFIRMS_HANDSHAKE: bool = false;
}

type PreparationTypes<T, P, E> = fn() -> (T, P, E);

/// Start a run of contiguous preparations. The same connection factory
/// later constructs both of each path's ID strategies.
pub struct PrepareConfirmedPaths<T, P, E = HandshakeConfirmed>(
    PhantomData<PreparationTypes<T, P, E>>,
);

#[nitori_driver::export_needs(export)]
impl<T, P, E> Reaction<E> for PrepareConfirmedPaths<T, P, E>
where
    E: PreparationPoint,
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions> + PartStarts<T, P> + 'static,
    ConnectionIdFactoryOf<T>: MultipathConnectionIdFactory,
{
    type Needs = SequentialNeeds<
        List![
            Cap<HandshakeConfirmation>,
            List![
                Under<DatagramAcceptance, List![
                    Mut<PathTableOf<T>>, Mut<LogicalPathAdmissions<P>>, Mut<ConnectionIdFactoryStateOf<T, P>>,
                ]>,
                Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
                Defer<ConfirmedPathPending>,
            ],
        ],
    >;
    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        if E::CONFIRMS_HANDSHAKE {
            // Defer preparation to ConfirmedPathPending so same-packet limit
            // updates, abandons, or closes take effect first, and the new
            // path request is queued after EndHandshake.
            steps.skip().next(|list_pat![_, _, pending]| {
                pending.defer();
            });
            return;
        }
        let (confirmed, next) = steps.next(|confirmation| confirmation);
        next.next(|list_pat![mut tables, requests, _]| {
            let Some((_, list_pat![table, permissions, factory])) = tables.iter_mut().next() else {
                return;
            };
            table.refresh(confirmed, factory.factory_mut());
            if let Some(key) = table.prepare(confirmed, &mut permissions.paths) {
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    ConnectionRequest::AddLogicalPath(key),
                ));
            }
        });
    }
}

/// Handshake confirmation deferred path preparation for the current item.
#[derive(nitori_driver::id::Numbered)]
pub struct ConfirmedPathPending;

impl ReactionPoint for ConfirmedPathPending {
    type Payload<'a> = ();
    type Timing = Deferred;
}

/// Ask the factory as confirmed and prepare the first path in a deferred
/// reaction, so same-packet limit updates and abandons take effect once
/// before preparation and construction is queued after `EndHandshake`.
pub struct QueueConfirmedPath<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<ConfirmedPathPending> for QueueConfirmedPath<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
    ConnectionIdFactoryOf<T>: MultipathConnectionIdFactory,
{
    type Needs = List![
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
        Under<
            DatagramAcceptance,
            List![
                Mut<PathTableOf<T>>,
                Mut<LogicalPathAdmissions<P>>,
                Mut<ConnectionIdFactoryStateOf<T, P>>,
            ],
        >,
        Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
    ];

    fn run<I: Pos>(
        list_pat![close_reason, mut tables, requests]: View<'_, Self::Needs, I>,
        (): (),
    ) {
        if close_reason.is_written() {
            return;
        }
        if let Some((_, list_pat![table, permissions, factory])) = tables.iter_mut().next() {
            table.refresh(HandshakeConfirmation::Confirmed, factory.factory_mut());
            if let Some(key) =
                table.prepare(HandshakeConfirmation::Confirmed, &mut permissions.paths)
            {
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    ConnectionRequest::AddLogicalPath(key),
                ));
            }
        }
    }
}

/// A peer's packet may start the first candidate before a local request
/// for the same logical path. That takes the ID without validating it.
#[doc(hidden)]
pub struct NoteFirstLinkPath<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LinkPath<T, P>>> for NoteFirstLinkPath<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId> + 'static,
{
    type Needs = SequentialNeeds<
        List![
            List![
                OwnKey<LinkIdOf<T>>,
                Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
                Ref<PathEntryKey<P>>,
            ],
            Under<DatagramAcceptance, List![Mut<PathTableOf<T>>, Mut<HandshakeAddressOf<T>>]>,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, (): ()) {
        let ((path, is_active, link), next) = steps.next(|list_pat![link, sides, key]| {
            let is_active = sides
                .iter()
                .next()
                .is_some_and(|(_, active)| active.is_active(&link));
            (key.0, is_active, link)
        });
        next.next(|mut tables| {
            let Some((_, list_pat![table, address])) = tables.iter_mut().next() else {
                return;
            };
            if path == PathId::ZERO {
                address.note_initial(link.peer);
                return;
            }
            if is_active {
                table.note_active(path);
            } else if let Some(paths) = table.paths_mut() {
                paths.withdraw_from_opening(path);
            }
        });
    }
}

/// The first activation opens the path. Later migrations of the same
/// logical path cannot open it again or reverse abandonment.
#[doc(hidden)]
pub struct ActivatePreparedPath<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<ActiveLinkPathChanged> for ActivatePreparedPath<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId> + 'static,
{
    type Needs = SequentialNeeds<
        List![
            List![
                OwnKey<LinkIdOf<T>>,
                Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
                Ref<PathEntryKey<P>>,
            ],
            Under<DatagramAcceptance, Mut<PathTableOf<T>>>,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, (): ()) {
        let ((path, is_active), next) = steps.next(|list_pat![link, sides, key]| {
            let is_active = sides
                .iter()
                .next()
                .is_some_and(|(_, active)| active.is_active(&link));
            (key.0, is_active)
        });
        if !is_active || path == PathId::ZERO {
            return;
        }
        next.next(|mut tables| {
            if let Some((_, table)) = tables.iter_mut().next() {
                table.note_active(path);
            }
        });
    }
}

impl<F: PathLimitPolicy> PathTable<F> {
    fn note_active(&mut self, path: PathId) -> bool {
        let Some(paths) = self.paths_mut() else {
            return false;
        };
        path != PathId::ZERO && paths.validated(path)
    }
}

/// The slot of the path ID kept under a path entry. When the entry ends
/// with its path, the slot is released and may raise the local limit.
/// Ending the whole connection, or dropping its driver, releases nothing.
#[doc(hidden)]
pub struct PathSlot;

mod slot_number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct PathSlot;
}

impl Numbered for PathSlot {
    type Number = <slot_number::PathSlot as Numbered>::Number;
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Build<O, L, kind::PathEntry<T, P>> for PathSlot
where
    T: Choices<Host: MultipathChoices>,
    P: sakuya_connection::start::PartStarts<T, P> + LogicalPathKeys<Key = PathId> + 'static,
    O: DriverPart<L>,
    L: PartList<L>,
{
    fn build<I: Pos>(_: &mut (), _: &O::Args, _: &ArgsOf<L>, _: View<'_, List0, I>) -> Self {
        Self
    }
}

#[nitori_driver::export_needs(export)]
impl<T, P, O, L> Component<O, L, kind::PathEntry<T, P>> for PathSlot
where
    T: Choices<Host: MultipathChoices>,
    P: sakuya_connection::start::PartStarts<T, P> + LogicalPathKeys<Key = PathId> + 'static,
    O: DriverPart<L>,
    L: PartList<L>,
{
    type Needs = List![
        Ref<PathEntryKey<P>>,
        Under<DatagramAcceptance, Mut<PathTableOf<T>>>,
        At<DatagramAcceptance, Defer<PathControlPending>>,
    ];

    fn end<I: Pos>(
        list_pat![key, mut tables, pending]: View<'_, Self::Needs, I>,
        cause: EndCause<'_, ()>,
    ) {
        if let EndCause::Reason(()) = cause
            && let Some((_, table)) = tables.iter_mut().next()
            && let Some(paths) = table.paths_mut()
            && paths.release_slot(key.0)
        {
            pending.defer();
        }
    }
}

/// Continue a run only after the previous logical path has started.
pub struct PrepareNextPath<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<NodeStarted<kind::LogicalPath<T, P>>> for PrepareNextPath<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions> + PartStarts<T, P> + 'static,
{
    type Needs = SequentialNeeds<
        List![
            Cap<HandshakeConfirmation>,
            List![
                Under<DatagramAcceptance, List![Mut<PathTableOf<T>>, Mut<LogicalPathAdmissions<P>>]>,
                Requests<NodeRequest<kind::Connection<T, P>, kind::Connection<T, P>>>,
            ],
        ],
    >;
    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        let (confirmed, next) = steps.next(|confirmation| confirmation);
        next.next(|list_pat![mut tables, requests]| {
            if let Some((_, list_pat![table, permissions])) = tables.iter_mut().next()
                && let Some(key) = table.prepare(confirmed, &mut permissions.paths)
            {
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
                    ConnectionRequest::AddLogicalPath(key),
                ));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::budget::OnePathAtATime;
    use core::num::NonZeroU64;
    use sakuya_connection::{
        connection_id::factory::{ConnectionIdFactory, SequenceMapConnectionIdFactory},
        share::PathAdmission,
        v1::confirmation::HandshakeConfirmation::{Confirmed, NotConfirmed},
    };
    use sakuya_var_int::VarIntField;

    fn parameter(limit: u32) -> Option<InitialMaxPathId> {
        Some(InitialMaxPathId::new(PathId::new(limit)))
    }

    fn waiting() -> PathTable<OnePathAtATime> {
        PathTable::new_negotiating(
            Some(PathBudget::new(NonZeroU64::new(4).unwrap(), None).unwrap()),
            OnePathAtATime,
        )
    }

    #[test]
    fn only_the_parameters_actually_sent_can_enable_multipath() {
        let id = ConnectionId::new(b"handshake").unwrap();
        for (local, peer) in [(None, parameter(2)), (parameter(3), None)] {
            let mut table = waiting();
            table.negotiate(local, peer, id, id).unwrap();
            table.negotiate(parameter(3), parameter(2), id, id).unwrap();
            assert!(table.is_single_path());
            let value = sakuya_var_int::VarInt::from_u32(0x3e78);
            let Err(ConnectionError::NotNegotiated { frame_type }) = table.negotiated(value) else {
                panic!("a multipath disclosure requires a negotiated path table")
            };
            assert_eq!(frame_type.get(), value);
        }
    }

    #[test]
    fn only_the_first_activation_of_a_prepared_path_opens_it() {
        use crate::paths::State;
        use sakuya_wire_multipath::frame::path_abandon::PathAbandonFrame;
        use sakuya_wire_v1::transport_error::TransportErrorCode;

        let id = ConnectionId::new(b"handshake").unwrap();
        let mut table = waiting();
        let mut admissions = PathAdmissions::default();
        let mut factory = SequenceMapConnectionIdFactory::new(&Default::default());
        let key = PathId::new(1);
        assert!(!table.note_active(key));
        table.negotiate(parameter(3), parameter(2), id, id).unwrap();
        table.refresh(Confirmed, &mut factory);
        assert!(!table.note_active(key));
        assert_eq!(table.prepare(Confirmed, &mut admissions), Some(key));
        assert!(admissions.admit(&key));
        assert!(!table.note_active(PathId::ZERO));
        assert!(table.note_active(key));
        assert!(!table.note_active(key));
        let paths = table.paths_mut().unwrap();
        assert_eq!(paths.state(key), Some(State::Open));
        let frame = PathAbandonFrame::new(
            VarIntField::shortest(key),
            VarIntField::shortest(TransportErrorCode::NO_ERROR),
        );
        paths.receive_abandon(&mut admissions, &frame).unwrap();
        paths.withdraw_from_opening(key);
        assert_eq!(paths.state(key), None);
        assert!(!table.note_active(key));
        let paths = table.paths_mut().unwrap();
        assert!(paths.release_slot(key));
        assert!(!table.note_active(key));
        let paths = table.paths().unwrap();
        assert_eq!(paths.state(key), None);
        assert_eq!(paths.state(PathId::ZERO), Some(State::Open));
    }

    #[test]
    fn the_first_activation_of_a_claimed_path_opens_it() {
        use crate::paths::State;

        let id = ConnectionId::new(b"handshake").unwrap();
        let mut table = waiting();
        let mut admissions = PathAdmissions::default();
        let mut factory = SequenceMapConnectionIdFactory::new(&Default::default());
        table.negotiate(parameter(3), parameter(2), id, id).unwrap();
        table.refresh(Confirmed, &mut factory);
        let key = table.prepare(Confirmed, &mut admissions).unwrap();
        assert!(admissions.admit(&key));
        table.claim(key, &admissions).unwrap();
        assert!(table.note_active(key));
        assert!(!table.note_active(key));
        let paths = table.paths().unwrap();
        assert_eq!(paths.state(key), Some(State::Open));
    }

    #[test]
    fn confirmation_and_limit_updates_allow_one_outstanding_preparation_at_a_time() {
        let id = ConnectionId::new(b"handshake").unwrap();
        let mut table = waiting();
        let mut admissions = PathAdmissions::default();
        let mut factory = SequenceMapConnectionIdFactory::new(&Default::default());
        table.negotiate(parameter(3), parameter(1), id, id).unwrap();
        table.refresh(NotConfirmed, &mut factory);
        assert_eq!(table.prepare(NotConfirmed, &mut admissions), None);
        table.refresh(Confirmed, &mut factory);
        assert_eq!(
            table.prepare(Confirmed, &mut admissions),
            Some(PathId::new(1))
        );
        let increase = MaxPathIdFrame::new(VarIntField::shortest(PathId::MAX));
        assert_eq!(
            table
                .receive_limit(&increase, Confirmed, &mut admissions, &mut factory)
                .unwrap(),
            None
        );
        assert!(admissions.admit(&PathId::new(1)));
        assert_eq!(
            table
                .receive_limit(&increase, Confirmed, &mut admissions, &mut factory)
                .unwrap(),
            None
        );
        for next in [2, 3] {
            let key = PathId::new(next);
            assert_eq!(table.prepare(Confirmed, &mut admissions), Some(key));
            assert!(admissions.admit(&key));
            assert!(!admissions.admit(&key));
        }
        assert_eq!(table.prepare(Confirmed, &mut admissions), None);
    }

    #[test]
    fn readonly_accessors_report_negotiation_state_without_policy_bound() {
        let mut table = waiting();
        assert!(table.paths().is_none());
        assert!(!table.is_negotiated());
        assert!(!table.is_single_path());

        let id = ConnectionId::new(b"handshake").unwrap();
        table.negotiate(parameter(3), parameter(2), id, id).unwrap();
        assert!(table.is_negotiated());
        assert!(!table.is_single_path());
        let paths = table.paths().expect("negotiated paths view");
        assert_eq!(paths.local_limit(), PathId::new(3));
        assert_eq!(paths.peer_limit(), PathId::new(2));

        let single = PathTable::<OnePathAtATime>::single_path();
        assert!(single.paths().is_none());
        assert!(!single.is_negotiated());
        assert!(single.is_single_path());
    }
}
