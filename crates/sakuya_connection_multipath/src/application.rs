//! What the host does with the paths of a connection through its
//! connection handle: a client opens additional paths ([`OpenPaths`]) and
//! is given the handle of each ([`PathHandle`]); either side waits for a
//! path's validation ([`PathValidated`]), abandons a path and waits
//! until it stopped sending on it ([`AbandonPaths`]); either side sets the
//! status of a path ([`SetPathStatuses`]) and reads the statuses both
//! endpoints expressed ([`ReadPathStatuses`]).
//!
//! The capability is a trait of the multipath part, implemented on the
//! connection handle; it borrows the connection node through the handle's
//! entry ([`ConnectionHandle::lend_connection`]) to reach the open node's
//! path table and the host's path records on the connection node.
//!
//! Only a client opens a path (RFC 10069 §3.1): the capability is
//! implemented for the connection handle of a client, and a server's has
//! none. The other capabilities work on any path, by its ID, on the
//! connection handle of either side, and a path's handle forwards them.

use core::{future::Future, task::Poll};

use nitori_driver::{
    driver::{ExternalAuthority, Lend},
    need::{Cap, Keyed, Members, Mut, NeedPos, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{List, list, list_pat},
};
use sakuya_connection::{
    clock::{ConnectionChoices, LinkIdOf},
    connection_driver::{ConnectionComposition, FindPartRetained},
    error::ConnectionErrorsOf,
    kind::{self, RecoveryStart},
    share::{LogicalPathKeys, PathKey},
    shared::{ConnectionState, SharedState},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        application_handles::{
            atomic_caps::{
                AbandonPath, AbandonPathCap, AbandonPathError, AbandonPathPosition,
                AddCandidateLinkError, AddLinkPath, AddLinkPathCap, AddLinkPathError,
                AddLinkPathPosition, CandidateLinkOptions,
            },
            capabilities::ConnectionCloseCause,
            connection::{ConnectionAccess, ConnectionHandle},
            entry::{ConnectionEnded, ConnectionLoan},
        },
        close::CloseReasonRecord,
        close_request::DatagramAcceptance,
    },
};
use sakuya_stream_v1::connection::ConnectionClosedError;
use sakuya_wire_multipath::path_id::PathId;
use sakuya_wire_v1::transport_error::TransportErrorCode;
use snafu::Snafu;

use crate::{
    MULTIPATH_AUTH, MultipathChoices,
    paths::{
        PathAdmissions, SetPathStatusCapNeeds,
        preferred_address::{LiveLinksNeed, live_link},
    },
    preparation::PathTableOf,
};

mod open;
pub(crate) mod states;
mod status;
mod wait;

pub use open::{OpenPathNeeds, OpenPathWaitError, OpenPaths, TryOpenPathError};
pub use status::{PathStatusReadNeeds, ReadPathStatuses, ReadPathStatusesError, SetPathStatuses};
use wait::{Waiter, wait_for};

use states::{PathHandleStates, PathValidity, PathView};

/// The handle of a path the host opened (`PathHandle`): a clone of the
/// connection handle `H` and the path's ID.
///
/// The connection manages the path: dropping the handle, or every clone
/// of it, does nothing, and abandons nothing. A clone is the same handle.
/// A server opens no path, so it is given none.
#[derive(Clone, Debug)]
pub struct PathHandle<H> {
    connection: H,
    path: PathId,
}

impl<H> PathHandle<H> {
    /// The path's ID.
    pub fn id(&self) -> PathId {
        self.path
    }
}

impl<H: PathValidated> PathHandle<H> {
    /// Wait until the path is validated, as
    /// [`PathValidated::path_validated`] for the path's ID.
    pub fn validated(&self) -> H::PathValidated<'_> {
        self.connection.path_validated(self.path)
    }
}

impl<H: AbandonPaths> PathHandle<H> {
    /// Ask the connection to abandon the path, with the PATH_ABANDON
    /// error code `error`, as [`AbandonPaths::abandon_path`] for the
    /// path's ID.
    pub fn abandon(&self, error: TransportErrorCode) {
        self.connection.abandon_path(self.path, error);
    }

    /// Wait until this endpoint stopped sending on the path, as
    /// [`AbandonPaths::path_sending_stopped`] for the path's ID.
    pub fn sending_stopped(&self) -> H::PathSendingStopped<'_> {
        self.connection.path_sending_stopped(self.path)
    }
}

/// Waits for a path of a connection to be validated (`PathValidated`), on
/// either side: a handle that has this trait can wait for it, not one whose
/// path has been validated.
///
/// A path is validated once both its address and its ability to carry
/// 1200-byte datagrams are (RFC 9000 §8.2.4, §14; RFC 10069 §3.1.2): the
/// wait reports success only then. A failed link does not fail the wait
/// while another link of the path can still validate it. A later validation
/// of a validated path, such as one of a migration, changes nothing. The
/// initial path is reported validated when the handshake is confirmed.
pub trait PathValidated: ConnectionCloseCause {
    /// The future of [`path_validated`](Self::path_validated).
    type PathValidated<'a>: Future<Output = Result<(), PathValidationError<Self::CloseCause>>> + 'a
    where
        Self: 'a;

    /// Wait until the path `path` is validated.
    ///
    /// Dropping the future only stops this wait: the validation goes on.
    ///
    /// The wait has no time limit of its own: the validation goes on while
    /// packets of at least 1200 bytes are acknowledged over the path, even if no
    /// response to a challenge of that size arrives.
    ///
    /// # Errors
    ///
    /// [`PathValidationError`] when the path was not validated: its
    /// validation gave up, it was abandoned before it was validated, or
    /// the connection has no such path or is closed.
    fn path_validated(&self, path: PathId) -> Self::PathValidated<'_>;
}

/// The path waited for was not validated ([`PathValidated`]); `C`
/// is this endpoint's reason for closing, which the connection's close
/// reason carries.
#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
pub enum PathValidationError<C> {
    /// The validation of the path's address gave up (RFC 9000 §8.2.4).
    #[snafu(display("the path's address was not validated"))]
    AddressNotValidated,
    /// The path cannot carry 1200-byte datagrams: its validation, after
    /// its address, gave up (RFC 9000 §8.2.4, §14; RFC 10069 §3.1).
    #[snafu(display("the path cannot carry 1200-byte datagrams"))]
    MinimumUnsupported,
    /// The path was abandoned, by either side, before it was validated, or
    /// the connection has no such path.
    #[snafu(display("the path was abandoned"))]
    PathAbandoned,
    /// The connection is closed, or closing.
    #[snafu(transparent)]
    ConnectionClosed {
        /// Why it closed.
        source: ConnectionClosedError<C>,
    },
}

/// Abandon a path of a connection, and wait until this endpoint stopped
/// sending on it (`AbandonPaths`), on either side.
///
/// Abandoning a path and waiting for it to stop are apart: the connection
/// takes the request and goes on with the abandonment by itself.
pub trait AbandonPaths: ConnectionCloseCause {
    /// The future of [`path_sending_stopped`](Self::path_sending_stopped).
    type PathSendingStopped<'a>: Future<Output = ()> + 'a
    where
        Self: 'a;

    /// Ask the connection to abandon the path `path`, with `error` as the
    /// error code of its PATH_ABANDON frame.
    ///
    /// A host that abandons a path at the request of the application gives
    /// [`APPLICATION_ABANDON_PATH`](sakuya_wire_multipath::error::APPLICATION_ABANDON_PATH);
    /// [`error`](sakuya_wire_multipath::error) has the other codes of RFC
    /// 10069 §4.2.1, such as one for an interface observed to be unstable.
    /// It returns once the connection took the request: it waits neither
    /// for the peer's answer nor for the path's receive state to be freed.
    /// This endpoint stops sending on the path once it sent the
    /// PATH_ABANDON frame; [`path_sending_stopped`](Self::path_sending_stopped)
    /// waits for that. No later call opens the path. A path already
    /// abandoned, by either side, one the connection does not have, and a
    /// connection closed or closing, take nothing. Without negotiated multipath the request is ignored:
    /// the initial path still sends until the connection closes.
    fn abandon_path(&self, path: PathId, error: TransportErrorCode);

    /// Wait until this endpoint stopped sending on the path `path`: it
    /// sent its PATH_ABANDON frame, or received the peer's (RFC 10069
    /// §3.4). It completes at once when the connection has no such path,
    /// and when the connection is closed or closing.
    fn path_sending_stopped(&self, path: PathId) -> Self::PathSendingStopped<'_>;
}

/// What the path capabilities borrow of the connection node to wait on a
/// path: what the host's path capabilities keep, and the close reason.
#[doc(hidden)]
pub type PathWaitNeeds<T, L> = List![
    Mut<PathHandleStates>,
    Ref<CloseReasonRecord<CloseCauseOf<T, L>>>
];

crate::branches::path_branches! {
    AbandonBranches<T, L>, abandon {
        Negotiation: Under<DatagramAcceptance, Ref<PathTableOf<T>>>,
        CloseReason: Ref<CloseReasonRecord<CloseCauseOf<T, L>>>,
        Abandon: Cap<AbandonPathCap<T, L>>,
        Paths: Under<DatagramAcceptance, Mut<PathTableOf<T>>>,
    }
}

/// What the path capabilities borrow of the connection node to abandon a
/// path: the negotiation, close reason, the atomic abandon-path capability,
/// and the path table, where the path is no longer one to open.
#[doc(hidden)]
pub type AbandonPathNeeds<T, L> = SequentialNeeds<AbandonBranches<T, L>>;

type ChoicesOf<S> = <<S as ConnectionState>::Composition as ConnectionComposition>::Choices;
type ProtocolOf<S> = <<S as ConnectionState>::Composition as ConnectionComposition>::Protocol;
type DriverOf<S> = <<S as ConnectionState>::Composition as ConnectionComposition>::Driver;

type Inner<Q> = <Q as Pos>::Inner;
type LoanBranches<Q, T, L, N> = Inner<<Q as Lend<kind::Connection<T, L>, N>>::Position>;
type OpenAddPos<Q, T, L> = Inner<
    NeedPos<
        LoanBranches<Q, T, L, OpenPathNeeds<T, L>>,
        open::OpenBranches<T, L>,
        Cap<AddLinkPathCap<T, L>>,
        open::branch::Index<open::branch::Add>,
    >,
>;
type OpenInitialPos<Q, T, L> = NeedPos<
    LoanBranches<Q, T, L, OpenPathNeeds<T, L>>,
    open::OpenBranches<T, L>,
    LiveLinksNeed<T>,
    open::branch::Index<open::branch::LiveLinks>,
>;
type StatusSetPos<Q, T, L> =
    <Q as Lend<kind::Connection<T, L>, SetPathStatusCapNeeds<T, L>>>::Position;
type AbandonCapPos<Q, T, L> = Inner<
    NeedPos<
        LoanBranches<Q, T, L, AbandonPathNeeds<T, L>>,
        AbandonBranches<T, L>,
        Cap<AbandonPathCap<T, L>>,
        abandon::Index<abandon::Abandon>,
    >,
>;

/// Projects named branches of the open and abandon loans with [`NeedPos`].
/// The blanket implementation checks the key shapes for [`AddLinkPathCap`]
/// and [`AbandonPathCap`] so handle users only require [`PathAccess`].
#[doc(hidden)]
pub trait PathOperations<T, L>:
    Lend<kind::Connection<T, L>, OpenPathNeeds<T, L>>
    + Lend<kind::Connection<T, L>, AbandonPathNeeds<T, L>>
    + Lend<kind::Connection<T, L>, SetPathStatusCapNeeds<T, L>>
    + Lend<kind::Connection<T, L>, PathStatusReadNeeds<T, L>>
where
    T: Choices<Host: MultipathChoices>,
    L: LogicalPathKeys<
            Key = PathId,
            Admission: ExternalAuthority<Authority = crate::MultipathAuth>,
        > + PartStarts<T, L>
        + ConnectionErrorsOf
        + 'static,
{
    fn initial_link(
        paths: View<'_, LiveLinksNeed<T>, OpenInitialPos<Self, T, L>>,
    ) -> Option<LinkIdOf<T>>;

    fn add_link_path(
        add: AddLinkPath<'_, T, L, OpenAddPos<Self, T, L>>,
        path: PathKey<L>,
        link: sakuya_connection::protocol::QuicBitLink<T::Link>,
        recovery: Option<RecoveryStart>,
    ) -> Result<(), AddLinkPathError>;

    fn add_candidate_link_path(
        add: AddLinkPath<'_, T, L, OpenAddPos<Self, T, L>>,
        path: PathKey<L>,
        link: sakuya_connection::protocol::QuicBitLink<T::Link>,
    ) -> Result<(), AddLinkPathError>;

    fn abandon_path_now(
        abandon: AbandonPath<'_, T, L, AbandonCapPos<Self, T, L>>,
        path: PathKey<L>,
        error: TransportErrorCode,
    ) -> Result<(), AbandonPathError>;
}

impl<Q, T, L> PathOperations<T, L> for Q
where
    T: Choices<Host: MultipathChoices>,
    L: LogicalPathKeys<
            Key = PathId,
            Admission: ExternalAuthority<Authority = crate::MultipathAuth>,
        > + PartStarts<T, L>
        + ConnectionErrorsOf
        + 'static,
    Q: Lend<kind::Connection<T, L>, OpenPathNeeds<T, L>>
        + Lend<kind::Connection<T, L>, AbandonPathNeeds<T, L>>
        + Lend<kind::Connection<T, L>, SetPathStatusCapNeeds<T, L>>
        + Lend<kind::Connection<T, L>, PathStatusReadNeeds<T, L>>,
    OpenInitialPos<Q, T, L>: Pos<Shape = Keyed<PathId>>,
    OpenAddPos<Q, T, L>: AddLinkPathPosition<T, L>,
    AbandonCapPos<Q, T, L>: AbandonPathPosition<L>,
{
    fn initial_link(
        paths: View<'_, LiveLinksNeed<T>, OpenInitialPos<Self, T, L>>,
    ) -> Option<LinkIdOf<T>> {
        let list_pat![migration, active] = paths.get(&PathId::ZERO)?;
        live_link::<T>(migration, active)
    }

    fn add_link_path(
        add: AddLinkPath<'_, T, L, OpenAddPos<Self, T, L>>,
        path: PathKey<L>,
        link: sakuya_connection::protocol::QuicBitLink<T::Link>,
        recovery: Option<RecoveryStart>,
    ) -> Result<(), AddLinkPathError> {
        add.add_prepared(MULTIPATH_AUTH, path, link, recovery)
    }

    fn add_candidate_link_path(
        add: AddLinkPath<'_, T, L, OpenAddPos<Self, T, L>>,
        path: PathKey<L>,
        link: sakuya_connection::protocol::QuicBitLink<T::Link>,
    ) -> Result<(), AddLinkPathError> {
        add.add_candidate_prepared(
            MULTIPATH_AUTH,
            path,
            link,
            CandidateLinkOptions::auto_activate(),
        )
        .map_err(|error| match error {
            AddCandidateLinkError::NotOpen => AddLinkPathError::NotOpen,
            AddCandidateLinkError::PathMissing => AddLinkPathError::PathMissing,
            AddCandidateLinkError::SendSideEnded => AddLinkPathError::SendSideEnded,
            AddCandidateLinkError::IncompatibleQuicBit { source } => source.into(),
            AddCandidateLinkError::LinkPathOccupied => AddLinkPathError::LinkPathOccupied,
        })
    }

    fn abandon_path_now(
        abandon: AbandonPath<'_, T, L, AbandonCapPos<Self, T, L>>,
        path: PathKey<L>,
        error: TransportErrorCode,
    ) -> Result<(), AbandonPathError> {
        abandon.abandon(MULTIPATH_AUTH, path, error)
    }
}

/// A composition whose connections the path capabilities work with
/// (`PathAccess`): the connection handle works with it
/// ([`ConnectionAccess`]), and its connection node lends what an open
/// borrows ([`OpenPathNeeds`]), what a wait on a path borrows
/// ([`PathWaitNeeds`]), and what an abandonment borrows
/// ([`AbandonPathNeeds`]). Every composition `composition!` writes with
/// the multipath part is one.
pub trait PathAccess:
    ConnectionAccess<
        Choices: Choices<Host: MultipathChoices>,
        Protocol: LogicalPathKeys<
            Key = PathId,
            Admission: ExternalAuthority<Authority = crate::MultipathAuth>,
        > + PartStarts<Self::Choices, Self::Protocol>
                      + ConnectionErrorsOf
                      + FindPartRetained<crate::Part, Self::Choices, Self::Protocol>
                      + 'static,
        Driver: PathOperations<Self::Choices, Self::Protocol>
                    + Lend<
            kind::Connection<Self::Choices, Self::Protocol>,
            PathWaitNeeds<Self::Choices, Self::Protocol>,
        >,
    >
{
}

impl<C> PathAccess for C where
    C: ConnectionAccess<
            Choices: Choices<Host: MultipathChoices>,
            Protocol: LogicalPathKeys<
                Key = PathId,
                Admission: ExternalAuthority<Authority = crate::MultipathAuth>,
            > + PartStarts<Self::Choices, Self::Protocol>
                          + ConnectionErrorsOf
                          + FindPartRetained<crate::Part, Self::Choices, Self::Protocol>
                          + 'static,
            Driver: PathOperations<Self::Choices, Self::Protocol>
                        + Lend<
                kind::Connection<Self::Choices, Self::Protocol>,
                PathWaitNeeds<Self::Choices, Self::Protocol>,
            >,
        >
{
}

/// The link of the choices `T`.
type LinkOf<T> = <T as ConnectionChoices>::Link;

/// Waiting for the validation of a path on the connection handle of
/// either side: each poll borrows the connection once.
impl<S> PathValidated for ConnectionHandle<S>
where
    S: SharedState + Clone + ConnectionState<Composition: PathAccess>,
    ChoicesOf<S>: Choices<Host: MultipathChoices>,
    ProtocolOf<S>: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + 'static,
{
    type PathValidated<'a>
        = impl Future<Output = Result<(), PathValidationError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>>>
        + 'a
    where
        Self: 'a;

    fn path_validated(&self, path: PathId) -> Self::PathValidated<'_> {
        wait_for::<S, _>(self, Some(path), move |waiter| {
            poll_path::<S, _>(
                self,
                path,
                waiter,
                |record| match record.map(|record| record.validity) {
                    Some(PathValidity::Pending) => None,
                    Some(PathValidity::Validated) => Some(Ok(())),
                    Some(PathValidity::AddressFailed) => {
                        Some(Err(PathValidationError::AddressNotValidated))
                    }
                    Some(PathValidity::MinimumUnsupported) => {
                        Some(Err(PathValidationError::MinimumUnsupported))
                    }
                    Some(PathValidity::Abandoned) | None => {
                        Some(Err(PathValidationError::PathAbandoned))
                    }
                },
                |source| Err(PathValidationError::ConnectionClosed { source }),
            )
        })
    }
}

/// Abandoning paths on the connection handle of either side: each call,
/// and each poll of a wait, borrows the connection once.
impl<S> AbandonPaths for ConnectionHandle<S>
where
    S: SharedState + Clone + ConnectionState<Composition: PathAccess>,
    ChoicesOf<S>: Choices<Host: MultipathChoices>,
    ProtocolOf<S>: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + 'static,
{
    type PathSendingStopped<'a>
        = impl Future<Output = ()> + 'a
    where
        Self: 'a;

    fn abandon_path(&self, path: PathId, error: TransportErrorCode) {
        self.lend_connection_with::<AbandonPathNeeds<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
            list![(), (), (), MULTIPATH_AUTH],
            (),
            |loan| {
                if let ConnectionLoan::Live(steps) = loan {
                    let (negotiated, next) = steps.next(|tables| {
                        tables
                            .iter()
                            .next()
                            .is_some_and(|(_, table)| table.is_negotiated())
                    });
                    if !negotiated {
                        return;
                    }
                    let (open, next) = next.next(|record| record.reason().is_none());
                    if !open {
                        return;
                    }
                    let (taken, next) =
                        next.next(|abandon| DriverOf::<S>::abandon_path_now(abandon, path, error));
                    if taken.is_err() {
                        return;
                    }
                    next.next(|mut tables| {
                        if let Some((_, table)) = tables.iter_mut().next()
                            && let Some(paths) = table.paths_mut()
                        {
                            paths.withdraw_from_opening(path);
                        }
                    });
                }
            },
        );
    }

    fn path_sending_stopped(&self, path: PathId) -> Self::PathSendingStopped<'_> {
        wait_for::<S, _>(self, Some(path), move |waiter| {
            poll_path::<S, _>(
                self,
                path,
                waiter,
                |record| match record {
                    Some(record) if !record.sending_stopped => None,
                    _ => Some(()),
                },
                |_| (),
            )
        })
    }
}

/// Poll a wait on the path `path` of `handle`'s connection, in one borrow
/// of it: what `settled` makes of the path's record (`None` without one),
/// or of `closed` once the connection is closed or closing. While
/// `settled` makes nothing of it, `waiter` is kept to be woken as the
/// record changes or is dropped.
fn poll_path<S, R>(
    handle: &ConnectionHandle<S>,
    path: PathId,
    waiter: Waiter<'_>,
    settled: impl FnOnce(Option<PathView>) -> Option<R>,
    closed: impl FnOnce(ConnectionClosedError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>) -> R,
) -> Poll<R>
where
    S: SharedState + Clone + ConnectionState<Composition: PathAccess>,
    ChoicesOf<S>: Choices<Host: MultipathChoices>,
    ProtocolOf<S>: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + 'static,
{
    handle.lend_connection_with::<PathWaitNeeds<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
        list![MULTIPATH_AUTH, ()],
        (),
        |loan| match loan {
            ConnectionLoan::Live(list_pat![states, record]) => {
                let done = if let Some(reason) = record.reason() {
                    closed(ConnectionClosedError::new(reason.clone()))
                } else if let Some(done) = settled(states.path(path)) {
                    done
                } else {
                    states.keep_path_waiter(path, waiter);
                    return Poll::Pending;
                };
                waiter.finish(states, Some(path));
                Poll::Ready(done)
            }
            ConnectionLoan::Ended(ConnectionEnded { reason, .. }) => {
                Poll::Ready(closed(ConnectionClosedError::new(reason)))
            }
        },
    )
}

/// The handle of the path `path` of `connection`'s connection.
fn path_handle<H: Clone>(connection: &H, path: PathId) -> PathHandle<H> {
    PathHandle {
        connection: connection.clone(),
        path,
    }
}
