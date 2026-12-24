//! Setting and reading the status of a path (RFC 10069 §3.3) on the
//! connection handle.

use nitori_driver::{
    driver::AuthorizedCapability as _,
    need::{Members as _, Ref, SequentialNeeds, Under},
    nitori_hetero::{List, list},
};
use sakuya_connection::{
    error::ConnectionErrorsOf,
    share::LogicalPathKeys,
    shared::SharedConnection,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        application_handles::{
            capabilities::ConnectionCloseCause,
            connection::ConnectionHandle,
            entry::{ConnectionEnded, ConnectionLoan},
        },
        close::CloseReasonRecord,
        close_request::DatagramAcceptance,
    },
};
use sakuya_stream_v1::connection::ConnectionClosedError;
use sakuya_wire_multipath::path_id::PathId;
use snafu::Snafu;

use super::{ChoicesOf, DriverOf, PathAccess, PathHandle, ProtocolOf, StatusSetPos};
use crate::{
    MultipathChoices,
    error::{MultipathNegotiationPendingError, MultipathNotNegotiatedError, PathNotHeldError},
    paths::{
        PathAdmissions, PathStatus, PathStatuses, SetPathStatusCap, SetPathStatusError,
        set_path_status,
    },
    preparation::PathTableOf,
};

/// Set this endpoint's status for a path of a connection (`SetPathStatuses`),
/// on either side.
///
/// A status is this endpoint's preference for how the peer uses a path,
/// and the peer expresses its own independently (RFC 10069 §3.3). The
/// connection tells the peer with a PATH_STATUS_AVAILABLE or
/// PATH_STATUS_BACKUP frame; setting does not wait for it to arrive. The
/// peer's status is read with [`ReadPathStatuses`]. A path no endpoint
/// set a status for has an unknown one.
pub trait SetPathStatuses: ConnectionCloseCause {
    /// Set this endpoint's status for the path `path`.
    ///
    /// A status the path already has is left as it is. Another one is
    /// sent to the peer, over any path that can send 1-RTT packets, and
    /// resent if lost, unless another status replaced it by then (RFC 10069
    /// §4.3). `path` may be a path ID the connection prepared and the peer
    /// has not opened yet.
    ///
    /// # Errors
    ///
    /// [`SetPathStatusError`] when the connection is closed or closing, did
    /// not negotiate multipath or has not settled yet whether it does, does
    /// not hold `path` (never prepared, or
    /// abandoned by either endpoint, or ended), or has no further status
    /// sequence number for it.
    fn set_path_status(
        &self,
        path: PathId,
        status: PathStatus,
    ) -> Result<(), SetPathStatusError<Self::CloseCause>>;
}

/// Read the statuses the two endpoints expressed for a path of a connection
/// (`ReadPathStatuses`), on either side.
pub trait ReadPathStatuses: ConnectionCloseCause {
    /// The statuses the endpoints expressed for the path `path` now.
    ///
    /// The peer's status is that of the latest frame it sent for the path
    /// that arrived, as RFC 10069 §4.3 has it; an unknown one is [`None`] in
    /// the [`PathStatuses`].
    ///
    /// # Errors
    ///
    /// [`ReadPathStatusesError`] when the connection is closed or closing,
    /// did not negotiate multipath or has not settled yet whether it does, or
    /// does not hold `path` (never prepared, or abandoned by either endpoint,
    /// or ended).
    fn path_statuses(
        &self,
        path: PathId,
    ) -> Result<PathStatuses, ReadPathStatusesError<Self::CloseCause>>;
}

/// Errors returned by [`ReadPathStatuses::path_statuses`]. `C` is this
/// endpoint's reason for closing, which the connection's close reason
/// carries.
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
pub enum ReadPathStatusesError<C> {
    /// The connection did not negotiate multipath, so its paths have no
    /// status (RFC 10069 §2).
    #[snafu(transparent)]
    NotNegotiated {
        /// The failure.
        source: MultipathNotNegotiatedError,
    },
    /// The handshake has not settled yet whether multipath is negotiated:
    /// a later call can succeed.
    #[snafu(transparent)]
    NegotiationPending {
        /// The failure.
        source: MultipathNegotiationPendingError,
    },
    /// This endpoint does not hold the path ID as a prepared or open path:
    /// it was never prepared, or either endpoint abandoned it, or it ended
    /// (RFC 10069 §3.3).
    #[snafu(transparent)]
    PathNotHeld {
        /// The failure, with the path ID.
        source: PathNotHeldError,
    },
    /// The connection is closed, or closing.
    #[snafu(transparent)]
    ConnectionClosed {
        /// Why it closed.
        source: ConnectionClosedError<C>,
    },
}

/// What reading the statuses of a path borrows of the connection node: the
/// close reason and the path table.
#[doc(hidden)]
pub type PathStatusReadNeeds<T, L> = SequentialNeeds<
    List![
        Ref<CloseReasonRecord<CloseCauseOf<T, L>>>,
        Under<DatagramAcceptance, Ref<PathTableOf<T>>>,
    ],
>;

/// Setting the status of paths on the connection handle of either side:
/// each call borrows the connection once.
impl<S> SetPathStatuses for ConnectionHandle<S>
where
    S: SharedConnection<Composition: PathAccess>,
    ChoicesOf<S>: Choices<Host: MultipathChoices>,
    ProtocolOf<S>: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + 'static,
{
    fn set_path_status(
        &self,
        path: PathId,
        status: PathStatus,
    ) -> Result<(), SetPathStatusError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>> {
        self.lend_connection_with::<crate::paths::SetPathStatusCapNeeds<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
            SetPathStatusCap::<ChoicesOf<S>, ProtocolOf<S>>::proof(),
            (),
            |loan| match loan {
                ConnectionLoan::Live(steps) => {
                    set_path_status::<
                        ChoicesOf<S>,
                        ProtocolOf<S>,
                        StatusSetPos<DriverOf<S>, ChoicesOf<S>, ProtocolOf<S>>,
                    >(steps, path, status)
                }
                ConnectionLoan::Ended(ConnectionEnded { reason, .. }) => {
                    Err(ConnectionClosedError::new(reason).into())
                }
            },
        )
    }
}

/// Reading the statuses of paths on the connection handle of either side:
/// each call borrows the connection once.
impl<S> ReadPathStatuses for ConnectionHandle<S>
where
    S: SharedConnection<Composition: PathAccess>,
    ChoicesOf<S>: Choices<Host: MultipathChoices>,
    ProtocolOf<S>: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + 'static,
{
    fn path_statuses(
        &self,
        path: PathId,
    ) -> Result<PathStatuses, ReadPathStatusesError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>>
    {
        self.lend_connection_with::<PathStatusReadNeeds<ChoicesOf<S>, ProtocolOf<S>>, (), _>(
            list![(), ()],
            (),
            |loan| match loan {
                ConnectionLoan::Live(steps) => {
                    let (reason, next) = steps.next(|record| record.reason().cloned());
                    if let Some(reason) = reason {
                        return Err(ConnectionClosedError::new(reason).into());
                    }
                    next.next(|tables| {
                        // invariant: the open node is there from the start
                        // of the connection until its close reason is written
                        let (_, table) = tables.iter().next().expect("an open connection");
                        if table.stays_single_path() {
                            return Err(MultipathNotNegotiatedError.into());
                        }
                        let paths = table.paths().ok_or(MultipathNegotiationPendingError)?;
                        paths
                            .statuses(path)
                            .ok_or_else(|| PathNotHeldError { path }.into())
                    })
                    .0
                }
                ConnectionLoan::Ended(ConnectionEnded { reason, .. }) => {
                    Err(ConnectionClosedError::new(reason).into())
                }
            },
        )
    }
}

impl<H: SetPathStatuses> PathHandle<H> {
    /// Set this endpoint's status for the path, as
    /// [`SetPathStatuses::set_path_status`] for the path's ID.
    ///
    /// # Errors
    ///
    /// [`SetPathStatusError`] as there.
    pub fn set_status(&self, status: PathStatus) -> Result<(), SetPathStatusError<H::CloseCause>> {
        self.connection.set_path_status(self.path, status)
    }
}

impl<H: ReadPathStatuses> PathHandle<H> {
    /// The statuses the endpoints expressed for the path, as
    /// [`ReadPathStatuses::path_statuses`] for the path's ID.
    ///
    /// # Errors
    ///
    /// [`ReadPathStatusesError`] as there.
    pub fn statuses(&self) -> Result<PathStatuses, ReadPathStatusesError<H::CloseCause>> {
        self.connection.path_statuses(self.path)
    }
}
