//! Capability to set this endpoint's status for a path ID (RFC 10069 §3.3)
//! in one connection borrow.

use core::marker::PhantomData;

use nitori_driver::{
    capability::Capability,
    driver::{AuthorizedCapability, AuthorizedNeed, ExternalAuthority},
    need::{Cap, Members as _, Mut, Pos, Ref, SequentialNeeds, Under, View},
    nitori_hetero::{List, list, list_pat},
};
use sakuya_connection::{
    connection_driver::{FindPartRetained, PartKeeps},
    error::ConnectionErrorsOf,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, application_handles::atomic_caps::WakeNormalCap,
        close::CloseReasonRecord, close_request::DatagramAcceptance,
    },
};
use sakuya_stream_v1::connection::ConnectionClosedError;
use sakuya_wire_multipath::path_id::PathId;
use snafu::Snafu;

use super::{
    PathAdmissions,
    status::{LocalStatusOutcome, PathStatus},
};
use crate::{
    MULTIPATH_AUTH, MultipathChoices,
    application::states::PathHandleStates,
    error::{MultipathNegotiationPendingError, MultipathNotNegotiatedError, PathNotHeldError},
    preparation::PathTableOf,
};

/// Errors returned by [`SetPathStatus::set`] and
/// [`SetPathStatuses::set_path_status`](crate::application::SetPathStatuses::set_path_status).
/// `C` is this endpoint's reason for closing, which the connection's close
/// reason carries.
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
pub enum SetPathStatusError<C> {
    /// The connection did not negotiate multipath, so it has no path
    /// status to set (RFC 10069 §2).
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
    /// This endpoint does not hold the path ID as a prepared or open
    /// path: it was never prepared, or either endpoint abandoned it,
    /// or it ended (RFC 10069 §3.3).
    #[snafu(transparent)]
    PathNotHeld {
        /// The failure, with the path ID.
        source: PathNotHeldError,
    },
    /// The path's status sequence numbers ran out, so no further status
    /// can be sent for it (RFC 10069 §4.3).
    #[snafu(display("the status sequence numbers of path {path} ran out"))]
    SequenceExhausted {
        /// The path ID.
        path: PathId,
    },
    /// The connection is closed, or closing.
    #[snafu(transparent)]
    ConnectionClosed {
        /// Why it closed.
        source: ConnectionClosedError<C>,
    },
}

/// Needs borrowed by [`SetPathStatusCap`]: the close reason, the path table,
/// and what the host's path capabilities keep with the normal wake
/// capability, to have the senders write the status frame.
#[doc(hidden)]
pub type SetPathStatusCapNeeds<T, P> = SequentialNeeds<
    List![
        Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
        Under<DatagramAcceptance, Mut<PathTableOf<T>>>,
        List![Mut<PathHandleStates>, Cap<WakeNormalCap<T, P>>],
    ],
>;

/// Capability to set this endpoint's status for a path ID, which the peer
/// is told with a PATH_STATUS_AVAILABLE or PATH_STATUS_BACKUP frame (RFC
/// 10069 §3.3), in a single connection borrow.
pub struct SetPathStatusCap<T, P>(PhantomData<fn() -> (T, P)>);

/// Guard lent by [`SetPathStatusCap`] to set this endpoint's status for a
/// path ID.
pub struct SetPathStatus<
    'a,
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
    I: Pos,
> {
    steps: View<'a, SetPathStatusCapNeeds<T, P>, I>,
}

impl<T, P, I> SetPathStatus<'_, T, P, I>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
    I: Pos,
{
    /// Sets this endpoint's status for `path`, as the application's
    /// preference for the peer's use of it (RFC 10069 §3.3).
    ///
    /// A status the path already has is left as it is. Another one takes the
    /// path's next status sequence number, starting from zero, and has a
    /// frame queued and the senders woken: any path able to send 1-RTT
    /// packets may carry it, not only `path`. The frame of a status that
    /// another one replaced is not sent again if it is lost (§4.3).
    /// `path` may be a prepared path ID the peer has not opened yet, or one
    /// this endpoint has not claimed; it may not be one either endpoint
    /// abandoned.
    ///
    /// Parts absent from `P` cannot forge access, even when colliding on
    /// `Numbered::Number` and `PartKeeps::Remains`:
    ///
    /// ```compile_fail,E0277
    /// use nitori_driver::{driver::ExternalAuthority, id::Numbered, need::Pos};
    /// use sakuya_connection::{
    ///     connection_driver::PartKeeps,
    ///     error::ConnectionErrorsOf,
    ///     share::LogicalPathKeys,
    ///     start::PartStarts,
    ///     v1::{self, Choices},
    /// };
    /// use sakuya_connection_multipath::{
    ///     self as multipath, MultipathChoices,
    ///     paths::{PathAdmissions, PathStatus, SetPathStatus},
    /// };
    /// use sakuya_wire::parts::List;
    /// use sakuya_wire_multipath::path_id::PathId;
    ///
    /// struct EvilPart;
    /// #[derive(Clone, Copy)]
    /// struct EvilAuth;
    /// impl Numbered for EvilPart {
    ///     type Number = <multipath::Part as Numbered>::Number;
    /// }
    /// impl ExternalAuthority for EvilPart {
    ///     type Authority = EvilAuth;
    /// }
    /// impl<T, P> PartKeeps<T, P> for EvilPart
    /// where
    ///     multipath::Part: PartKeeps<T, P>,
    /// {
    ///     type Remains = <multipath::Part as PartKeeps<T, P>>::Remains;
    /// }
    ///
    /// type Parts = List![v1::Part, multipath::Part];
    ///
    /// fn forge<T, I>(guard: SetPathStatus<'_, T, Parts, I>, path: PathId)
    /// where
    ///     T: Choices<Host: MultipathChoices>,
    ///     Parts: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
    ///         + PartStarts<T, Parts>
    ///         + ConnectionErrorsOf
    ///         + 'static,
    ///     I: Pos,
    /// {
    ///     let _ = guard.set::<EvilPart>(EvilAuth, path, PathStatus::Backup);
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`SetPathStatusError`] if the connection is closed or
    /// closing, did not negotiate multipath, does not hold `path`, or has
    /// no further status sequence number for it.
    pub fn set<O>(
        self,
        _part_proof: O::Authority,
        path: PathId,
        status: PathStatus,
    ) -> Result<(), SetPathStatusError<CloseCauseOf<T, P>>>
    where
        O: ExternalAuthority + PartKeeps<T, P>,
        P: FindPartRetained<O, T, P> + FindPartRetained<crate::Part, T, P>,
    {
        set_path_status::<T, P, I>(self.steps, path, status)
    }
}

/// Set this endpoint's status for `path` in the borrow `steps`. The
/// capability's guard and the host's connection handle do it through this
/// one function.
pub(crate) fn set_path_status<T, P, I>(
    steps: View<'_, SetPathStatusCapNeeds<T, P>, I>,
    path: PathId,
    status: PathStatus,
) -> Result<(), SetPathStatusError<CloseCauseOf<T, P>>>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + FindPartRetained<crate::Part, T, P>
        + 'static,
    I: Pos,
{
    let (reason, next) = steps.next(|record| record.reason().cloned());
    if let Some(reason) = reason {
        return Err(ConnectionClosedError::new(reason).into());
    }
    let (outcome, next) = next.next(|mut tables| {
        // invariant: the open node is there from the start of the
        // connection until its close reason is written
        let (_, table) = tables.iter_mut().next().expect("an open connection");
        if table.stays_single_path() {
            return Err(MultipathNotNegotiatedError.into());
        }
        let paths = table.paths_mut().ok_or(MultipathNegotiationPendingError)?;
        Ok::<_, SetPathStatusError<CloseCauseOf<T, P>>>(paths.set_local_status(path, status))
    });
    match outcome? {
        LocalStatusOutcome::Unchanged => Ok(()),
        LocalStatusOutcome::NotHeld => Err(PathNotHeldError { path }.into()),
        LocalStatusOutcome::SequenceExhausted => {
            Err(SetPathStatusError::SequenceExhausted { path })
        }
        LocalStatusOutcome::Queued => {
            next.next(|list_pat![states, mut wake]| {
                // The senders write the frame the status left pending.
                if let Some(waker) = states.hint_pending() {
                    wake.wake::<crate::Part>(MULTIPATH_AUTH, &waker);
                }
            });
            Ok(())
        }
    }
}

impl<T, P> Capability for SetPathStatusCap<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
{
    type Needs = SetPathStatusCapNeeds<T, P>;
    type Object<'a, I: Pos> = SetPathStatus<'a, T, P, I>;

    fn assemble<'a, I: Pos>(steps: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        SetPathStatus { steps }
    }
}

impl<T, P> AuthorizedCapability for SetPathStatusCap<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + 'static,
{
    fn proof() -> <Self::Needs as AuthorizedNeed>::Proof {
        list![(), MULTIPATH_AUTH, list![MULTIPATH_AUTH, ()]]
    }
}
