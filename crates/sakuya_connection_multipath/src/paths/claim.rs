//! Claiming a prepared path to request its first link path.
//!
//! A client opens an additional path over the smallest prepared path ID
//! (RFC 10069 §3.1.1); a peer that answers an open claims the ID the
//! client named. Claiming marks the ID [`State::Claimed`], so that no other
//! open takes it. It changes only the path table: the caller then pushes
//! [`ConnectionRequest::AddLinkPath`] for the same path ID, which the
//! connection handles after the edit that claimed it. A claim is visible
//! at once to every later claim of the same edit.
//!
//! [`ConnectionRequest::AddLinkPath`]: sakuya_connection::kind::ConnectionRequest::AddLinkPath

use core::fmt;

pub use super::claim_cap::{
    ClaimAndAddError, ClaimNextAndAddError, ClaimPath, ClaimPathCap, ClaimPathCapNeeds,
    ClaimPathPosition,
};

use sakuya_connection::v1::confirmation::HandshakeConfirmation;
use sakuya_wire_multipath::path_id::PathId;
use snafu::Snafu;

use super::{PathAdmissions, PathIdStatus, PathLimitPolicy, Paths, State};
use crate::{error::MultipathNotNegotiatedError, preparation::PathTable};

/// Why no path can be opened now, though a later change of the connection
/// can remove the obstacle. An open that waits for the change retries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenPathBlocked {
    /// The handshake is not confirmed: no additional path is prepared
    /// before it is (RFC 10069 §2).
    HandshakeUnconfirmed,
    /// Every path ID up to the peer's limit is used. The open sends a
    /// PATHS_BLOCKED frame for it (RFC 10069 §4.7), if the table has one
    /// to send; the peer's MAX_PATH_ID lifts the obstacle.
    PeerPathLimit,
    /// Every path ID up to this endpoint's own limit is used. The open asks
    /// the path limit policy for another one ([`Demand::LocalOpen`]); an
    /// increase takes effect once its MAX_PATH_ID is sent.
    ///
    /// [`Demand::LocalOpen`]: super::budget::Demand::LocalOpen
    LocalPathLimit,
    /// The smallest prepared path lacks its first connection ID from the
    /// peer. The open sends a PATH_CIDS_BLOCKED frame for it (RFC 10069
    /// §4.7), if none is in flight; the peer's PATH_NEW_CONNECTION_ID
    /// lifts the obstacle.
    NoPeerConnectionId,
    /// A path is being prepared, and is not ready to carry a link path
    /// yet. The connection finishes it without being asked.
    Preparing,
}

impl fmt::Display for OpenPathBlocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::HandshakeUnconfirmed => "the handshake is not confirmed",
            Self::PeerPathLimit => "the peer's path limit is reached",
            Self::LocalPathLimit => "the local path limit is reached",
            Self::NoPeerConnectionId => "the peer gave no connection ID for the path yet",
            Self::Preparing => "the path is still being prepared",
        })
    }
}

/// Opening a path has to wait for a change of the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("a path cannot be opened now: {reason}"))]
pub struct OpenPathBlockedError {
    /// The obstacle.
    pub reason: OpenPathBlocked,
}

/// The connection's ID generator cannot issue a connection ID for a path, and
/// the path cannot open without one. Waiting does not help.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the connection ID generator cannot issue an ID for the path"))]
pub struct PathConnectionIdsExhaustedError;

/// Why [`PathTable::claim_next`] gave no path ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum OpenPathError {
    /// Opening a path has to wait for a change of the connection.
    #[snafu(transparent)]
    Blocked {
        /// The failure, with the obstacle.
        source: OpenPathBlockedError,
    },
    /// The connection did not negotiate multipath, so it has no additional
    /// path (RFC 10069 §2).
    #[snafu(transparent)]
    NotNegotiated {
        /// The failure.
        source: MultipathNotNegotiatedError,
    },
    /// The connection's ID generator cannot issue a connection ID for the
    /// prepared path, and a path cannot open without one that must be
    /// issued new. Waiting does not help.
    #[snafu(transparent)]
    ConnectionIdsExhausted {
        /// The failure.
        source: PathConnectionIdsExhaustedError,
    },
}

/// Why [`PathTable::claim`] did not claim the path ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum ClaimPathError {
    /// The connection has not prepared this path ID yet, though it can
    /// later: the handshake is not done, or the path is not prepared yet.
    #[snafu(display("the path is not prepared yet"))]
    NotPrepared,
    /// The path ID is claimed, open, abandoned or ended.
    #[snafu(display("the path is claimed, open, abandoned or ended"))]
    Taken,
    /// The path has no usable local connection ID and cannot issue one.
    #[snafu(transparent)]
    ConnectionIdsExhausted {
        /// The failure.
        source: PathConnectionIdsExhaustedError,
    },
    /// The connection did not negotiate multipath, so it has no additional
    /// path (RFC 10069 §2).
    #[snafu(transparent)]
    NotNegotiated {
        /// The failure.
        source: MultipathNotNegotiatedError,
    },
}

impl<F: PathLimitPolicy> PathTable<F> {
    /// Claim the smallest prepared path ID for the first link path of a
    /// client's open (RFC 10069 §3.1.1) and return it.
    ///
    /// Only claiming changes the table; the caller then pushes
    /// [`ConnectionRequest::AddLinkPath`] for the returned ID. A claim is
    /// seen by the next claim at once, so one edit claims distinct IDs.
    ///
    /// When there is no path to claim, this chooses the obstacle and sets
    /// the matching hint pending: a PATHS_BLOCKED for the peer's limit, a
    /// request to the path limit policy for this endpoint's limit, a
    /// PATH_CIDS_BLOCKED for a missing first connection ID. A hint or an
    /// increase newly pending calls `wake`, once, so that the sender
    /// writes it. Preparing a path, and the other obstacles, call it not.
    ///
    /// `admissions` is the connection's permissions of the paths in
    /// preparation. A path whose last local ID was retired and whose
    /// generator cannot replace it is skipped. If that leaves no prepared
    /// path the open fails with [`OpenPathError::ConnectionIdsExhausted`].
    ///
    /// Both ends use it equally; the protocol allows only a client to
    /// open a path (RFC 10069 §3.1), and the caller applies that.
    ///
    /// # Errors
    ///
    /// [`OpenPathError`] names why no path was claimed.
    ///
    /// [`ConnectionRequest::AddLinkPath`]: sakuya_connection::kind::ConnectionRequest::AddLinkPath
    pub fn claim_next(
        &mut self,
        confirmation: HandshakeConfirmation,
        admissions: &PathAdmissions,
        wake: impl FnOnce(),
    ) -> Result<PathId, OpenPathError> {
        if self.is_single_path() {
            Err(MultipathNotNegotiatedError.into())
        } else if let Some((paths, prepare_through)) = self.negotiated_state_mut() {
            paths.claim_next(confirmation, *prepare_through, admissions, wake)
        } else {
            Err(OpenPathBlockedError {
                reason: OpenPathBlocked::HandshakeUnconfirmed,
            }
            .into())
        }
    }

    /// Returns the smallest prepared path ID that `claim_next` would consider
    /// next, without modifying the path table.
    pub(crate) fn peek_next_claimable(&self) -> Option<PathId> {
        self.paths()?.peek_next_claimable()
    }

    /// Returns whether `claim` can claim `path` without mutating the table.
    pub(crate) fn can_claim(&self, path: PathId, admissions: &PathAdmissions) -> bool {
        self.paths()
            .is_some_and(|paths| paths.can_claim(path, admissions))
    }

    /// Refresh the ability to provide a local ID when the path starts
    /// and when its IDs change. Return whether an open should look again.
    pub(crate) fn update_local_ids(&mut self, path: PathId, exhausted: bool) -> bool {
        let Some(paths) = self.paths_mut() else {
            return false;
        };
        if paths.state(path) != Some(State::Prepared) {
            return false;
        }
        if exhausted {
            paths.no_local_ids.insert(path)
        } else {
            paths.no_local_ids.remove(&path)
        }
    }

    /// Claim the named prepared path ID for its first link path, as the
    /// peer that answers an open does for the ID the client chose.
    ///
    /// Only claiming changes the table; the caller then pushes
    /// [`ConnectionRequest::AddLinkPath`] for the same ID. Unlike
    /// [`claim_next`](Self::claim_next), it ignores the order of the IDs
    /// and sends no hint.
    ///
    /// A path still in preparation (`admissions`) is not claimable yet.
    ///
    /// # Errors
    ///
    /// [`ClaimPathError`] names why the ID was not claimed.
    ///
    /// [`ConnectionRequest::AddLinkPath`]: sakuya_connection::kind::ConnectionRequest::AddLinkPath
    pub fn claim(
        &mut self,
        path: PathId,
        admissions: &PathAdmissions,
    ) -> Result<(), ClaimPathError> {
        if self.is_single_path() {
            Err(MultipathNotNegotiatedError.into())
        } else if let Some(paths) = self.paths_mut() {
            paths.claim(path, admissions)
        } else {
            Err(ClaimPathError::NotPrepared)
        }
    }
}

impl<F> Paths<F> {
    pub(crate) fn peek_next_claimable(&self) -> Option<PathId> {
        self.nodes.iter().find_map(|(&path, &state)| {
            (state == State::Prepared && !self.no_local_ids.contains(&path)).then_some(path)
        })
    }

    pub(crate) fn can_claim(&self, path: PathId, admissions: &PathAdmissions) -> bool {
        self.target(path) == PathIdStatus::Live(State::Prepared)
            && !admissions.pending.contains(&path)
            && !self.no_local_ids.contains(&path)
    }
}

impl<F: PathLimitPolicy> Paths<F> {
    fn claim_next(
        &mut self,
        confirmation: HandshakeConfirmation,
        prepare_through: PathId,
        admissions: &PathAdmissions,
        wake: impl FnOnce(),
    ) -> Result<PathId, OpenPathError> {
        use OpenPathBlocked::*;

        if confirmation != HandshakeConfirmation::Confirmed {
            return Err(OpenPathBlockedError {
                reason: HandshakeUnconfirmed,
            }
            .into());
        }
        let smallest = self.nodes.iter().find_map(|(&path, &state)| {
            (state == State::Prepared && !self.no_local_ids.contains(&path)).then_some(path)
        });
        let Some(path) = smallest else {
            if !self.no_local_ids.is_empty() {
                return Err(PathConnectionIdsExhaustedError.into());
            }
            let (blocked, hint) = self.blocked_without_path(prepare_through);
            if hint {
                wake();
            }
            return Err(OpenPathBlockedError { reason: blocked }.into());
        };
        // Its logical path is not built yet, and a link path needs it.
        if admissions.pending.contains(&path) {
            return Err(OpenPathBlockedError { reason: Preparing }.into());
        }
        if self.lacks_first_peer_id(path) {
            if self.need_first_peer_id(path) {
                wake();
            }
            return Err(OpenPathBlockedError {
                reason: NoPeerConnectionId,
            }
            .into());
        }
        self.nodes.insert(path, State::Claimed);
        Ok(path)
    }

    // The obstacle when no prepared path remains, and whether it left a
    // frame pending.
    fn blocked_without_path(&mut self, prepare_through: PathId) -> (OpenPathBlocked, bool) {
        if self.prepared_through >= self.peer {
            // Also asks for this endpoint's limit when that is used too.
            (OpenPathBlocked::PeerPathLimit, self.request_path_id())
        } else if self.prepared_through >= self.local {
            (OpenPathBlocked::LocalPathLimit, self.local_open_blocked())
        } else if self.prepared_through < prepare_through {
            // The connection prepares the next path when it next looks.
            (OpenPathBlocked::Preparing, false)
        } else {
            // The ID factory prepares no further, below both limits. No
            // limit increase helps: the factory's own limit applies.
            (OpenPathBlocked::LocalPathLimit, false)
        }
    }

    fn claim(&mut self, path: PathId, admissions: &PathAdmissions) -> Result<(), ClaimPathError> {
        match self.target(path) {
            PathIdStatus::Live(State::Prepared) if admissions.pending.contains(&path) => {
                Err(ClaimPathError::NotPrepared)
            }
            PathIdStatus::Live(State::Prepared) if self.no_local_ids.contains(&path) => {
                Err(PathConnectionIdsExhaustedError.into())
            }
            PathIdStatus::Live(State::Prepared) => {
                self.nodes.insert(path, State::Claimed);
                Ok(())
            }
            PathIdStatus::Live(State::Claimed | State::Open)
            | PathIdStatus::Held
            | PathIdStatus::Ended => Err(ClaimPathError::Taken),
            PathIdStatus::Unused => Err(ClaimPathError::NotPrepared),
        }
    }
}

#[cfg(test)]
mod tests;
