//! Connection-wide path ID limits and lifetimes (RFC 10069 §§2–4).
//!
//! A path ID is its logical path key. The table does not own the path's
//! connection IDs or packet number space. Those belong to the path node.
//! It records which path IDs have been used, the slot each used ID holds
//! until its path entry ends, and the phase of a path neither side has
//! abandoned. An abandoned path is read from the tree: its entry
//! remains without a send side, and with this endpoint's PATH_ABANDON
//! until it is acknowledged.

pub mod budget;
pub mod claim;
mod claim_cap;
mod first_id;
pub(crate) mod handshake_address;
pub(crate) mod preferred_address;
mod status;
mod status_cap;
pub mod unanswered_abandon;

pub use crate::preparation::{PathTable, PathTableOf};
pub use crate::sending::PathControlPending;
pub use claim_cap::{
    ClaimAndAddError, ClaimNextAndAddError, ClaimPath, ClaimPathCap, ClaimPathCapNeeds,
    ClaimPathPosition,
};
pub use handshake_address::HandshakeAddressForbiddenError;
pub use preferred_address::PreferredAddressRequiresMigrationError;
pub(crate) use status::PeerStatusChange;
pub use status::{PathStatus, PathStatuses};
pub(crate) use status_cap::set_path_status;
pub use status_cap::{SetPathStatus, SetPathStatusCap, SetPathStatusCapNeeds, SetPathStatusError};

use alloc::collections::{BTreeMap, BTreeSet};
use budget::{Demand, OnePathAtATime, PathBudget, PathLimitPolicy};

use sakuya_connection::{
    connection_id::factory::{ConnectionIdFactory, SequenceMapConnectionIdFactory},
    share::PathAdmission,
    v1::confirmation::HandshakeConfirmation,
};
use sakuya_var_int::VarInt;
use sakuya_wire_multipath::{
    frame::{
        FrameTypeValue,
        path_abandon::PathAbandonFrame,
        path_limits::{MaxPathIdFrame, PathCidsBlockedFrame, PathsBlockedFrame},
    },
    path_id::PathId,
    transport_parameter::InitialMaxPathId,
};
use sakuya_wire_v1::connection_id::ConnectionId;

use crate::error::ConnectionError;

/// The connection's ID factory chooses how far to prepare additional
/// paths. This capability is required only for multipath compositions.
pub trait MultipathConnectionIdFactory: ConnectionIdFactory {
    /// The highest ID to prepare after a handshake or limit change.
    /// The connection enforces both advertised limits.
    fn prepare_up_to(&mut self, peer_max: PathId, local_max: PathId, confirmed: bool) -> PathId;
}

impl MultipathConnectionIdFactory for SequenceMapConnectionIdFactory {
    fn prepare_up_to(&mut self, peer_max: PathId, local_max: PathId, confirmed: bool) -> PathId {
        if confirmed {
            peer_max.min(local_max)
        } else {
            PathId::ZERO
        }
    }
}

/// Outstanding permissions for the connection driver's key-only requests.
/// A permission owns no receive queue. It is consumed once, immediately
/// before construction, or revoked if abandonment overtakes the request.
#[derive(Debug, Default)]
pub struct PathAdmissions {
    initial_started: bool,
    pending: BTreeSet<PathId>,
}

impl nitori_driver::driver::ExternalAuthority for PathAdmissions {
    type Authority = crate::MultipathAuth;
}

impl PathAdmissions {
    // The driver's path table admits just one preparation at a time.
    pub(crate) fn pending_path(&self) -> Option<PathId> {
        self.pending.first().copied()
    }
}

impl PathAdmission<PathId> for PathAdmissions {
    fn admit(&mut self, path: &PathId) -> bool {
        if *path == PathId::ZERO {
            return !core::mem::replace(&mut self.initial_started, true);
        }
        self.pending.remove(path)
    }
}

/// The phase of a logical path neither side has abandoned. A prepared
/// path becomes claimed before opening unless its first link starts active.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// The node can receive traffic. Its first link path has neither
    /// been claimed nor started.
    Prepared,
    /// A component or the host claimed the path ([`claim`]), or, before that
    /// claim, a peer's packet started its first candidate or the host asked
    /// to abandon it. No link path has become active yet. Nothing else can
    /// claim it.
    ///
    /// [`claim`]: crate::preparation::PathTable::claim
    Claimed,
    /// A link path became active. The application waits separately for
    /// address and minimum-size validation.
    Open,
}

/// What a PATH_ABANDON from the peer requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerAbandonAction {
    /// Neither side had abandoned the path: stop sending, retire the
    /// peer's connection IDs and answer, unless an abandonment of this
    /// endpoint is already pending.
    Respond,
    /// The path was abandoned before, by either side: it has stopped and
    /// answered, and only keeps its receiver for late packets.
    Answered,
    /// The path is gone.
    Ignore,
}

/// What the table knows of a path ID named by a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathIdStatus {
    /// A prepared path in this phase.
    Live(State),
    /// An abandoned path, or an unused ID that either side abandoned: its
    /// entry has not ended yet. Whether its send side remains is read
    /// from the tree.
    Held,
    /// A used path ID whose entry has ended. Every used ID had one: its
    /// path's, or the entry that answered or carried the abandonment of
    /// an ID never prepared.
    Ended,
    /// An ID not used yet.
    Unused,
}

/// How far a frame this endpoint repeats until it is acknowledged has got:
/// to be written (`Pending`), written and not yet acknowledged
/// (`InFlight`), or acknowledged (`Delivered`). It follows the
/// advertisement of the highest limit chosen so far, and the PATHS_BLOCKED
/// of the limit the peer set, and the latest status this endpoint expressed
/// for a path. A new decision supersedes the pending or in-flight frames of
/// older ones: a limit that is higher, a status with a higher sequence
/// number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Advertisement {
    Pending,
    InFlight,
    Delivered,
}

pub(crate) fn check_peer_offer(
    peer: Option<InitialMaxPathId>,
    source: ConnectionId,
    destination: ConnectionId,
) -> Result<(), ConnectionError> {
    if peer.is_some() && (source.is_empty() || destination.is_empty()) {
        return Err(ConnectionError::ZeroLengthConnectionId);
    }
    Ok(())
}

/// The logical paths of a connection that negotiated multipath.
#[derive(Debug)]
pub struct Paths<P = OnePathAtATime> {
    budget: PathBudget,
    policy: P,
    first_ids: first_id::FirstIds,
    path_statuses: status::PathStatusRecords,
    // An increase only becomes visible to the peer once actually sent.
    proposed: PathId,
    advertisement: Advertisement,
    local: PathId,
    initial_peer: PathId,
    peer: PathId,
    // Only the current peer limit can block a new request. A higher
    // limit supersedes the entire hint, including late packet feedback.
    blocked: Option<Advertisement>,
    // Every ID at or below this boundary has been used.
    prepared_through: PathId,
    // The phase of each held ID neither side has abandoned.
    nodes: BTreeMap<PathId, State>,
    // Each prepared ID, and each unused ID either side abandoned, holds a
    // slot of the budget until its path entry ends (`release_slot`): the
    // entry keeps the answer or the PATH_ABANDON until it is acknowledged.
    // At most the budget's capacity.
    held: BTreeSet<PathId>,
    // All IDs through this prefix are prepared or abandoned. It may run
    // ahead of a slow factory. Beyond it, only disjoint abandoned runs remain.
    used_through: PathId,
    skipped: BTreeMap<u32, u32>,
    // The prepared paths with no remaining usable connection ID
    // of this endpoint to disclose and none it can issue: none of them can
    // open. Only a prepared path is here.
    no_local_ids: BTreeSet<PathId>,
}

// Pause new grants at 64 sparse runs (512 bytes of endpoints, excluding
// tree overhead). Already promised IDs must still be accepted. Each new run
// needs an unused gap below it, so even those runs are bounded by PathBudget.
const SPARSE_RUN_BUDGET: usize = 64;

impl<P> Paths<P> {
    /// The phase of a logical path neither side has abandoned, if any.
    pub fn state(&self, path: PathId) -> Option<State> {
        self.nodes.get(&path).copied()
    }

    fn used(&self, path: PathId) -> bool {
        path <= self.used_through
            || self
                .skipped
                .range(..=path.get())
                .next_back()
                .is_some_and(|(_, end)| path.get() <= *end)
    }

    // Called exactly once for a previously unused ID.
    fn record_used(&mut self, path: PathId) {
        let id = path.get();
        let end = id
            .checked_add(1)
            .and_then(|next| self.skipped.remove(&next))
            .unwrap_or(id);
        if self.used_through.get().checked_add(1) == Some(id) {
            self.used_through = PathId::new(end);
        } else if let Some((_, left)) = self.skipped.range_mut(..id).next_back()
            && left.checked_add(1) == Some(id)
        {
            *left = end;
        } else {
            self.skipped.insert(id, end);
        }
    }

    pub(crate) fn preparation_cursor(&self) -> PathId {
        self.prepared_through
    }

    /// Returns the table's lifecycle status for `path`.
    pub fn target(&self, path: PathId) -> PathIdStatus {
        if let Some(state) = self.state(path) {
            PathIdStatus::Live(state)
        } else if self.held.contains(&path) {
            PathIdStatus::Held
        } else if self.used(path) {
            PathIdStatus::Ended
        } else {
            PathIdStatus::Unused
        }
    }

    /// Whether any path that became active remains open.
    pub fn has_open_path(&self) -> bool {
        self.nodes
            .values()
            .any(|state| matches!(state, State::Open))
    }

    /// Returns the local maximum path ID advertised to the peer.
    pub fn local_limit(&self) -> PathId {
        self.local
    }

    /// Returns the peer's latest advertised maximum path ID.
    pub fn peer_limit(&self) -> PathId {
        self.peer
    }
}

impl<P: PathLimitPolicy> Paths<P> {
    /// Check this handshake's advertisements and seed path zero. An absent
    /// parameter on either side leaves the single-path protocol in effect.
    /// A zero *value* still negotiates the extension.
    ///
    /// # Errors
    ///
    /// A peer advertising multipath on a packet with an empty connection ID,
    /// or bilateral support with a nonce shorter than 12 bytes (§2.1).
    pub fn negotiate(
        local: Option<PathBudget>,
        policy: P,
        peer: Option<InitialMaxPathId>,
        source: ConnectionId,
        destination: ConnectionId,
        nonce_len: usize,
    ) -> Result<Option<Self>, ConnectionError> {
        check_peer_offer(peer, source, destination)?;
        let Some(peer) = peer else { return Ok(None) };
        let Some(local) = local else { return Ok(None) };
        if nonce_len < 12 {
            return Err(ConnectionError::ShortNonce);
        }
        Ok(Some(Self {
            local: local.initial().get(),
            proposed: local.initial().get(),
            advertisement: Advertisement::Delivered,
            first_ids: Default::default(),
            path_statuses: Default::default(),
            budget: local,
            policy,
            initial_peer: peer.get(),
            peer: peer.get(),
            blocked: None,
            prepared_through: PathId::ZERO,
            nodes: BTreeMap::from([(PathId::ZERO, State::Open)]),
            held: BTreeSet::from([PathId::ZERO]),
            used_through: PathId::ZERO,
            skipped: BTreeMap::new(),
            no_local_ids: BTreeSet::new(),
        }))
    }

    /// Apply a MAX_PATH_ID. Older increases may arrive after newer ones.
    ///
    /// # Errors
    ///
    /// A value below the peer's initial parameter violates §4.6.
    pub fn receive_max_path_id(&mut self, frame: &MaxPathIdFrame) -> Result<bool, ConnectionError> {
        let received = frame.maximum_path_id().get();
        if received < self.initial_peer {
            return Err(ConnectionError::BelowInitialLimit {
                initial: self.initial_peer,
                received,
            });
        }
        let changed = received > self.peer;
        if changed {
            self.peer = received;
            self.blocked = None;
        }
        Ok(changed)
    }

    /// Only a shortage of path IDs merits a limit hint. A prepared path
    /// that still lacks a peer ID needs a different frame.
    pub(crate) fn request_path_id(&mut self) -> bool {
        // A claimed path is no longer there to open.
        if self.nodes.values().any(|s| *s == State::Prepared) {
            return false;
        }
        let raised = self.prepared_through == self.local && self.local_open_blocked();
        if self.prepared_through == self.peer && self.proposed > self.peer && self.blocked.is_none()
        {
            self.blocked = Some(Advertisement::Pending);
            return true;
        }
        raised
    }

    pub(crate) fn pending_paths_blocked(&self) -> Option<PathsBlockedFrame> {
        (self.blocked == Some(Advertisement::Pending))
            .then(|| PathsBlockedFrame::new(sakuya_var_int::VarIntField::shortest(self.peer)))
    }

    pub(crate) fn sent_paths_blocked(&mut self) {
        self.blocked = Some(Advertisement::InFlight);
    }

    pub(crate) fn delivered_paths_blocked(&mut self, limit: PathId) {
        if limit == self.peer {
            self.blocked = Some(Advertisement::Delivered);
        }
    }

    pub(crate) fn lost_paths_blocked(&mut self, limit: PathId) -> bool {
        // A hint carries no grant. Allow the next blocked open to report
        // it again without creating a retransmission loop after cancellation.
        if limit == self.peer && self.blocked == Some(Advertisement::InFlight) {
            self.blocked = None;
            return true;
        }
        false
    }

    // Count all used IDs, then subtract all held entries, including
    // answers for abandoned IDs ahead of the factory cursor.
    fn ceiling(&self) -> PathId {
        if self.skipped.len() >= SPARSE_RUN_BUDGET {
            return self.proposed;
        }
        let sparse = self
            .skipped
            .iter()
            .map(|(&start, &end)| u64::from(end - start) + 1)
            .sum();
        self.budget
            .ceiling(self.used_through, self.held.len(), sparse)
    }

    fn request_increase(&mut self, demand: Demand) -> bool {
        let ceiling = self.ceiling();
        if self.proposed >= ceiling || (self.proposed != self.local && demand != Demand::Reclaimed)
        {
            return false;
        }
        let current = self.proposed;
        self.proposed = self
            .policy
            .increase(demand, current, ceiling)
            .clamp(current, ceiling);
        if self.proposed == current {
            return false;
        }
        self.advertisement = Advertisement::Pending;
        true
    }

    /// Request another slot for a client open blocked by this side's limit.
    /// A missing peer connection ID alone does not call for an increase.
    pub fn local_open_blocked(&mut self) -> bool {
        self.request_increase(Demand::LocalOpen)
    }

    /// Whether a frame of this endpoint may name the path ID: the peer
    /// treats one above the limit it advertised as a protocol violation
    /// (RFC 10069 §4). A frame above it waits until a MAX_PATH_ID covers
    /// it; the peer may abandon such an ID first (§3.2.1), and this
    /// endpoint must still answer (§3.4).
    pub(crate) fn peer_allows(&self, path: PathId) -> bool {
        path <= self.peer
    }

    /// The latest limit waiting for transmission, including after loss.
    pub fn pending_max_path_id(&self) -> Option<MaxPathIdFrame> {
        (self.advertisement == Advertisement::Pending)
            .then(|| MaxPathIdFrame::new(sakuya_var_int::VarIntField::shortest(self.proposed)))
    }

    /// Record a newly advertised local limit. A retransmission of an older
    /// frame never lowers it.
    pub fn sent_max_path_id(&mut self, frame: &MaxPathIdFrame) {
        let sent = frame.maximum_path_id().get();
        if sent <= self.proposed {
            self.local = self.local.max(sent);
        }
        if sent == self.proposed && self.advertisement == Advertisement::Pending {
            self.advertisement = Advertisement::InFlight;
        }
    }

    /// Requeue only the latest outstanding advertisement (RFC 10069 §4.6).
    pub fn lost_max_path_id(&mut self, limit: PathId) {
        if limit == self.proposed && self.advertisement == Advertisement::InFlight {
            self.advertisement = Advertisement::Pending;
        }
    }

    /// A late acknowledgment also cancels a queued retransmission.
    pub fn delivered_max_path_id(&mut self, limit: PathId) {
        if limit == self.proposed && limit == self.local {
            self.advertisement = Advertisement::Delivered;
        }
    }

    /// Ask the connection's running factory once for this event. The
    /// answer limits future preparation, never revokes an existing path.
    /// A proposed but unsent increase grants no additional slots.
    pub fn preparation_limit(
        &self,
        confirmation: HandshakeConfirmation,
        factory: &mut impl MultipathConnectionIdFactory,
    ) -> PathId {
        let confirmed = confirmation == HandshakeConfirmation::Confirmed;
        let requested = factory.prepare_up_to(self.peer, self.local, confirmed);
        if confirmed {
            self.peer.min(self.local).min(requested)
        } else {
            PathId::ZERO
        }
    }

    /// Reserve at most one budgeted path and submit its key to the driver.
    /// The receiver is created later, only if the permission is still live.
    /// No peer limit causes a range-sized allocation.
    ///
    /// # Errors
    ///
    /// A failed preparation leaves the same ID available for another attempt.
    pub fn prepare_next<E>(
        &mut self,
        confirmation: HandshakeConfirmation,
        up_to: PathId,
        admissions: &mut PathAdmissions,
        submit: impl FnOnce(PathId) -> Result<(), E>,
    ) -> Result<Option<PathId>, E> {
        if confirmation != HandshakeConfirmation::Confirmed {
            return Ok(None);
        }
        let limit = self.peer.min(self.local).min(up_to);
        self.prepared_through = self.prepared_through.max(self.used_through.min(limit));
        if self.prepared_through < limit {
            // Strictly below a PathId, so the successor fits in u32.
            let next = PathId::new(self.prepared_through.get() + 1);
            submit(next)?;
            self.record_used(next);
            admissions.pending.insert(next);
            self.nodes.insert(next, State::Prepared);
            self.held.insert(next);
            self.prepared_through = next;
            return Ok(Some(next));
        }
        Ok(None)
    }

    /// Take a prepared path from what a local open can claim. A packet from
    /// the peer can start a link path before a local claim, and the ID stays
    /// taken even if that candidate fails validation; or the host asked to
    /// abandon the path, and its PATH_ABANDON is not written yet.
    pub(crate) fn withdraw_from_opening(&mut self, path: PathId) {
        if let Some(state @ State::Prepared) = self.nodes.get_mut(&path) {
            *state = State::Claimed;
            self.no_local_ids.remove(&path);
        }
    }

    /// Record the first activation of a prepared or claimed path. A migration or late validation never opens a second packet
    /// number space or reopens an abandoned path.
    pub fn validated(&mut self, path: PathId) -> bool {
        if let Some(state @ (State::Prepared | State::Claimed)) = self.nodes.get_mut(&path) {
            self.first_ids.forget(path);
            self.no_local_ids.remove(&path);
            *state = State::Open;
            return true;
        }
        false
    }

    /// Check a PATHS_BLOCKED report. Only a report of the current limit
    /// describes a block that can still apply.
    ///
    /// # Errors
    ///
    /// A report above the local maximum violates §4.7.
    pub fn receive_paths_blocked(
        &mut self,
        frame: &PathsBlockedFrame,
    ) -> Result<bool, ConnectionError> {
        let received = frame.maximum_path_id().get();
        if received > self.local {
            return Err(ConnectionError::BlockedLimitExceeded {
                received,
                limit: self.local,
            });
        }
        if received != self.local {
            return Ok(false);
        }
        self.request_increase(Demand::PeerBlocked);
        Ok(true)
    }

    pub(crate) fn check_limit(
        &self,
        path: PathId,
        frame_type: VarInt,
    ) -> Result<(), ConnectionError> {
        if path > self.local {
            return Err(ConnectionError::PathLimitExceeded {
                path,
                limit: self.local,
                frame_type: FrameTypeValue::of(frame_type)
                    .expect("the frame belongs to the multipath set"),
            });
        }
        Ok(())
    }

    /// Check PATH_CIDS_BLOCKED against the named path's issuing strategy.
    /// The closure is only called for a path with live connection IDs.
    ///
    /// # Errors
    ///
    /// An excessive path ID or next sequence number violates §4.7.
    pub fn receive_path_cids_blocked(
        &self,
        frame: &PathCidsBlockedFrame,
        next_sequence: impl FnOnce(PathId) -> VarInt,
    ) -> Result<bool, ConnectionError> {
        if !self.check_blocked_target(frame)? {
            return Ok(false);
        }
        crate::blocked::current(frame, next_sequence(frame.path_id().get()))
    }

    pub(crate) fn check_blocked_target(
        &self,
        frame: &PathCidsBlockedFrame,
    ) -> Result<bool, ConnectionError> {
        let path = frame.path_id().get();
        self.check_limit(path, frame.type_value())?;
        match self.target(path) {
            PathIdStatus::Live(_) => Ok(true),
            // An abandoned path ignores it (§4).
            PathIdStatus::Held | PathIdStatus::Ended => Ok(false),
            PathIdStatus::Unused => {
                crate::blocked::current(frame, VarInt::ZERO)?;
                Ok(false)
            }
        }
    }

    /// Whether the table alone rules out new connection IDs for a path ID:
    /// its entry has ended. Frames for an abandoned path reach its entry,
    /// which has no send side.
    #[cfg(test)]
    pub(crate) fn retired(&self, path: PathId) -> bool {
        self.target(path) == PathIdStatus::Ended
    }

    /// Whether the frames for a path's connection IDs are ignored (RFC
    /// 10069 §4): either side abandoned it. The table says so as soon as
    /// the PATH_ABANDON is processed or written, while its send side, if
    /// any, ends only after the current loan.
    pub(crate) fn ignores_ids(&self, path: PathId) -> bool {
        matches!(self.target(path), PathIdStatus::Held | PathIdStatus::Ended)
    }

    /// This endpoint wrote the PATH_ABANDON of a path. A path neither side
    /// had abandoned leaves its phase, and a queued preparation of it is
    /// revoked; its slot stays held until its entry ends
    /// ([`release_slot`](Self::release_slot)). An unused ID is used from
    /// now on (§3.4), and holds a slot for the entry that carries the
    /// frame, or answers the peer's, until that entry ends. Return whether
    /// the path left its phase.
    pub fn sent_abandon(&mut self, admissions: &mut PathAdmissions, path: PathId) -> bool {
        match self.target(path) {
            PathIdStatus::Live(_) => {
                self.nodes.remove(&path);
                admissions.pending.remove(&path);
                self.first_ids.forget(path);
                self.path_statuses.forget(path);
                self.no_local_ids.remove(&path);
                true
            }
            PathIdStatus::Unused => {
                self.first_ids.forget(path);
                self.path_statuses.forget(path);
                self.record_used(path);
                self.held.insert(path);
                false
            }
            PathIdStatus::Held | PathIdStatus::Ended => false,
        }
    }

    /// Record the peer's abandonment. A path neither side had abandoned
    /// leaves its phase; its slot stays held until its entry ends
    /// ([`release_slot`](Self::release_slot)). An unused ID is used from now
    /// on, and holds a slot until the entry of its answer ends.
    ///
    /// # Errors
    ///
    /// A path ID above the advertised local maximum violates §4.
    pub fn receive_abandon(
        &mut self,
        admissions: &mut PathAdmissions,
        frame: &PathAbandonFrame,
    ) -> Result<PeerAbandonAction, ConnectionError> {
        let path = frame.path_id().get();
        self.check_limit(path, frame.type_value())?;
        Ok(match self.target(path) {
            PathIdStatus::Live(_) => {
                self.sent_abandon(admissions, path);
                PeerAbandonAction::Respond
            }
            PathIdStatus::Held => PeerAbandonAction::Answered,
            PathIdStatus::Ended => PeerAbandonAction::Ignore,
            PathIdStatus::Unused => {
                self.sent_abandon(admissions, path);
                PeerAbandonAction::Respond
            }
        })
    }

    /// The path entry of a used ID ended: release the slot it held and
    /// consider a new limit. Return whether a MAX_PATH_ID is now
    /// pending. Releasing again, or an ID that held no slot, does nothing.
    pub fn release_slot(&mut self, path: PathId) -> bool {
        if !self.held.remove(&path) {
            return false;
        }
        self.nodes.remove(&path);
        self.first_ids.forget(path);
        self.path_statuses.forget(path);
        self.no_local_ids.remove(&path);
        self.request_increase(Demand::Reclaimed)
    }
}

#[cfg(test)]
mod tests;
