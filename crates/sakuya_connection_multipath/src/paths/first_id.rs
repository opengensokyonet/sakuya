//! The first peer connection ID for an unused path. The sequence space,
//! actual IDs and retirement decisions stay with the destination strategy.

use super::{PathCidsBlockedFrame, PathId, PathIdStatus, PathLimitPolicy, Paths, State, VarInt};
use alloc::collections::BTreeMap;
use sakuya_var_int::VarIntField;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirstId {
    Pending,
    InFlight,
    // An ACK of the hint rules out another hint for sequence zero. Only
    // the destination strategy can offer an ID, and none has arrived.
    Suppressed,
    // The peer's first ID for the path arrived.
    Disclosed,
}

#[derive(Default, Debug)]
pub(super) struct FirstIds {
    states: BTreeMap<PathId, FirstId>,
    // Avoid scanning all reservations when no hint is pending.
    pending: usize,
}

impl FirstIds {
    fn set(&mut self, path: PathId, state: FirstId) {
        if self.states.insert(path, state) == Some(FirstId::Pending) {
            self.pending -= 1;
        }
        if state == FirstId::Pending {
            self.pending += 1;
        }
    }

    pub(super) fn forget(&mut self, path: PathId) {
        if self.states.remove(&path) == Some(FirstId::Pending) {
            self.pending -= 1;
        }
    }
}

impl<F: PathLimitPolicy> Paths<F> {
    /// A validated disclosure may precede the local preparation. Even if
    /// it arrived out of order, never ask again for sequence zero. Return
    /// whether a prepared path got its first ID now: an open the missing ID
    /// held back can go on.
    pub(crate) fn received_peer_id(&mut self, path: PathId) -> bool {
        let target = self.target(path);
        if path != PathId::ZERO
            && path <= self.local
            && matches!(
                target,
                PathIdStatus::Live(State::Prepared | State::Claimed) | PathIdStatus::Unused
            )
        {
            let before = self.first_ids.states.get(&path).copied();
            self.first_ids.set(path, FirstId::Disclosed);
            return target == PathIdStatus::Live(State::Prepared)
                && before != Some(FirstId::Disclosed);
        }
        false
    }

    /// Whether the path's first peer ID has not arrived, as far as the
    /// table was told ([`received_peer_id`](Self::received_peer_id)). An
    /// ID that arrived after the path opened is not recorded.
    pub(super) fn lacks_first_peer_id(&self, path: PathId) -> bool {
        self.first_ids.states.get(&path) != Some(&FirstId::Disclosed)
    }

    pub(crate) fn need_first_peer_id(&mut self, path: PathId) -> bool {
        if !matches!(self.state(path), Some(State::Prepared | State::Claimed))
            || self.first_ids.states.contains_key(&path)
        {
            return false;
        }
        self.first_ids.set(path, FirstId::Pending);
        true
    }

    pub(crate) fn pending_first_ids(&self) -> impl Iterator<Item = PathCidsBlockedFrame> + '_ {
        self.first_ids
            .states
            .iter()
            .filter(|(_, state)| **state == FirstId::Pending)
            .take(self.first_ids.pending)
            .map(|(&path, _)| {
                PathCidsBlockedFrame::new(
                    VarIntField::shortest(path),
                    VarIntField::shortest(VarInt::ZERO),
                )
            })
    }

    pub(crate) fn awaits_first_id(&self, frame: &PathCidsBlockedFrame) -> bool {
        frame.next_sequence_number().get() == VarInt::ZERO
            && self.first_ids.states.get(&frame.path_id().get()) == Some(&FirstId::Pending)
    }

    pub(crate) fn sent_first_id_hint(&mut self, path: PathId) {
        if self.first_ids.states.get(&path) == Some(&FirstId::Pending) {
            self.first_ids.set(path, FirstId::InFlight);
        }
    }

    pub(crate) fn delivered_first_id_hint(&mut self, path: PathId) {
        if matches!(self.state(path), Some(State::Prepared | State::Claimed))
            && self.first_ids.states.get(&path) != Some(&FirstId::Disclosed)
        {
            // A late ACK can also cancel a second request after loss.
            self.first_ids.set(path, FirstId::Suppressed);
        }
    }

    pub(crate) fn lost_first_id_hint(&mut self, path: PathId) -> bool {
        if self.first_ids.states.get(&path) == Some(&FirstId::InFlight) {
            self.first_ids.forget(path);
            return true;
        }
        false
    }
}
