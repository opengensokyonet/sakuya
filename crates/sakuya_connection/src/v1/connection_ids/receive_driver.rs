//! Dispatch peer connection ID changes and refresh the strategy deadlines.

use core::time::Duration;

use sakuya_recovery_v1::rtt::RttEstimate;
use sakuya_wire_v1::connection_id::ConnectionId;

use crate::{
    clock::{InstantOf, LinkIdOf},
    dispatch::DispatchFacts,
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    v1::{
        Choices, idle::IdleTimeout, keys::timer::longest_pto, pto::driver::RecoveryThresholds,
        recovery::timeout_driver::RecoveryPeerLimits, state_choices::StateMakerChoices,
    },
};

use super::{
    ConnectionIdsOf, DestinationConnectionIdStrategy, LocalConnectionIdIssuer,
    LocalConnectionIdRegistrationOf, LocalConnectionIdStrategy, NewConnectionId,
    NewConnectionIdViolationError, ResetTokenRegistrarOf, RetiredByPeerViolationError,
};

/// Add the peer's connection ID, returning whether the destination changed.
#[doc(hidden)]
pub fn receive_new_id<T: Choices>(
    ids: &mut ConnectionIdsOf<T>,
    issued: NewConnectionId,
) -> Result<bool, NewConnectionIdViolationError> {
    DestinationConnectionIdStrategy::<LinkIdOf<T>, InstantOf<T>, ResetTokenRegistrarOf<T>>::on_new_connection_id(
        ids.destination_mut(), issued,
    )
}

/// Fields borrowed together while writing the local connection ID strategy.
#[doc(hidden)]
pub struct LocalIdFields<'a, T: Choices> {
    /// The strategies of the logical path.
    pub ids: &'a mut ConnectionIdsOf<T>,
    /// The connection's issuer for replacement IDs.
    pub issuer: &'a mut LocalConnectionIdIssuer<<T as StateMakerChoices>::ConnectionIdIssuer>,
}

impl<T: Choices> LocalIdFields<'_, T> {
    /// Record that the peer used a local connection ID at this link.
    pub fn record_used_id(self, id: &ConnectionId, over: &LinkIdOf<T>) -> bool {
        LocalConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            LocalConnectionIdRegistrationOf<T>,
        >::on_used_by_peer(self.ids.local_strategy_mut(), self.issuer.issuer_mut(), id, over)
    }

    /// Retire a local ID sent by the peer, returning whether the strategy changed.
    pub fn receive_retire_id<P: LogicalPathKeys + 'static>(
        self,
        sequence: u64,
        packet: &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
        pto: Duration,
    ) -> Result<bool, RetiredByPeerViolationError> {
        LocalConnectionIdStrategy::<
            LinkIdOf<T>,
            InstantOf<T>,
            LocalConnectionIdRegistrationOf<T>,
        >::on_retired_by_peer(
            self.ids.local_strategy_mut(),
            self.issuer.issuer_mut(),
            sequence,
            packet.destination(),
            packet.at(),
            pto,
        )
    }
}

/// The longest current PTO used to retire an ID.
#[doc(hidden)]
pub fn retirement_pto<I: Ord + Copy + core::ops::Add<Duration, Output = I>>(
    thresholds: &RecoveryThresholds,
    peer: &RecoveryPeerLimits,
    idle: &IdleTimeout<I>,
    rtts: impl Iterator<Item = RttEstimate>,
) -> Duration {
    longest_pto(
        rtts,
        thresholds.0.granularity(),
        peer.max_ack_delay,
        idle.probe_timeout(),
    )
}
