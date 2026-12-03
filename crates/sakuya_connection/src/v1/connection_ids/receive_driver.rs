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

/// Declares independently borrowed connection ID state, timing, and notices.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_connection_id_receive_operations {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $view:ty, $destination:ty, $local:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                scoped [ConnectionIdNotices] [ConnectionIdNoticesLoan<'a>]
                    on [$crate::kind::LogicalPath<$choices, $parts>] {
                    phases {
                        deadlines => [ConnectionIdDeadlineFields],
                        destination => [$destination],
                        local => [$local],
                    }
                }
                scoped [ReceiveConnectionIds] [ConnectionIdReceiveLoan<'a>]
                    on [$crate::kind::LogicalPath<$choices, $parts>] {
                    phases {
                        destination_fields => [DestinationConnectionIdFields],
                        local_fields => [LocalConnectionIdFields],
                        retirement_pto => [ReadConnectionIdRetirementPto],
                        notices => [ConnectionIdNotices],
                    }
                }
            ]
        }
    };
}

/// Applies peer connection ID frames without holding the strategies across their reactions.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_connection_id_receive_operations {
    ($q:ty, $choices:ty, $parts:ty) => {
        // These phases share the live logical path selected by the receiving call.
        impl ConnectionIdNoticesLoan<'_> {
            fn refresh_deadlines(&mut self) {
                self.deadlines(|needs| {
                    use $crate::v1::operations::{
                        ConnectionIdDeadlinesChanged, RefreshConnectionIdTimer,
                    };

                    <RefreshConnectionIdTimer<$choices, ConnectionIdDeadlinesChanged, $q> as ::nitori_driver::react::Reaction<
                        ConnectionIdDeadlinesChanged,
                    >>::run::<::nitori_driver::need::EmptyPos>(needs, ());
                });
            }

            /// Refresh the deadlines and notify a change in the destination strategy.
            pub fn destination_changed(&mut self, changed: bool) {
                self.refresh_deadlines();
                if changed {
                    self.destination(|mut firing| firing.fire(()))
                        .expect("every destination ID reaction has a live loan");
                }
            }

            /// Refresh the deadlines and notify a change in the local strategy.
            pub fn local_changed(&mut self, changed: bool) {
                self.refresh_deadlines();
                if changed {
                    self.local(|mut firing| firing.fire(()))
                        .expect("every local ID reaction has a live loan");
                }
            }
        }

        // These phases share the live logical path selected by the receiving call.
        impl ConnectionIdReceiveLoan<'_> {
            /// Add the peer's destination ID, then publish its deadlines and change.
            pub fn receive_new_id(
                &mut self,
                issued: $crate::connection_id::NewConnectionId,
            ) -> Result<(), $crate::connection_id::violation::NewConnectionIdViolationError> {
                let changed = self.destination_fields(|ids| {
                    $crate::v1::connection_ids::receive_driver::receive_new_id::<$choices>(
                        ids, issued,
                    )
                })?;
                self.notices(|mut notices| notices.destination_changed(changed));
                Ok(())
            }

            /// Retire the local ID named by the peer, then publish its deadlines and change.
            pub fn receive_retire_id(
                &mut self,
                sequence: u64,
                packet: &$crate::dispatch::DispatchFacts<
                    $crate::clock::InstantOf<$choices>,
                    $crate::share::LinkPathIdentifierOf<$choices, $parts>,
                >,
            ) -> Result<(), $crate::connection_id::local::RetiredByPeerViolationError> {
                use ::nitori_driver::nitori_hetero::list_pat;
                use $crate::v1::connection_ids::receive_driver::{LocalIdFields, retirement_pto};

                let pto = self.retirement_pto(|list_pat![thresholds, peer, idle, rtts]| {
                    retirement_pto(
                        thresholds,
                        peer,
                        idle,
                        rtts.iter().map(|(_, rtt)| {
                            $crate::v1::close::roles_driver::close_rtt_estimate::<
                                $crate::clock::InstantOf<$choices>,
                                _,
                            >(*rtt)
                        }),
                    )
                });
                let changed = self.local_fields(|list_pat![ids, issuer]| {
                    LocalIdFields::<$choices> { ids, issuer }
                        .receive_retire_id::<$parts>(sequence, packet, pto)
                })?;
                self.notices(|mut notices| notices.local_changed(changed));
                Ok(())
            }

            /// Record the ID used to address a received packet.
            pub fn record_used_id(
                &mut self,
                id: &::sakuya_wire_v1::connection_id::ConnectionId,
                over: &$crate::clock::LinkIdOf<$choices>,
            ) {
                let changed =
                    self.local_fields(|::nitori_driver::nitori_hetero::list_pat![ids, issuer]| {
                        $crate::v1::connection_ids::receive_driver::LocalIdFields::<$choices> {
                            ids,
                            issuer,
                        }
                        .record_used_id(id, over)
                    });
                self.notices(|mut notices| notices.local_changed(changed));
            }
        }
    };
}
