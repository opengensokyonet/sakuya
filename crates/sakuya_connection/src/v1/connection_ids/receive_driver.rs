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
                scoped [DestinationConnectionIdFields] [&'a mut
                    $crate::v1::connection_ids::ConnectionIdsOf<$choices>
                ] on [$crate::kind::LogicalPath<$choices, $parts>] {
                    |root, at, context| {
                        use ::nitori_driver::driver::OperationView;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        Some(<$q as OperationView<Path>>::view(root, at, context)?.connection_ids)
                    }
                }
                scoped [LocalConnectionIdFields] [
                    $crate::v1::connection_ids::receive_driver::LocalIdFields<'a, $choices>
                ] on [$crate::kind::LogicalPath<$choices, $parts>] {
                    |root, at, context| {
                        use ::nitori_driver::driver::OperationView;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        let view = <$q as OperationView<Path>>::view(root, at, context)?;
                        Some($crate::v1::connection_ids::receive_driver::LocalIdFields {
                            ids: view.connection_ids,
                            issuer: view.parent.local_connection_id_issuer,
                        })
                    }
                }
                scoped [ReadConnectionIdRetirementPto] [::core::time::Duration]
                    on [$crate::kind::LogicalPath<$choices, $parts>] {
                    |root, _at, _context| {
                        let root = root.into_parts();
                        use ::nitori_driver::driver::child_storage_ref;
                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        type Over = $crate::kind::LinkPath<$choices, $parts>;
                        type Recovery = $crate::kind::Recovery<$choices, $parts>;
                        let rtts = child_storage_ref::<Root, Path, _, _>(&root).iter()
                            .flat_map(|(_, path)| child_storage_ref::<Path, Over, _, _>(path).iter())
                            .filter_map(|(_, link)| child_storage_ref::<Over, Recovery, _, _>(link).as_ref())
                            .map(|recovery| $crate::v1::close::roles_driver::close_rtt_estimate::<
                                $crate::clock::InstantOf<$choices>, _
                            >(&recovery.data.rtt));
                        Some($crate::v1::connection_ids::receive_driver::retirement_pto(
                            &root.data.recovery_thresholds, &root.data.recovery_peer_limits,
                            &root.data.idle_timeout, rtts,
                        ))
                    }
                }
                scoped [ConnectionIdDeadlineFields] [ConnectionIdDeadlinesLoan<'a>]
                    on [$crate::kind::LogicalPath<$choices, $parts>] {
                    |root, at, context| {
                        use ::nitori_driver::driver::OperationView;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        let view: $view = <$q as OperationView<Path>>::view(root, at, context)?;
                        Some(ConnectionIdDeadlinesLoan::from_view(view))
                    }
                }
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
    ($choices:ty, $parts:ty) => {
        // These phases share the live logical path selected by the receiving call.
        impl ConnectionIdNoticesLoan<'_> {
            fn refresh_deadlines(&mut self) {
                self.deadlines(|loan| {
                    ::nitori_driver::driver::ShortReaction::<ConnectionIdDeadlinesReaction>::HANDLE
                        .fire(loan, ());
                })
                .expect("every live logical path has a connection ID deadline loan");
            }

            /// Refresh the deadlines and notify a change in the destination strategy.
            pub fn destination_changed(&mut self, changed: bool) {
                self.refresh_deadlines();
                if changed {
                    self.destination(|mut firing| firing.fire(()))
                        .flatten()
                        .expect("every destination ID reaction has a live loan");
                }
            }

            /// Refresh the deadlines and notify a change in the local strategy.
            pub fn local_changed(&mut self, changed: bool) {
                self.refresh_deadlines();
                if changed {
                    self.local(|mut firing| firing.fire(()))
                        .flatten()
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
                let changed = self
                    .destination_fields(|ids| {
                        $crate::v1::connection_ids::receive_driver::receive_new_id::<$choices>(
                            ids, issued,
                        )
                    })
                    .expect("the receiving logical path has a destination ID strategy")?;
                self.notices(|mut notices| notices.destination_changed(changed))
                    .expect("the receiving logical path has connection ID notices");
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
                let pto = self
                    .retirement_pto(|pto| pto)
                    .expect("the receiving logical path has a retirement PTO");
                let changed = self
                    .local_fields(|local| local.receive_retire_id::<$parts>(sequence, packet, pto))
                    .expect("the receiving logical path has a local ID strategy")?;
                self.notices(|mut notices| notices.local_changed(changed))
                    .expect("the receiving logical path has connection ID notices");
                Ok(())
            }

            /// Record the ID used to address a received packet.
            pub fn record_used_id(
                &mut self,
                id: &::sakuya_wire_v1::connection_id::ConnectionId,
                over: &$crate::clock::LinkIdOf<$choices>,
            ) {
                let changed = self
                    .local_fields(|local| local.record_used_id(id, over))
                    .expect("the receiving logical path has a local ID strategy");
                self.notices(|mut notices| notices.local_changed(changed))
                    .expect("the receiving logical path has connection ID notices");
            }
        }
    };
}
