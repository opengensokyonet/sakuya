//! Apply the recorded close to the connection's established and link paths.

use nitori_driver::need::LentClock;
use sakuya_recovery_v1::rtt::{RttEstimate, RttEstimator};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::role::Role;

use crate::{
    clock::InstantOf,
    error::ConnectionErrorsOf,
    role::LinkPathRole,
    v1::{
        Choices, CloseCauseOf,
        close_request::DatagramAcceptance,
        common_choices::CommonSide,
        idle::IdleTimeout,
        keys::timer::retirement_delay,
        pto::driver::RecoveryThresholds,
        recovery::{driver::RecoveryRtt, timeout_driver::RecoveryPeerLimits},
    },
};

use super::{CloseReasonRecord, LocalCloseCause};

/// The request and reaction phases that apply a connection-level close.
#[doc(hidden)]
pub trait CloseDisposition<T: Choices, P: ConnectionErrorsOf> {
    /// Write the first reason before borrowing the reaction columns.
    fn write_reason(&mut self, reason: CloseReason<CloseCauseOf<T, P>>) -> bool;

    /// Notify the reactions to a newly written reason.
    fn notify_close(&mut self);

    /// Apply the disposition of the recorded close.
    fn begin_closing(&mut self);

    /// Drain all live paths, whether or not the peer supplied the first reason.
    fn begin_draining(&mut self);

    /// Queue the end of the connection regardless of its stored reason.
    fn end_connection(&mut self);
}

/// End the established layer and apply the recorded reason to its link paths.
#[doc(hidden)]
pub fn begin_closing<T, P>(mut closing: impl CloseDisposition<T, P>)
where
    T: Choices,
    P: ConnectionErrorsOf,
{
    closing.begin_closing();
}

/// How the close should be applied.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub enum Disposition {
    /// Keep the link paths through their closing period.
    Wait(CloseMode),
    /// End the connection without waiting for its paths.
    End,
}

/// What the paths do through their closing period.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub enum CloseMode {
    /// Start sending the local close where appropriate.
    Close,
    /// Silence every path, preserving an existing close deadline.
    Drain,
}

/// Choose a disposition after the first close was recorded.
#[doc(hidden)]
pub fn disposition<T, P>(
    record: &CloseReasonRecord<CloseCauseOf<T, P>>,
    acceptance: DatagramAcceptance,
) -> Option<Disposition>
where
    T: Choices,
    P: ConnectionErrorsOf,
{
    Some(match record.reason()? {
        CloseReason::Peer(_) | CloseReason::StatelessReset => Disposition::Wait(CloseMode::Drain),
        CloseReason::Local(cause) => match &**cause {
            LocalCloseCause::LinkEnded(_) => Disposition::End,
            LocalCloseCause::Application(_)
                if <T::Side as CommonSide>::ROLE == Role::Client
                    && acceptance == DatagramAcceptance::NoneAccepted =>
            {
                Disposition::End
            }
            _ => Disposition::Wait(CloseMode::Close),
        },
        CloseReason::IdleTimeout
        | CloseReason::Aborted(_)
        | CloseReason::VersionNegotiation { .. }
        | CloseReason::RetryAbandoned => Disposition::End,
    })
}

/// Limit the close period using the same recovery estimates as the live connection.
#[doc(hidden)]
pub fn close_deadline<T: Choices>(
    idle: &IdleTimeout<InstantOf<T>>,
    peer: &RecoveryPeerLimits,
    thresholds: &RecoveryThresholds,
    rtts: impl Iterator<Item = RttEstimate>,
    clock: &LentClock<T::Clock>,
) -> InstantOf<T> {
    let now = clock.now();
    let delay = retirement_delay(
        rtts,
        thresholds.0.granularity(),
        peer.max_ack_delay,
        idle.probe_timeout(),
    );
    clock.checked_add(now, delay).unwrap_or(now)
}

/// Read the recovery estimate used when a path enters closing or draining.
#[doc(hidden)]
pub fn close_rtt_estimate<I, R: RttEstimator<I>>(rtt: &RecoveryRtt<R>) -> RttEstimate {
    rtt.0.estimate()
}

/// The two stored keys selecting one live link path in the close sweep.
#[doc(hidden)]
pub struct ClosingLinkKey<K, L> {
    /// The logical path's key.
    pub path: K,
    /// The link's key within the logical path.
    pub link: L,
}

/// The requests and reaction a visited link path needs.
#[doc(hidden)]
pub enum ClosingLinkAction {
    /// A candidate path must end immediately on a local close.
    End,
    /// Keep the path while it closes or drains.
    Keep {
        /// Whether the path's role actually changed.
        changed: bool,
        /// Whether recovery existed before the role changed.
        end_recovery: bool,
    },
}

/// Apply the closing or draining role to one link path.
#[doc(hidden)]
pub fn apply_link_role<I: Copy>(
    role: &mut LinkPathRole<I>,
    mode: CloseMode,
    end: I,
) -> ClosingLinkAction {
    if matches!(mode, CloseMode::Close) && matches!(role, LinkPathRole::Candidate) {
        return ClosingLinkAction::End;
    }
    let end_recovery = role.has_recovery();
    let changed = match mode {
        CloseMode::Close => role.close(end),
        CloseMode::Drain => role.drain(end),
    };
    ClosingLinkAction::Keep {
        changed: changed.is_some(),
        end_recovery,
    }
}

/// Declares the connection close phases and the independently borrowed link role.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_close_operations {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                scoped [WriteConnectionClose] [&'a mut $crate::v1::close::CloseReasonRecord<
                    $crate::v1::CloseCauseOf<$choices, $parts>
                >] on [$crate::kind::Connection<$choices, $parts>] {
                    |root, _at, _context| { let root = root.into_parts(); Some(&mut root.data.close_reason) }
                }
                scoped [ReadCloseDisposition] [$crate::v1::close::roles_driver::Disposition]
                    on [$crate::kind::Connection<$choices, $parts>] {
                    |root, _at, _context| {
                        let root = root.into_parts();
                        $crate::v1::close::roles_driver::disposition::<$choices, $parts>(
                            &root.data.close_reason, root.data.datagram_acceptance,
                        )
                    }
                }
                scoped [ReadCloseDeadline] [$crate::clock::InstantOf<$choices>]
                    on [$crate::kind::Connection<$choices, $parts>] {
                    |root, _at, context| {
                        let root = root.into_parts();
                        use ::nitori_driver::{driver::{child_storage_ref, root_context}};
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
                        let clock = root_context::<$q>(context).clock;
                        Some($crate::v1::close::roles_driver::close_deadline::<$choices>(
                            &root.data.idle_timeout,
                            &root.data.recovery_peer_limits,
                            &root.data.recovery_thresholds,
                            rtts, clock,
                        ))
                    }
                }
                scoped [ClosingPathKeys] [Vec<$crate::v1::close::roles_driver::ClosingLinkKey<
                    $crate::share::PathKey<$parts>,
                    $crate::clock::LinkIdOf<$choices>,
                >>] on [$crate::kind::Connection<$choices, $parts>] {
                    |root, _at, _context| {
                        use ::nitori_driver::driver::child_storage_ref;
                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        type Over = $crate::kind::LinkPath<$choices, $parts>;
                        Some(child_storage_ref::<Root, Path, _, _>(&root).iter()
                            .flat_map(|(path_key, path)| child_storage_ref::<Path, Over, _, _>(path).iter()
                                .map(move |(link, _)| $crate::v1::close::roles_driver::ClosingLinkKey {
                                    path: path_key.clone(), link: link.clone(),
                                }))
                            .collect())
                    }
                }
                scoped [ChangeClosingLinkRole] [&'a mut $crate::role::LinkPathRole<
                    $crate::clock::InstantOf<$choices>
                >] on [$crate::kind::LinkPath<$choices, $parts>] {
                    |root, at, context| {
                        use ::nitori_driver::driver::OperationView;
                        type Over = $crate::kind::LinkPath<$choices, $parts>;
                        Some(<$q as OperationView<Over>>::view(root, at, context)?.role)
                    }
                }
                scoped [ClosingRootRequests] [::nitori_driver::need::RequestBox<'a,
                    ::nitori_driver::request::NodeRequest<
                        $crate::kind::Connection<$choices, $parts>,
                        $crate::kind::Connection<$choices, $parts>
                    >
                >] on [$crate::kind::Connection<$choices, $parts>] {
                    |_root, _at, context| {
                        Some(::nitori_driver::driver::root_context::<$q>(context).requests)
                    }
                }
                scoped [ClosingPathRequests] [::nitori_driver::need::RequestBox<'a,
                    ::nitori_driver::request::NodeRequest<
                        $crate::kind::Connection<$choices, $parts>,
                        $crate::kind::LogicalPath<$choices, $parts>
                    >
                >] on [$crate::kind::Connection<$choices, $parts>] {
                    |_root, _at, context| {
                        use ::nitori_driver::driver::{kind_operation_context, operation_context};
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        let context = operation_context::<$q>(context);
                        Some(kind_operation_context::<$q, Path, _>(&context).requests)
                    }
                }
                scoped [ClosingRecoveryRequests] [::nitori_driver::need::RequestBox<'a,
                    ::nitori_driver::request::NodeRequest<
                        $crate::kind::Connection<$choices, $parts>,
                        $crate::kind::LinkPath<$choices, $parts>
                    >
                >] on [$crate::kind::Connection<$choices, $parts>] {
                    |_root, _at, context| {
                        use ::nitori_driver::driver::{kind_operation_context, operation_context};
                        type Over = $crate::kind::LinkPath<$choices, $parts>;
                        let context = operation_context::<$q>(context);
                        Some(kind_operation_context::<$q, Over, _>(&context).requests)
                    }
                }
                scoped [ApplicationCloseRequest] [&'a $crate::v1::close_request::CloseRequestCell<
                    $crate::v1::ApplicationErrorOf<$choices>
                >] on [$crate::kind::Connection<$choices, $parts>] {
                    |root, _at, _context| { let root = root.into_parts(); Some(&root.data.close_request) }
                }
                scoped apply_application_close [ApplyApplicationClose] [ApplicationCloseLoan<'a>]
                    on [$crate::kind::Connection<$choices, $parts>] {
                    phases { request => [ApplicationCloseRequest], closing => [ClosingBatch] }
                }
                scoped begin_closing [ClosingBatch] [ClosingLoan<'a>]
                    on [$crate::kind::Connection<$choices, $parts>] {
                    phases {
                        record => [WriteConnectionClose],
                        notify => [FireClosing],
                        disposition => [ReadCloseDisposition],
                        deadline => [ReadCloseDeadline],
                        paths => [ClosingPathKeys],
                        root_requests => [ClosingRootRequests],
                        path_requests => [ClosingPathRequests],
                        recovery_requests => [ClosingRecoveryRequests],
                    }
                }
            ]
        }
    };
}

/// Executes the declared close phases for a concrete composition.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_close_operations {
    ($q:ty, $choices:ty, $parts:ty, $role_changed:ty) => {
        // Closing borrows a live root and enumerates paths within the same
        // batch. Requests only change the tree once the batch returns.
        impl $crate::v1::close::roles_driver::CloseDisposition<$choices, $parts>
            for ClosingLoan<'_>
        {
            fn write_reason(
                &mut self,
                reason: ::sakuya_stream_v1::connection::CloseReason<
                    $crate::v1::CloseCauseOf<$choices, $parts>,
                >,
            ) -> bool {
                self.record(|record| record.record(reason).is_some())
                    .expect("a root close has a close reason record")
            }

            fn notify_close(&mut self) {
                self.notify(|mut firing| firing.fire(()))
                    .flatten()
                    .expect("every declared close reaction has a root loan");
            }

            fn begin_closing(&mut self) {
                if let Some(disposition) = self.disposition(|disposition| disposition) {
                    self.apply_close_period(disposition);
                }
            }

            fn begin_draining(&mut self) {
                use $crate::v1::close::roles_driver::{CloseMode, Disposition};
                self.apply_close_period(Disposition::Wait(CloseMode::Drain));
            }

            fn end_connection(&mut self) {
                use ::nitori_driver::{request::NodeRequest, structure::KeyAddress};
                use $crate::kind::ConnectionRequest;
                self.root_requests(|requests| requests.push(NodeRequest::new(
                    KeyAddress::here(), ConnectionRequest::EndConnection,
                )));
            }
        }

        impl ClosingLoan<'_> {
            fn apply_close_period(
                &mut self,
                disposition: $crate::v1::close::roles_driver::Disposition,
            ) {
                use ::nitori_driver::{
                    driver::ScopedOperation, request::NodeRequest, structure::KeyAddress,
                };
                use $crate::{
                    kind::{ConnectionRequest, LinkPathRequest, LogicalPathRequest},
                    v1::close::roles_driver::{
                        ClosingLinkAction, ClosingLinkKey, Disposition, apply_link_role,
                    },
                };
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                type Over = $crate::kind::LinkPath<$choices, $parts>;
                let Disposition::Wait(mode) = disposition else {
                    <Self as $crate::v1::close::roles_driver::CloseDisposition<$choices, $parts>>::end_connection(self);
                    return;
                };
                let end = self
                    .deadline(|deadline| deadline)
                    .expect("the closing connection has a clock");
                let paths = self
                    .paths(|paths| paths)
                    .expect("the closing connection has a logical-path store");
                let mut keep = false;
                for ClosingLinkKey { path, link } in paths {
                    let on = KeyAddress::<Root, Root>::below::<Path, _, _>(
                        path.clone(),
                        KeyAddress::<Path, Path>::child::<Over, _>(link.clone()),
                    );
                    let action = <ChangeClosingLinkRole as ScopedOperation<$q, Over>>::lend(
                        self.root.reborrow(),
                        &on,
                        self.context,
                        |role| apply_link_role(role, mode, end),
                    )
                    .expect(
                        "paths enumerated in the close batch remain live until requests settle",
                    );
                    match action {
                        ClosingLinkAction::End => {
                            let at = KeyAddress::<Root, Root>::child::<Path, _>(path);
                            self.path_requests(|requests| {
                                requests.push(NodeRequest::new(
                                    at,
                                    LogicalPathRequest::EndLinkPath(link),
                                ))
                            });
                        }
                        ClosingLinkAction::Keep {
                            changed,
                            end_recovery,
                        } => {
                            keep = true;
                            if changed {
                                <$role_changed as ScopedOperation<$q, Over>>::lend(
                                    self.root.reborrow(),
                                    &on,
                                    self.context,
                                    |mut firing| firing.fire(()),
                                )
                                .flatten()
                                .expect("each declared role reaction has a link-path loan");
                            }
                            if end_recovery {
                                self.recovery_requests(|requests| {
                                    requests
                                        .push(NodeRequest::new(on, LinkPathRequest::EndRecovery))
                                });
                            }
                        }
                    }
                }
                self.root_requests(|requests| {
                    requests.push(NodeRequest::new(
                        KeyAddress::here(),
                        if keep {
                            ConnectionRequest::EndEstablished
                        } else {
                            ConnectionRequest::EndConnection
                        },
                    ))
                });
            }
        }

        impl ApplicationCloseLoan<'_> {
            /// Take the first application close request and apply it in this operation.
            pub fn poll_application_close(&mut self, cx: &mut ::core::task::Context<'_>) {
                let Some(::core::task::Poll::Ready(error)) =
                    self.request(|cell| cell.poll_take(cx))
                else {
                    return;
                };
                self.closing(|closing| {
                    $crate::v1::close_request::apply_application_close::<$choices, $parts>(
                        closing, error,
                    )
                })
                .expect("the closing connection remains present during the operation");
            }
        }
    };
}
