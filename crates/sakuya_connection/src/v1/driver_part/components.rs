//! Static component loans for the v1 connection shares.

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_connection_components {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        (timer, $owner:ty, $kind:ty, $view:ty, $clock:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                component [TimerTableOperation] [TimerTableLoan]
                    owner [$owner]
                    state [::nitori_driver_timer::TimerTable<$clock, $crate::kind::ConnectionPriority>]
                    on [$kind] from [$view] output [list] {
                        lend TimerTableFields {
                            mut timers: ::nitori_driver_timer::TimerTable<$clock, $crate::kind::ConnectionPriority>,
                        }
                    }
            ]
        }
    };
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($owner:ty, $kind:ty, $row:ty, $view:ty)
    ) => {
        $crate::__v1_connection_components! {
            @declare [$($callback)+] [$($state)*]
            [$owner; $kind; $row; $view; ConnectionRootSlots]
            [
                handshake_confirmation => [HandshakeConfirmationOperation, HandshakeConfirmationLoan, HandshakeConfirmationFields]
                handshake_cancellation => [HandshakeCancellationOperation, HandshakeCancellationLoan, HandshakeCancellationFields]
                anti_amplification_factor => [AntiAmplificationFactorOperation, AntiAmplificationFactorLoan, AntiAmplificationFactorFields]
                local_transport_parameters => [LocalTransportParametersOperation, LocalTransportParametersLoan, LocalTransportParametersFields]
                peer_transport_parameters => [PeerTransportParametersOperation, PeerTransportParametersLoan, PeerTransportParametersFields]
                resumed_parameters_policy => [ResumedParametersPolicyOperation, ResumedParametersPolicyLoan, ResumedParametersPolicyFields]
                initial_keys => [InitialKeysOperation, InitialKeysLoan, InitialKeysFields]
                handshake_keys => [HandshakeKeysOperation, HandshakeKeysLoan, HandshakeKeysFields]
                // The client declares its 0-RTT keys separately. Receiving 0-RTT and
                // retiring old 1-RTT keys use timer and reaction loans.
                packet_protection => [PacketProtectionOperation, PacketProtectionLoan, PacketProtectionFields]
                aead_usage => [AeadUsageOperation, AeadUsageLoan, AeadUsageFields]
                crypto_receiver => [CryptoReceiverOperation, CryptoReceiverLoan, CryptoReceiverFields]
                crypto_sender => [CryptoSenderOperation, CryptoSenderLoan, CryptoSenderFields]
                initial_path_receiver => [InitialPathReceiverOperation, InitialPathReceiverLoan, InitialPathReceiverFields]
                first_flight => [FirstFlightOperation, FirstFlightLoan, FirstFlightFields]
                logical_path_receiving_limits => [LogicalPathReceivingLimitsOperation, LogicalPathReceivingLimitsLoan, LogicalPathReceivingLimitsFields]
                first_link => [FirstLinkOperation, FirstLinkLoan, FirstLinkFields]
                first_local_connection_id => [FirstLocalConnectionIdOperation, FirstLocalConnectionIdLoan, FirstLocalConnectionIdFields]
                local_connection_id_issuer => [LocalConnectionIdIssuerOperation, LocalConnectionIdIssuerLoan, LocalConnectionIdIssuerFields]
                destination_connection_id_config => [DestinationConnectionIdConfigOperation, DestinationConnectionIdConfigLoan, DestinationConnectionIdConfigFields]
                reset_token_registry => [ConnectionResetTokenRegistryOperation, ConnectionResetTokenRegistryLoan, ConnectionResetTokenRegistryFields]
                initial_destination_connection_ids => [InitialDestinationConnectionIdsOperation, InitialDestinationConnectionIdsLoan, InitialDestinationConnectionIdsFields]
                peer_handshake_connection_id => [PeerHandshakeConnectionIdOperation, PeerHandshakeConnectionIdLoan, PeerHandshakeConnectionIdFields]
                recovery_factory => [ConnectionRecoveryFactoryOperation, ConnectionRecoveryFactoryLoan, ConnectionRecoveryFactoryFields]
                recovery_thresholds => [RecoveryThresholdsOperation, RecoveryThresholdsLoan, RecoveryThresholdsFields]
                recovery_peer_limits => [RecoveryPeerLimitsOperation, RecoveryPeerLimitsLoan, RecoveryPeerLimitsFields]
                ack_range_limit => [AckRangeLimitOperation, AckRangeLimitLoan, AckRangeLimitFields]
                close_reason => [CloseReasonOperation, CloseReasonLoan, CloseReasonFields]
                handle_state => [HandleStateOperation, HandleStateLoan, HandleStateFields] {
                    ref close_reason: <$row as $crate::v1::ConnectionRootSlots>::close_reason,
                }
                immediate_close_policy => [ImmediateClosePolicyOperation, ImmediateClosePolicyLoan, ImmediateClosePolicyFields]
                close_request => [CloseRequestOperation, CloseRequestLoan, CloseRequestFields]
                datagram_acceptance => [DatagramAcceptanceOperation, DatagramAcceptanceLoan, DatagramAcceptanceFields]
                link_path_sending_limits => [LinkPathSendingLimitsOperation, LinkPathSendingLimitsLoan, LinkPathSendingLimitsFields]
                // Idle timeout writes a close reason and runs the close reactions.
                side_state => [SideStateOperation, SideStateLoan, SideStateFields]
                new_tokens => [NewTokensOperation, NewTokensLoan, NewTokensFields]
                connection_exporter => [ConnectionExporterOperation, ConnectionExporterLoan, ConnectionExporterFields]
                send_strategy => [SendStrategyOperation, SendStrategyLoan, SendStrategyFields]
                send_strategy_publisher => [SendStrategyPublisherOperation, SendStrategyPublisherLoan, SendStrategyPublisherFields]
                stream_set_config => [StreamSetConfigOperation, StreamSetConfigLoan, StreamSetConfigFields]
                // The event sink takes the composition clock. See the events declaration.
            ]
        }
    };
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        (client_zero_rtt, $owner:ty, $kind:ty, $row:ty, $view:ty)
    ) => {
        $crate::__v1_connection_components! {
            @declare [$($callback)+] [$($state)*]
            [$owner; $kind; $row; $view; ConnectionRootSlots]
            [
                own_zero_rtt_keys => [ClientZeroRttKeysOperation, ClientZeroRttKeysLoan, ClientZeroRttKeysFields]
            ]
        }
    };
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        (events, $owner:ty, $kind:ty, $row:ty, $view:ty, $clock:ty)
    ) => {
        $crate::__v1_connection_components! {
            @declare [$($callback)+] [$($state)*]
            [$owner; $kind; $row; $view; ConnectionRootSlots]
            [
                events => [ConnectionEventsOperation, ConnectionEventsLoan, ConnectionEventsFields] {
                    ref clock: ::nitori_driver::need::LentClock<$clock>,
                }
            ]
        }
    };
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        (established, $owner:ty, $kind:ty, $row:ty, $view:ty, $root_row:ty)
    ) => {
        $crate::__v1_connection_components! {
            @declare [$($callback)+] [$($state)*]
            [$owner; $kind; $row; $view; EstablishedSlots]
            [
                established_lifecycle => [EstablishedLifecycleOperation, EstablishedLifecycleLoan, EstablishedLifecycleFields] {
                    mut parent.handle_state: <$root_row as $crate::v1::ConnectionRootSlots>::handle_state,
                    ref parent.close_reason: <$root_row as $crate::v1::ConnectionRootSlots>::close_reason,
                }
                // The stream set publishes intent changes while ending.
            ]
        }
    };
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        (logical_path, $owner:ty, $kind:ty, $row:ty, $view:ty)
    ) => {
        $crate::__v1_connection_components! {
            @declare [$($callback)+] [$($state)*]
            [$owner; $kind; $row; $view; LogicalPathSlots]
            [
                path_input => [LogicalPathInputOperation, LogicalPathInputLoan, LogicalPathInputFields]
                connection_ids => [ConnectionIdsOperation, ConnectionIdsLoan, ConnectionIdsFields]
                key_phase_numbers => [KeyPhaseNumbersOperation, KeyPhaseNumbersLoan, KeyPhaseNumbersFields]
                packet_numbers => [PacketNumbersOperation, PacketNumbersLoan, PacketNumbersFields]
                receive_journals => [ReceiveJournalsOperation, ReceiveJournalsLoan, ReceiveJournalsFields]
                // ACK obligations and connection ID timers publish path changes.
                migration => [ConnectionMigrationOperation, ConnectionMigrationLoan, ConnectionMigrationFields]
                send_journals => [SendJournalsOperation, SendJournalsLoan, SendJournalsFields]
                reset_signal => [PathResetSignalOperation, PathResetSignalLoan, PathResetSignalFields]
                packet_number_space_retirement => [PacketNumberSpaceRetirementOperation, PacketNumberSpaceRetirementLoan, PacketNumberSpaceRetirementFields]
                zero_rtt_rejection => [ZeroRttRejectionOperation, ZeroRttRejectionLoan, ZeroRttRejectionFields]
                preferred_address_migration => [PreferredAddressMigrationOperation, PreferredAddressMigrationLoan, PreferredAddressMigrationFields]
            ]
        }
    };
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        (link_path, $owner:ty, $kind:ty, $row:ty, $view:ty)
    ) => {
        $crate::__v1_connection_components! {
            @declare [$($callback)+] [$($state)*]
            [$owner; $kind; $row; $view; LinkPathSlots]
            [
                role => [LinkPathRoleOperation, LinkPathRoleLoan, LinkPathRoleFields]
                // Expiry needs a parent address as well as the current key.
                pending_probe_pings => [PendingProbePingsOperation, PendingProbePingsLoan, PendingProbePingsFields]
                pending_path_response => [PendingPathResponseOperation, PendingPathResponseLoan, PendingPathResponseFields]
                pending_pmtu_probe => [PendingPmtuProbeOperation, PendingPmtuProbeLoan, PendingPmtuProbeFields]
                local_connection_id_used_by_peer => [LocalConnectionIdUsedByPeerOperation, LocalConnectionIdUsedByPeerLoan, LocalConnectionIdUsedByPeerFields]
                // Reset token registration and validation publish changes while ending or waking.
                close_packet => [ClosePacketOperation, ClosePacketComponentLoan, ClosePacketComponentFields]
                // The planner publishes unfulfilled intents while ending.
            ]
        }
    };
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        (recovery, $owner:ty, $kind:ty, $row:ty, $view:ty)
    ) => {
        $crate::__v1_connection_components! {
            @declare [$($callback)+] [$($state)*]
            [$owner; $kind; $row; $view; RecoverySlots]
            [
                rtt => [RecoveryRttOperation, RecoveryRttLoan, RecoveryRttFields]
                congestion => [RecoveryCongestionOperation, RecoveryCongestionLoan, RecoveryCongestionFields]
                // PMTU publishes the outcome of its timer.
                link_path_congestion => [LinkPathCongestionOperation, LinkPathCongestionLoan, LinkPathCongestionFields]
                ecn => [LinkPathEcnOperation, LinkPathEcnLoan, LinkPathEcnFields]
                loss_detection => [RecoveryLossDetectionOperation, RecoveryLossDetectionLoan, RecoveryLossDetectionFields]
                // Probe, congestion, and loss timers take successive loans and publish reactions.
            ]
        }
    };

    (
        @declare [$($callback:tt)+] [$($state:tt)*]
        [$owner:ty; $kind:ty; $row:ty; $view:ty; $slots:ident]
        [$(
            $field:ident => [$plan:ident, $loan:ident, $branch:ident] $({ $($extra:tt)* })?
        )*]
    ) => {
        $($callback)+! {
            $($state)* => [
                $(
                    component [$plan] [$loan]
                        owner [$owner] state [<$row as $crate::v1::$slots>::$field]
                        on [$kind] from [$view] {
                            lend $branch {
                                mut $field: <$row as $crate::v1::$slots>::$field,
                                $($($extra)*)?
                            }
                        }
                )*
            ]
        }
    };
}

/// Lends a parent migration state together with the link's owned key.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_link_path_migration {
    ($composition:ty, $choices:ty, $parts:ty, $row:ty) => {
        struct LinkPathMigrationOperation;

        impl ::nitori_driver::call::BindComponent<
            $composition,
            $crate::kind::LinkPath<$choices, $parts>,
            $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>,
            <$row as $crate::v1::LinkPathSlots>::migration,
        > for LinkPathMigrationOperation {
            fn bind<R>(
                root: ::nitori_driver::call::RootMut<'_, $composition>,
                at: &::nitori_driver::structure::KeyAddress<
                    $crate::kind::Connection<$choices, $parts>,
                    $crate::kind::LinkPath<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$composition>,
                f: impl for<'a> FnOnce(
                    ::nitori_driver::component::ComponentView<
                        'a,
                        <$row as $crate::v1::LinkPathSlots>::migration,
                        <<$row as $crate::v1::LinkPathSlots>::migration as
                            ::nitori_driver::component::Component<
                                $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>,
                                ::nitori_driver::call::PartsOf<$composition>,
                                $crate::kind::LinkPath<$choices, $parts>,
                            >>::Needs,
                        ::nitori_driver::need::EmptyPos,
                    >,
                ) -> R,
            ) -> Option<R> {
                use ::nitori_driver::{
                    component::ComponentView, driver::OperationView,
                };
                type Kind = $crate::kind::LinkPath<$choices, $parts>;
                let view = <$composition as OperationView<Kind>>::view(root, at, context)?;
                Some(f(ComponentView {
                    state: view.migration,
                    needs: ::nitori_driver::nitori_hetero::list![view.parent.migration, view.key],
                }))
            }
        }
    };
}

/// Declares the link path's expiry timer with its parent address and key.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_link_path_expiry_component {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $row:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                component [LinkPathExpiryOperation]
                    owner [$crate::part::DriverPart<$crate::v1::Part, $choices, $parts>]
                    state [<$row as $crate::v1::LinkPathSlots>::expiry]
                    on [$crate::kind::LinkPath<$choices, $parts>] {
                        |root, at, context| {
                            use ::nitori_driver::{
                                component::ComponentView,
                                driver::{OperationView, child_key_step},

                                structure::KeyAddress,
                            };
                            type Root = $crate::kind::Connection<$choices, $parts>;
                            type Path = $crate::kind::LogicalPath<$choices, $parts>;
                            type Over = $crate::kind::LinkPath<$choices, $parts>;
                            let parent = child_key_step::<Root, Path, _>(at.route())?.key.clone();
                            let parent = KeyAddress::<Root, Root>::child::<Path, _>(parent);
                            let view = <$q as OperationView<Over>>::view(root, at, context)?;
                            Some(ComponentView {
                                state: view.expiry,
                                needs: ::nitori_driver::nitori_hetero::list![
                                    ::nitori_driver::nitori_hetero::list![view.parent.parent.timers, view.wakers.expiry],
                                    &*view.role,
                                    parent,
                                    view.key,
                                    view.parent.requests,
                                    view.clock,
                                ],
                            })
                        }
                    }
            ]
        }
    };
}
