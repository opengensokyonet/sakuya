//! Named component rows shared by the native DATAGRAM fixtures.

#[macro_use]
mod bindings;

macro_rules! timer_share {
    ([$($callback:tt)+] ($($state:tt)*) (empty)) => {
        $($callback)+! { $($state)* => [] }
    };
}

use sakuya_wire::parts::List3;

pub(super) trait PartRows {
    type First;
    type Second;
}

impl<First, Second, Timer> PartRows for List3<First, Second, Timer> {
    type First = First;
    type Second = Second;
}

macro_rules! native_datagram_composition {
    ($driver:ty, $choices:ty, $parts:ty, $contributions:ty; operations [$($operations:tt)*]) => {
        native_datagram_composition!(
            $driver, $choices, $parts, $contributions, First;
            root [
                [sakuya_connection::__v1_connection_root_view](V1Row<Root>),
                [datagram::__datagram_connection_root_view]($choices)
            ];
            layer [
                [sakuya_connection::__v1_connection_node_view](established, V1Row<Layer>),
                [datagram::__datagram_connection_node_view](established, $choices, $parts)
            ];
            path [
                [sakuya_connection::__v1_connection_node_view](logical_path, V1Row<Path>),
                [datagram::__datagram_connection_node_view](empty)
            ];
            link_entry [
                [sakuya_connection::__v1_connection_node_view](link_entry, V1Row<NativeLinkEntry>),
                [datagram::__datagram_connection_node_view](empty)
            ];
            link_path [
                [sakuya_connection::__v1_connection_node_view](link_path, V1Row<NativeLinkPath>),
                [datagram::__datagram_connection_node_view](empty)
            ];
            recovery [
                [sakuya_connection::__v1_connection_node_view](recovery, V1Row<NativeRecovery>, planner_reactions),
                [datagram::__datagram_connection_node_view](empty)
            ];
            operations [$($operations)*];
            root_components [] [DatagramLocalParameters, DatagramResumptionPolicy, DatagramQueuesConfig, DatagramQueuesRemains];
            layer_components [] [DatagramQueuesComponent]
        );
    };
    (
        $driver:ty, $choices:ty, $parts:ty, $contributions:ty, $v1_row:ident;
        root [$([$($root_share:ident)::+]($($root_args:tt)*)),+];
        layer [$([$($layer_share:ident)::+]($($layer_args:tt)*)),+];
        path [$([$($path_share:ident)::+]($($path_args:tt)*)),+];
        link_entry [$([$($entry_share:ident)::+]($($entry_args:tt)*)),+];
        link_path [$([$($link_share:ident)::+]($($link_args:tt)*)),+];
        recovery [$([$($recovery_share:ident)::+]($($recovery_args:tt)*)),+];
        operations [$([$($operation:ident)::+]($($operation_args:tt)*)),*];
        root_components [$($root_components_before:ident),*] [$($root_components_after:ident),*];
        layer_components [$($layer_components_before:ident),*] [$($layer_components_after:ident),*]
    ) => {
        type NativeLinkEntry = sakuya_connection::kind::LinkEntry<$choices, $parts>;
        type NativeLinkPath = sakuya_connection::kind::LinkPath<$choices, $parts>;
        type NativeRecovery = sakuya_connection::kind::Recovery<$choices, $parts>;
        type DisableActiveMigration = sakuya_wire::parts::Next<
            sakuya_wire::parts::Next<sakuya_wire::parts::In<2>>,
        >;
        type RawRows<K> = <K as nitori_driver::structure::KindFor<DriverParts>>::Data;
        type V1Row<K> = <RawRows<K> as PartRows>::$v1_row;

        bind_native_datagram!($driver, $choices, $parts, $contributions, $v1_row);

        // The root has empty constructor loans and builds its shares in part order.
        nitori_driver::__migration_composition!(
            impl for $driver: Root, DriverParts, TestClock, ConnectionPriority, NativeContributions;
            pub(super) root_view RootView, RootWakers from RootStorage {
                $([$($root_share)::+]($($root_args)*),)+
                [nitori_driver_timer::__migration_timer_root_view]($driver),
            }
            pub(super) operations Operations {
                [sakuya_connection::__v1_connection_root_lifecycle]($choices, $parts, V1Row<Root>, RootView<'a>),
                [sakuya_connection::__v1_planner_notices]($driver, $choices, $parts),
                [sakuya_connection::__v1_link_path_reactions]($driver, $choices, $parts, V1Row<NativeLinkPath>, V1Row<Path>, LinkPathView<'a>),
                [sakuya_connection::__v1_close_operations]($driver, $choices, $parts),
                [sakuya_connection::__v1_link_path_lifecycle]($driver, $choices, $parts, V1Row<NativeLinkPath>, V1Row<Path>, LinkPathView<'a>),
                [sakuya_connection::__v1_feedback_operations]($driver, $choices, $parts, FireAckPendingChanged),
                [sakuya_connection::__v1_preferred_address_learning_operations]($choices, $parts),
                [sakuya_connection::__v1_key_generation_reaction]($driver, $choices, $parts),
                [sakuya_connection::__v1_credit_reactions]($driver, $choices, $parts, FireProbeTimeoutInputsChanged),
                [sakuya_connection::__v1_send_path_reads]($driver, $choices, $parts, ReadLinkPathSendLimits, ReadLinkPathSendState),
                [sakuya_connection::__v1_send_condition_reads]($choices, $parts, ReadDatagramFacts, ReadSendViability),
                [sakuya_connection::__v1_send_recovery_fields]($choices, $parts, BorrowSendRecovery),
                [sakuya_connection::__v1_planned_batch_fields]($driver, $choices, $parts, ReadPacketOverheads, BorrowSendPlanner, BorrowSendPublisher, BorrowPendingPmtu),
                [sakuya_connection::__v1_plan_and_fill_fields]($driver, $choices, $parts, BorrowPlanAndFill; writer [MixedFrameWriterLoan<'a>] [MixedFrameWriterLoan] established [queues: datagram_queues]),
                [sakuya_connection::__v1_send_report_fields]($driver, $choices, $parts, BorrowDatagramIdentity, BorrowSendProbePings, BorrowSendValidation, BorrowInitialDiscard),
                [sakuya_connection::__v1_give_up_v1_fields]($choices, $parts),
                [sakuya_connection::__v1_accept_datagram_fields]($choices, $parts, BorrowAcceptDatagrams),
                [sakuya_connection::__v1_close_copy_fields]($choices, $parts, BorrowCloseCopies),
                [sakuya_connection::__v1_handover_fields]($driver, $choices, $parts, ReadHandoverRetry, ReadHandoverLink, ReadHandoverKeys, ReadHandoverClock, MarkDatagramAccepted),
                [sakuya_connection::__v1_send_local_notices]($driver, $choices, $parts),
                [sakuya_connection::__v1_send_work]($driver, $choices, $parts),
                [sakuya_connection::__v1_send_path_operations]($driver, $choices, $parts; give_up [LinkPathSendWork], close_copies [LinkPathSendWork], keys [LinkPathSendWork], fill [LinkPathSendWork], prepare_handover [LinkPathSendWork], settle_handover [LinkPathSendWork]),
                [sakuya_connection::__v1_early_data_reactions]($driver, $choices, $parts),
                [sakuya_connection::__v1_recovery_feedback_reactions]($choices, $parts, $driver),
                [sakuya_connection::__v1_recovery_loss_fields]($driver, $choices, $parts),
                [sakuya_connection::__v1_recovery_loss_phases]($choices, $parts, loss_time [FireLossTimeChanged], probe_timeout [FireProbeTimeoutInputsChanged], probe [FireProbeRequested], timed_losses [FireTimedPacketsLost], congestion_deadline [FireCongestionDeadlineChanged], congestion_changed [FireCongestionChanged], pmtu_deadline [FirePmtuDeadlineChanged], pmtu_concluded [FirePmtuConcluded]),
                [sakuya_connection::__v1_pmtu_component]($driver, $choices, $parts, V1Row<NativeRecovery>, |view| PmtuConcludedLoan::from_fields(view.parent.planner)),
                [sakuya_connection::__v1_ack_operations]($choices, $parts),
                [sakuya_connection::__v1_receive_queue]($driver, $choices, $parts),
                [sakuya_connection::__v1_receive_packet_fields]($driver, $choices, $parts, V1Row<Root>, V1Row<Path>),
                [sakuya_connection::__v1_receive_key_fields]($driver, $choices, $parts, V1Row<Root>),
                [sakuya_connection::__v1_receive_retry_fields]($driver, $choices, $parts, V1Row<Root>),
                [sakuya_connection::__v1_receive_link_accounting]($driver, $choices, $parts, FireAmplificationCreditChanged),
                [sakuya_connection::__v1_receive_idle_notification]($choices, $parts, V1Row<Root>, PathView<'a>),
                [sakuya_connection::__v1_receive_retry_recovery]($choices, $parts, RetryRecoveryLoan),
                [sakuya_connection::__v1_migration_reads]($driver, $choices, $parts, CheckReceiveAddress, AdmitReceiveLink),
                [sakuya_connection::__v1_receive_v1_frame_fields]($driver, $choices, $parts),
                [sakuya_connection::__v1_frame_crypto_operations]($choices, $parts),
                [sakuya_connection::__v1_frame_operations]($driver, $choices, $parts; ack [AckOperation], crypto [ReceiveV1Crypto], ids [ReceiveConnectionIds], challenge [ReceivePathValidationFrames], response [ReceivePathValidationFrames], stream_notice [FireSendIntentsChanged]),
                [sakuya_connection::__v1_receive_path_batch]($choices, $parts, ReceiveBatch, ReceiveLoan;
                    frames [ReceiveFrameDispatch], migration [ReceiveMigration], address [CheckReceiveAddress], admission [AdmitReceiveLink],
                    retry_feedback [V1FeedbackDispatch], retry_recovery [ReceiveRetryRecovery], retry_received [NotifyReceiveRetry],
                    generation_changed [NotifyReceiveGeneration], initial_discarded [NotifyReceiveInitialDiscarded], crypto_output_changed [NotifyReceiveCryptoOutput],
                    initial_installed [NotifyReceiveInitialInstalled], send_keys_changed [NotifyReceiveSendKeys]),
                [sakuya_connection::__v1_receive_retry_reaction]($choices, $parts),
                [sakuya_connection::__v1_handshake_fields]($driver, $choices, $parts),
                [sakuya_connection::__v1_handshake_root_phases](local_parameters_sent, $choices, $parts),
                [sakuya_connection::__v1_confirmation_operations]($driver, $choices, $parts, DiscardHandshakePlan),
                [sakuya_connection::__v1_discard_handshake_phases]($driver, $choices, $parts, DiscardHandshakePlan, DiscardHandshakeLoan, FireHandshakeKeysDiscarded, FireCryptoOutputChanged),
                [sakuya_connection::__v1_recovery_timers]($driver, $choices, $parts),
                [sakuya_connection::__v1_recovery_refresh_reactions]($driver, $choices, $parts, RecoveryView<'a>),
                [sakuya_connection::__v1_space_retirement_operations]($driver, $choices, $parts, V1Row<Path>),
                [sakuya_connection::__v1_path_validation_reactions]($choices, $parts, UpdateValidationTimingPlan),
                [sakuya_connection::__v1_established_notices]($choices, $parts),
                [sakuya_connection::__v1_root_crypto_contents]($driver, $choices, $parts),
                [sakuya_connection::__v1_connection_id_receive_operations]($driver, $choices, $parts, PathView<'a>, FireDestinationConnectionIdsChanged, FireLocalConnectionIdsChanged),
                [sakuya_connection::__v1_link_connection_id_operations]($driver, $choices, $parts),
                [sakuya_connection::__v1_idle_operations]($choices, $parts, V1Row<Root>, LinkPathView<'a>),
                [sakuya_connection::__v1_seal_close_operations]($driver, $choices, $parts, FireDestinationConnectionIdsChanged),
                [sakuya_connection::__v1_closing_reactions]($choices, $parts, V1Row<Root>, RootView<'a>),
                [sakuya_connection::__v1_link_end_operations]($driver, $choices, $parts),
                [sakuya_connection::__v1_wake_held_inputs]($driver, $choices, $parts),
                [sakuya_connection::__v1_handshake_root_phases]($driver, $choices, $parts, V1Row<Root>;
                    fire_closing => [FireClosing],
                    send_keys_changed => [FireSendKeysChanged],
                    keys_installed_handshake => [FireHandshakeKeysInstalled],
                    keys_installed_zero_rtt => [FireZeroRttKeysInstalled],
                    keys_installed_one_rtt => [FireOneRttKeysInstalled],
                    keys_discarded_zero_rtt => [FireZeroRttKeysDiscarded],
                    parameter_writers => [HandshakeParameterWriters],
                    local_parameters_sent => [FireLocalTransportParametersSent],
                    peer_parameters_known => [FirePeerTransportParametersKnown],
                    crypto_output_changed => [FireCryptoOutputChanged],
                    early_rejected => [FireZeroRttRejected],
                    confirmed => [FireHandshakeConfirmed],
                    handshake_done_changed => [FireHandshakeDonePendingChanged],
                    new_token_changed => [FireNewTokenPendingChanged],
                    parameter_resumers => [HandshakeParameterResumers],
                ),
                [sakuya_connection::__v1_connection_components](DriverPart<v1::Part, $choices, $parts>, Root, V1Row<Root>, RootView<'a>),
                [sakuya_connection::__v1_connection_components](events, DriverPart<v1::Part, $choices, $parts>, Root, V1Row<Root>, RootView<'a>, TestClock),
                [sakuya_connection::__v1_connection_components](established, DriverPart<v1::Part, $choices, $parts>, Layer, V1Row<Layer>, LayerView<'a>, V1Row<Root>),
                [sakuya_connection::__v1_connection_components](logical_path, DriverPart<v1::Part, $choices, $parts>, Path, V1Row<Path>, PathView<'a>),
                [sakuya_connection::__v1_connection_components](link_path, DriverPart<v1::Part, $choices, $parts>, NativeLinkPath, V1Row<NativeLinkPath>, LinkPathView<'a>),
                [sakuya_connection::__v1_link_path_expiry_component]($driver, $choices, $parts, V1Row<NativeLinkPath>),
                [sakuya_connection::__v1_connection_components](recovery, DriverPart<v1::Part, $choices, $parts>, NativeRecovery, V1Row<NativeRecovery>, RecoveryView<'a>),
                [sakuya_connection::__v1_logical_path_construction]($driver, $choices, $parts, V1Row<Path>, PathStorage),
                [sakuya_connection::__v1_link_path_construction]($driver, $choices, $parts, V1Row<NativeLinkPath>, LinkPathStorage),
                [sakuya_connection::__v1_recovery_construction]($driver, $choices, $parts, V1Row<NativeRecovery>, RecoveryStorage),
                [sakuya_connection::__v1_connection_root_view]($choices, $parts, close_packet_reaction, LinkPathView<'a>),
                [nitori_driver_timer::__migration_timer_operations]($driver),
                [sakuya_connection::__v1_connection_root_view]($choices, $parts, link_entry_operations, $driver, LinkEntryView<'a>, LinkEntryStorage),
                [sakuya_connection::__v1_connection_root_view]($choices, $parts, planner_reactions, LinkPathView<'a>, RecoveryView<'a>),
                [sakuya_connection::__v1_connection_root_view]($choices, $parts, logical_path_lifecycle, V1Row<Path>, PathView<'a>),
                [sakuya_connection::__v1_connection_root_view]($choices, $parts, native_handshake, $driver),
                [datagram_parameters]($driver, $choices, $parts),
                [datagram_established]($driver, $choices, $parts, $v1_row),
                [datagram_protocol_operations]($driver, $choices, $parts, $v1_row),
                [datagram::__datagram_frame_operations]($choices, $parts),
                [datagram::__datagram_queue_operations]($driver, $choices, $parts),
                [sakuya_connection::__v1_connection_components](timer, nitori_driver_timer::Part<$driver>, Root, RootView<'a>, TestClock),
                [sakuya_connection::__v1_connection_root_view]($choices, $parts, watch_ceiling, WatchCeiling, [_, entries, paths]),
                $([$($operation)::+]($($operation_args)*),)*
            }
            node_views {
                pub(super) LayerView, LayerWakers for [Layer] from LayerStorage
                via [[Root => Layer; RootView]] {
                    $([$($layer_share)::+]($($layer_args)*),)+
                    [timer_share](empty),
                }
                pub(super) PathView, PathWakers for [Path] from PathStorage
                via [[Root => Path; RootView]] {
                    $([$($path_share)::+]($($path_args)*),)+
                    [timer_share](empty),
                }
                pub(super) LinkEntryView, LinkEntryWakers for [NativeLinkEntry] from LinkEntryStorage
                via [[Root => NativeLinkEntry; RootView]] {
                    $([$($entry_share)::+]($($entry_args)*),)+
                    [timer_share](empty),
                }
                pub(super) LinkPathView, LinkPathWakers for [NativeLinkPath] from LinkPathStorage key [common::TestLinkId]
                via [
                    [Root => Path; RootView]
                    [Path => NativeLinkPath; PathView]
                ] {
                    $([$($link_share)::+]($($link_args)*),)+
                    [timer_share](empty),
                }
                pub(super) RecoveryView, RecoveryWakers for [NativeRecovery] from RecoveryStorage
                via [
                    [Root => Path; RootView]
                    [Path => NativeLinkPath; PathView]
                    [NativeLinkPath => NativeRecovery; LinkPathView]
                ] {
                    $([$($recovery_share)::+]($($recovery_args)*),)+
                    [timer_share](empty),
                }
            }
            component_rows pub(super) ComponentRows {
                pub(super) RootStorage for [Root] {
                    $([$($root_share)::+]($($root_args)*),)+
                    [nitori_driver_timer::__migration_timer_root_view]($driver),
                }
                pub(super) LayerStorage for [Layer] {
                    $([$($layer_share)::+]($($layer_args)*),)+
                    [timer_share](empty),
                }
                pub(super) PathStorage for [Path] {
                    $([$($path_share)::+]($($path_args)*),)+
                    [timer_share](empty),
                }
                pub(super) LinkEntryStorage for [NativeLinkEntry] {
                    $([$($entry_share)::+]($($entry_args)*),)+
                    [timer_share](empty),
                }
                pub(super) LinkPathStorage for [NativeLinkPath] {
                    $([$($link_share)::+]($($link_args)*),)+
                    [timer_share](empty),
                }
                pub(super) RecoveryStorage for [NativeRecovery] {
                    $([$($recovery_share)::+]($($recovery_args)*),)+
                    [timer_share](empty),
                }
            }
            kind_tables pub(super) KindPack, KindTables {
                connection: Root [StartConnection, ()]
                    handler [ConnectionRootHandler]
                    components [
                        $($root_components_before,)*
                        HandshakeConfirmationOperation, HandshakeCancellationOperation, AntiAmplificationFactorOperation,
                        LocalTransportParametersOperation, PeerTransportParametersOperation, ResumedParametersPolicyOperation,
                        InitialKeysOperation, HandshakeKeysOperation, ServerZeroRttKeysOperation,
                        OneRttKeysOperation, PacketProtectionOperation, AeadUsageOperation,
                        CryptoReceiverOperation, CryptoSenderOperation, InitialPathReceiverOperation,
                        FirstFlightOperation, LogicalPathReceivingLimitsOperation, FirstLinkOperation,
                        FirstLocalConnectionIdOperation, LocalConnectionIdIssuerOperation, DestinationConnectionIdConfigOperation,
                        ConnectionResetTokenRegistryOperation, InitialDestinationConnectionIdsOperation, PeerHandshakeConnectionIdOperation,
                        ConnectionRecoveryFactoryOperation, RecoveryThresholdsOperation, RecoveryPeerLimitsOperation,
                        AckRangeLimitOperation, CloseReasonOperation, HandleStateOperation,
                        ImmediateClosePolicyOperation, CloseRequestOperation, DatagramAcceptanceOperation,
                        LinkPathSendingLimitsOperation, IdleTimeoutOperation, SideStateOperation,
                        NewTokensOperation, ConnectionExporterOperation, SendStrategyOperation,
                        SendStrategyPublisherOperation, StreamSetConfigOperation, ConnectionEventsOperation,
                        $($root_components_after,)*
                        TimerTableOperation,
                    ],
                established: Layer [(), ()]
                    components [
                        $($layer_components_before,)*
                        EstablishedLifecycleOperation, StreamSetOperation,
                        $($layer_components_after,)*
                    ]
                    build [BuildEstablished],
                link_entry: NativeLinkEntry [(), ()]
                    components [
                        LinkCloneOperation, LinkFactsOperation, AntiAmplificationOperation,
                    ]
                    build [BuildLinkEntry],
                logical_path: Path [StartLogicalPath, ()]
                    handler [nitori_driver::call::NoNeeds]
                    components [
                        LogicalPathInputOperation, ConnectionIdsOperation, KeyPhaseNumbersOperation,
                        PacketNumbersOperation, ReceiveJournalsOperation, AckObligationsOperation,
                        ConnectionIdTimerOperation, ConnectionMigrationOperation, SendJournalsOperation,
                        PathResetSignalOperation, PacketNumberSpaceRetirementOperation, ZeroRttRejectionOperation,
                        PreferredAddressMigrationOperation,
                    ]
                    build [BuildLogicalPath],
                link_path: NativeLinkPath [StartLinkPath, EndLinkPath] handler [LinkPathHandler]
                    components [
                        LinkPathRoleOperation, LinkPathExpiryOperation, PendingProbePingsOperation,
                        PendingPathResponseOperation, PendingPmtuProbeOperation, LocalConnectionIdUsedByPeerOperation,
                        LinkPathResetTokenRegistrarOperation, PathValidationOperation, LinkPathMigrationOperation,
                        ClosePacketOperation, LinkPathPlannerOperation,
                    ]
                    build [BuildLinkPath],
                recovery: NativeRecovery [StartRecovery, ()]
                    components [
                        RecoveryRttOperation, RecoveryCongestionOperation, RecoveryPmtuOperation,
                        LinkPathCongestionOperation, LinkPathEcnOperation, RecoveryLossDetectionOperation,
                        ProbeTimeoutOperation, CongestionTimerOperation, LossTimerOperation,
                    ]
                    build [BuildRecovery],
            }
        );

        impl v1::recovery::projection::PmtuPlans for ComponentRows {
            type Concluded = PmtuConcludedReaction;
        }
        impl sakuya_connection::v1::operations::CeilingPlans<TestLink> for ComponentRows {
            type Mode = sakuya_connection::v1::operations::DeclaredCeiling<$driver, NativeLinkEntry, WatchCeiling>;
        }
    };
}
