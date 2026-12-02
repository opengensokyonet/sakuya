//! Compose the native reliable-reset fixtures in protocol part order.

#[macro_use]
mod bindings;
#[macro_use]
mod branches;

macro_rules! empty_view_row {
    ([$($callback:tt)+] ($($state:tt)*) ()) => {
        $($callback)+! { $($state)* => [] }
    };
}

macro_rules! native_reset_composition {
    ($choices:ty, $parts:ty, v1_first) => {
        native_reset_composition!(
            $choices, $parts, 0;
            root_components [] [ResetLocalParameters, ResetResumedPolicy];
            before [] [],
            after [[reset_stream_at::__reset_stream_at_connection_root_view]($choices)] [[reset_stream_at::__reset_stream_at_connection_node_view](empty)]
        );
    };
    ($choices:ty, $parts:ty, extension_first) => {
        native_reset_composition!(
            $choices, $parts, 1;
            root_components [ResetLocalParameters, ResetResumedPolicy] [];
            before [[reset_stream_at::__reset_stream_at_connection_root_view]($choices)] [[reset_stream_at::__reset_stream_at_connection_node_view](empty)],
            after [] []
        );
    };
    (
        $choices:ty, $parts:ty, $v1_position:tt;
        root_components [$($root_before_components:ident),*] [$($root_after_components:ident),*];
        before [$([$($root_before:ident)::+]($($root_before_args:tt)*))?] [$([$($node_before:ident)::+]($($node_before_args:tt)*))?],
        after [$([$($root_after:ident)::+]($($root_after_args:tt)*))?] [$([$($node_after:ident)::+]($($node_after_args:tt)*))?]
    ) => {
        type Layer = sakuya_connection::kind::Established<$choices, $parts>;
        type LinkEntry = sakuya_connection::kind::LinkEntry<$choices, $parts>;
        type Path = sakuya_connection::kind::LogicalPath<$choices, $parts>;
        type LinkPath = sakuya_connection::kind::LinkPath<$choices, $parts>;
        type Recovery = sakuya_connection::kind::Recovery<$choices, $parts>;
        type RawRows<K> = <K as nitori_driver::structure::KindFor<DriverParts>>::Data;
        type V1Row<K> = <RawRows<K> as nitori_driver::nitori_hetero::list::At<
            nitori_driver::nitori_hetero::position::In<$v1_position>,
        >>::Item;

        reset_bindings!($choices, $parts, $v1_position);

        nitori_driver::__migration_composition!(
            impl for DriverChoices: Root, DriverParts, TestClock, ConnectionPriority;
            root_view RootView, RootWakers from RootStorage {
                $([$($root_before)::+]($($root_before_args)*),)?
                [sakuya_connection::__v1_connection_root_view](V1Row<Root>),
                $([$($root_after)::+]($($root_after_args)*),)?
                [nitori_driver_timer::__migration_timer_root_view](DriverChoices),
            }
            operations Operations {
                [sakuya_connection::__v1_connection_root_view]($choices, $parts, watch_ceiling, WatchCeiling, [_, entries, paths]),
                [sakuya_connection::__v1_connection_root_lifecycle]($choices, $parts, V1Row<Root>, RootView<'a>),
                [sakuya_connection::__v1_planner_notices](DriverChoices, $choices, $parts),
                [sakuya_connection::__v1_link_path_reactions](DriverChoices, $choices, $parts, V1Row<LinkPath>, V1Row<Path>, LinkPathView<'a>),
                [sakuya_connection::__v1_close_operations](DriverChoices, $choices, $parts),
                [sakuya_connection::__v1_link_path_lifecycle](DriverChoices, $choices, $parts, V1Row<LinkPath>, V1Row<Path>, LinkPathView<'a>),
                [sakuya_connection::__v1_feedback_operations](DriverChoices, $choices, $parts, FireAckPendingChanged),
                [sakuya_connection::__v1_single_feedback_dispatch]($choices, $parts),
                [sakuya_connection::__v1_preferred_address_learning_operations]($choices, $parts),
                [sakuya_connection::__v1_key_generation_reaction](DriverChoices, $choices, $parts),
                [sakuya_connection::__v1_peer_parameter_reactions](DriverChoices, $choices, $parts, RefreshPeerRecoveryTimers),
                [sakuya_connection::__v1_credit_reactions](DriverChoices, $choices, $parts, FireProbeTimeoutInputsChanged),
                [sakuya_connection::__v1_send_path_reads](DriverChoices, $choices, $parts, ReadLinkPathSendLimits, ReadLinkPathSendState),
                [sakuya_connection::__v1_send_condition_reads]($choices, $parts, ReadDatagramFacts, ReadSendViability),
                [sakuya_connection::__v1_send_recovery_fields]($choices, $parts, BorrowSendRecovery),
                [sakuya_connection::__v1_planned_batch_fields](DriverChoices, $choices, $parts, ReadPacketOverheads, BorrowSendPlanner, BorrowSendPublisher, BorrowPendingPmtu),
                [sakuya_connection::__v1_plan_and_fill_fields](DriverChoices, $choices, $parts, BorrowPlanAndFill),
                [sakuya_connection::__v1_send_report_fields](DriverChoices, $choices, $parts, BorrowDatagramIdentity, BorrowSendProbePings, BorrowSendValidation, BorrowInitialDiscard),
                [sakuya_connection::__v1_give_up_v1_fields]($choices, $parts),
                [sakuya_connection::__v1_accept_datagram_fields]($choices, $parts, BorrowAcceptDatagrams),
                [sakuya_connection::__v1_close_copy_fields]($choices, $parts, BorrowCloseCopies),
                [sakuya_connection::__v1_handover_fields](DriverChoices, $choices, $parts, ReadHandoverRetry, ReadHandoverLink, ReadHandoverKeys, ReadHandoverClock, MarkDatagramAccepted),
                [sakuya_connection::__v1_send_local_notices](DriverChoices, $choices, $parts),
                [sakuya_connection::__v1_send_work](DriverChoices, $choices, $parts),
                [sakuya_connection::__v1_send_path_operations](DriverChoices, $choices, $parts; give_up [LinkPathSendWork], close_copies [LinkPathSendWork], keys [LinkPathSendWork], fill [LinkPathSendWork], prepare_handover [LinkPathSendWork], settle_handover [LinkPathSendWork]),
                [sakuya_connection::__v1_early_data_reactions](DriverChoices, $choices, $parts),
                [sakuya_connection::__v1_recovery_feedback_reactions]($choices, $parts, DriverChoices),
                [sakuya_connection::__v1_recovery_loss_fields](DriverChoices, $choices, $parts),
                [sakuya_connection::__v1_recovery_loss_phases]($choices, $parts, loss_time [FireLossTimeChanged], probe_timeout [FireProbeTimeoutInputsChanged], probe [FireProbeRequested], timed_losses [FireTimedPacketsLost], congestion_deadline [FireCongestionDeadlineChanged], congestion_changed [FireCongestionChanged], pmtu_deadline [FirePmtuDeadlineChanged], pmtu_concluded [FirePmtuConcluded]),
                [sakuya_connection::__v1_pmtu_component](DriverChoices, $choices, $parts, V1Row<Recovery>, |view| PmtuConcludedLoan::from_fields(view.parent.planner)),
                [sakuya_connection::__v1_ack_operations]($choices, $parts),
                [sakuya_connection::__v1_receive_queue](DriverChoices, $choices, $parts),
                [sakuya_connection::__v1_receive_packet_fields](DriverChoices, $choices, $parts, V1Row<Root>, V1Row<Path>),
                [sakuya_connection::__v1_receive_key_fields](DriverChoices, $choices, $parts, V1Row<Root>),
                [sakuya_connection::__v1_receive_retry_fields](DriverChoices, $choices, $parts, V1Row<Root>),
                [sakuya_connection::__v1_receive_link_accounting](DriverChoices, $choices, $parts, FireAmplificationCreditChanged),
                [sakuya_connection::__v1_receive_idle_notification]($choices, $parts, V1Row<Root>, PathView<'a>),
                [sakuya_connection::__v1_receive_retry_recovery]($choices, $parts, RetryRecoveryLoan),
                [sakuya_connection::__v1_migration_reads](DriverChoices, $choices, $parts, CheckReceiveAddress, AdmitReceiveLink),
                [sakuya_connection::__v1_frame_crypto_operations]($choices, $parts),
                [sakuya_connection::__v1_frame_operations](DriverChoices, $choices, $parts; ack [AckOperation], crypto [ReceiveV1Crypto], ids [ReceiveConnectionIds], challenge [ReceivePathValidationFrames], response [ReceivePathValidationFrames], stream_notice [FireSendIntentsChanged]),
                [sakuya_connection::__v1_receive_path_batch]($choices, $parts, ReceiveBatch, ReceiveLoan;
                    frames [DispatchResetFrames], migration [ReceiveMigration], address [CheckReceiveAddress], admission [AdmitReceiveLink],
                    retry_feedback [V1FeedbackDispatch], retry_recovery [ReceiveRetryRecovery], retry_received [NotifyReceiveRetry],
                    generation_changed [NotifyReceiveGeneration], initial_discarded [NotifyReceiveInitialDiscarded], crypto_output_changed [NotifyReceiveCryptoOutput],
                    initial_installed [NotifyReceiveInitialInstalled], send_keys_changed [NotifyReceiveSendKeys]),
                [sakuya_connection::__v1_receive_retry_reaction]($choices, $parts),
                [sakuya_connection::__v1_handshake_fields](DriverChoices, $choices, $parts),
                [reset_parameters_operations]($choices, $parts),
                [reset_frame_operations]($choices, $parts),
                [reset_stream_at::__reset_stream_at_receive_operations]($choices, $parts),
                [sakuya_connection::__v1_handshake_root_phases](local_parameters_sent, $choices, $parts),
                [sakuya_connection::__v1_confirmation_operations](DriverChoices, $choices, $parts, DiscardHandshakePlan),
                [sakuya_connection::__v1_discard_handshake_phases](DriverChoices, $choices, $parts, DiscardHandshakePlan, DiscardHandshakeLoan, FireHandshakeKeysDiscarded, FireCryptoOutputChanged),
                [sakuya_connection::__v1_recovery_timers](DriverChoices, $choices, $parts),
                [sakuya_connection::__v1_recovery_refresh_reactions](DriverChoices, $choices, $parts, RecoveryView<'a>),
                [sakuya_connection::__v1_space_retirement_operations](DriverChoices, $choices, $parts, V1Row<Path>),
                [sakuya_connection::__v1_path_validation_reactions]($choices, $parts, UpdateValidationTimingPlan),
                [sakuya_connection::__v1_established_notices]($choices, $parts),
                [sakuya_connection::__v1_root_crypto_contents](DriverChoices, $choices, $parts),
                [sakuya_connection::__v1_connection_id_receive_operations](DriverChoices, $choices, $parts, PathView<'a>, FireDestinationConnectionIdsChanged, FireLocalConnectionIdsChanged),
                [sakuya_connection::__v1_link_connection_id_operations](DriverChoices, $choices, $parts),
                [sakuya_connection::__v1_idle_operations]($choices, $parts, V1Row<Root>, LinkPathView<'a>),
                [sakuya_connection::__v1_seal_close_operations](DriverChoices, $choices, $parts, FireDestinationConnectionIdsChanged),
                [sakuya_connection::__v1_closing_reactions]($choices, $parts, V1Row<Root>, RootView<'a>),
                [sakuya_connection::__v1_link_end_operations](DriverChoices, $choices, $parts),
                [sakuya_connection::__v1_wake_held_inputs](DriverChoices, $choices, $parts),
                [sakuya_connection::__v1_handshake_root_phases](DriverChoices, $choices, $parts, V1Row<Root>;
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
                [sakuya_connection::__v1_established_construction](DriverChoices, $choices, $parts, V1Row<Layer>, LayerStorage),
                [sakuya_connection::__v1_connection_components](DriverPart<v1::Part, $choices, $parts>, Root, V1Row<Root>, RootView<'a>),
                [sakuya_connection::__v1_connection_components](events, DriverPart<v1::Part, $choices, $parts>, Root, V1Row<Root>, RootView<'a>, TestClock),
                [sakuya_connection::__v1_connection_components](timer, nitori_driver_timer::Part<DriverChoices>, Root, RootView<'a>, TestClock),
                [sakuya_connection::__v1_connection_components](established, DriverPart<v1::Part, $choices, $parts>, Layer, V1Row<Layer>, LayerView<'a>, V1Row<Root>),
                [sakuya_connection::__v1_connection_components](logical_path, DriverPart<v1::Part, $choices, $parts>, Path, V1Row<Path>, PathView<'a>),
                [sakuya_connection::__v1_connection_components](link_path, DriverPart<v1::Part, $choices, $parts>, LinkPath, V1Row<LinkPath>, LinkPathView<'a>),
                [sakuya_connection::__v1_link_path_expiry_component](DriverChoices, $choices, $parts, V1Row<LinkPath>),
                [sakuya_connection::__v1_connection_components](recovery, DriverPart<v1::Part, $choices, $parts>, Recovery, V1Row<Recovery>, RecoveryView<'a>),
                [sakuya_connection::__v1_logical_path_construction](DriverChoices, $choices, $parts, V1Row<Path>, PathStorage),
                [sakuya_connection::__v1_link_path_construction](DriverChoices, $choices, $parts, V1Row<LinkPath>, LinkPathStorage),
                [sakuya_connection::__v1_recovery_construction](DriverChoices, $choices, $parts, V1Row<Recovery>, RecoveryStorage),
                [sakuya_connection::__v1_connection_root_view]($choices, $parts, close_packet_reaction, LinkPathView<'a>),
                [nitori_driver_timer::__migration_timer_operations](DriverChoices),
                [sakuya_connection::__v1_connection_root_view]($choices, $parts, link_entry_operations, DriverChoices, LinkEntryView<'a>, LinkEntryStorage),
                [sakuya_connection::__v1_connection_root_view]($choices, $parts, planner_reactions, LinkPathView<'a>, RecoveryView<'a>),
                [sakuya_connection::__v1_connection_root_view]($choices, $parts, logical_path_lifecycle, V1Row<Path>, PathView<'a>),
            }
            node_views {
                LayerView, LayerWakers for [Layer] from LayerStorage
                via [[Root => Layer; RootView]] {
                    $([$($node_before)::+]($($node_before_args)*),)?
                    [sakuya_connection::__v1_connection_node_view](established, V1Row<Layer>),
                    $([$($node_after)::+]($($node_after_args)*),)?
                    [empty_view_row](),
                }
                LinkEntryView, LinkEntryWakers for [LinkEntry] from LinkEntryStorage
                via [[Root => LinkEntry; RootView]] {
                    $([$($node_before)::+]($($node_before_args)*),)?
                    [sakuya_connection::__v1_connection_node_view](link_entry, V1Row<LinkEntry>),
                    $([$($node_after)::+]($($node_after_args)*),)?
                    [empty_view_row](),
                }
                LinkPathView, LinkPathWakers for [LinkPath] from LinkPathStorage key [common::TestLinkId]
                via [
                    [Root => Path; RootView]
                    [Path => LinkPath; PathView]
                ] {
                    $([$($node_before)::+]($($node_before_args)*),)?
                    [sakuya_connection::__v1_connection_node_view](link_path, V1Row<LinkPath>, planner_reactions),
                    $([$($node_after)::+]($($node_after_args)*),)?
                    [empty_view_row](),
                }
                RecoveryView, RecoveryWakers for [Recovery] from RecoveryStorage
                via [
                    [Root => Path; RootView]
                    [Path => LinkPath; PathView]
                    [LinkPath => Recovery; LinkPathView]
                ] {
                    $([$($node_before)::+]($($node_before_args)*),)?
                    [sakuya_connection::__v1_connection_node_view](recovery, V1Row<Recovery>, planner_reactions),
                    $([$($node_after)::+]($($node_after_args)*),)?
                    [empty_view_row](),
                }
                PathView, PathWakers for [Path] from PathStorage
                via [[Root => Path; RootView]] {
                    $([$($node_before)::+]($($node_before_args)*),)?
                    [sakuya_connection::__v1_connection_node_view](logical_path, V1Row<Path>),
                    $([$($node_after)::+]($($node_after_args)*),)?
                    [empty_view_row](),
                }
            }
            component_rows ComponentRows {
                RootStorage for [Root] {
                    $([$($root_before)::+]($($root_before_args)*),)?
                    [sakuya_connection::__v1_connection_root_view](V1Row<Root>),
                    $([$($root_after)::+]($($root_after_args)*),)?
                    [nitori_driver_timer::__migration_timer_root_view](DriverChoices),
                }
                LayerStorage for [Layer] {
                    $([$($node_before)::+]($($node_before_args)*),)?
                    [sakuya_connection::__v1_connection_node_view](established, V1Row<Layer>),
                    $([$($node_after)::+]($($node_after_args)*),)?
                    [empty_view_row](),
                }
                LinkEntryStorage for [LinkEntry] {
                    $([$($node_before)::+]($($node_before_args)*),)?
                    [sakuya_connection::__v1_connection_node_view](link_entry, V1Row<LinkEntry>),
                    $([$($node_after)::+]($($node_after_args)*),)?
                    [empty_view_row](),
                }
                PathStorage for [Path] {
                    $([$($node_before)::+]($($node_before_args)*),)?
                    [sakuya_connection::__v1_connection_node_view](logical_path, V1Row<Path>),
                    $([$($node_after)::+]($($node_after_args)*),)?
                    [empty_view_row](),
                }
                LinkPathStorage for [LinkPath] {
                    $([$($node_before)::+]($($node_before_args)*),)?
                    [sakuya_connection::__v1_connection_node_view](link_path, V1Row<LinkPath>),
                    $([$($node_after)::+]($($node_after_args)*),)?
                    [empty_view_row](),
                }
                RecoveryStorage for [Recovery] {
                    $([$($node_before)::+]($($node_before_args)*),)?
                    [sakuya_connection::__v1_connection_node_view](recovery, V1Row<Recovery>),
                    $([$($node_after)::+]($($node_after_args)*),)?
                    [empty_view_row](),
                }
            }
            kind_tables KindPack, KindTables {
                connection: Root [StartConnection, ()]
                    handler [ConnectionRootHandler]
                    components [
                        $($root_before_components,)*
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
                        $($root_after_components,)*
                        TimerTableOperation,
                    ],
                established: Layer [(), ()]
                    components [
                        EstablishedLifecycleOperation, StreamSetOperation,
                    ]
                    build [BuildEstablished],
                link_entry: LinkEntry [(), ()]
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
                link_path: LinkPath [StartLinkPath, EndLinkPath] handler [LinkPathHandler]
                    components [
                        LinkPathRoleOperation, LinkPathExpiryOperation, PendingProbePingsOperation,
                        PendingPathResponseOperation, PendingPmtuProbeOperation, LocalConnectionIdUsedByPeerOperation,
                        LinkPathResetTokenRegistrarOperation, PathValidationOperation, LinkPathMigrationOperation,
                        ClosePacketOperation, LinkPathPlannerOperation,
                    ]
                    build [BuildLinkPath],
                recovery: Recovery [StartRecovery, ()]
                    components [
                        RecoveryRttOperation, RecoveryCongestionOperation, RecoveryPmtuOperation,
                        LinkPathCongestionOperation, LinkPathEcnOperation, RecoveryLossDetectionOperation,
                        ProbeTimeoutOperation, CongestionTimerOperation, LossTimerOperation,
                    ]
                    build [BuildRecovery],
            }
        );

        impl sakuya_connection::v1::recovery::projection::PmtuPlans for ComponentRows {
            type Concluded = PmtuConcludedReaction;
        }
        impl sakuya_connection::v1::operations::CeilingPlans<TestLink> for ComponentRows {
            type Mode = sakuya_connection::v1::operations::DeclaredCeiling<DriverChoices, LinkEntry, WatchCeiling>;
        }
    };
}
