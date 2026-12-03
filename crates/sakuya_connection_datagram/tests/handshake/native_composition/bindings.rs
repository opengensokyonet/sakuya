//! Bind the v1 call phases and the DATAGRAM protocol branches to each fixture.

macro_rules! bind_native_datagram {
    ($driver:ty, $choices:ty, $parts:ty, $contributions:ty, $v1_row:ident) => {
        sakuya_connection::__v1_connection_root_handler!($driver, $choices, $parts);
        sakuya_connection::__v1_link_path_handler!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_path_loans!([pub(super)] $driver, $choices, $parts);
        sakuya_connection::__v1_bind_closing_paths!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_preferred_address!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_link_end!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_link_ceiling!($driver, $choices, $parts, WatchCeiling, WatchCeilingLoan);
        sakuya_connection::__v1_bind_closing_reactions!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_planner_notices!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_planner_role!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_close_operations!(
            $driver,
            $choices,
            $parts,
            FireLinkPathRoleChanged
        );
        sakuya_connection::__v1_bind_idle_component!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_connection_id_timer!(
            $driver,
            $choices,
            $parts,
            V1Row<Path>,
            ConnectionIdTimerOperation,
            FireDestinationConnectionIdsChanged,
            FireLocalConnectionIdsChanged
        );
        sakuya_connection::__v1_bind_feedback_operations!(
            $driver,
            $choices,
            $parts,
            FireSendIntentsChanged
        );
        sakuya_connection::__v1_bind_preferred_address_learning!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_send_notices!($driver, $choices, $parts);
        bind_datagram_send!($driver, $choices, $parts, $v1_row);
        sakuya_connection::__v1_bind_recovery_loss_phases!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_early_data_reactions!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_recovery_feedback!(
            $driver,
            $choices,
            $parts,
            with_v1_loss_records
        );
        sakuya_connection::__v1_bind_ack_operations!(
            $driver,
            $choices,
            $parts,
            v1::ack::driver::AckDelayExponentIndex<$parts>,
            delivered[V1FeedbackDispatch],
            lost[with_v1_loss_records],
            loss_time[FireLossTimeChanged],
            probe_timeout[FireProbeTimeoutInputsChanged],
            congestion_deadline[FireCongestionDeadlineChanged],
            congestion_changed[FireCongestionChanged],
            pmtu_deadline[FirePmtuDeadlineChanged],
            pmtu_concluded[FirePmtuConcluded]
        );
        sakuya_connection::__v1_receive_close_phase!($driver, $choices, $parts, ClosingBatch);
        sakuya_connection::__v1_bind_receive_root_reactions!($driver, $choices, $parts; generation_changed [FireOneRttGenerationChanged], initial_discarded [FireInitialKeysDiscarded]);
        sakuya_connection::__v1_bind_receive_migration!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_receive_retry_recovery!(
            $driver,
            $choices,
            $parts,
            RetryRecoveryLoan,
            loss_time[FireLossTimeChanged],
            probe_timeout[FireProbeTimeoutInputsChanged],
            pmtu_deadline[FirePmtuDeadlineChanged],
            congestion_deadline[FireCongestionDeadlineChanged],
            pmtu_concluded[FirePmtuConcluded],
            congestion_changed[FireCongestionChanged]
        );
        sakuya_connection::__v1_bind_receive_path!(
            $driver,
            $choices,
            $parts,
            DisableActiveMigration,
            ReceiveBatch,
            ReceiveLoan;
            frames [ReceiveFrameDispatch]
        );
        sakuya_connection::__v1_bind_frame_crypto_operations!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_path_validation_frames!(
            $driver,
            $choices,
            $parts,
            FireValidationTimingChanged,
            FireAmplificationCreditChanged
        );
        sakuya_connection::__v1_bind_frame_operations!($driver, $choices, $parts; ack acknowledge_v1, challenge v1::dispatch::path_driver::receive_path_challenge::<$choices, $parts>, response v1::dispatch::path_driver::receive_path_response::<$choices, $parts>);

        sakuya_connection::__v1_bind_peer_parameter_reactions!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_peer_recovery_timers!(
            [pub(super)] $driver,
            $choices,
            $parts,
            RefreshPeerRecoveryTimers,
            PeerRecoveryTimersLoan,
            loss_time[FireLossTimeChanged],
            probe_timeout[FireProbeTimeoutInputsChanged],
            congestion_deadline[FireCongestionDeadlineChanged]
        );
        sakuya_connection::__v1_bind_credit_reactions!(
            $driver,
            $choices,
            $parts,
            FireProbeTimeoutInputsChanged
        );
        sakuya_connection::__v1_bind_handshake_phases!($driver, $choices, $parts, server);
        sakuya_connection::__v1_bind_discard_handshake!(
            $driver,
            $choices,
            $parts,
            DiscardHandshakePlan,
            DiscardHandshakeLoan
        );
        sakuya_connection::__v1_bind_recovery_refresh_reactions!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_space_retirement!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_recovery_wakes!(
            $driver,
            $choices,
            $parts,
            V1Row<NativeRecovery>,
            probe_expired[FireProbeTimeoutExpired],
            congestion_changed[FireCongestionChanged]
        );
        sakuya_connection::__v1_bind_loss_timer!(
            $driver,
            $choices,
            $parts,
            V1Row<NativeRecovery>,
            LossTimerOperation,
            FireLossTimeExpired,
            FireProbeTimeoutInputsChanged
        );
        sakuya_connection::__v1_bind_key_timer!(
            OneRttKeysOperation,
            $driver,
            $choices,
            $parts,
            one_rtt,
            FirePreviousKeyDiscarded
        );
        sakuya_connection::__v1_bind_handle_lifecycle!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_stream_set_end!(
            $driver,
            $choices,
            $parts,
            StreamSetOperation,
            FireEstablishedSendIntentsChanged,
        );
        sakuya_connection::__v1_bind_ack_timer!(
            AckObligationsOperation,
            $driver,
            $choices,
            $parts,
            V1Row<Path>,
            FireAckPendingChanged
        );
        sakuya_connection::__v1_bind_path_validation!(
            $driver,
            $choices,
            $parts,
            V1Row<NativeLinkPath>,
            PathValidationOperation,
            UpdateValidationTimingPlan,
            FireLinkPathRoleChanged,
            PathValidationConcludedReaction,
            PathValidationConcludedLoan,
            PathChallengePendingChangedReaction,
            PathChallengePendingChangedLoan
        );
        sakuya_connection::__v1_bind_link_path_planner!(
            LinkPathPlannerOperation,
            $driver,
            $choices,
            $parts,
            FireSendIntentsUnfulfilled
        );
        sakuya_connection::__v1_bind_key_timer!(
            ServerZeroRttKeysOperation,
            $driver,
            $choices,
            $parts,
            server_zero_rtt,
            FireZeroRttKeysDiscarded
        );
        sakuya_connection::__v1_bind_seal_close!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_root_crypto_contents!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_connection_id_receive_operations!($choices, $parts);
        sakuya_connection::__v1_bind_link_connection_id_operations!($driver, $choices, $parts);
        sakuya_connection::__v1_bind_connection_components!(
            $driver, $choices, $parts;
            V1Row<Root>, V1Row<Path>, V1Row<NativeLinkPath>, V1Row<NativeRecovery>
        );

        type DatagramPosition = datagram_part_index!($v1_row);
        type DatagramSendPosition = (DatagramPosition, sakuya_wire::parts::In<0>);
        type NativeContributions = List![
            $contributions,
            nitori_driver::capability::PartContribution<
                DatagramOwner, sakuya_connection::dispatch::FrameReceivers,
                datagram::driver::ReceiveDatagram<$choices, $parts, DatagramPosition>,
            >,
            nitori_driver::capability::PartContribution<
                DatagramOwner, sakuya_connection::frame_source::driver::FrameWriters,
                datagram::driver::WriteDatagram<$choices, $parts, DatagramSendPosition, DatagramSendPosition>,
            >,
        ];
        bind_datagram_parameters!($driver, $choices, $parts, $v1_row);
        bind_datagram_dispatch!($driver, $choices, $parts, $v1_row);
        impl v1::send::pending_driver::DriverContentPlans<
            <$parts as sakuya_connection::send_strategy::SendIntentsOf>::SendIntents,
        > for $driver {
            type Loan<'a> = v1::send::pending_driver::GatherV1Content<'a, $choices>;
            type Branches = protocol_branch_order!($v1_row;
                v1::send::pending_driver::GatherDriverContent<$choices, $parts, protocol_branch_order!($v1_row)>,
                nitori_driver::capability::EmptyBranch<DriverPart<datagram::Part, $choices, $parts>>,
                nitori_driver::capability::EmptyBranch<nitori_driver_timer::Part<$driver>>
            );
        }
        bind_datagram_ack_losses!($driver, $choices, $parts, $v1_row);
        datagram::__datagram_bind_queue_operations!($driver, $choices, $parts, FireSendIntentsChanged);
    };
}
