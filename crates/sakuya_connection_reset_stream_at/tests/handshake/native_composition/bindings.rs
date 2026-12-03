//! Bind the production v1 plans to the reliable-reset fixture.

macro_rules! reset_bindings {
    ($choices:ty, $parts:ty, $v1_position:tt) => {
        reset_branches!($choices, $parts, $v1_position);
        sakuya_connection::__v1_connection_root_handler!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_link_path_handler!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_path_loans!([pub(self)] DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_closing_paths!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_preferred_address!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_link_end!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_link_ceiling!(DriverChoices, $choices, $parts, WatchCeiling, WatchCeilingLoan);
        sakuya_connection::__v1_bind_closing_reactions!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_planner_notices!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_planner_role!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_close_operations!(
            DriverChoices,
            $choices,
            $parts,
            FireLinkPathRoleChanged
        );
        sakuya_connection::__v1_bind_idle_component!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_connection_id_timer!(
            DriverChoices,
            $choices,
            $parts,
            V1Row<Path>,
            ConnectionIdTimerOperation,
            FireDestinationConnectionIdsChanged,
            FireLocalConnectionIdsChanged
        );
        sakuya_connection::__v1_bind_feedback_operations!(
            DriverChoices,
            $choices,
            $parts,
            FireSendIntentsChanged
        );

        sakuya_connection::__v1_bind_preferred_address_learning!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_send_notices!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_send_work!(DriverChoices, $choices, $parts, v1::recovery::SentStateOf<$choices, $parts>, v1::recovery::LossStateOf<$choices, $parts>, (nitori_driver::nitori_hetero::position::In<$v1_position>, nitori_driver::nitori_hetero::position::In<0>));
        sakuya_connection::__v1_bind_recovery_loss_phases!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_early_data_reactions!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_recovery_feedback!(
            DriverChoices,
            $choices,
            $parts,
            with_v1_loss_records
        );
        reset_loss_branches!(DriverChoices, $choices, $parts, $v1_position);
        sakuya_connection::__v1_bind_ack_operations!(
            DriverChoices,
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
        sakuya_connection::__v1_receive_close_phase!(DriverChoices, $choices, $parts, ClosingBatch);
        sakuya_connection::__v1_bind_receive_root_reactions!(DriverChoices, $choices, $parts; generation_changed [FireOneRttGenerationChanged], initial_discarded [FireInitialKeysDiscarded]);
        sakuya_connection::__v1_bind_receive_migration!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_receive_retry_recovery!(
            DriverChoices,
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
            DriverChoices,
            $choices,
            $parts,
            nitori_driver::nitori_hetero::position::Next<
                nitori_driver::nitori_hetero::position::Next<nitori_driver::nitori_hetero::position::In<2>>,
            >,
            ReceiveBatch,
            ReceiveLoan;
            frames [DispatchResetFrames]
        );

        sakuya_connection::__v1_bind_frame_crypto_operations!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_path_validation_frames!(
            DriverChoices,
            $choices,
            $parts,
            FireValidationTimingChanged,
            FireAmplificationCreditChanged
        );
        sakuya_connection::__v1_bind_frame_operations!(DriverChoices, $choices, $parts; ack acknowledge_v1, challenge v1::dispatch::path_driver::receive_path_challenge::<$choices, $parts>, response v1::dispatch::path_driver::receive_path_response::<$choices, $parts>);

        sakuya_connection::__v1_bind_peer_parameter_reactions!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_peer_recovery_timers!(
            [pub(self)] DriverChoices,
            $choices,
            $parts,
            RefreshPeerRecoveryTimers,
            PeerRecoveryTimersLoan,
            loss_time[FireLossTimeChanged],
            probe_timeout[FireProbeTimeoutInputsChanged],
            congestion_deadline[FireCongestionDeadlineChanged]
        );
        sakuya_connection::__v1_bind_credit_reactions!(
            DriverChoices,
            $choices,
            $parts,
            FireProbeTimeoutInputsChanged
        );
        sakuya_connection::__v1_bind_handshake_phases!(DriverChoices, $choices, $parts, server);
        sakuya_connection::__v1_bind_discard_handshake!(
            DriverChoices,
            $choices,
            $parts,
            DiscardHandshakePlan,
            DiscardHandshakeLoan
        );
        sakuya_connection::__v1_bind_recovery_refresh_reactions!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_space_retirement!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_recovery_wakes!(
            DriverChoices,
            $choices,
            $parts,
            V1Row<Recovery>,
            probe_expired[FireProbeTimeoutExpired],
            congestion_changed[FireCongestionChanged]
        );
        sakuya_connection::__v1_bind_loss_timer!(
            DriverChoices,
            $choices,
            $parts,
            V1Row<Recovery>,
            LossTimerOperation,
            FireLossTimeExpired,
            FireProbeTimeoutInputsChanged
        );
        sakuya_connection::__v1_bind_key_timer!(
            OneRttKeysOperation,
            DriverChoices,
            $choices,
            $parts,
            one_rtt,
            FirePreviousKeyDiscarded
        );
        sakuya_connection::__v1_bind_handle_lifecycle!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_stream_set_end!(
            DriverChoices,
            $choices,
            $parts,
            StreamSetOperation,
            FireEstablishedSendIntentsChanged,
        );
        sakuya_connection::__v1_bind_ack_timer!(
            AckObligationsOperation,
            DriverChoices,
            $choices,
            $parts,
            V1Row<Path>,
            FireAckPendingChanged
        );
        sakuya_connection::__v1_bind_path_validation!(
            DriverChoices,
            $choices,
            $parts,
            V1Row<LinkPath>,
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
            DriverChoices,
            $choices,
            $parts,
            FireSendIntentsUnfulfilled
        );
        sakuya_connection::__v1_bind_key_timer!(
            ServerZeroRttKeysOperation,
            DriverChoices,
            $choices,
            $parts,
            server_zero_rtt,
            FireZeroRttKeysDiscarded
        );
        sakuya_connection::__v1_bind_seal_close!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_root_crypto_contents!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_connection_id_receive_operations!($choices, $parts);
        sakuya_connection::__v1_bind_link_connection_id_operations!(DriverChoices, $choices, $parts);
        sakuya_connection::__v1_bind_connection_components!(
            DriverChoices, $choices, $parts;
            V1Row<Root>, V1Row<Path>, V1Row<LinkPath>, V1Row<Recovery>
        );
    };
}
