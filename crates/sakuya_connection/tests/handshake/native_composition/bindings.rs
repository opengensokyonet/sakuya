//! Static bindings for the v1 plans shared by the handshake fixtures.

macro_rules! bind_v1_plans {
    ([$vis:vis] $driver:ty, $choices:ty, $protocol:ty; $($extra:ty),*) => {
        sakuya_connection::__v1_connection_root_handler!($driver, $choices, $protocol);
        sakuya_connection::__v1_link_path_handler!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_path_loans!([$vis] $driver, $choices, $protocol);
        sakuya_connection::__v1_bind_closing_paths!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_preferred_address!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_link_end!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_link_ceiling!($driver, $choices, $protocol, WatchCeiling, WatchCeilingLoan);
        sakuya_connection::__v1_bind_closing_reactions!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_planner_notices!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_planner_role!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_close_operations!(
            $driver,
            $choices,
            $protocol,
            FireLinkPathRoleChanged
        );
        sakuya_connection::__v1_bind_idle_component!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_connection_id_timer!(
            $driver,
            $choices,
            $protocol,
            V1Row<Path>,
            ConnectionIdTimerOperation,
            FireDestinationConnectionIdsChanged,
            FireLocalConnectionIdsChanged
        );
        sakuya_connection::__v1_bind_feedback_operations!(
            $driver,
            $choices,
            $protocol,
            FireSendIntentsChanged
        );
        crate::native_composition::bind_protocol_dispatch!($driver, $choices, $protocol; $($extra),*);
        sakuya_connection::__v1_bind_preferred_address_learning!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_send_notices!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_send_work!(
            $driver,
            $choices,
            $protocol,
            v1::recovery::SentStateOf<$choices, $protocol>,
            v1::recovery::LossStateOf<$choices, $protocol>,
            (driver::nitori_hetero::position::In<0>, driver::nitori_hetero::position::In<0>)
        );
        sakuya_connection::__v1_bind_recovery_loss_phases!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_early_data_reactions!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_recovery_feedback!(
            $driver,
            $choices,
            $protocol,
            with_v1_loss_records
        );
        sakuya_connection::__v1_bind_ack_loss_report!(
            $driver, $choices, $protocol; feedback [V1LossFeedbackBranch $(, crate::native_composition::dispatch::empty_feedback!($extra))*]
        );
        sakuya_connection::__v1_bind_ack_operations!(
            $driver,
            $choices,
            $protocol,
            v1::ack::driver::AckDelayExponentIndex<$protocol>,
            delivered[V1FeedbackDispatch],
            lost[with_v1_loss_records],
            loss_time[FireLossTimeChanged],
            probe_timeout[FireProbeTimeoutInputsChanged],
            congestion_deadline[FireCongestionDeadlineChanged],
            congestion_changed[FireCongestionChanged],
            pmtu_deadline[FirePmtuDeadlineChanged],
            pmtu_concluded[FirePmtuConcluded]
        );
        sakuya_connection::__v1_receive_close_phase!($driver, $choices, $protocol, ClosingBatch);
        sakuya_connection::__v1_bind_receive_root_reactions!($driver, $choices, $protocol; generation_changed [FireOneRttGenerationChanged], initial_discarded [FireInitialKeysDiscarded]);
        sakuya_connection::__v1_bind_receive_migration!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_receive_retry_recovery!(
            $driver,
            $choices,
            $protocol,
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
            $protocol,
            DisableActiveMigration,
            ReceiveBatch,
            ReceiveLoan;
            frames [ReceiveV1FrameDispatch]
        );
        sakuya_connection::__v1_bind_frame_crypto_operations!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_frame_operations!(
            $driver, $choices, $protocol;
            ack acknowledge_v1,
            challenge v1::dispatch::path_driver::receive_path_challenge::<$choices, $protocol>,
            response v1::dispatch::path_driver::receive_path_response::<$choices, $protocol>
        );
        sakuya_connection::__v1_bind_path_validation_frames!(
            $driver,
            $choices,
            $protocol,
            FireValidationTimingChanged,
            FireAmplificationCreditChanged
        );

        sakuya_connection::__v1_bind_peer_parameter_reactions!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_peer_recovery_timers!(
            [$vis]
            $driver,
            $choices,
            $protocol,
            RefreshPeerRecoveryTimers,
            PeerRecoveryTimersLoan,
            loss_time[FireLossTimeChanged],
            probe_timeout[FireProbeTimeoutInputsChanged],
            congestion_deadline[FireCongestionDeadlineChanged]
        );
        sakuya_connection::__v1_bind_credit_reactions!(
            $driver,
            $choices,
            $protocol,
            FireProbeTimeoutInputsChanged
        );
        sakuya_connection::__v1_bind_discard_handshake!(
            $driver,
            $choices,
            $protocol,
            DiscardHandshakePlan,
            DiscardHandshakeLoan
        );
        sakuya_connection::__v1_bind_recovery_refresh_reactions!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_space_retirement!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_recovery_wakes!(
            $driver,
            $choices,
            $protocol,
            V1Row<RecoveryNode>,
            probe_expired[FireProbeTimeoutExpired],
            congestion_changed[FireCongestionChanged]
        );
        sakuya_connection::__v1_bind_loss_timer!(
            $driver,
            $choices,
            $protocol,
            V1Row<RecoveryNode>,
            LossTimerOperation,
            FireLossTimeExpired,
            FireProbeTimeoutInputsChanged
        );
        sakuya_connection::__v1_bind_key_timer!(
            OneRttKeysOperation,
            $driver,
            $choices,
            $protocol,
            one_rtt,
            FirePreviousKeyDiscarded
        );
        sakuya_connection::__v1_bind_handle_lifecycle!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_stream_set_end!(
            $driver,
            $choices,
            $protocol,
            StreamSetOperation,
            FireEstablishedSendIntentsChanged,
        );
        sakuya_connection::__v1_bind_ack_timer!(
            AckObligationsOperation,
            $driver,
            $choices,
            $protocol,
            V1Row<Path>,
            FireAckPendingChanged
        );
        sakuya_connection::__v1_bind_path_validation!(
            $driver,
            $choices,
            $protocol,
            V1Row<LinkNode>,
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
            $protocol,
            FireSendIntentsUnfulfilled
        );
        sakuya_connection::__v1_bind_seal_close!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_root_crypto_contents!($driver, $choices, $protocol);
        sakuya_connection::__v1_bind_connection_id_receive_operations!($choices, $protocol);
        sakuya_connection::__v1_bind_link_connection_id_operations!($driver, $choices, $protocol);
        sakuya_connection::__v1_parameter_writers!($driver, $protocol, $choices);
        sakuya_connection::__v1_bind_connection_components!(
            $driver, $choices, $protocol;
            V1Row<Root>, V1Row<Path>, V1Row<LinkNode>, V1Row<RecoveryNode>
        );
    };
}

macro_rules! bind_handshake_side {
    (client, $driver:ty, $choices:ty, $protocol:ty) => {
        sakuya_connection::__v1_bind_connection_components! {
            @client_zero_rtt [$driver, $choices, $protocol; V1Row<Root>]
        }
        sakuya_connection::__v1_bind_handshake_phases!($driver, $choices, $protocol);
    };
    (server, $driver:ty, $choices:ty, $protocol:ty) => {
        sakuya_connection::__v1_bind_handshake_phases!($driver, $choices, $protocol, server);
        sakuya_connection::__v1_bind_key_timer!(
            ServerZeroRttKeysOperation,
            $driver,
            $choices,
            $protocol,
            server_zero_rtt,
            FireZeroRttKeysDiscarded
        );
        sakuya_connection::__v1_parameter_resumers!($driver, $protocol, $choices);
    };
}

// The production macro exposes its associated recovery key in a public loan.
// The test roots also use fixture-local choices, so these types stay in the composition module.
pub(crate) use bind_handshake_side;
pub(crate) use bind_v1_plans;
