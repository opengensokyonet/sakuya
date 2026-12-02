//! Native v1 driver composition for the migration connector.

use nitori_driver as driver;

use super::{
    ConnectionPriority, DisableActiveMigration, DriverPart, DriverParts, Entry, EstablishedNode,
    In, LinkNode, List, MigrationChoices, MigrationClient, Parts, Path, RecoveryNode, Root,
    TestClock, TestLink, TestLinkId, v1,
};

impl sakuya_connection::frame_source::driver::FrameWritePlans<Parts> for MigrationChoices {
    type Loan<'a> = v1::send::V1FrameWriterLoan<'a, MigrationClient, Parts>;
    type Branches = List![v1::send::WriteV1Frames<MigrationClient, Parts>];
}

impl
    v1::send::pending_driver::DriverContentPlans<
        <Parts as sakuya_connection::send_strategy::SendIntentsOf>::SendIntents,
    > for MigrationChoices
{
    type Loan<'a> = v1::send::pending_driver::GatherV1Content<'a, MigrationClient>;
    type Branches = List![
        v1::send::pending_driver::GatherDriverContent<MigrationClient, Parts, In<0>>,
        nitori_driver::capability::EmptyBranch<nitori_driver_timer::Part<MigrationChoices>>,
    ];
}

type V1Row<K> = <<K as nitori_driver::structure::KindFor<DriverParts>>::Data as
    nitori_driver::nitori_hetero::list::NonEmpty>::Head;

macro_rules! empty_view_row {
    ([$($callback:tt)+] ($($state:tt)*) ()) => {
        $($callback)+! { $($state)* => [] }
    };
}

sakuya_connection::__v1_connection_root_handler!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_link_path_handler!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_path_loans!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_closing_paths!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_preferred_address!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_link_end!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_closing_reactions!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_planner_notices!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_planner_role!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_close_operations!(
    MigrationChoices,
    MigrationClient,
    Parts,
    FireLinkPathRoleChanged
);
sakuya_connection::__v1_bind_idle_component!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_connection_id_timer!(
    MigrationChoices,
    MigrationClient,
    Parts,
    V1Row<Path>,
    ConnectionIdTimerOperation,
    FireDestinationConnectionIdsChanged,
    FireLocalConnectionIdsChanged
);
sakuya_connection::__v1_bind_feedback_operations!(
    MigrationChoices,
    MigrationClient,
    Parts,
    FireSendIntentsChanged
);
sakuya_connection::__v1_bind_single_feedback_dispatch!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_preferred_address_learning!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_send_notices!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_send_work!(MigrationChoices, MigrationClient, Parts, v1::recovery::SentStateOf<MigrationClient, Parts>, v1::recovery::LossStateOf<MigrationClient, Parts>, (driver::nitori_hetero::position::In<0>, driver::nitori_hetero::position::In<0>));
sakuya_connection::__v1_bind_recovery_loss_phases!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_early_data_reactions!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_established_notices!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_recovery_feedback!(
    MigrationChoices,
    MigrationClient,
    Parts,
    borrow_v1_ack_losses
);
sakuya_connection::__v1_bind_ack_loss_report!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_ack_operations!(
    MigrationChoices,
    MigrationClient,
    Parts,
    v1::ack::driver::AckDelayExponentIndex<Parts>,
    delivered[V1FeedbackDispatch],
    lost[borrow_v1_ack_losses],
    loss_time[FireLossTimeChanged],
    probe_timeout[FireProbeTimeoutInputsChanged],
    congestion_deadline[FireCongestionDeadlineChanged],
    congestion_changed[FireCongestionChanged],
    pmtu_deadline[FirePmtuDeadlineChanged],
    pmtu_concluded[FirePmtuConcluded]
);
sakuya_connection::__v1_receive_close_phase!(
    MigrationChoices,
    MigrationClient,
    Parts,
    ClosingBatch
);
sakuya_connection::__v1_bind_receive_root_reactions!(MigrationChoices, MigrationClient, Parts; generation_changed [FireOneRttGenerationChanged], initial_discarded [FireInitialKeysDiscarded], retry_received [FireRetryReceived]);
sakuya_connection::__v1_bind_receive_migration!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_receive_retry_recovery!(
    MigrationChoices,
    MigrationClient,
    Parts,
    RetryRecoveryLoan,
    loss_time[FireLossTimeChanged],
    probe_timeout[FireProbeTimeoutInputsChanged],
    pmtu_deadline[FirePmtuDeadlineChanged],
    congestion_deadline[FireCongestionDeadlineChanged],
    pmtu_concluded[FirePmtuConcluded],
    congestion_changed[FireCongestionChanged]
);
sakuya_connection::__v1_bind_receive_path!(
    MigrationChoices,
    MigrationClient,
    Parts,
    DisableActiveMigration,
    ReceiveBatch,
    ReceiveLoan<'_>
);
sakuya_connection::__v1_bind_receive_frames!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_frame_crypto_operations!(MigrationClient, Parts);
sakuya_connection::__v1_bind_path_validation_frames!(
    MigrationChoices,
    MigrationClient,
    Parts,
    FireValidationTimingChanged,
    FireAmplificationCreditChanged
);
sakuya_connection::__v1_bind_frame_operations!(MigrationChoices, MigrationClient, Parts; ack acknowledge_v1, challenge v1::dispatch::path_driver::receive_path_challenge::<MigrationClient, Parts>, response v1::dispatch::path_driver::receive_path_response::<MigrationClient, Parts>);
sakuya_connection::__v1_bind_key_generation_reaction!(
    MigrationChoices,
    MigrationClient,
    Parts,
    V1Row<Root>
);
sakuya_connection::__v1_bind_peer_parameter_reactions!(MigrationChoices, MigrationClient, Parts);
mod client_peer_recovery_timers {
    use super::*;

    sakuya_connection::__v1_bind_peer_recovery_timers!(
        MigrationChoices,
        MigrationClient,
        Parts,
        RefreshPeerRecoveryTimers,
        PeerRecoveryTimersLoan,
        loss_time[FireLossTimeChanged],
        probe_timeout[FireProbeTimeoutInputsChanged],
        congestion_deadline[FireCongestionDeadlineChanged]
    );
}

use client_peer_recovery_timers::RefreshPeerRecoveryTimers;

sakuya_connection::__v1_bind_credit_reactions!(
    MigrationChoices,
    MigrationClient,
    Parts,
    FireProbeTimeoutInputsChanged
);
sakuya_connection::__v1_bind_handshake_phases!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_discard_handshake!(
    MigrationChoices,
    MigrationClient,
    Parts,
    DiscardHandshakePlan,
    DiscardHandshakeLoan
);
sakuya_connection::__v1_bind_recovery_refresh_reactions!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_space_retirement!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_recovery_wakes!(
    MigrationChoices,
    MigrationClient,
    Parts,
    V1Row<RecoveryNode>,
    probe_expired[FireProbeTimeoutExpired],
    congestion_changed[FireCongestionChanged]
);
sakuya_connection::__v1_bind_loss_timer!(
    MigrationChoices,
    MigrationClient,
    Parts,
    V1Row<RecoveryNode>,
    LossTimerOperation,
    FireLossTimeExpired,
    FireProbeTimeoutInputsChanged
);
sakuya_connection::__v1_bind_key_timer!(
    OneRttKeysOperation,
    MigrationChoices,
    MigrationClient,
    Parts,
    one_rtt,
    FirePreviousKeyDiscarded
);
sakuya_connection::__v1_bind_stream_set_end!(
    MigrationChoices,
    MigrationClient,
    Parts,
    StreamSetOperation,
    FireEstablishedSendIntentsChanged
);
sakuya_connection::__v1_bind_ack_timer!(
    AckObligationsOperation,
    MigrationChoices,
    MigrationClient,
    Parts,
    V1Row<Path>,
    FireAckPendingChanged
);
sakuya_connection::__v1_bind_path_validation!(
    MigrationChoices,
    MigrationClient,
    Parts,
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
    MigrationChoices,
    MigrationClient,
    Parts,
    FireSendIntentsUnfulfilled
);
sakuya_connection::__v1_bind_seal_close!(MigrationClient, Parts);
sakuya_connection::__v1_bind_root_crypto_contents!(MigrationChoices, MigrationClient, Parts);
sakuya_connection::__v1_bind_connection_id_receive_operations!(MigrationClient, Parts);
sakuya_connection::__v1_bind_link_connection_id_operations!(
    MigrationChoices,
    MigrationClient,
    Parts
);
sakuya_connection::__v1_parameter_writers!(MigrationChoices, Parts);
sakuya_connection::__v1_bind_link_path_migration!(
    MigrationChoices,
    MigrationClient,
    Parts,
    V1Row<LinkNode>
);

macro_rules! learn_peer_parameters_operations {
    (operations [$($callback:tt)+] ($($state:tt)*) ()) => {
        $($callback)+! {
            $($state)* => [
                scoped learn_peer_parameters [LearnPeerParameters] [LearnPeerParametersLoan<'a>]
                    on [Root] {
                        phases {
                            record => [HandshakePeerParameters],
                            notify => [FirePeerTransportParametersKnown],
                        }
                    }
            ]
        }
    };
}

driver::__migration_composition!(
    impl for MigrationChoices: Root, DriverParts, TestClock, ConnectionPriority;
    pub(super) root_view RootView, RootWakers from RootStorage {
        [sakuya_connection::__v1_connection_root_view](V1Row<Root>),
        [nitori_driver_timer::__migration_timer_root_view](MigrationChoices),
    }
    pub(super) operations MigrationOperations {
        [sakuya_connection::__v1_connection_root_constructor](MigrationChoices, MigrationClient, Parts, V1Row<Root>, RootStorage),
        [sakuya_connection::__v1_connection_root_lifecycle](MigrationClient, Parts, V1Row<Root>, RootView<'a>),
        [sakuya_connection::__v1_planner_notices](MigrationChoices, MigrationClient, Parts),
        [sakuya_connection::__v1_link_path_reactions](MigrationChoices, MigrationClient, Parts, V1Row<LinkNode>, V1Row<Path>, LinkView<'a>),
        [sakuya_connection::__v1_close_operations](MigrationChoices, MigrationClient, Parts),
        [sakuya_connection::__v1_link_path_lifecycle](MigrationChoices, MigrationClient, Parts, V1Row<LinkNode>, V1Row<Path>, LinkView<'a>),
        [sakuya_connection::__v1_feedback_operations](MigrationChoices, MigrationClient, Parts, FireAckPendingChanged),
        [sakuya_connection::__v1_single_feedback_dispatch](MigrationClient, Parts),
        [sakuya_connection::__v1_preferred_address_learning_operations](MigrationClient, Parts),
        [sakuya_connection::__v1_key_generation_reaction](MigrationChoices, MigrationClient, Parts),
        [sakuya_connection::__v1_peer_parameter_reactions](MigrationChoices, MigrationClient, Parts, RefreshPeerRecoveryTimers),
        [sakuya_connection::__v1_credit_reactions](MigrationChoices, MigrationClient, Parts, FireProbeTimeoutInputsChanged),
        [sakuya_connection::__v1_send_path_reads](MigrationChoices, MigrationClient, Parts, ReadLinkPathSendLimits, ReadLinkPathSendState),
        [sakuya_connection::__v1_send_condition_reads](MigrationClient, Parts, ReadDatagramFacts, ReadSendViability),
        [sakuya_connection::__v1_send_recovery_fields](MigrationClient, Parts, BorrowSendRecovery),
        [sakuya_connection::__v1_planned_batch_fields](MigrationChoices, MigrationClient, Parts, ReadPacketOverheads, BorrowSendPlanner, BorrowSendPublisher, BorrowPendingPmtu),
        [sakuya_connection::__v1_plan_and_fill_fields](MigrationChoices, MigrationClient, Parts, BorrowPlanAndFill),
        [sakuya_connection::__v1_send_report_fields](MigrationChoices, MigrationClient, Parts, BorrowDatagramIdentity, BorrowSendProbePings, BorrowSendValidation, BorrowInitialDiscard),
        [sakuya_connection::__v1_give_up_v1_fields](MigrationClient, Parts),
        [sakuya_connection::__v1_accept_datagram_fields](MigrationClient, Parts, BorrowAcceptDatagrams),
        [sakuya_connection::__v1_close_copy_fields](MigrationClient, Parts, BorrowCloseCopies),
        [sakuya_connection::__v1_handover_fields](MigrationChoices, MigrationClient, Parts, ReadHandoverRetry, ReadHandoverLink, ReadHandoverKeys, ReadHandoverClock, MarkDatagramAccepted),
        [sakuya_connection::__v1_send_local_notices](MigrationChoices, MigrationClient, Parts),
        [sakuya_connection::__v1_send_work](MigrationChoices, MigrationClient, Parts),
        [sakuya_connection::__v1_send_path_operations](MigrationChoices, MigrationClient, Parts; give_up [LinkPathSendWork], close_copies [LinkPathSendWork], keys [LinkPathSendWork], fill [LinkPathSendWork], prepare_handover [LinkPathSendWork], settle_handover [LinkPathSendWork]),
        [sakuya_connection::__v1_early_data_reactions](MigrationChoices, MigrationClient, Parts),
        [sakuya_connection::__v1_recovery_feedback_reactions](MigrationClient, Parts, MigrationChoices),
        [sakuya_connection::__v1_recovery_loss_fields](MigrationChoices, MigrationClient, Parts),
        [sakuya_connection::__v1_recovery_loss_phases](MigrationClient, Parts, loss_time [FireLossTimeChanged], probe_timeout [FireProbeTimeoutInputsChanged], probe [FireProbeRequested], timed_losses [FireTimedPacketsLost], congestion_deadline [FireCongestionDeadlineChanged], congestion_changed [FireCongestionChanged], pmtu_deadline [FirePmtuDeadlineChanged], pmtu_concluded [FirePmtuConcluded]),
        [sakuya_connection::__v1_pmtu_component](MigrationChoices, MigrationClient, Parts, V1Row<RecoveryNode>, |view| PmtuConcludedLoan::from_fields(view.parent.planner)),
        [sakuya_connection::__v1_ack_operations](MigrationClient, Parts),
        [sakuya_connection::__v1_receive_queue](MigrationChoices, MigrationClient, Parts),
        [sakuya_connection::__v1_receive_packet_fields](MigrationChoices, MigrationClient, Parts, V1Row<Root>, V1Row<Path>),
        [sakuya_connection::__v1_receive_key_fields](MigrationChoices, MigrationClient, Parts, V1Row<Root>),
        [sakuya_connection::__v1_receive_retry_fields](MigrationChoices, MigrationClient, Parts, V1Row<Root>),
        [sakuya_connection::__v1_receive_link_accounting](MigrationChoices, MigrationClient, Parts, FireAmplificationCreditChanged),
        [sakuya_connection::__v1_receive_idle_notification](MigrationClient, Parts, V1Row<Root>, PathView<'a>),
        [sakuya_connection::__v1_receive_retry_recovery](MigrationClient, Parts, RetryRecoveryLoan),
        [sakuya_connection::__v1_migration_reads](MigrationChoices, MigrationClient, Parts, CheckReceiveAddress, AdmitReceiveLink),
        [sakuya_connection::__v1_receive_v1_frame_fields](MigrationChoices, MigrationClient, Parts),
        [sakuya_connection::__v1_frame_crypto_operations](MigrationClient, Parts),
        [sakuya_connection::__v1_frame_operations](MigrationChoices, MigrationClient, Parts; ack [AckOperation], crypto [ReceiveV1Crypto], ids [ReceiveConnectionIds], challenge [ReceivePathValidationFrames], response [ReceivePathValidationFrames], stream_notice [FireSendIntentsChanged]),
        [sakuya_connection::__v1_receive_path_batch](MigrationClient, Parts, ReceiveBatch, ReceiveLoan;
            frames [ReceiveV1FrameDispatch], migration [ReceiveMigration], address [CheckReceiveAddress], admission [AdmitReceiveLink],
            retry_feedback [V1FeedbackDispatch], retry_recovery [ReceiveRetryRecovery], retry_received [NotifyReceiveRetry],
            generation_changed [NotifyReceiveGeneration], initial_discarded [NotifyReceiveInitialDiscarded], crypto_output_changed [NotifyReceiveCryptoOutput],
            initial_installed [NotifyReceiveInitialInstalled], send_keys_changed [NotifyReceiveSendKeys]),
        [sakuya_connection::__v1_receive_retry_reaction](MigrationClient, Parts),
        [sakuya_connection::__v1_handshake_fields](MigrationChoices, MigrationClient, Parts),
        [sakuya_connection::__v1_handshake_fields](v1_writers, MigrationChoices, MigrationClient, Parts),
        [sakuya_connection::__v1_handshake_root_phases](local_parameters_sent, MigrationClient, Parts),
        [sakuya_connection::__v1_confirmation_operations](MigrationChoices, MigrationClient, Parts, DiscardHandshakePlan),
        [sakuya_connection::__v1_discard_handshake_phases](MigrationChoices, MigrationClient, Parts, DiscardHandshakePlan, DiscardHandshakeLoan, FireHandshakeKeysDiscarded, FireCryptoOutputChanged),
        [sakuya_connection::__v1_recovery_timers](MigrationChoices, MigrationClient, Parts),
        [sakuya_connection::__v1_recovery_refresh_reactions](MigrationChoices, MigrationClient, Parts, RecoveryView<'a>),
        [sakuya_connection::__v1_space_retirement_operations](MigrationChoices, MigrationClient, Parts, V1Row<Path>),
        [sakuya_connection::__v1_path_validation_reactions](MigrationClient, Parts, UpdateValidationTimingPlan),
        [sakuya_connection::__v1_established_notices](MigrationClient, Parts),
        [sakuya_connection::__v1_root_crypto_contents](MigrationChoices, MigrationClient, Parts),
        [sakuya_connection::__v1_connection_id_receive_operations](MigrationChoices, MigrationClient, Parts, PathView<'a>, FireDestinationConnectionIdsChanged, FireLocalConnectionIdsChanged),
        [sakuya_connection::__v1_link_connection_id_operations](MigrationChoices, MigrationClient, Parts),
        [sakuya_connection::__v1_idle_operations](MigrationClient, Parts, V1Row<Root>, LinkView<'a>),
        [sakuya_connection::__v1_seal_close_operations](MigrationChoices, MigrationClient, Parts, FireDestinationConnectionIdsChanged),
        [sakuya_connection::__v1_closing_reactions](MigrationClient, Parts, V1Row<Root>, RootView<'a>),
        [sakuya_connection::__v1_link_end_operations](MigrationChoices, MigrationClient, Parts),
        [sakuya_connection::__v1_wake_held_inputs](MigrationChoices, MigrationClient, Parts),
        [sakuya_connection::__v1_handshake_root_phases](MigrationChoices, MigrationClient, Parts, V1Row<Root>;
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
        ),
        [sakuya_connection::__v1_established_construction](MigrationChoices, MigrationClient, Parts, V1Row<EstablishedNode>, EstablishedStorage),
        [sakuya_connection::__v1_connection_components](DriverPart<v1::Part, MigrationClient, Parts>, Root, V1Row<Root>, RootView<'a>),
        [sakuya_connection::__v1_connection_components](events, DriverPart<v1::Part, MigrationClient, Parts>, Root, V1Row<Root>, RootView<'a>, TestClock),
        [sakuya_connection::__v1_connection_components](timer, nitori_driver_timer::Part<MigrationChoices>, Root, RootView<'a>, TestClock),
        [sakuya_connection::__v1_connection_components](established, DriverPart<v1::Part, MigrationClient, Parts>, EstablishedNode, V1Row<EstablishedNode>, EstablishedView<'a>, V1Row<Root>),
        [sakuya_connection::__v1_connection_components](client_zero_rtt, DriverPart<v1::Part, MigrationClient, Parts>, Root, V1Row<Root>, RootView<'a>),
        [sakuya_connection::__v1_connection_components](logical_path, DriverPart<v1::Part, MigrationClient, Parts>, Path, V1Row<Path>, PathView<'a>),
        [sakuya_connection::__v1_connection_components](link_path, DriverPart<v1::Part, MigrationClient, Parts>, LinkNode, V1Row<LinkNode>, LinkView<'a>),
        [sakuya_connection::__v1_link_path_expiry_component](MigrationChoices, MigrationClient, Parts, V1Row<LinkNode>),
        [sakuya_connection::__v1_connection_components](recovery, DriverPart<v1::Part, MigrationClient, Parts>, RecoveryNode, V1Row<RecoveryNode>, RecoveryView<'a>),
        [sakuya_connection::__v1_logical_path_construction](MigrationChoices, MigrationClient, Parts, V1Row<Path>, PathStorage),
        [sakuya_connection::__v1_link_path_construction](MigrationChoices, MigrationClient, Parts, V1Row<LinkNode>, LinkStorage),
        [sakuya_connection::__v1_recovery_construction](MigrationChoices, MigrationClient, Parts, V1Row<RecoveryNode>, RecoveryStorage),
        [sakuya_connection::__v1_connection_root_view](MigrationClient, Parts, watch_ceiling, WatchCeiling, [_, entries, paths]),
        [sakuya_connection::__v1_connection_root_view](MigrationClient, Parts, close_packet_reaction, LinkView<'a>),
        [nitori_driver_timer::__migration_timer_operations](MigrationChoices),
        [sakuya_connection::__v1_connection_root_view](MigrationClient, Parts, link_entry_operations, MigrationChoices, EntryView<'a>, EntryStorage),
        [sakuya_connection::__v1_connection_root_view](MigrationClient, Parts, planner_reactions, LinkView<'a>, RecoveryView<'a>),
        [sakuya_connection::__v1_connection_root_view](MigrationClient, Parts, logical_path_lifecycle, V1Row<Path>, PathView<'a>),
        [learn_peer_parameters_operations](),
    }
    node_views {
        pub(super) EstablishedView, EstablishedWakers for [EstablishedNode] from EstablishedStorage
        via [[Root => EstablishedNode; RootView]] {
            [sakuya_connection::__v1_connection_node_view](established, V1Row<EstablishedNode>),
            [empty_view_row](),
        }
        pub(super) EntryView, EntryWakers for [Entry] from EntryStorage
        via [[Root => Entry; RootView]] {
            [sakuya_connection::__v1_connection_node_view](link_entry, V1Row<Entry>),
            [empty_view_row](),
        }
        pub(super) PathView, PathWakers for [Path] from PathStorage
        via [[Root => Path; RootView]] {
            [sakuya_connection::__v1_connection_node_view](logical_path, V1Row<Path>),
            [empty_view_row](),
        }
        pub(super) LinkView, LinkWakers for [LinkNode] from LinkStorage key [TestLinkId]
        via [
            [Root => Path; RootView]
            [Path => LinkNode; PathView]
        ] {
            [sakuya_connection::__v1_connection_node_view](link_path, V1Row<LinkNode>, planner_reactions),
            [empty_view_row](),
        }
        pub(super) RecoveryView, RecoveryWakers for [RecoveryNode] from RecoveryStorage
        via [
            [Root => Path; RootView]
            [Path => LinkNode; PathView]
            [LinkNode => RecoveryNode; LinkView]
        ] {
            [sakuya_connection::__v1_connection_node_view](recovery, V1Row<RecoveryNode>, planner_reactions),
            [empty_view_row](),
        }
    }
    component_rows pub(super) MigrationComponentRows {
        pub(super) RootStorage for [Root] {
            [sakuya_connection::__v1_connection_root_view](V1Row<Root>),
            [nitori_driver_timer::__migration_timer_root_view](MigrationChoices),
        }
        pub(super) EstablishedStorage for [EstablishedNode] {
            [sakuya_connection::__v1_connection_node_view](established, V1Row<EstablishedNode>),
            [empty_view_row](),
        }
        pub(super) EntryStorage for [Entry] {
            [sakuya_connection::__v1_connection_node_view](link_entry, V1Row<Entry>),
            [empty_view_row](),
        }
        pub(super) PathStorage for [Path] {
            [sakuya_connection::__v1_connection_node_view](logical_path, V1Row<Path>),
            [empty_view_row](),
        }
        pub(super) LinkStorage for [LinkNode] {
            [sakuya_connection::__v1_connection_node_view](link_path, V1Row<LinkNode>),
            [empty_view_row](),
        }
        pub(super) RecoveryStorage for [RecoveryNode] {
            [sakuya_connection::__v1_connection_node_view](recovery, V1Row<RecoveryNode>),
            [empty_view_row](),
        }
    }
    kind_tables pub(super) MigrationKindPack, MigrationKindTables {
        connection: Root [StartConnection, ()]
            handler [ConnectionRootHandler]
            components [
                HandshakeConfirmationOperation, HandshakeCancellationOperation, AntiAmplificationFactorOperation,
                LocalTransportParametersOperation, PeerTransportParametersOperation, ResumedParametersPolicyOperation,
                InitialKeysOperation, HandshakeKeysOperation, ClientZeroRttKeysOperation,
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
                TimerTableOperation,
            ],
        established: EstablishedNode [(), ()]
            components [
                EstablishedLifecycleOperation, StreamSetOperation,
            ]
            build [BuildEstablished],
        link_entry: Entry [(), ()]
            components [
                LinkCloneOperation, LinkFactsOperation, AntiAmplificationOperation,
            ]
            build [BuildLinkEntry],
        logical_path: Path [StartLogicalPath, ()]
            handler [driver::call::NoNeeds]
            components [
                LogicalPathInputOperation, ConnectionIdsOperation, KeyPhaseNumbersOperation,
                PacketNumbersOperation, ReceiveJournalsOperation, AckObligationsOperation,
                ConnectionIdTimerOperation, ConnectionMigrationOperation, SendJournalsOperation,
                PathResetSignalOperation, PacketNumberSpaceRetirementOperation, ZeroRttRejectionOperation,
                PreferredAddressMigrationOperation,
            ]
            build [BuildLogicalPath],
        link_path: LinkNode [StartLinkPath, EndLinkPath] handler [LinkPathHandler]
            components [
                LinkPathRoleOperation, LinkPathExpiryOperation, PendingProbePingsOperation,
                PendingPathResponseOperation, PendingPmtuProbeOperation, LocalConnectionIdUsedByPeerOperation,
                LinkPathResetTokenRegistrarOperation, PathValidationOperation, LinkPathMigrationOperation,
                ClosePacketOperation, LinkPathPlannerOperation,
            ]
            build [BuildLinkPath],
        recovery: RecoveryNode [StartRecovery, ()]
            components [
                RecoveryRttOperation, RecoveryCongestionOperation, RecoveryPmtuOperation,
                LinkPathCongestionOperation, LinkPathEcnOperation, RecoveryLossDetectionOperation,
                ProbeTimeoutOperation, CongestionTimerOperation, LossTimerOperation,
            ]
            build [BuildRecovery],
    }
    root_build [BuildConnectionRoot]
);
impl v1::recovery::projection::PmtuPlans for MigrationComponentRows {
    type Concluded = PmtuConcludedReaction;
}
impl v1::operations::CeilingPlans<TestLink> for MigrationComponentRows {
    type Mode = v1::operations::DeclaredCeiling<MigrationChoices, Entry, WatchCeiling>;
}
