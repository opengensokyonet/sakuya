//! Compositions shared by the connection integration tests.

use nitori_driver as driver;
use sakuya_connection::{
    clock::ConnectionChoices,
    kind::{
        Connection, ConnectionPriority, Established, LinkEntry, LinkPath, LogicalPath, Recovery,
    },
    part::DriverPart,
    v1::{self, retry::ContinueOnRetry},
};
use sakuya_packet_protection_ring::RingBackend;
use sakuya_wire::parts::List;

use crate::{
    common::{self, TestClock, TestLink, TestReceiver},
    legacy_handshake::{ClientEngine, ServerEngine},
};

include!("../../sakuya_connection/tests/common/choices.rs");

/// Observations of link ceiling changes.
pub mod ceilings;
/// Observations used by the routed receive tests.
pub mod receive;

choices!(
    #[doc = "Connection choices for the shared native client."]
    pub ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    common::events::RecordingEvents
);
choices!(
    #[doc = "Connection choices for the shared native server."]
    pub ServerChoices,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    common::events::RecordingEvents
);

type Parts = List![v1::Part];
type DisableActiveMigration = driver::nitori_hetero::position::Next<
    driver::nitori_hetero::position::Next<driver::nitori_hetero::position::In<2>>,
>;

type ClientRoot = Connection<ClientChoices, Parts>;
type ClientEstablished = Established<ClientChoices, Parts>;
type ClientLinkEntry = LinkEntry<ClientChoices, Parts>;
type ClientLogicalPath = LogicalPath<ClientChoices, Parts>;
type ClientLinkPath = LinkPath<ClientChoices, Parts>;
type ClientRecovery = Recovery<ClientChoices, Parts>;
type ClientParts = List![
    DriverPart<v1::Part, ClientChoices, Parts>,
    receive::ObserveReceive,
    nitori_driver_timer::Part<ClientDriver>,
];

type ServerRoot = Connection<ServerChoices, Parts>;
type ServerEstablished = Established<ServerChoices, Parts>;
type ServerLinkEntry = LinkEntry<ServerChoices, Parts>;
type ServerLogicalPath = LogicalPath<ServerChoices, Parts>;
type ServerLinkPath = LinkPath<ServerChoices, Parts>;
type ServerRecovery = Recovery<ServerChoices, Parts>;
type ServerParts = List![
    DriverPart<v1::Part, ServerChoices, Parts>,
    ceilings::ObserveCeilings,
    nitori_driver_timer::Part<ServerDriver>,
];

/// Native client with a ranked send strategy and recorded events.
pub struct ClientDriver;
/// Native server with a ranked send strategy and recorded events.
pub struct ServerDriver;

macro_rules! write_and_observe_v1_frames {
    ($driver:ty, $choices:ty, $observer:ty) => {
        impl sakuya_connection::frame_source::driver::FrameWritePlans<Parts> for $driver {
            type Loan<'a> = v1::send::V1FrameWriterLoan<'a, $choices, Parts>;
            type Branches = List![v1::send::WriteV1Frames<$choices, Parts>];
        }

        impl v1::send::pending_driver::DriverContentPlans<
            <Parts as sakuya_connection::send_strategy::SendIntentsOf>::SendIntents,
        > for $driver {
            type Loan<'a> = v1::send::pending_driver::GatherV1Content<'a, $choices>;
            type Branches = List![
                v1::send::pending_driver::GatherDriverContent<$choices, Parts, sakuya_wire::parts::In<0>>,
                driver::capability::EmptyBranch<$observer>,
                driver::capability::EmptyBranch<nitori_driver_timer::Part<$driver>>,
            ];
        }
    };
}

write_and_observe_v1_frames!(ClientDriver, ClientChoices, receive::ObserveReceive);
write_and_observe_v1_frames!(ServerDriver, ServerChoices, ceilings::ObserveCeilings);

type ClientV1Row<K> = <<K as nitori_driver::structure::KindFor<ClientParts>>::Data as
    nitori_driver::nitori_hetero::list::NonEmpty>::Head;

type ServerV1Row<K> = <<K as nitori_driver::structure::KindFor<ServerParts>>::Data as
    nitori_driver::nitori_hetero::list::NonEmpty>::Head;

macro_rules! empty_view_row {
    ([$($callback:tt)+] ($($state:tt)*) ()) => {
        $($callback)+! { $($state)* => [] }
    };
}

sakuya_connection::__v1_connection_root_handler!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_link_path_handler!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_path_loans!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_closing_paths!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_preferred_address!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_link_end!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_closing_reactions!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_planner_notices!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_planner_role!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_close_operations!(
    ClientDriver,
    ClientChoices,
    Parts,
    FireLinkPathRoleChanged
);
sakuya_connection::__v1_bind_idle_component!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_connection_id_timer!(
    ClientDriver,
    ClientChoices,
    Parts,
    ClientV1Row<ClientLogicalPath>,
    ConnectionIdTimerOperation,
    FireDestinationConnectionIdsChanged,
    FireLocalConnectionIdsChanged
);
sakuya_connection::__v1_bind_feedback_operations!(
    ClientDriver,
    ClientChoices,
    Parts,
    FireSendIntentsChanged
);
sakuya_connection::__v1_bind_single_feedback_dispatch!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_preferred_address_learning!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_send_notices!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_send_work!(ClientDriver, ClientChoices, Parts, v1::recovery::SentStateOf<ClientChoices, Parts>, v1::recovery::LossStateOf<ClientChoices, Parts>, (driver::nitori_hetero::position::In<0>, driver::nitori_hetero::position::In<0>));
sakuya_connection::__v1_bind_recovery_loss_phases!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_early_data_reactions!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_established_notices!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_recovery_feedback!(
    ClientDriver,
    ClientChoices,
    Parts,
    borrow_v1_ack_losses
);
sakuya_connection::__v1_bind_ack_loss_report!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_ack_operations!(
    ClientDriver,
    ClientChoices,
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
sakuya_connection::__v1_receive_close_phase!(ClientDriver, ClientChoices, Parts, ClosingBatch);
sakuya_connection::__v1_bind_receive_root_reactions!(ClientDriver, ClientChoices, Parts; generation_changed [FireOneRttGenerationChanged], initial_discarded [FireInitialKeysDiscarded], retry_received [FireRetryReceived]);
sakuya_connection::__v1_bind_receive_migration!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_receive_retry_recovery!(
    ClientDriver,
    ClientChoices,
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
    ClientDriver,
    ClientChoices,
    Parts,
    DisableActiveMigration,
    ReceiveBatch,
    ReceiveLoan<'_>
);
sakuya_connection::__v1_bind_receive_frames!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_frame_crypto_operations!(ClientChoices, Parts);
sakuya_connection::__v1_bind_path_validation_frames!(
    ClientDriver,
    ClientChoices,
    Parts,
    FireValidationTimingChanged,
    FireAmplificationCreditChanged
);
sakuya_connection::__v1_bind_frame_operations!(ClientDriver, ClientChoices, Parts; ack acknowledge_v1, challenge v1::dispatch::path_driver::receive_path_challenge::<ClientChoices, Parts>, response v1::dispatch::path_driver::receive_path_response::<ClientChoices, Parts>);
sakuya_connection::__v1_bind_key_generation_reaction!(
    ClientDriver,
    ClientChoices,
    Parts,
    ClientV1Row<ClientRoot>
);
sakuya_connection::__v1_bind_peer_parameter_reactions!(ClientDriver, ClientChoices, Parts);
mod client_peer_recovery_timers {
    use super::*;

    sakuya_connection::__v1_bind_peer_recovery_timers!(
        ClientDriver,
        ClientChoices,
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
    ClientDriver,
    ClientChoices,
    Parts,
    FireProbeTimeoutInputsChanged
);
sakuya_connection::__v1_bind_handshake_phases!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_discard_handshake!(
    ClientDriver,
    ClientChoices,
    Parts,
    DiscardHandshakePlan,
    DiscardHandshakeLoan
);
sakuya_connection::__v1_bind_recovery_refresh_reactions!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_space_retirement!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_recovery_wakes!(
    ClientDriver,
    ClientChoices,
    Parts,
    ClientV1Row<ClientRecovery>,
    probe_expired[FireProbeTimeoutExpired],
    congestion_changed[FireCongestionChanged]
);
sakuya_connection::__v1_bind_loss_timer!(
    ClientDriver,
    ClientChoices,
    Parts,
    ClientV1Row<ClientRecovery>,
    LossTimerOperation,
    FireLossTimeExpired,
    FireProbeTimeoutInputsChanged
);
sakuya_connection::__v1_bind_key_timer!(
    OneRttKeysOperation,
    ClientDriver,
    ClientChoices,
    Parts,
    one_rtt,
    FirePreviousKeyDiscarded
);
sakuya_connection::__v1_bind_stream_set_end!(
    ClientDriver,
    ClientChoices,
    Parts,
    StreamSetOperation,
    FireEstablishedSendIntentsChanged
);
sakuya_connection::__v1_bind_ack_timer!(
    AckObligationsOperation,
    ClientDriver,
    ClientChoices,
    Parts,
    ClientV1Row<ClientLogicalPath>,
    FireAckPendingChanged
);
sakuya_connection::__v1_bind_path_validation!(
    ClientDriver,
    ClientChoices,
    Parts,
    ClientV1Row<ClientLinkPath>,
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
    ClientDriver,
    ClientChoices,
    Parts,
    FireSendIntentsUnfulfilled
);
sakuya_connection::__v1_bind_seal_close!(ClientChoices, Parts);
sakuya_connection::__v1_bind_root_crypto_contents!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_bind_connection_id_receive_operations!(ClientChoices, Parts);
sakuya_connection::__v1_bind_link_connection_id_operations!(ClientDriver, ClientChoices, Parts);
sakuya_connection::__v1_parameter_writers!(ClientDriver, Parts);
sakuya_connection::__v1_bind_link_path_migration!(
    ClientDriver,
    ClientChoices,
    Parts,
    ClientV1Row<ClientLinkPath>
);

driver::__migration_composition!(
    impl for ClientDriver: ClientRoot, ClientParts, TestClock, ConnectionPriority;
    pub root_view ClientRootView, ClientRootWakers from ClientRootStorage {
        [sakuya_connection::__v1_connection_root_view](ClientV1Row<ClientRoot>),
        [receive::observe_receive_share](),
        [nitori_driver_timer::__migration_timer_root_view](ClientDriver),
    }
    pub operations ClientOperations {
        [sakuya_connection::__v1_connection_root_constructor](ClientDriver, ClientChoices, Parts, ClientV1Row<ClientRoot>, ClientRootStorage),
        [sakuya_connection::__v1_connection_root_lifecycle](ClientChoices, Parts, ClientV1Row<ClientRoot>, ClientRootView<'a>),
        [sakuya_connection::__v1_planner_notices](ClientDriver, ClientChoices, Parts),
        [sakuya_connection::__v1_link_path_reactions](ClientDriver, ClientChoices, Parts, ClientV1Row<ClientLinkPath>, ClientV1Row<ClientLogicalPath>, ClientLinkPathView<'a>),
        [sakuya_connection::__v1_close_operations](ClientDriver, ClientChoices, Parts),
        [sakuya_connection::__v1_link_path_lifecycle](ClientDriver, ClientChoices, Parts, ClientV1Row<ClientLinkPath>, ClientV1Row<ClientLogicalPath>, ClientLinkPathView<'a>),
        [sakuya_connection::__v1_feedback_operations](ClientDriver, ClientChoices, Parts, FireAckPendingChanged),
        [sakuya_connection::__v1_single_feedback_dispatch](ClientChoices, Parts),
        [sakuya_connection::__v1_preferred_address_learning_operations](ClientChoices, Parts),
        [sakuya_connection::__v1_key_generation_reaction](ClientDriver, ClientChoices, Parts),
        [sakuya_connection::__v1_peer_parameter_reactions](ClientDriver, ClientChoices, Parts, RefreshPeerRecoveryTimers),
        [sakuya_connection::__v1_credit_reactions](ClientDriver, ClientChoices, Parts, FireProbeTimeoutInputsChanged),
        [sakuya_connection::__v1_send_path_reads](ClientDriver, ClientChoices, Parts, ReadLinkPathSendLimits, ReadLinkPathSendState),
        [sakuya_connection::__v1_send_condition_reads](ClientChoices, Parts, ReadDatagramFacts, ReadSendViability),
        [sakuya_connection::__v1_send_recovery_fields](ClientChoices, Parts, BorrowSendRecovery),
        [sakuya_connection::__v1_planned_batch_fields](ClientDriver, ClientChoices, Parts, ReadPacketOverheads, BorrowSendPlanner, BorrowSendPublisher, BorrowPendingPmtu),
        [sakuya_connection::__v1_plan_and_fill_fields](ClientDriver, ClientChoices, Parts, BorrowPlanAndFill),
        [sakuya_connection::__v1_send_report_fields](ClientDriver, ClientChoices, Parts, BorrowDatagramIdentity, BorrowSendProbePings, BorrowSendValidation, BorrowInitialDiscard),
        [sakuya_connection::__v1_give_up_v1_fields](ClientChoices, Parts),
        [sakuya_connection::__v1_accept_datagram_fields](ClientChoices, Parts, BorrowAcceptDatagrams),
        [sakuya_connection::__v1_close_copy_fields](ClientChoices, Parts, BorrowCloseCopies),
        [sakuya_connection::__v1_handover_fields](ClientDriver, ClientChoices, Parts, ReadHandoverRetry, ReadHandoverLink, ReadHandoverKeys, ReadHandoverClock, MarkDatagramAccepted),
        [sakuya_connection::__v1_send_local_notices](ClientDriver, ClientChoices, Parts),
        [sakuya_connection::__v1_send_work](ClientDriver, ClientChoices, Parts),
        [sakuya_connection::__v1_send_path_operations](ClientDriver, ClientChoices, Parts; give_up [LinkPathSendWork], close_copies [LinkPathSendWork], keys [LinkPathSendWork], fill [LinkPathSendWork], prepare_handover [LinkPathSendWork], settle_handover [LinkPathSendWork]),
        [sakuya_connection::__v1_early_data_reactions](ClientDriver, ClientChoices, Parts),
        [sakuya_connection::__v1_recovery_feedback_reactions](ClientChoices, Parts, ClientDriver),
        [sakuya_connection::__v1_recovery_loss_fields](ClientDriver, ClientChoices, Parts),
        [sakuya_connection::__v1_recovery_loss_phases](ClientChoices, Parts, loss_time [FireLossTimeChanged], probe_timeout [FireProbeTimeoutInputsChanged], probe [FireProbeRequested], timed_losses [FireTimedPacketsLost], congestion_deadline [FireCongestionDeadlineChanged], congestion_changed [FireCongestionChanged], pmtu_deadline [FirePmtuDeadlineChanged], pmtu_concluded [FirePmtuConcluded]),
        [sakuya_connection::__v1_pmtu_component](ClientDriver, ClientChoices, Parts, ClientV1Row<ClientRecovery>, |view| PmtuConcludedLoan::from_fields(view.parent.planner)),
        [sakuya_connection::__v1_ack_operations](ClientChoices, Parts),
        [sakuya_connection::__v1_receive_queue](ClientDriver, ClientChoices, Parts),
        [sakuya_connection::__v1_receive_packet_fields](ClientDriver, ClientChoices, Parts, ClientV1Row<ClientRoot>, ClientV1Row<ClientLogicalPath>),
        [sakuya_connection::__v1_receive_key_fields](ClientDriver, ClientChoices, Parts, ClientV1Row<ClientRoot>),
        [sakuya_connection::__v1_receive_retry_fields](ClientDriver, ClientChoices, Parts, ClientV1Row<ClientRoot>),
        [sakuya_connection::__v1_receive_link_accounting](ClientDriver, ClientChoices, Parts, FireAmplificationCreditChanged),
        [sakuya_connection::__v1_receive_idle_notification](ClientChoices, Parts, ClientV1Row<ClientRoot>, ClientLogicalPathView<'a>),
        [sakuya_connection::__v1_receive_retry_recovery](ClientChoices, Parts, RetryRecoveryLoan),
        [sakuya_connection::__v1_migration_reads](ClientDriver, ClientChoices, Parts, CheckReceiveAddress, AdmitReceiveLink),
        [sakuya_connection::__v1_receive_v1_frame_fields](ClientDriver, ClientChoices, Parts),
        [sakuya_connection::__v1_frame_crypto_operations](ClientChoices, Parts),
        [sakuya_connection::__v1_frame_operations](ClientDriver, ClientChoices, Parts; ack [AckOperation], crypto [ReceiveV1Crypto], ids [ReceiveConnectionIds], challenge [ReceivePathValidationFrames], response [ReceivePathValidationFrames], stream_notice [FireSendIntentsChanged]),
        [sakuya_connection::__v1_receive_path_batch](ClientChoices, Parts, ReceiveBatch, ReceiveLoan;
            frames [ReceiveV1FrameDispatch], migration [ReceiveMigration], address [CheckReceiveAddress], admission [AdmitReceiveLink],
            retry_feedback [V1FeedbackDispatch], retry_recovery [ReceiveRetryRecovery], retry_received [NotifyReceiveRetry],
            generation_changed [NotifyReceiveGeneration], initial_discarded [NotifyReceiveInitialDiscarded], crypto_output_changed [NotifyReceiveCryptoOutput],
            initial_installed [NotifyReceiveInitialInstalled], send_keys_changed [NotifyReceiveSendKeys]),
        [sakuya_connection::__v1_receive_retry_reaction](ClientChoices, Parts),
        [sakuya_connection::__v1_handshake_fields](ClientDriver, ClientChoices, Parts),
        [sakuya_connection::__v1_handshake_fields](v1_writers, ClientDriver, ClientChoices, Parts),
        [sakuya_connection::__v1_handshake_root_phases](local_parameters_sent, ClientChoices, Parts),
        [sakuya_connection::__v1_confirmation_operations](ClientDriver, ClientChoices, Parts, DiscardHandshakePlan, [receive::observe_receive_share]),
        [sakuya_connection::__v1_discard_handshake_phases](ClientDriver, ClientChoices, Parts, DiscardHandshakePlan, DiscardHandshakeLoan, FireHandshakeKeysDiscarded, FireCryptoOutputChanged),
        [sakuya_connection::__v1_recovery_timers](ClientDriver, ClientChoices, Parts),
        [sakuya_connection::__v1_recovery_refresh_reactions](ClientDriver, ClientChoices, Parts, ClientRecoveryView<'a>),
        [sakuya_connection::__v1_space_retirement_operations](ClientDriver, ClientChoices, Parts, ClientV1Row<ClientLogicalPath>),
        [sakuya_connection::__v1_path_validation_reactions](ClientChoices, Parts, UpdateValidationTimingPlan),
        [sakuya_connection::__v1_established_notices](ClientChoices, Parts),
        [sakuya_connection::__v1_root_crypto_contents](ClientDriver, ClientChoices, Parts),
        [sakuya_connection::__v1_connection_id_receive_operations](ClientDriver, ClientChoices, Parts, ClientLogicalPathView<'a>, FireDestinationConnectionIdsChanged, FireLocalConnectionIdsChanged),
        [sakuya_connection::__v1_link_connection_id_operations](ClientDriver, ClientChoices, Parts),
        [sakuya_connection::__v1_idle_operations](ClientChoices, Parts, ClientV1Row<ClientRoot>, ClientLinkPathView<'a>),
        [sakuya_connection::__v1_seal_close_operations](ClientDriver, ClientChoices, Parts, FireDestinationConnectionIdsChanged),
        [sakuya_connection::__v1_closing_reactions](ClientChoices, Parts, ClientV1Row<ClientRoot>, ClientRootView<'a>, [receive::observe_receive_share]),
        [sakuya_connection::__v1_link_end_operations](ClientDriver, ClientChoices, Parts),
        [sakuya_connection::__v1_wake_held_inputs](ClientDriver, ClientChoices, Parts),
        [sakuya_connection::__v1_handshake_root_phases](ClientDriver, ClientChoices, Parts, ClientV1Row<ClientRoot>;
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
        [receive::observe_receive_share](ClientRootView<'a>),
        [sakuya_connection::__v1_established_construction](ClientDriver, ClientChoices, Parts, ClientV1Row<ClientEstablished>, ClientEstablishedStorage),
        [sakuya_connection::__v1_connection_components](DriverPart<v1::Part, ClientChoices, Parts>, ClientRoot, ClientV1Row<ClientRoot>, ClientRootView<'a>),
        [sakuya_connection::__v1_connection_components](events, DriverPart<v1::Part, ClientChoices, Parts>, ClientRoot, ClientV1Row<ClientRoot>, ClientRootView<'a>, TestClock),
        [sakuya_connection::__v1_connection_components](timer, nitori_driver_timer::Part<ClientDriver>, ClientRoot, ClientRootView<'a>, TestClock),
        [sakuya_connection::__v1_connection_components](established, DriverPart<v1::Part, ClientChoices, Parts>, ClientEstablished, ClientV1Row<ClientEstablished>, ClientEstablishedView<'a>, ClientV1Row<ClientRoot>),
        [sakuya_connection::__v1_connection_components](client_zero_rtt, DriverPart<v1::Part, ClientChoices, Parts>, ClientRoot, ClientV1Row<ClientRoot>, ClientRootView<'a>),
        [sakuya_connection::__v1_connection_components](logical_path, DriverPart<v1::Part, ClientChoices, Parts>, ClientLogicalPath, ClientV1Row<ClientLogicalPath>, ClientLogicalPathView<'a>),
        [sakuya_connection::__v1_connection_components](link_path, DriverPart<v1::Part, ClientChoices, Parts>, ClientLinkPath, ClientV1Row<ClientLinkPath>, ClientLinkPathView<'a>),
        [sakuya_connection::__v1_link_path_expiry_component](ClientDriver, ClientChoices, Parts, ClientV1Row<ClientLinkPath>),
        [sakuya_connection::__v1_connection_components](recovery, DriverPart<v1::Part, ClientChoices, Parts>, ClientRecovery, ClientV1Row<ClientRecovery>, ClientRecoveryView<'a>),
        [sakuya_connection::__v1_logical_path_construction](ClientDriver, ClientChoices, Parts, ClientV1Row<ClientLogicalPath>, ClientLogicalPathStorage),
        [sakuya_connection::__v1_link_path_construction](ClientDriver, ClientChoices, Parts, ClientV1Row<ClientLinkPath>, ClientLinkPathStorage),
        [sakuya_connection::__v1_recovery_construction](ClientDriver, ClientChoices, Parts, ClientV1Row<ClientRecovery>, ClientRecoveryStorage),
        [sakuya_connection::__v1_connection_root_view](ClientChoices, Parts, watch_ceiling, ClientWatchCeiling, [_, entries, paths]),
        [sakuya_connection::__v1_connection_root_view](ClientChoices, Parts, close_packet_reaction, ClientLinkPathView<'a>),
        [nitori_driver_timer::__migration_timer_operations](ClientDriver),
        [sakuya_connection::__v1_connection_root_view](ClientChoices, Parts, link_entry_operations, ClientDriver, ClientLinkEntryView<'a>, ClientLinkEntryStorage),
        [sakuya_connection::__v1_connection_root_view](ClientChoices, Parts, planner_reactions, ClientLinkPathView<'a>, ClientRecoveryView<'a>),
        [sakuya_connection::__v1_connection_root_view](ClientChoices, Parts, logical_path_lifecycle, ClientV1Row<ClientLogicalPath>, ClientLogicalPathView<'a>),
        [sakuya_connection::__v1_connection_root_view](ClientChoices, Parts, native_handshake, ClientDriver),
    }
    node_views {
        pub ClientEstablishedView, ClientEstablishedWakers for [ClientEstablished] from ClientEstablishedStorage
        via [[ClientRoot => ClientEstablished; ClientRootView]] {
            [sakuya_connection::__v1_connection_node_view](established, ClientV1Row<ClientEstablished>),
            [receive::observe_receive_share](),
            [empty_view_row](),
        }
        pub ClientLinkEntryView, ClientLinkEntryWakers for [ClientLinkEntry] from ClientLinkEntryStorage
        via [[ClientRoot => ClientLinkEntry; ClientRootView]] {
            [sakuya_connection::__v1_connection_node_view](link_entry, ClientV1Row<ClientLinkEntry>),
            [receive::observe_receive_share](),
            [empty_view_row](),
        }
        pub ClientLogicalPathView, ClientLogicalPathWakers for [ClientLogicalPath] from ClientLogicalPathStorage
        via [[ClientRoot => ClientLogicalPath; ClientRootView]] {
            [sakuya_connection::__v1_connection_node_view](logical_path, ClientV1Row<ClientLogicalPath>),
            [receive::observe_receive_share](),
            [empty_view_row](),
        }
        pub ClientLinkPathView, ClientLinkPathWakers for [ClientLinkPath] from ClientLinkPathStorage key [common::TestLinkId]
        via [
            [ClientRoot => ClientLogicalPath; ClientRootView]
            [ClientLogicalPath => ClientLinkPath; ClientLogicalPathView]
        ] {
            [sakuya_connection::__v1_connection_node_view](link_path, ClientV1Row<ClientLinkPath>, planner_reactions),
            [receive::observe_receive_share](),
            [empty_view_row](),
        }
        pub ClientRecoveryView, ClientRecoveryWakers for [ClientRecovery] from ClientRecoveryStorage
        via [
            [ClientRoot => ClientLogicalPath; ClientRootView]
            [ClientLogicalPath => ClientLinkPath; ClientLogicalPathView]
            [ClientLinkPath => ClientRecovery; ClientLinkPathView]
        ] {
            [sakuya_connection::__v1_connection_node_view](recovery, ClientV1Row<ClientRecovery>, planner_reactions),
            [receive::observe_receive_share](),
            [empty_view_row](),
        }
    }
    component_rows pub ClientComponentRows {
        pub ClientRootStorage for [ClientRoot] {
            [sakuya_connection::__v1_connection_root_view](ClientV1Row<ClientRoot>),
            [receive::observe_receive_share](),
            [nitori_driver_timer::__migration_timer_root_view](ClientDriver),
        }
        pub ClientEstablishedStorage for [ClientEstablished] {
            [sakuya_connection::__v1_connection_node_view](established, ClientV1Row<ClientEstablished>),
            [receive::observe_receive_share](),
            [empty_view_row](),
        }
        pub ClientLinkEntryStorage for [ClientLinkEntry] {
            [sakuya_connection::__v1_connection_node_view](link_entry, ClientV1Row<ClientLinkEntry>),
            [receive::observe_receive_share](),
            [empty_view_row](),
        }
        pub ClientLogicalPathStorage for [ClientLogicalPath] {
            [sakuya_connection::__v1_connection_node_view](logical_path, ClientV1Row<ClientLogicalPath>),
            [receive::observe_receive_share](),
            [empty_view_row](),
        }
        pub ClientLinkPathStorage for [ClientLinkPath] {
            [sakuya_connection::__v1_connection_node_view](link_path, ClientV1Row<ClientLinkPath>),
            [receive::observe_receive_share](),
            [empty_view_row](),
        }
        pub ClientRecoveryStorage for [ClientRecovery] {
            [sakuya_connection::__v1_connection_node_view](recovery, ClientV1Row<ClientRecovery>),
            [receive::observe_receive_share](),
            [empty_view_row](),
        }
    }
    kind_tables pub ClientKindPack, ClientKindTables {
        connection: ClientRoot [StartConnection, ()]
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
        established: ClientEstablished [(), ()]
            components [
                EstablishedLifecycleOperation, StreamSetOperation,
            ]
            build [BuildEstablished],
        link_entry: ClientLinkEntry [(), ()]
            components [
                LinkCloneOperation, LinkFactsOperation, AntiAmplificationOperation,
            ]
            build [BuildLinkEntry],
        logical_path: ClientLogicalPath [StartLogicalPath, ()]
            handler [driver::call::NoNeeds]
            components [
                LogicalPathInputOperation, ConnectionIdsOperation, KeyPhaseNumbersOperation,
                PacketNumbersOperation, ReceiveJournalsOperation, AckObligationsOperation,
                ConnectionIdTimerOperation, ConnectionMigrationOperation, SendJournalsOperation,
                PathResetSignalOperation, PacketNumberSpaceRetirementOperation, ZeroRttRejectionOperation,
                PreferredAddressMigrationOperation,
            ]
            build [BuildLogicalPath],
        link_path: ClientLinkPath [StartLinkPath, EndLinkPath] handler [LinkPathHandler]
            components [
                LinkPathRoleOperation, LinkPathExpiryOperation, PendingProbePingsOperation,
                PendingPathResponseOperation, PendingPmtuProbeOperation, LocalConnectionIdUsedByPeerOperation,
                LinkPathResetTokenRegistrarOperation, PathValidationOperation, LinkPathMigrationOperation,
                ClosePacketOperation, LinkPathPlannerOperation,
            ]
            build [BuildLinkPath],
        recovery: ClientRecovery [StartRecovery, ()]
            components [
                RecoveryRttOperation, RecoveryCongestionOperation, RecoveryPmtuOperation,
                LinkPathCongestionOperation, LinkPathEcnOperation, RecoveryLossDetectionOperation,
                ProbeTimeoutOperation, CongestionTimerOperation, LossTimerOperation,
            ]
            build [BuildRecovery],
    }
    root_build [BuildConnectionRoot]
);
impl v1::recovery::projection::PmtuPlans for ClientComponentRows {
    type Concluded = PmtuConcludedReaction;
}
impl v1::operations::CeilingPlans<TestLink> for ClientComponentRows {
    type Mode = v1::operations::DeclaredCeiling<ClientDriver, ClientLinkEntry, ClientWatchCeiling>;
}

mod server {
    use super::*;

    sakuya_connection::__v1_connection_root_handler!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_link_path_handler!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_path_loans!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_closing_paths!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_preferred_address!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_link_end!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_closing_reactions!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_planner_notices!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_planner_role!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_close_operations!(
        ServerDriver,
        ServerChoices,
        Parts,
        FireLinkPathRoleChanged
    );
    sakuya_connection::__v1_bind_idle_component!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_connection_id_timer!(
        ServerDriver,
        ServerChoices,
        Parts,
        ServerV1Row<ServerLogicalPath>,
        ConnectionIdTimerOperation,
        FireDestinationConnectionIdsChanged,
        FireLocalConnectionIdsChanged
    );
    sakuya_connection::__v1_bind_feedback_operations!(
        ServerDriver,
        ServerChoices,
        Parts,
        FireSendIntentsChanged
    );
    sakuya_connection::__v1_bind_single_feedback_dispatch!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_preferred_address_learning!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_send_notices!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_send_work!(ServerDriver, ServerChoices, Parts, v1::recovery::SentStateOf<ServerChoices, Parts>, v1::recovery::LossStateOf<ServerChoices, Parts>, (driver::nitori_hetero::position::In<0>, driver::nitori_hetero::position::In<0>));
    sakuya_connection::__v1_bind_recovery_loss_phases!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_early_data_reactions!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_established_notices!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_recovery_feedback!(
        ServerDriver,
        ServerChoices,
        Parts,
        borrow_v1_ack_losses
    );
    sakuya_connection::__v1_bind_ack_loss_report!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_ack_operations!(
        ServerDriver,
        ServerChoices,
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
    sakuya_connection::__v1_receive_close_phase!(ServerDriver, ServerChoices, Parts, ClosingBatch);
    sakuya_connection::__v1_bind_receive_root_reactions!(ServerDriver, ServerChoices, Parts; generation_changed [FireOneRttGenerationChanged], initial_discarded [FireInitialKeysDiscarded], retry_received [FireRetryReceived]);
    sakuya_connection::__v1_bind_receive_migration!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_receive_retry_recovery!(
        ServerDriver,
        ServerChoices,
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
        ServerDriver,
        ServerChoices,
        Parts,
        DisableActiveMigration,
        ReceiveBatch,
        ReceiveLoan<'_>
    );
    sakuya_connection::__v1_bind_receive_frames!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_frame_crypto_operations!(ServerChoices, Parts);
    sakuya_connection::__v1_bind_path_validation_frames!(
        ServerDriver,
        ServerChoices,
        Parts,
        FireValidationTimingChanged,
        FireAmplificationCreditChanged
    );
    sakuya_connection::__v1_bind_frame_operations!(ServerDriver, ServerChoices, Parts; ack acknowledge_v1, challenge v1::dispatch::path_driver::receive_path_challenge::<ServerChoices, Parts>, response v1::dispatch::path_driver::receive_path_response::<ServerChoices, Parts>);
    sakuya_connection::__v1_bind_key_generation_reaction!(
        ServerDriver,
        ServerChoices,
        Parts,
        ServerV1Row<ServerRoot>
    );
    sakuya_connection::__v1_bind_peer_parameter_reactions!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_peer_recovery_timers!(
        ServerDriver,
        ServerChoices,
        Parts,
        RefreshPeerRecoveryTimers,
        PeerRecoveryTimersLoan,
        loss_time[FireLossTimeChanged],
        probe_timeout[FireProbeTimeoutInputsChanged],
        congestion_deadline[FireCongestionDeadlineChanged]
    );
    sakuya_connection::__v1_bind_credit_reactions!(
        ServerDriver,
        ServerChoices,
        Parts,
        FireProbeTimeoutInputsChanged
    );
    sakuya_connection::__v1_bind_handshake_phases!(ServerDriver, ServerChoices, Parts, server);
    sakuya_connection::__v1_bind_discard_handshake!(
        ServerDriver,
        ServerChoices,
        Parts,
        DiscardHandshakePlan,
        DiscardHandshakeLoan
    );
    sakuya_connection::__v1_bind_recovery_refresh_reactions!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_space_retirement!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_recovery_wakes!(
        ServerDriver,
        ServerChoices,
        Parts,
        ServerV1Row<ServerRecovery>,
        probe_expired[FireProbeTimeoutExpired],
        congestion_changed[FireCongestionChanged]
    );
    sakuya_connection::__v1_bind_loss_timer!(
        ServerDriver,
        ServerChoices,
        Parts,
        ServerV1Row<ServerRecovery>,
        LossTimerOperation,
        FireLossTimeExpired,
        FireProbeTimeoutInputsChanged
    );
    sakuya_connection::__v1_bind_key_timer!(
        OneRttKeysOperation,
        ServerDriver,
        ServerChoices,
        Parts,
        one_rtt,
        FirePreviousKeyDiscarded
    );
    sakuya_connection::__v1_bind_stream_set_end!(
        ServerDriver,
        ServerChoices,
        Parts,
        StreamSetOperation,
        FireEstablishedSendIntentsChanged
    );
    sakuya_connection::__v1_bind_ack_timer!(
        AckObligationsOperation,
        ServerDriver,
        ServerChoices,
        Parts,
        ServerV1Row<ServerLogicalPath>,
        FireAckPendingChanged
    );
    sakuya_connection::__v1_bind_path_validation!(
        ServerDriver,
        ServerChoices,
        Parts,
        ServerV1Row<ServerLinkPath>,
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
        ServerDriver,
        ServerChoices,
        Parts,
        FireSendIntentsUnfulfilled
    );
    sakuya_connection::__v1_bind_key_timer!(
        ServerZeroRttKeysOperation,
        ServerDriver,
        ServerChoices,
        Parts,
        server_zero_rtt,
        FireZeroRttKeysDiscarded
    );
    sakuya_connection::__v1_bind_seal_close!(ServerChoices, Parts);
    sakuya_connection::__v1_bind_root_crypto_contents!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_bind_connection_id_receive_operations!(ServerChoices, Parts);
    sakuya_connection::__v1_bind_link_connection_id_operations!(ServerDriver, ServerChoices, Parts);
    sakuya_connection::__v1_parameter_writers!(ServerDriver, Parts);
    sakuya_connection::__v1_parameter_resumers!(ServerDriver, Parts, ServerChoices);
    sakuya_connection::__v1_bind_link_path_migration!(
        ServerDriver,
        ServerChoices,
        Parts,
        ServerV1Row<ServerLinkPath>
    );

    macro_rules! publish_peer_parameters {
        (operations [$($callback:tt)+] ($($state:tt)*) ()) => {
            $($callback)+! {
                $($state)* => [
                    scoped publish_peer_parameters [PublishPeerParameters] [PublishPeerParametersLoan<'a>] on [ServerRoot] {
                        phases {
                            parameters => [HandshakePeerParameters],
                            known => [FirePeerTransportParametersKnown],
                        }
                    }
                ]
            }
        };
    }

    driver::__migration_composition!(
        impl for ServerDriver: ServerRoot, ServerParts, TestClock, ConnectionPriority;
        pub root_view ServerRootView, ServerRootWakers from ServerRootStorage {
            [sakuya_connection::__v1_connection_root_view](ServerV1Row<ServerRoot>),
            [ceilings::observe_ceilings_share](empty),
            [nitori_driver_timer::__migration_timer_root_view](ServerDriver),
        }
        pub operations ServerOperations {
            [publish_peer_parameters](),
            [sakuya_connection::__v1_connection_root_constructor](ServerDriver, ServerChoices, Parts, ServerV1Row<ServerRoot>, ServerRootStorage),
            [sakuya_connection::__v1_connection_root_lifecycle](ServerChoices, Parts, ServerV1Row<ServerRoot>, ServerRootView<'a>),
            [sakuya_connection::__v1_planner_notices](ServerDriver, ServerChoices, Parts),
            [sakuya_connection::__v1_link_path_reactions](ServerDriver, ServerChoices, Parts, ServerV1Row<ServerLinkPath>, ServerV1Row<ServerLogicalPath>, ServerLinkPathView<'a>),
            [sakuya_connection::__v1_close_operations](ServerDriver, ServerChoices, Parts),
            [sakuya_connection::__v1_link_path_lifecycle](ServerDriver, ServerChoices, Parts, ServerV1Row<ServerLinkPath>, ServerV1Row<ServerLogicalPath>, ServerLinkPathView<'a>),
            [sakuya_connection::__v1_feedback_operations](ServerDriver, ServerChoices, Parts, FireAckPendingChanged),
            [sakuya_connection::__v1_single_feedback_dispatch](ServerChoices, Parts),
            [sakuya_connection::__v1_preferred_address_learning_operations](ServerChoices, Parts),
            [sakuya_connection::__v1_key_generation_reaction](ServerDriver, ServerChoices, Parts),
            [sakuya_connection::__v1_peer_parameter_reactions](ServerDriver, ServerChoices, Parts, RefreshPeerRecoveryTimers),
            [sakuya_connection::__v1_credit_reactions](ServerDriver, ServerChoices, Parts, FireProbeTimeoutInputsChanged),
            [sakuya_connection::__v1_send_path_reads](ServerDriver, ServerChoices, Parts, ReadLinkPathSendLimits, ReadLinkPathSendState),
            [sakuya_connection::__v1_send_condition_reads](ServerChoices, Parts, ReadDatagramFacts, ReadSendViability),
            [sakuya_connection::__v1_send_recovery_fields](ServerChoices, Parts, BorrowSendRecovery),
            [sakuya_connection::__v1_planned_batch_fields](ServerDriver, ServerChoices, Parts, ReadPacketOverheads, BorrowSendPlanner, BorrowSendPublisher, BorrowPendingPmtu),
            [sakuya_connection::__v1_plan_and_fill_fields](ServerDriver, ServerChoices, Parts, BorrowPlanAndFill),
            [sakuya_connection::__v1_send_report_fields](ServerDriver, ServerChoices, Parts, BorrowDatagramIdentity, BorrowSendProbePings, BorrowSendValidation, BorrowInitialDiscard),
            [sakuya_connection::__v1_give_up_v1_fields](ServerChoices, Parts),
            [sakuya_connection::__v1_accept_datagram_fields](ServerChoices, Parts, BorrowAcceptDatagrams),
            [sakuya_connection::__v1_close_copy_fields](ServerChoices, Parts, BorrowCloseCopies),
            [sakuya_connection::__v1_handover_fields](ServerDriver, ServerChoices, Parts, ReadHandoverRetry, ReadHandoverLink, ReadHandoverKeys, ReadHandoverClock, MarkDatagramAccepted),
            [sakuya_connection::__v1_send_local_notices](ServerDriver, ServerChoices, Parts),
            [sakuya_connection::__v1_send_work](ServerDriver, ServerChoices, Parts),
            [sakuya_connection::__v1_send_path_operations](ServerDriver, ServerChoices, Parts; give_up [LinkPathSendWork], close_copies [LinkPathSendWork], keys [LinkPathSendWork], fill [LinkPathSendWork], prepare_handover [LinkPathSendWork], settle_handover [LinkPathSendWork]),
            [sakuya_connection::__v1_early_data_reactions](ServerDriver, ServerChoices, Parts),
            [sakuya_connection::__v1_recovery_feedback_reactions](ServerChoices, Parts, ServerDriver),
            [sakuya_connection::__v1_recovery_loss_fields](ServerDriver, ServerChoices, Parts),
            [sakuya_connection::__v1_recovery_loss_phases](ServerChoices, Parts, loss_time [FireLossTimeChanged], probe_timeout [FireProbeTimeoutInputsChanged], probe [FireProbeRequested], timed_losses [FireTimedPacketsLost], congestion_deadline [FireCongestionDeadlineChanged], congestion_changed [FireCongestionChanged], pmtu_deadline [FirePmtuDeadlineChanged], pmtu_concluded [FirePmtuConcluded]),
            [sakuya_connection::__v1_pmtu_component](ServerDriver, ServerChoices, Parts, ServerV1Row<ServerRecovery>, |view| PmtuConcludedLoan::from_fields(view.parent.planner)),
            [sakuya_connection::__v1_ack_operations](ServerChoices, Parts),
            [sakuya_connection::__v1_receive_queue](ServerDriver, ServerChoices, Parts),
            [sakuya_connection::__v1_receive_packet_fields](ServerDriver, ServerChoices, Parts, ServerV1Row<ServerRoot>, ServerV1Row<ServerLogicalPath>),
            [sakuya_connection::__v1_receive_key_fields](ServerDriver, ServerChoices, Parts, ServerV1Row<ServerRoot>),
            [sakuya_connection::__v1_receive_retry_fields](ServerDriver, ServerChoices, Parts, ServerV1Row<ServerRoot>),
            [sakuya_connection::__v1_receive_link_accounting](ServerDriver, ServerChoices, Parts, FireAmplificationCreditChanged),
            [sakuya_connection::__v1_receive_idle_notification](ServerChoices, Parts, ServerV1Row<ServerRoot>, ServerLogicalPathView<'a>),
            [sakuya_connection::__v1_receive_retry_recovery](ServerChoices, Parts, RetryRecoveryLoan),
            [sakuya_connection::__v1_migration_reads](ServerDriver, ServerChoices, Parts, CheckReceiveAddress, AdmitReceiveLink),
            [sakuya_connection::__v1_receive_v1_frame_fields](ServerDriver, ServerChoices, Parts),
            [sakuya_connection::__v1_frame_crypto_operations](ServerChoices, Parts),
            [sakuya_connection::__v1_frame_operations](ServerDriver, ServerChoices, Parts; ack [AckOperation], crypto [ReceiveV1Crypto], ids [ReceiveConnectionIds], challenge [ReceivePathValidationFrames], response [ReceivePathValidationFrames], stream_notice [FireSendIntentsChanged]),
            [sakuya_connection::__v1_receive_path_batch](ServerChoices, Parts, ReceiveBatch, ReceiveLoan;
                frames [ReceiveV1FrameDispatch], migration [ReceiveMigration], address [CheckReceiveAddress], admission [AdmitReceiveLink],
                retry_feedback [V1FeedbackDispatch], retry_recovery [ReceiveRetryRecovery], retry_received [NotifyReceiveRetry],
                generation_changed [NotifyReceiveGeneration], initial_discarded [NotifyReceiveInitialDiscarded], crypto_output_changed [NotifyReceiveCryptoOutput],
                initial_installed [NotifyReceiveInitialInstalled], send_keys_changed [NotifyReceiveSendKeys]),
            [sakuya_connection::__v1_receive_retry_reaction](ServerChoices, Parts),
            [sakuya_connection::__v1_handshake_fields](ServerDriver, ServerChoices, Parts),
            [sakuya_connection::__v1_handshake_fields](v1_writers, ServerDriver, ServerChoices, Parts),
            [sakuya_connection::__v1_handshake_root_phases](local_parameters_sent, ServerChoices, Parts),
            [sakuya_connection::__v1_confirmation_operations](ServerDriver, ServerChoices, Parts, DiscardHandshakePlan),
            [sakuya_connection::__v1_discard_handshake_phases](ServerDriver, ServerChoices, Parts, DiscardHandshakePlan, DiscardHandshakeLoan, FireHandshakeKeysDiscarded, FireCryptoOutputChanged),
            [sakuya_connection::__v1_recovery_timers](ServerDriver, ServerChoices, Parts),
            [sakuya_connection::__v1_recovery_refresh_reactions](ServerDriver, ServerChoices, Parts, ServerRecoveryView<'a>),
            [sakuya_connection::__v1_space_retirement_operations](ServerDriver, ServerChoices, Parts, ServerV1Row<ServerLogicalPath>),
            [sakuya_connection::__v1_path_validation_reactions](ServerChoices, Parts, UpdateValidationTimingPlan),
            [sakuya_connection::__v1_established_notices](ServerChoices, Parts),
            [sakuya_connection::__v1_handshake_fields](v1_resumers, ServerDriver, ServerChoices, Parts),
            [sakuya_connection::__v1_root_crypto_contents](ServerDriver, ServerChoices, Parts),
            [sakuya_connection::__v1_connection_id_receive_operations](ServerDriver, ServerChoices, Parts, ServerLogicalPathView<'a>, FireDestinationConnectionIdsChanged, FireLocalConnectionIdsChanged),
            [sakuya_connection::__v1_link_connection_id_operations](ServerDriver, ServerChoices, Parts),
            [sakuya_connection::__v1_idle_operations](ServerChoices, Parts, ServerV1Row<ServerRoot>, ServerLinkPathView<'a>),
            [sakuya_connection::__v1_seal_close_operations](ServerDriver, ServerChoices, Parts, FireDestinationConnectionIdsChanged),
            [sakuya_connection::__v1_closing_reactions](ServerChoices, Parts, ServerV1Row<ServerRoot>, ServerRootView<'a>),
            [sakuya_connection::__v1_link_end_operations](ServerDriver, ServerChoices, Parts),
            [sakuya_connection::__v1_wake_held_inputs](ServerDriver, ServerChoices, Parts),
            [sakuya_connection::__v1_handshake_root_phases](ServerDriver, ServerChoices, Parts, ServerV1Row<ServerRoot>;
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
            [sakuya_connection::__v1_established_construction](ServerDriver, ServerChoices, Parts, ServerV1Row<ServerEstablished>, ServerEstablishedStorage),
            [sakuya_connection::__v1_connection_components](DriverPart<v1::Part, ServerChoices, Parts>, ServerRoot, ServerV1Row<ServerRoot>, ServerRootView<'a>),
            [sakuya_connection::__v1_connection_components](events, DriverPart<v1::Part, ServerChoices, Parts>, ServerRoot, ServerV1Row<ServerRoot>, ServerRootView<'a>, TestClock),
            [sakuya_connection::__v1_connection_components](timer, nitori_driver_timer::Part<ServerDriver>, ServerRoot, ServerRootView<'a>, TestClock),
            [sakuya_connection::__v1_connection_components](established, DriverPart<v1::Part, ServerChoices, Parts>, ServerEstablished, ServerV1Row<ServerEstablished>, ServerEstablishedView<'a>, ServerV1Row<ServerRoot>),
            [sakuya_connection::__v1_connection_components](logical_path, DriverPart<v1::Part, ServerChoices, Parts>, ServerLogicalPath, ServerV1Row<ServerLogicalPath>, ServerLogicalPathView<'a>),
            [sakuya_connection::__v1_connection_components](link_path, DriverPart<v1::Part, ServerChoices, Parts>, ServerLinkPath, ServerV1Row<ServerLinkPath>, ServerLinkPathView<'a>),
            [sakuya_connection::__v1_link_path_expiry_component](ServerDriver, ServerChoices, Parts, ServerV1Row<ServerLinkPath>),
            [sakuya_connection::__v1_connection_components](recovery, DriverPart<v1::Part, ServerChoices, Parts>, ServerRecovery, ServerV1Row<ServerRecovery>, ServerRecoveryView<'a>),
            [sakuya_connection::__v1_logical_path_construction](ServerDriver, ServerChoices, Parts, ServerV1Row<ServerLogicalPath>, ServerLogicalPathStorage),
            [sakuya_connection::__v1_link_path_construction](ServerDriver, ServerChoices, Parts, ServerV1Row<ServerLinkPath>, ServerLinkPathStorage),
            [sakuya_connection::__v1_recovery_construction](ServerDriver, ServerChoices, Parts, ServerV1Row<ServerRecovery>, ServerRecoveryStorage),
            [sakuya_connection::__v1_connection_root_view](ServerChoices, Parts, close_packet_reaction, ServerLinkPathView<'a>),
            [nitori_driver_timer::__migration_timer_operations](ServerDriver),
            [sakuya_connection::__v1_connection_root_view](ServerChoices, Parts, link_entry_operations, ServerDriver, ServerLinkEntryView<'a>, ServerLinkEntryStorage, ceilings::build_seen_ceilings),
            [ceilings::observe_ceilings_share](ServerLinkEntryView<'a>),
            [sakuya_connection::__v1_connection_root_view](ServerChoices, Parts, planner_reactions, ServerLinkPathView<'a>, ServerRecoveryView<'a>),
            [sakuya_connection::__v1_connection_root_view](ServerChoices, Parts, logical_path_lifecycle, ServerV1Row<ServerLogicalPath>, ServerLogicalPathView<'a>),
        }
        node_views {
            pub ServerEstablishedView, ServerEstablishedWakers for [ServerEstablished] from ServerEstablishedStorage
            via [[ServerRoot => ServerEstablished; ServerRootView]] {
                [sakuya_connection::__v1_connection_node_view](established, ServerV1Row<ServerEstablished>),
                [ceilings::observe_ceilings_share](empty),
                [empty_view_row](),
            }
            pub ServerLinkEntryView, ServerLinkEntryWakers for [ServerLinkEntry] from ServerLinkEntryStorage
            via [[ServerRoot => ServerLinkEntry; ServerRootView]] {
                [sakuya_connection::__v1_connection_node_view](link_entry, ServerV1Row<ServerLinkEntry>),
                [ceilings::observe_ceilings_share](link_entry),
                [empty_view_row](),
            }
            pub ServerLogicalPathView, ServerLogicalPathWakers for [ServerLogicalPath] from ServerLogicalPathStorage
            via [[ServerRoot => ServerLogicalPath; ServerRootView]] {
                [sakuya_connection::__v1_connection_node_view](logical_path, ServerV1Row<ServerLogicalPath>),
                [ceilings::observe_ceilings_share](empty),
                [empty_view_row](),
            }
            pub ServerLinkPathView, ServerLinkPathWakers for [ServerLinkPath] from ServerLinkPathStorage key [common::TestLinkId]
            via [
                [ServerRoot => ServerLogicalPath; ServerRootView]
                [ServerLogicalPath => ServerLinkPath; ServerLogicalPathView]
            ] {
                [sakuya_connection::__v1_connection_node_view](link_path, ServerV1Row<ServerLinkPath>, planner_reactions),
                [ceilings::observe_ceilings_share](empty),
                [empty_view_row](),
            }
            pub ServerRecoveryView, ServerRecoveryWakers for [ServerRecovery] from ServerRecoveryStorage
            via [
                [ServerRoot => ServerLogicalPath; ServerRootView]
                [ServerLogicalPath => ServerLinkPath; ServerLogicalPathView]
                [ServerLinkPath => ServerRecovery; ServerLinkPathView]
            ] {
                [sakuya_connection::__v1_connection_node_view](recovery, ServerV1Row<ServerRecovery>, planner_reactions),
                [ceilings::observe_ceilings_share](empty),
                [empty_view_row](),
            }
        }
        component_rows pub ServerComponentRows {
            pub ServerRootStorage for [ServerRoot] {
                [sakuya_connection::__v1_connection_root_view](ServerV1Row<ServerRoot>),
                [ceilings::observe_ceilings_share](empty),
                [nitori_driver_timer::__migration_timer_root_view](ServerDriver),
            }
            pub ServerEstablishedStorage for [ServerEstablished] {
                [sakuya_connection::__v1_connection_node_view](established, ServerV1Row<ServerEstablished>),
                [ceilings::observe_ceilings_share](empty),
                [empty_view_row](),
            }
            pub ServerLinkEntryStorage for [ServerLinkEntry] {
                [sakuya_connection::__v1_connection_node_view](link_entry, ServerV1Row<ServerLinkEntry>),
                [ceilings::observe_ceilings_share](link_entry),
                [empty_view_row](),
            }
            pub ServerLogicalPathStorage for [ServerLogicalPath] {
                [sakuya_connection::__v1_connection_node_view](logical_path, ServerV1Row<ServerLogicalPath>),
                [ceilings::observe_ceilings_share](empty),
                [empty_view_row](),
            }
            pub ServerLinkPathStorage for [ServerLinkPath] {
                [sakuya_connection::__v1_connection_node_view](link_path, ServerV1Row<ServerLinkPath>),
                [ceilings::observe_ceilings_share](empty),
                [empty_view_row](),
            }
            pub ServerRecoveryStorage for [ServerRecovery] {
                [sakuya_connection::__v1_connection_node_view](recovery, ServerV1Row<ServerRecovery>),
                [ceilings::observe_ceilings_share](empty),
                [empty_view_row](),
            }
        }
        kind_tables pub ServerKindPack, ServerKindTables {
            connection: ServerRoot [StartConnection, ()]
                handler [ConnectionRootHandler]
                components [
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
                    TimerTableOperation,
                ],
            established: ServerEstablished [(), ()]
                components [
                    EstablishedLifecycleOperation, StreamSetOperation,
                ]
                build [BuildEstablished],
            link_entry: ServerLinkEntry [(), ()]
                components [
                    LinkCloneOperation, LinkFactsOperation, AntiAmplificationOperation,
                    SeenCeilingsOperation,
                ]
                build [BuildLinkEntry],
            logical_path: ServerLogicalPath [StartLogicalPath, ()]
                handler [driver::call::NoNeeds]
                components [
                    LogicalPathInputOperation, ConnectionIdsOperation, KeyPhaseNumbersOperation,
                    PacketNumbersOperation, ReceiveJournalsOperation, AckObligationsOperation,
                    ConnectionIdTimerOperation, ConnectionMigrationOperation, SendJournalsOperation,
                    PathResetSignalOperation, PacketNumberSpaceRetirementOperation, ZeroRttRejectionOperation,
                    PreferredAddressMigrationOperation,
                ]
                build [BuildLogicalPath],
            link_path: ServerLinkPath [StartLinkPath, EndLinkPath] handler [LinkPathHandler]
                components [
                    LinkPathRoleOperation, LinkPathExpiryOperation, PendingProbePingsOperation,
                    PendingPathResponseOperation, PendingPmtuProbeOperation, LocalConnectionIdUsedByPeerOperation,
                    LinkPathResetTokenRegistrarOperation, PathValidationOperation, LinkPathMigrationOperation,
                    ClosePacketOperation, LinkPathPlannerOperation,
                ]
                build [BuildLinkPath],
            recovery: ServerRecovery [StartRecovery, ()]
                components [
                    RecoveryRttOperation, RecoveryCongestionOperation, RecoveryPmtuOperation,
                    LinkPathCongestionOperation, LinkPathEcnOperation, RecoveryLossDetectionOperation,
                    ProbeTimeoutOperation, CongestionTimerOperation, LossTimerOperation,
                ]
                build [BuildRecovery],
        }
        root_build [BuildConnectionRoot]
    );
    impl v1::recovery::projection::PmtuPlans for ServerComponentRows {
        type Concluded = PmtuConcludedReaction;
    }
    impl v1::operations::CeilingPlans<TestLink> for ServerComponentRows {
        type Mode =
            v1::operations::DeclaredCeiling<ServerDriver, ServerLinkEntry, ServerWatchCeiling>;
    }
}

pub use server::{
    ServerEstablishedView, ServerEstablishedWakers, ServerLinkEntryView, ServerLinkEntryWakers,
    ServerLinkPathView, ServerLinkPathWakers, ServerLogicalPathView, ServerLogicalPathWakers,
    ServerOperations, ServerRecoveryView, ServerRecoveryWakers, ServerRootView, ServerRootWakers,
};
