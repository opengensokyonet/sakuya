//! The v1 rows and node order shared by the native handshake fixtures.

use nitori_driver::{need::RequestBox, request::NodeRequest, structure::NodeKind};
use sakuya_connection::v1::confirmation::HandshakeConfirmation;

#[path = "native_composition/bindings.rs"]
mod bindings;
#[path = "native_composition/dispatch.rs"]
pub(crate) mod dispatch;
pub(super) use bindings::{bind_handshake_side, bind_v1_plans};
pub(super) use dispatch::{bind_feedback_dispatch, bind_frame_dispatch, bind_protocol_dispatch};

macro_rules! empty_share {
    ([$($callback:tt)+] ($($state:tt)*) ($kind:ident)) => {
        $($callback)+! { $($state)* => [] }
    };
}

macro_rules! native_composition {
    (mod $module:ident for $($rest:tt)*) => {
        crate::native_composition::native_composition! {
            mod $module [pub(super)] for $($rest)*
        }
    };
    (
        mod $module:ident [$vis:vis] for $driver:ty, $choices:ty, $protocol:ty, $parts:ty;
        side $side:ident;
        $(protocol_empty [$($empty:ty),+];)?
        shares [$([$($share:ident)::+]),* $(,)?]
        $(content_empty [$($owner:ty),* $(,)?];)?
        $(recovery [$recovery:ident, $recovery_component:ident])?
        operations { $($operations:tt)* }
    ) => {
        crate::native_composition::native_composition! {
            @$side
            [mod $module [$vis] for $driver, $choices, $protocol, $parts;
            protocol_empty [$($($empty),+)?]
            shares [$([$($share)::+]),*]
            content_empty [$($($owner),*)?]
            recovery [$(($recovery, $recovery_component))?]
            operations { $($operations)* }]
            [$driver, $choices, $protocol]
        }
    };
    (
        mod $module:ident [$vis:vis] for $driver:ty, $choices:ty, $protocol:ty, $parts:ty;
        $(protocol_empty $empty:tt;)?
        shares $shares:tt $($rest:tt)*
    ) => {
        crate::native_composition::native_composition! {
            mod $module [$vis] for $driver, $choices, $protocol, $parts;
            side server;
            $(protocol_empty $empty;)?
            shares $shares $($rest)*
        }
    };
    (@client $fixture:tt [$driver:ty, $choices:ty, $protocol:ty]) => {
        crate::native_composition::native_composition! {
            @compose $fixture
            side [client, ClientZeroRttKeysOperation]
            root_phases []
            side_operations [
                [sakuya_connection::__v1_connection_components](
                    client_zero_rtt, sakuya_connection::part::DriverPart<sakuya_connection::v1::Part, $choices, $protocol>,
                    Root, V1Row<Root>, RootView<'a>
                ),
                [sakuya_connection::__v1_connection_root_view]($choices, $protocol, native_handshake, $driver),
            ]
        }
    };
    (@server $fixture:tt [$driver:ty, $choices:ty, $protocol:ty]) => {
        crate::native_composition::native_composition! {
            @compose $fixture
            side [server, ServerZeroRttKeysOperation]
            root_phases [parameter_resumers => [HandshakeParameterResumers],]
            side_operations [
                [sakuya_connection::__v1_handshake_fields](v1_resumers, $driver, $choices, $protocol),
            ]
        }
    };
    (
        @compose
        [mod $module:ident [$vis:vis] for $driver:ty, $choices:ty, $protocol:ty, $parts:ty;
        protocol_empty [$($empty:ty),*]
        shares [$([$($share:ident)::+]),*]
        content_empty [$($owner:ty),*]
        recovery [$(($recovery:ident, $recovery_component:ident))?]
        operations { $($operations:tt)* }]
        side [$side:ident, $zero_rtt:ident]
        root_phases [$($root_phases:tt)*]
        side_operations [$($side_operations:tt)*]
    ) => {
        mod $module {
            use super::*;
            use nitori_driver as driver;
            use sakuya_connection::{
                clock::ConnectionChoices,
                kind,
                part::DriverPart,
                v1::{self, operations::CeilingPlans},
            };

            type Root = kind::Connection<$choices, $protocol>;
            type Layer = kind::Established<$choices, $protocol>;
            type Entry = kind::LinkEntry<$choices, $protocol>;
            type Path = kind::LogicalPath<$choices, $protocol>;
            type LinkNode = kind::LinkPath<$choices, $protocol>;
            type RecoveryNode = kind::Recovery<$choices, $protocol>;
            type V1Row<K> = <<K as driver::structure::KindFor<$parts>>::Data as
                driver::nitori_hetero::list::NonEmpty>::Head;
            type DisableActiveMigration = driver::nitori_hetero::position::Next<
                driver::nitori_hetero::position::Next<driver::nitori_hetero::position::In<2>>,
            >;

            crate::native_composition::native_composition!(@recovery_constructor $($recovery)?);

            crate::native_composition::bind_v1_plans!([$vis] $driver, $choices, $protocol; $($empty),*);
            crate::native_composition::bind_handshake_side!($side, $driver, $choices, $protocol);

            nitori_driver::__migration_composition!(
                impl for $driver: Root, $parts, TestClock, kind::ConnectionPriority;
                $vis root_view RootView, RootWakers from RootStorage {
                    [sakuya_connection::__v1_connection_root_view](V1Row<Root>),
                    $([$($share)::+](root),)*
                    [nitori_driver_timer::__migration_timer_root_view]($driver),
                }
                $vis operations Operations {
                    [sakuya_connection::__v1_connection_root_constructor]($driver, $choices, $protocol, V1Row<Root>, RootStorage),
                    [sakuya_connection::__v1_connection_root_lifecycle]($choices, $protocol, V1Row<Root>, RootView<'a>),
                    [sakuya_connection::__v1_planner_notices]($driver, $choices, $protocol),
                    [sakuya_connection::__v1_link_path_reactions]($driver, $choices, $protocol, V1Row<LinkNode>, V1Row<Path>, LinkPathView<'a>),
                    [sakuya_connection::__v1_close_operations]($driver, $choices, $protocol),
                    [sakuya_connection::__v1_link_path_lifecycle]($driver, $choices, $protocol, V1Row<LinkNode>, V1Row<Path>, LinkPathView<'a>),
                    [sakuya_connection::__v1_feedback_operations]($driver, $choices, $protocol, FireAckPendingChanged),
                    [sakuya_connection::__v1_single_feedback_dispatch]($choices, $protocol),
                    [sakuya_connection::__v1_preferred_address_learning_operations]($choices, $protocol),
                    [sakuya_connection::__v1_key_generation_reaction]($driver, $choices, $protocol),
                    [sakuya_connection::__v1_peer_parameter_reactions]($driver, $choices, $protocol, RefreshPeerRecoveryTimers),
                    [sakuya_connection::__v1_credit_reactions]($driver, $choices, $protocol, FireProbeTimeoutInputsChanged),
                    [sakuya_connection::__v1_send_path_reads]($driver, $choices, $protocol, ReadLinkPathSendLimits, ReadLinkPathSendState),
                    [sakuya_connection::__v1_send_condition_reads]($choices, $protocol, ReadDatagramFacts, ReadSendViability),
                    [sakuya_connection::__v1_send_recovery_fields]($choices, $protocol, BorrowSendRecovery),
                    [sakuya_connection::__v1_planned_batch_fields]($driver, $choices, $protocol, ReadPacketOverheads, BorrowSendPlanner, BorrowSendPublisher, BorrowPendingPmtu),
                    [sakuya_connection::__v1_plan_and_fill_fields]($driver, $choices, $protocol, BorrowPlanAndFill),
                    [sakuya_connection::__v1_send_report_fields]($driver, $choices, $protocol, BorrowDatagramIdentity, BorrowSendProbePings, BorrowSendValidation, BorrowInitialDiscard),
                    [sakuya_connection::__v1_give_up_v1_fields]($choices, $protocol),
                    [sakuya_connection::__v1_accept_datagram_fields]($choices, $protocol, BorrowAcceptDatagrams),
                    [sakuya_connection::__v1_close_copy_fields]($choices, $protocol, BorrowCloseCopies),
                    [sakuya_connection::__v1_handover_fields]($driver, $choices, $protocol, ReadHandoverRetry, ReadHandoverLink, ReadHandoverKeys, ReadHandoverClock, MarkDatagramAccepted),
                    [sakuya_connection::__v1_send_local_notices]($driver, $choices, $protocol),
                    [sakuya_connection::__v1_send_work]($driver, $choices, $protocol),
                    [sakuya_connection::__v1_send_path_operations]($driver, $choices, $protocol; give_up [LinkPathSendWork], close_copies [LinkPathSendWork], keys [LinkPathSendWork], fill [LinkPathSendWork], prepare_handover [LinkPathSendWork], settle_handover [LinkPathSendWork]),
                    [sakuya_connection::__v1_early_data_reactions]($driver, $choices, $protocol),
                    [sakuya_connection::__v1_recovery_feedback_reactions]($choices, $protocol, $driver),
                    [sakuya_connection::__v1_recovery_loss_fields]($driver, $choices, $protocol),
                    [sakuya_connection::__v1_recovery_loss_phases]($choices, $protocol, loss_time [FireLossTimeChanged], probe_timeout [FireProbeTimeoutInputsChanged], probe [FireProbeRequested], timed_losses [FireTimedPacketsLost], congestion_deadline [FireCongestionDeadlineChanged], congestion_changed [FireCongestionChanged], pmtu_deadline [FirePmtuDeadlineChanged], pmtu_concluded [FirePmtuConcluded]),
                    [sakuya_connection::__v1_pmtu_component]($driver, $choices, $protocol, V1Row<RecoveryNode>, |view| PmtuConcludedLoan::from_fields(view.parent.planner)),
                    [sakuya_connection::__v1_ack_operations]($choices, $protocol),
                    [sakuya_connection::__v1_receive_queue]($driver, $choices, $protocol),
                    [sakuya_connection::__v1_receive_packet_fields]($driver, $choices, $protocol, V1Row<Root>, V1Row<Path>),
                    [sakuya_connection::__v1_receive_key_fields]($driver, $choices, $protocol, V1Row<Root>),
                    [sakuya_connection::__v1_receive_retry_fields]($driver, $choices, $protocol, V1Row<Root>),
                    [sakuya_connection::__v1_receive_link_accounting]($driver, $choices, $protocol, FireAmplificationCreditChanged),
                    [sakuya_connection::__v1_receive_idle_notification]($choices, $protocol, V1Row<Root>, LogicalPathView<'a>),
                    [sakuya_connection::__v1_receive_retry_recovery]($choices, $protocol, RetryRecoveryLoan),
                    [sakuya_connection::__v1_migration_reads]($driver, $choices, $protocol, CheckReceiveAddress, AdmitReceiveLink),
                    [sakuya_connection::__v1_receive_v1_frame_fields]($driver, $choices, $protocol),
                    [sakuya_connection::__v1_frame_crypto_operations]($choices, $protocol),
                    [sakuya_connection::__v1_frame_operations]($driver, $choices, $protocol; ack [AckOperation], crypto [ReceiveV1Crypto], ids [ReceiveConnectionIds], challenge [ReceivePathValidationFrames], response [ReceivePathValidationFrames], stream_notice [FireSendIntentsChanged]),
                    [sakuya_connection::__v1_receive_path_batch]($choices, $protocol, ReceiveBatch, ReceiveLoan;
                        frames [ReceiveV1FrameDispatch], migration [ReceiveMigration], address [CheckReceiveAddress], admission [AdmitReceiveLink],
                        retry_feedback [V1FeedbackDispatch], retry_recovery [ReceiveRetryRecovery], retry_received [NotifyReceiveRetry],
                        generation_changed [NotifyReceiveGeneration], initial_discarded [NotifyReceiveInitialDiscarded], crypto_output_changed [NotifyReceiveCryptoOutput],
                        initial_installed [NotifyReceiveInitialInstalled], send_keys_changed [NotifyReceiveSendKeys]),
                    [sakuya_connection::__v1_receive_retry_reaction]($choices, $protocol),
                    [sakuya_connection::__v1_handshake_fields]($driver, $choices, $protocol),
                    [sakuya_connection::__v1_handshake_fields](v1_writers, $driver, $choices, $protocol),
                    [sakuya_connection::__v1_handshake_root_phases](local_parameters_sent, $choices, $protocol),
                    [sakuya_connection::__v1_confirmation_operations]($driver, $choices, $protocol, DiscardHandshakePlan),
                    [sakuya_connection::__v1_discard_handshake_phases]($driver, $choices, $protocol, DiscardHandshakePlan, DiscardHandshakeLoan, FireHandshakeKeysDiscarded, FireCryptoOutputChanged),
                    [sakuya_connection::__v1_recovery_timers]($driver, $choices, $protocol),
                    [sakuya_connection::__v1_recovery_refresh_reactions]($driver, $choices, $protocol, RecoveryView<'a>),
                    [sakuya_connection::__v1_space_retirement_operations]($driver, $choices, $protocol, V1Row<Path>),
                    [sakuya_connection::__v1_path_validation_reactions]($choices, $protocol, UpdateValidationTimingPlan),
                    [sakuya_connection::__v1_established_notices]($choices, $protocol),
                    [sakuya_connection::__v1_root_crypto_contents]($driver, $choices, $protocol),
                    [sakuya_connection::__v1_connection_id_receive_operations]($driver, $choices, $protocol, LogicalPathView<'a>, FireDestinationConnectionIdsChanged, FireLocalConnectionIdsChanged),
                    [sakuya_connection::__v1_link_connection_id_operations]($driver, $choices, $protocol),
                    [sakuya_connection::__v1_idle_operations]($choices, $protocol, V1Row<Root>, LinkPathView<'a>),
                    [sakuya_connection::__v1_seal_close_operations]($driver, $choices, $protocol, FireDestinationConnectionIdsChanged),
                    [sakuya_connection::__v1_closing_reactions]($choices, $protocol, V1Row<Root>, RootView<'a>),
                    [sakuya_connection::__v1_link_end_operations]($driver, $choices, $protocol),
                    [sakuya_connection::__v1_wake_held_inputs]($driver, $choices, $protocol),
                    [sakuya_connection::__v1_handshake_root_phases]($driver, $choices, $protocol, V1Row<Root>;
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
                        $($root_phases)*
                    ),
                    [sakuya_connection::__v1_established_construction]($driver, $choices, $protocol, V1Row<Layer>, EstablishedStorage),
                    [sakuya_connection::__v1_connection_components](DriverPart<v1::Part, $choices, $protocol>, Root, V1Row<Root>, RootView<'a>),
                    [sakuya_connection::__v1_connection_components](events, DriverPart<v1::Part, $choices, $protocol>, Root, V1Row<Root>, RootView<'a>, TestClock),
                    [sakuya_connection::__v1_connection_components](timer, nitori_driver_timer::Part<$driver>, Root, RootView<'a>, TestClock),
                    [sakuya_connection::__v1_connection_components](established, DriverPart<v1::Part, $choices, $protocol>, Layer, V1Row<Layer>, EstablishedView<'a>, V1Row<Root>),
                    [sakuya_connection::__v1_connection_components](logical_path, DriverPart<v1::Part, $choices, $protocol>, Path, V1Row<Path>, LogicalPathView<'a>),
                    [sakuya_connection::__v1_connection_components](link_path, DriverPart<v1::Part, $choices, $protocol>, LinkNode, V1Row<LinkNode>, LinkPathView<'a>),
                    [sakuya_connection::__v1_link_path_expiry_component]($driver, $choices, $protocol, V1Row<LinkNode>),
                    [sakuya_connection::__v1_connection_components](recovery, DriverPart<v1::Part, $choices, $protocol>, RecoveryNode, V1Row<RecoveryNode>, RecoveryView<'a>),
                    [sakuya_connection::__v1_logical_path_construction]($driver, $choices, $protocol, V1Row<Path>, LogicalPathStorage),
                    [sakuya_connection::__v1_link_path_construction]($driver, $choices, $protocol, V1Row<LinkNode>, LinkPathStorage),
                    [sakuya_connection::__v1_recovery_construction]($driver, $choices, $protocol, V1Row<RecoveryNode>, RecoveryConstructor),
                    [sakuya_connection::__v1_connection_root_view]($choices, $protocol, close_packet_reaction, LinkPathView<'a>),
                    [sakuya_connection::__v1_connection_root_view](
                        $choices, $protocol, watch_ceiling, WatchCeiling, [_, entries, paths]
                    ),
                    [nitori_driver_timer::__migration_timer_operations]($driver),
                    [sakuya_connection::__v1_connection_root_view]($choices, $protocol, link_entry_operations, $driver, LinkEntryView<'a>, LinkEntryStorage),
                    [sakuya_connection::__v1_connection_root_view]($choices, $protocol, planner_reactions, LinkPathView<'a>, RecoveryView<'a>),
                    [sakuya_connection::__v1_connection_root_view]($choices, $protocol, logical_path_lifecycle, V1Row<Path>, LogicalPathView<'a>),
                    $($side_operations)*
                    $($operations)*
                }
                node_views {
                    $vis EstablishedView, EstablishedWakers for [Layer] from EstablishedStorage
                    via [[Root => Layer; RootView]] {
                        [sakuya_connection::__v1_connection_node_view](established, V1Row<Layer>),
                        $([$($share)::+](established),)*
                        [crate::native_composition::empty_share](established),
                    }
                    $vis LinkEntryView, LinkEntryWakers for [Entry] from LinkEntryStorage
                    via [[Root => Entry; RootView]] {
                        [sakuya_connection::__v1_connection_node_view](link_entry, V1Row<Entry>),
                        $([$($share)::+](link_entry),)*
                        [crate::native_composition::empty_share](link_entry),
                    }
                    $vis LogicalPathView, LogicalPathWakers for [Path] from LogicalPathStorage
                    via [[Root => Path; RootView]] {
                        [sakuya_connection::__v1_connection_node_view](logical_path, V1Row<Path>),
                        $([$($share)::+](logical_path),)*
                        [crate::native_composition::empty_share](logical_path),
                    }
                    $vis LinkPathView, LinkPathWakers for [LinkNode] from LinkPathStorage key [common::TestLinkId]
                    via [[Root => Path; RootView] [Path => LinkNode; LogicalPathView]] {
                        [sakuya_connection::__v1_connection_node_view](link_path, V1Row<LinkNode>, planner_reactions),
                        $([$($share)::+](link_path),)*
                        [crate::native_composition::empty_share](link_path),
                    }
                    $vis RecoveryView, RecoveryWakers for [RecoveryNode] from RecoveryStorage
                    via [
                        [Root => Path; RootView]
                        [Path => LinkNode; LogicalPathView]
                        [LinkNode => RecoveryNode; LinkPathView]
                    ] {
                        [sakuya_connection::__v1_connection_node_view](recovery, V1Row<RecoveryNode>, planner_reactions),
                        $([$($share)::+](recovery),)*
                        [crate::native_composition::empty_share](recovery),
                    }
                }
                component_rows $vis ComponentRows {
                    $vis RootStorage for [Root] {
                        [sakuya_connection::__v1_connection_root_view](V1Row<Root>),
                        $([$($share)::+](root),)*
                        [nitori_driver_timer::__migration_timer_root_view]($driver),
                    }
                    $vis EstablishedStorage for [Layer] {
                        [sakuya_connection::__v1_connection_node_view](established, V1Row<Layer>),
                        $([$($share)::+](established),)*
                        [crate::native_composition::empty_share](established),
                    }
                    $vis LinkEntryStorage for [Entry] {
                        [sakuya_connection::__v1_connection_node_view](link_entry, V1Row<Entry>),
                        $([$($share)::+](link_entry),)*
                        [crate::native_composition::empty_share](link_entry),
                    }
                    $vis LogicalPathStorage for [Path] {
                        [sakuya_connection::__v1_connection_node_view](logical_path, V1Row<Path>),
                        $([$($share)::+](logical_path),)*
                        [crate::native_composition::empty_share](logical_path),
                    }
                    $vis LinkPathStorage for [LinkNode] {
                        [sakuya_connection::__v1_connection_node_view](link_path, V1Row<LinkNode>),
                        $([$($share)::+](link_path),)*
                        [crate::native_composition::empty_share](link_path),
                    }
                    $vis RecoveryStorage for [RecoveryNode] {
                        [sakuya_connection::__v1_connection_node_view](recovery, V1Row<RecoveryNode>),
                        $([$($share)::+](recovery),)*
                        [crate::native_composition::empty_share](recovery),
                    }
                }
                kind_tables $vis KindPack, KindTables {
                    connection: Root [StartConnection, ()]
                        handler [ConnectionRootHandler]
                        components [
                            HandshakeConfirmationOperation, HandshakeCancellationOperation, AntiAmplificationFactorOperation,
                            LocalTransportParametersOperation, PeerTransportParametersOperation, ResumedParametersPolicyOperation,
                            InitialKeysOperation, HandshakeKeysOperation, $zero_rtt,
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
                    established: Layer [(), ()]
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
                            $($recovery_component,)?
                        ]
                        build [BuildRecovery],
                }
                root_build [BuildConnectionRoot]
            );

            impl v1::recovery::projection::PmtuPlans for ComponentRows {
                type Concluded = PmtuConcludedReaction;
            }

            impl sakuya_connection::frame_source::driver::FrameWritePlans<$protocol> for $driver {
                type Loan<'a> = v1::send::V1FrameWriterLoan<'a, $choices, $protocol>;
                type Branches = driver::nitori_hetero::List![v1::send::WriteV1Frames<$choices, $protocol> $(, driver::capability::EmptyBranch<$empty>)*];
            }

            impl v1::send::pending_driver::DriverContentPlans<
                <$protocol as sakuya_connection::send_strategy::SendIntentsOf>::SendIntents,
            > for $driver {
                type Loan<'a> = v1::send::pending_driver::GatherV1Content<'a, $choices>;
                type Branches = driver::nitori_hetero::List![
                    v1::send::pending_driver::GatherDriverContent<
                        $choices, $protocol, sakuya_wire::parts::In<0>
                    >,
                    $(driver::capability::EmptyBranch<$owner>,)*
                    driver::capability::EmptyBranch<nitori_driver_timer::Part<$driver>>,
                ];
            }

            impl CeilingPlans<<$choices as ConnectionChoices>::Link> for ComponentRows {
                type Mode = sakuya_connection::v1::operations::DeclaredCeiling<
                    $driver, Entry, WatchCeiling,
                >;
            }
        }
    };
    (@recovery_constructor) => { use self::RecoveryStorage as RecoveryConstructor; };
    (@recovery_constructor $recovery:ident) => { use super::$recovery as RecoveryConstructor; };
}

/// The root and link path inputs used by recovery setup in one batch.
#[allow(
    dead_code,
    reason = "only the recovery fixtures batch requests across kinds"
)]
pub(super) struct PathRequestsLoan<'a, Root: NodeKind, Link: NodeKind> {
    pub root_requests: RequestBox<'a, NodeRequest<Root, Root>>,
    pub link_requests: RequestBox<'a, NodeRequest<Root, Link>>,
    pub confirmation: &'a mut HandshakeConfirmation,
}

// A setup operation can enqueue both kinds of requests in one batch.
#[allow(
    unused_macros,
    reason = "only the recovery fixtures batch requests across kinds"
)]
macro_rules! path_requests {
    (operations [$($callback:tt)+] ($($state:tt)*) ($driver:ty)) => {
        $($callback)+! {
            $($state)* => [
                scoped path_requests [PathRequests] [crate::native_composition::PathRequestsLoan<'a, Root, LinkNode>] on [Root] {
                    |root, _at, context| {
                        let root = root.into_parts();
                        let context = nitori_driver::driver::operation_context::<$driver>(context);
                        let root_context = nitori_driver::driver::kind_operation_context::<
                            $driver, Root, _
                        >(&context);
                        let link_context = nitori_driver::driver::kind_operation_context::<
                            $driver, LinkNode, _
                        >(&context);
                        Some(crate::native_composition::PathRequestsLoan {
                            root_requests: root_context.requests,
                            link_requests: link_context.requests,
                            confirmation: &mut root.data.handshake_confirmation,
                        })
                    }
                }
            ]
        }
    };
}

pub(super) use empty_share;
pub(super) use native_composition;
#[allow(
    unused_imports,
    reason = "only the recovery fixtures batch requests across kinds"
)]
pub(super) use path_requests;
