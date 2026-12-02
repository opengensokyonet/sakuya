//! The v1 part's named component slots in the connection tree.

use nitori_hetero::List;

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_connection_root_fields {
    ([$($callback:tt)+] [$($state:tt)*]) => {
        $($callback)+! {
            [$($state)*]
            [
                handshake_confirmation,
                handshake_cancellation,
                anti_amplification_factor,
                local_transport_parameters,
                peer_transport_parameters,
                resumed_parameters_policy,
                initial_keys,
                handshake_keys,
                own_zero_rtt_keys,
                keys,
                packet_protection,
                aead_usage,
                crypto_receiver,
                crypto_sender,
                initial_path_receiver,
                first_flight,
                logical_path_receiving_limits,
                first_link,
                first_local_connection_id,
                local_connection_id_issuer,
                destination_connection_id_config,
                reset_token_registry,
                initial_destination_connection_ids,
                peer_handshake_connection_id,
                recovery_factory,
                recovery_thresholds,
                recovery_peer_limits,
                ack_range_limit,
                close_reason,
                handle_state,
                immediate_close_policy,
                close_request,
                datagram_acceptance,
                link_path_sending_limits,
                idle_timeout,
                side_state,
                new_tokens,
                connection_exporter,
                send_strategy,
                send_strategy_publisher,
                stream_set_config,
                events,
            ]
        }
    };
}

macro_rules! root_slots {
    ([] [$($field:ident),+ $(,)?]) => {
        /// Component types of the v1 connection share, in constructor output order.
        #[doc(hidden)]
        #[allow(non_camel_case_types)]
        pub trait ConnectionRootSlots {
            $(type $field;)*
        }

        #[allow(non_camel_case_types)]
        impl<$($field),+> ConnectionRootSlots for List![$($field),+] {
            $(type $field = $field;)*
        }
    };
}
__v1_connection_root_fields!([root_slots] []);

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_connection_node_fields {
    ([$($callback:tt)+] [$($state:tt)*] established) => {
        $($callback)+! {
            [$($state)*] [EstablishedSlots] [
                established_lifecycle,
                stream_set,
            ]
        }
    };
    ([$($callback:tt)+] [$($state:tt)*] link_entry) => {
        $($callback)+! {
            [$($state)*] [LinkEntrySlots] [
                link_clone,
                link_facts,
                anti_amplification,
            ]
        }
    };
    ([$($callback:tt)+] [$($state:tt)*] logical_path) => {
        $($callback)+! {
            [$($state)*] [LogicalPathSlots] [
                path_input,
                connection_ids,
                key_phase_numbers,
                packet_numbers,
                receive_journals,
                ack_obligations,
                connection_id_timer,
                migration,
                send_journals,
                reset_signal,
                packet_number_space_retirement,
                zero_rtt_rejection,
                preferred_address_migration,
            ]
        }
    };
    ([$($callback:tt)+] [$($state:tt)*] link_path) => {
        $($callback)+! {
            [$($state)*] [LinkPathSlots] [
                role,
                expiry,
                pending_probe_pings,
                pending_path_response,
                pending_pmtu_probe,
                local_connection_id_used_by_peer,
                reset_token_registrar,
                path_validation,
                migration,
                close_packet,
                planner,
            ]
        }
    };
    ([$($callback:tt)+] [$($state:tt)*] recovery) => {
        $($callback)+! {
            [$($state)*] [RecoverySlots] [
                // BuildRecovery's group outputs.
                rtt,
                congestion,
                pmtu,
                link_path_congestion,
                ecn,
                loss_detection,
                probe_timeout,
                congestion_timer,
                loss_timer,
            ]
        }
    };
}

macro_rules! node_slots {
    ([] [$slots:ident] [$($field:ident),+ $(,)?]) => {
        /// Component types of a v1 node share, in constructor output order.
        #[doc(hidden)]
        #[allow(non_camel_case_types)]
        pub trait $slots {
            $(type $field;)*
        }

        #[allow(non_camel_case_types)]
        impl<$($field),+> $slots for List![$($field),+] {
            $(type $field = $field;)*
        }
    };
}
__v1_connection_node_fields!([node_slots] [] established);
__v1_connection_node_fields!([node_slots] [] link_entry);
__v1_connection_node_fields!([node_slots] [] logical_path);
__v1_connection_node_fields!([node_slots] [] link_path);
__v1_connection_node_fields!([node_slots] [] recovery);

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_connection_node_view {
    ([$($callback:tt)+] ($($state:tt)*) (recovery, $row:ty, planner_reactions)) => {
        $crate::__v1_connection_node_fields! {
            [$crate::__v1_connection_node_view]
            [[$($callback)+] ($($state)*) ($row) (planner_reactions)]
            recovery
        }
    };
    (
        [[$($callback:tt)+] ($($state:tt)*) ($row:ty) (planner_reactions)]
        [RecoverySlots] [$($field:ident),+ $(,)?]
    ) => {
        $($callback)+! {
            $($state)* => [$($field: <$row as $crate::v1::RecoverySlots>::$field),+]
            handles [
                congestion_changed: ::nitori_driver::driver::ShortReaction<CongestionChangedReaction> =
                    ::nitori_driver::driver::ShortReaction::HANDLE,
                pmtu_concluded: ::nitori_driver::driver::ShortReaction<PmtuConcludedReaction> =
                    ::nitori_driver::driver::ShortReaction::HANDLE,
            ]
        }
    };
    ([$($callback:tt)+] ($($state:tt)*) (link_path, $row:ty, planner_reactions)) => {
        $crate::__v1_connection_node_fields! {
            [$crate::__v1_connection_node_view]
            [[$($callback)+] ($($state)*) ($row) (planner_reactions)]
            link_path
        }
    };
    (
        [[$($callback:tt)+] ($($state:tt)*) ($row:ty) (planner_reactions)]
        [LinkPathSlots] [$($field:ident),+ $(,)?]
    ) => {
        $($callback)+! {
            $($state)* => [$($field: <$row as $crate::v1::LinkPathSlots>::$field),+]
            handles [
                close_packet_changed: ::nitori_driver::driver::ShortReaction<ClosePacketReaction> =
                    ::nitori_driver::driver::ShortReaction::HANDLE,
                probe_pings_changed: ::nitori_driver::driver::ShortReaction<ProbePingsChangedReaction> =
                    ::nitori_driver::driver::ShortReaction::HANDLE,
                path_challenge_pending_changed: ::nitori_driver::driver::ShortReaction<PathChallengePendingChangedReaction> =
                    ::nitori_driver::driver::ShortReaction::HANDLE,
                path_response_pending_changed: ::nitori_driver::driver::ShortReaction<PathResponsePendingChangedReaction> =
                    ::nitori_driver::driver::ShortReaction::HANDLE,
            ]
        }
    };
    ([$($callback:tt)+] ($($state:tt)*) (link_path, $row:ty, $reaction:ty)) => {
        $crate::__v1_connection_node_fields! {
            [$crate::__v1_connection_node_view]
            [[$($callback)+] ($($state)*) ($row) ($reaction)]
            link_path
        }
    };
    (
        [[$($callback:tt)+] ($($state:tt)*) ($row:ty) ($reaction:ty)]
        [$slots:ident] [$($field:ident),+ $(,)?]
    ) => {
        $($callback)+! {
            $($state)* => [$($field: <$row as $crate::v1::$slots>::$field),+]
            handles [
                close_packet_changed: ::nitori_driver::driver::ShortReaction<$reaction> =
                    ::nitori_driver::driver::ShortReaction::HANDLE,
            ]
        }
    };
    ([$($callback:tt)+] ($($state:tt)*) ($kind:ident, $row:ty)) => {
        $crate::__v1_connection_node_fields! {
            [$crate::__v1_connection_node_view]
            [[$($callback)+] ($($state)*) ($row)]
            $kind
        }
    };
    (
        [[$($callback:tt)+] ($($state:tt)*) ($row:ty)]
        [$slots:ident] [$($field:ident),+ $(,)?]
    ) => {
        $($callback)+! {
            $($state)* => [$($field: <$row as $crate::v1::$slots>::$field),+]
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_closing_paths {
    ($composition:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_closing_paths! {
            $composition, $choices, $parts;
            [EachChild<
                KeyPhaseNumbers,
                ClosePacket,
                SequentialNeeds<List![
                    List![
                        Ref<LinkPathRole<InstantOf<$choices>>>,
                        Mut<ClosePacket>,
                    ],
                    Fire<ClosePacketChanged>,
                ]>
            >]
        }
    };
    ($composition:ty, $choices:ty, $parts:ty; [$($needs:tt)*]) => {
        /// Lends the children of a logical path while counting closing datagrams.
        #[doc(hidden)]
        pub struct ClosingPathPlan;
        const _: () = {
            use ::nitori_driver::{
                need::{EachChild, Fire, Mut, Ref, SequentialNeeds},
                nitori_hetero::List,
            };
            use $crate::{
                clock::InstantOf,
                role::LinkPathRole,
                v1::{
                    close_packet::ClosePacket,
                    component_events::ClosePacketChanged,
                    key_phase::KeyPhaseNumbers,
                    send_planning::DriverLinkPathPlannerOf,
                },
            };

            type Composition = $composition;
            type Connection = $crate::kind::Connection<$choices, $parts>;
            type LogicalPath = $crate::kind::LogicalPath<$choices, $parts>;
            type LinkPath = $crate::kind::LinkPath<$choices, $parts>;
            type Owner = $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>;

            ::nitori_driver::__migration_lend! {
                tree {
                    [ClosingPathPlan] on [LogicalPath] needs [$($needs)*];
                    layout {
                        impl for Composition: Connection, <$choices as $crate::clock::ConnectionChoices>::Clock,
                            $crate::kind::ConnectionPriority;
                        parts [Owner];
                        views {
                            RootView for Connection;
                            PathView for LogicalPath under Connection key $crate::share::PathKey<$parts>;
                            LinkView for LinkPath under LogicalPath key $crate::clock::LinkIdOf<$choices>;
                        }
                    }
                    fields [Owner: [
                        LogicalPath: [key_phase_numbers: KeyPhaseNumbers],
                        LinkPath: [
                            role: LinkPathRole<InstantOf<$choices>>,
                            close_packet: ClosePacket,
                            planner: DriverLinkPathPlannerOf<$choices, $parts>,
                        ],
                    ]];
                    reactions [Owner: [LinkPath: [
                        ClosePacketChanged
                            => $crate::v1::operations::WakeLinkPlanner<$choices, $parts>
                    ]]];
                }
            }

            impl ::nitori_driver::driver::ScopedOperation<Composition, LogicalPath> for ClosingPathPlan {
                type View<'a> = ::nitori_driver::need::View<'a, $($needs)*,
                    <Self as ::nitori_driver::call::BindLoan<Composition, LogicalPath, $($needs)*>>::Position>;

                fn lend<R>(
                    root: ::nitori_driver::call::RootMut<'_, Composition>,
                    at: &::nitori_driver::structure::KeyAddress<Connection, LogicalPath>,
                    context: &mut ::nitori_driver::call::ContextOf<Composition>,
                    f: impl for<'a> FnOnce(Self::View<'a>) -> R,
                ) -> Option<R> {
                    <Self as ::nitori_driver::call::BindLoan<Composition, LogicalPath, $($needs)*>>::bind(
                        root, at, context, f,
                    )
                }
            }
        };
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_connection_root_view {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($choices:ty, $parts:ty, watch_ceiling, $plan:ident, [$established:tt, $entries:ident, $paths:ident])
    ) => {
        $($callback)+! {
            $($state)* => [
                peers [$plan] on [$crate::kind::LinkEntry<$choices, $parts>]
                    root [$crate::kind::Connection<$choices, $parts>]
                    stores [$established, $entries, $paths]
                    local [$entries; link_clone: $crate::v1::link::LinkClone<
                        <$choices as $crate::clock::ConnectionChoices>::Link
                    >]
                    peer [
                        $paths; $crate::kind::LogicalPath<$choices, $parts> =>
                            $crate::kind::LinkPath<$choices, $parts>;
                        planner: $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>
                    ]
                    point [$crate::v1::component_events::LinkCeilingChanged]
                    reactions [$crate::v1::operations::WakeLinkEntryPlanners<$choices, $parts>]
            ]
        }
    };
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($choices:ty, $parts:ty, close_packet_reaction, $link_view:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                reaction [ClosePacketReaction] [ClosePacketLoan] point [$crate::v1::component_events::ClosePacketChanged]
                    on [$crate::kind::LinkPath<$choices, $parts>] from [$link_view] {
                        [$crate::v1::operations::WakeLinkPlanner<$choices, $parts>]
                        wake CloseWake {
                            mut planner: $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>,
                        }
                    }
            ]
        }
    };
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($choices:ty, $parts:ty, planner_reactions, $link_view:ty, $recovery_view:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                reaction [ProbePingsChangedReaction] [ProbePingsChangedLoan]
                    point [$crate::v1::component_events::ProbePingsChanged]
                    on [$crate::kind::LinkPath<$choices, $parts>] from [$link_view] {
                        [$crate::v1::operations::WakeLinkPlanner<$choices, $parts>]
                        wake ProbePingsChangedWake {
                            mut planner: $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>,
                        }
                    }
                reaction [PathChallengePendingChangedReaction] [PathChallengePendingChangedLoan]
                    point [$crate::v1::component_events::PathChallengePendingChanged]
                    on [$crate::kind::LinkPath<$choices, $parts>] from [$link_view] {
                        [$crate::v1::operations::WakeLinkPlanner<$choices, $parts>]
                        wake PathChallengePendingChangedWake {
                            mut planner: $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>,
                        }
                    }
                reaction [PathResponsePendingChangedReaction] [PathResponsePendingChangedLoan]
                    point [$crate::v1::component_events::PathResponsePendingChanged]
                    on [$crate::kind::LinkPath<$choices, $parts>] from [$link_view] {
                        [$crate::v1::operations::WakeLinkPlanner<$choices, $parts>]
                        wake PathResponsePendingChangedWake {
                            mut planner: $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>,
                        }
                    }
                reaction [CongestionChangedReaction] [CongestionChangedLoan]
                    point [$crate::v1::component_events::CongestionChanged]
                    on [$crate::kind::Recovery<$choices, $parts>] from [$recovery_view] {
                        [$crate::v1::operations::WakeLinkPlanner<$choices, $parts>]
                        wake CongestionChangedWake {
                            mut parent.planner: $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>,
                        }
                    }
                reaction [PmtuConcludedReaction] [PmtuConcludedLoan]
                    point [$crate::v1::component_events::PmtuConcluded]
                    on [$crate::kind::Recovery<$choices, $parts>] from [$recovery_view] {
                        [$crate::v1::operations::WakeLinkPlanner<$choices, $parts>]
                        wake PmtuConcludedWake {
                            mut parent.planner: $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>,
                        }
                    }
            ]
        }
    };
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($choices:ty, $parts:ty, link_entry_operations, $composition:ty, $view:ty, $storage:ident $(, $observer:path)?)
    ) => {
        $($callback)+! {
            $($state)* => [
                build child [BuildLinkEntry] on [$crate::kind::LinkEntry<$choices, $parts>] {
                    |root, _at, start, args, context| {
                        use ::nitori_driver::{
                            call::PartsOf, component::Build, driver::ScopedOperation,
                            nitori_hetero::{list_pat, list::List0},
                            need::EmptyPos, structure::KeyAddress,
                        };
                        use $crate::v1::{amplification::AntiAmplification, link::{LinkClone, LinkFacts}};

                        type Entry = $crate::kind::LinkEntry<$choices, $parts>;
                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type V1 = $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>;
                        type Link = <$choices as $crate::clock::ConnectionChoices>::Link;
                        type DriverParts = PartsOf<$composition>;

                        let own = ::nitori_driver::component::part_args::<V1, DriverParts>(args)
                            .expect("the composition declares the v1 part");
                        <BuildEntryInputs as ScopedOperation<$composition, Root>>::lend(
                            root, &KeyAddress::here(), context, |list_pat![first_link, factor, first_flight]| {
                                let link = <LinkClone<Link> as Build<V1, DriverParts, Entry>>::build::<EmptyPos>(
                                    start, own, args, List0,
                                );
                                let facts = <LinkFacts as Build<V1, DriverParts, Entry>>::build::<EmptyPos>(
                                    start, own, args, ::nitori_driver::nitori_hetero::list![first_link],
                                );
                                let anti_amplification =
                                    <AntiAmplification as Build<V1, DriverParts, Entry>>::build::<EmptyPos>(
                                        start, own, args,
                                        ::nitori_driver::nitori_hetero::list![factor, first_flight],
                                    );
                                $storage::from_fields(link, facts, anti_amplification $(, $observer(start, args))?)
                            },
                        )
                    }
                }
                component [LinkCloneOperation] [LinkCloneLoan]
                    owner [$crate::part::DriverPart<$crate::v1::Part, $choices, $parts>]
                    state [$crate::v1::link::LinkClone<<$choices as $crate::clock::ConnectionChoices>::Link>]
                    on [$crate::kind::LinkEntry<$choices, $parts>] from [$view] {
                        lend LinkCloneFields { mut link_clone: $crate::v1::link::LinkClone<<$choices as $crate::clock::ConnectionChoices>::Link> }
                    }
                component [LinkFactsOperation] [LinkFactsLoan]
                    owner [$crate::part::DriverPart<$crate::v1::Part, $choices, $parts>]
                    state [$crate::v1::link::LinkFacts]
                    on [$crate::kind::LinkEntry<$choices, $parts>] from [$view] {
                        lend LinkFactsFields { mut link_facts: $crate::v1::link::LinkFacts }
                    }
                component [AntiAmplificationOperation] [AntiAmplificationLoan]
                    owner [$crate::part::DriverPart<$crate::v1::Part, $choices, $parts>]
                    state [$crate::v1::amplification::AntiAmplification]
                    on [$crate::kind::LinkEntry<$choices, $parts>] from [$view] {
                        lend AntiAmplificationFields { mut anti_amplification: $crate::v1::amplification::AntiAmplification }
                    }
            ]
        }
    };
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($choices:ty, $parts:ty, logical_path_lifecycle, $row:ty, $view:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                reaction [ConnectionIdDeadlinesReaction] [ConnectionIdDeadlinesLoan]
                    point [$crate::v1::operations::ConnectionIdDeadlinesChanged]
                    on [$crate::kind::LogicalPath<$choices, $parts>] from [$view] {
                        [$crate::v1::operations::RefreshConnectionIdTimer<$choices>]
                        refresh RefreshConnectionIdDeadlineFields {
                            mut connection_id_timer: <$row as $crate::v1::LogicalPathSlots>::connection_id_timer,
                            mut parent.timers: ::nitori_driver_timer::TimerTable<
                                <$choices as $crate::clock::ConnectionChoices>::Clock,
                                $crate::kind::ConnectionPriority,
                            >,
                            copy wakers.connection_id_timer as id_waker: ::nitori_driver::need::ComponentWaker,
                            ref clock: ::nitori_driver::need::LentClock<
                                <$choices as $crate::clock::ConnectionChoices>::Clock,
                            >,
                            ref connection_ids: <$row as $crate::v1::LogicalPathSlots>::connection_ids,
                        }
                    }
                lifecycle started [StartLogicalPath] [StartLogicalPathLoan]
                    on [$crate::kind::LogicalPath<$choices, $parts>] from [$view] {
                        [$crate::v1::operations::StartAckTimer<$choices>]
                        start_ack_timer StartAckTimerFields {
                            mut ack_obligations: <$row as $crate::v1::LogicalPathSlots>::ack_obligations,
                            mut parent.timers: ::nitori_driver_timer::TimerTable<
                                <$choices as $crate::clock::ConnectionChoices>::Clock,
                                $crate::kind::ConnectionPriority,
                            >,
                            copy wakers.ack_obligations as ack_waker: ::nitori_driver::need::ComponentWaker,
                        }
                        [$crate::v1::operations::RefreshConnectionIdTimer<$choices>]
                        start_connection_id_timer StartConnectionIdTimerFields {
                            mut connection_id_timer: <$row as $crate::v1::LogicalPathSlots>::connection_id_timer,
                            mut parent.timers: ::nitori_driver_timer::TimerTable<
                                <$choices as $crate::clock::ConnectionChoices>::Clock,
                                $crate::kind::ConnectionPriority,
                            >,
                            copy wakers.connection_id_timer as id_waker: ::nitori_driver::need::ComponentWaker,
                            ref clock: ::nitori_driver::need::LentClock<
                                <$choices as $crate::clock::ConnectionChoices>::Clock,
                            >,
                            ref connection_ids: <$row as $crate::v1::LogicalPathSlots>::connection_ids,
                        }
                    }
            ]
        }
    };
    (
        operations
        [$($callback:tt)+] ($($state:tt)*)
        ($choices:ty, $parts:ty, native_handshake, $composition:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                scoped start_initial_path [StartInitialPath]
                    [::nitori_driver::need::View<'a,
                        $crate::kind::StartInitialPath<$choices, $parts>,
                        ::nitori_driver::need::EmptyPos
                    >] on [$crate::kind::Connection<$choices, $parts>] {
                        |_root, _at, context| {
                            let context = ::nitori_driver::driver::operation_context::<$composition>(context);
                            let root = ::nitori_driver::driver::kind_operation_context::<
                                $composition, $crate::kind::Connection<$choices, $parts>, _
                            >(&context);
                            let link = ::nitori_driver::driver::kind_operation_context::<
                                $composition, $crate::kind::LinkPath<$choices, $parts>, _
                            >(&context);
                            Some(::nitori_driver::nitori_hetero::list![root.requests, link.requests])
                        }
                    }
            ]
        }
    };

    ([$($callback:tt)+] ($($state:tt)*) ($row:ty)) => {
        $crate::__v1_connection_root_fields! {
            [$crate::__v1_connection_root_view]
            [[$($callback)+] ($($state)*) ($row)]
        }
    };
    (
        [[$($callback:tt)+] ($($state:tt)*) ($row:ty)]
        [$($field:ident),+ $(,)?]
    ) => {
        $($callback)+! {
            $($state)* => [$($field: <$row as $crate::v1::ConnectionRootSlots>::$field),+]
        }
    };
}

/// Names of operations declared by the v1 driver part.
#[doc(hidden)]
pub mod operations {
    pub use crate::role::driver::UpdateLinkPathExpiry;
    pub use crate::v1::amplification::driver::{CreditPtoPlans, RefreshCreditPto};
    pub use crate::v1::connection_ids::reset_token_driver::{
        AddLinkPathToConnectionIds, LinkPathConnectionIdFields, LinkPathConnectionIdInputs,
        LinkPathConnectionIdsPlan, ResetRegistrarEnd, ResetRegistrarEndFields,
    };
    pub use crate::v1::connection_ids::{
        driver::ConfigurePreferredAddress,
        timer::{ConnectionIdDeadlinesChanged, RefreshConnectionIdTimer},
    };
    pub use crate::v1::input::driver::{WakeValidation, count_closing_arrival};
    pub use crate::v1::keys::driver::DiscardHandshake;
    pub use crate::v1::keys::timer::{
        OneRttGenerationChanged, RetirementRtts, UpdateKeyRetirement,
    };
    pub use crate::v1::link_ceiling::driver::{CeilingInputs, CeilingPlans, DeclaredCeiling};
    pub use crate::v1::link_end::driver::{LinkEndAction, LinkEndInputs, LinkEndPlan, LinkEndScan};
    pub use crate::v1::loss_detection::timer::{
        LossTimeChanged, RefreshLossNeeds, RefreshLossTimer,
    };
    pub use crate::v1::migration::driver::NoteLinkPathStarted;
    pub use crate::v1::preferred_address::driver::AwaitPreferredAddressValidation;
    pub use crate::v1::recovery::feedback_driver::ReturnEarlyFrameLosses;
    pub use crate::v1::send_planning::core_driver::{
        __nitori_Reaction_WakeLinkPlanner, PlannerFields, RefreshSendStrategy,
        WakeLinkEntryPlanners, WakeLinkPlanner, WakeLinkPlanners,
    };
    pub use crate::v1::send_planning::link_path_driver::{
        ObserveDescendantContents, SendIntentsUnfulfilled, UpdatePlannerRole,
    };
    pub use crate::v1::spaces::ack_driver::StartAckTimer;
    pub use crate::v1::{
        advancing::{cancel_driver::CancelHandshake, exporter_driver::ReleaseExporter},
        application_handles::connection::{ExporterOf, driver::UpdateHandleCloseReason},
        events::driver::ReportCloseReason,
        preferred_address::driver::{
            LearnPreferredAddressId, PreferredAddressLearning, PreferredAddressLearningPhases,
            PreferredAddressWake, WakePreferredAddressMigration,
        },
        send_planning::core_driver::{RefreshStrategyLoan, RefreshStrategyNeeds},
    };
    pub use crate::v1::{
        connection_ids::{reset_token_driver::PathResetSignal, timer::ConnectionIdTimer},
        preferred_address::driver::PreferredAddressMigration,
        pto::driver::RecoveryThresholds,
        recovery::driver::{ConnectionRecoveryFactory, RecoveryRtt},
    };
}
