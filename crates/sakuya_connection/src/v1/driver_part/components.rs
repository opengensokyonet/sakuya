//! Declared component loans for the v1 connection shares.

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_connection_components {
    ($q:ty, $choices:ty, $parts:ty;
        $root_row:ty, $path_row:ty, $link_row:ty, $recovery_row:ty $(; $client:ident)?
    ) => {
        // The client binds 0-RTT keys below. The key-retirement bindings
        // handle server 0-RTT and 1-RTT, and the idle binding handles expiry.
        // The handle lifecycle binds the handle; the event sink and timer
        // table have their own bindings below.
        $crate::__v1_bind_connection_components! {
            @declare [$q, $choices, $parts; Root, $root_row, ConnectionRootSlots]
            handshake_confirmation => HandshakeConfirmationOperation,
            handshake_cancellation => HandshakeCancellationOperation,
            anti_amplification_factor => AntiAmplificationFactorOperation,
            local_transport_parameters => LocalTransportParametersOperation,
            peer_transport_parameters => PeerTransportParametersOperation,
            resumed_parameters_policy => ResumedParametersPolicyOperation,
            initial_keys => InitialKeysOperation,
            handshake_keys => HandshakeKeysOperation,
            packet_protection => PacketProtectionOperation,
            aead_usage => AeadUsageOperation,
            crypto_receiver => CryptoReceiverOperation,
            crypto_sender => CryptoSenderOperation,
            initial_path_receiver => InitialPathReceiverOperation,
            first_flight => FirstFlightOperation,
            logical_path_receiving_limits => LogicalPathReceivingLimitsOperation,
            first_link => FirstLinkOperation,
            first_local_connection_id => FirstLocalConnectionIdOperation,
            local_connection_id_issuer => LocalConnectionIdIssuerOperation,
            destination_connection_id_config => DestinationConnectionIdConfigOperation,
            reset_token_registry => ConnectionResetTokenRegistryOperation,
            initial_destination_connection_ids => InitialDestinationConnectionIdsOperation,
            peer_handshake_connection_id => PeerHandshakeConnectionIdOperation,
            recovery_factory => ConnectionRecoveryFactoryOperation,
            recovery_thresholds => RecoveryThresholdsOperation,
            recovery_peer_limits => RecoveryPeerLimitsOperation,
            ack_range_limit => AckRangeLimitOperation,
            close_reason => CloseReasonOperation,
            immediate_close_policy => ImmediateClosePolicyOperation,
            close_request => CloseRequestOperation,
            datagram_acceptance => DatagramAcceptanceOperation,
            link_path_sending_limits => LinkPathSendingLimitsOperation,
            side_state => SideStateOperation,
            new_tokens => NewTokensOperation,
            connection_exporter => ConnectionExporterOperation,
            send_strategy => SendStrategyOperation,
            send_strategy_publisher => SendStrategyPublisherOperation,
            stream_set_config => StreamSetConfigOperation,
        }
        // The ACK and connection-ID timers have their own wake bindings.
        $crate::__v1_bind_connection_components! {
            @declare [$q, $choices, $parts; Path, $path_row, LogicalPathSlots]
            path_input => LogicalPathInputOperation,
            connection_ids => ConnectionIdsOperation,
            key_phase_numbers => KeyPhaseNumbersOperation,
            packet_numbers => PacketNumbersOperation,
            receive_journals => ReceiveJournalsOperation,
            migration => ConnectionMigrationOperation,
            send_journals => SendJournalsOperation,
            reset_signal => PathResetSignalOperation,
            packet_number_space_retirement => PacketNumberSpaceRetirementOperation,
            zero_rtt_rejection => ZeroRttRejectionOperation,
            preferred_address_migration => PreferredAddressMigrationOperation,
        }
        // Expiry and migration are bound below. Reset-token registration,
        // validation and the send planner have their own wake or end bindings.
        $crate::__v1_bind_connection_components! {
            @declare [$q, $choices, $parts; Link, $link_row, LinkPathSlots]
            role => LinkPathRoleOperation,
            pending_probe_pings => PendingProbePingsOperation,
            pending_path_response => PendingPathResponseOperation,
            pending_pmtu_probe => PendingPmtuProbeOperation,
            local_connection_id_used_by_peer => LocalConnectionIdUsedByPeerOperation,
            close_packet => ClosePacketOperation,
        }
        // PMTU, PTO, congestion and loss timing have their own wake bindings.
        $crate::__v1_bind_connection_components! {
            @declare [$q, $choices, $parts; Recovery, $recovery_row, RecoverySlots]
            rtt => RecoveryRttOperation,
            congestion => RecoveryCongestionOperation,
            link_path_congestion => LinkPathCongestionOperation,
            ecn => LinkPathEcnOperation,
            loss_detection => RecoveryLossDetectionOperation,
        }

        $(
            $crate::__v1_bind_connection_components! {
                @$client [$q, $choices, $parts; $root_row]
            }
        )?

        $crate::__v1_bind_connection_components! {
            @component [$q, $choices, $parts; Root] [ConnectionEventsOperation, V1Owner]
            [<$root_row as $crate::v1::ConnectionRootSlots>::events]
            needs [List![Mut<<$root_row as $crate::v1::ConnectionRootSlots>::events>, Clock<ClockOf<Q>>]]
            fields [V1Owner: [Root: [events: <$root_row as $crate::v1::ConnectionRootSlots>::events]]]
            |list_pat![state, clock]| ComponentView { state, needs: list![clock] }
        }
        $crate::__v1_bind_connection_components! {
            @passive [$q, $choices, $parts; Root] [TimerTableOperation, TimerOwner]
            timers: TimerTable<ClockOf<Q>, ConnectionPriority>
        }
        $crate::__v1_bind_connection_components! {
            @passive [$q, $choices, $parts; Entry] [LinkCloneOperation, V1Owner]
            link_clone: LinkClone<<Choices as ConnectionChoices>::Link>
        }
        $crate::__v1_bind_connection_components! {
            @passive [$q, $choices, $parts; Entry] [LinkFactsOperation, V1Owner]
            link_facts: LinkFacts
        }
        $crate::__v1_bind_connection_components! {
            @passive [$q, $choices, $parts; Entry] [AntiAmplificationOperation, V1Owner]
            anti_amplification: AntiAmplification
        }

        $crate::__v1_bind_connection_components! {
            @component [$q, $choices, $parts; Link] [LinkPathMigrationOperation, V1Owner]
            [LinkPathMigrationOf<Choices>]
            needs [List![
                Mut<LinkPathMigrationOf<Choices>>,
                Mut<ConnectionMigrationOf<Choices>>,
                OwnKey<LinkIdOf<Choices>>,
            ]]
            fields [V1Owner: [
                Path: [migration: ConnectionMigrationOf<Choices>],
                Link: [migration: LinkPathMigrationOf<Choices>],
            ]]
            |list_pat![state, migration, key]| ComponentView { state, needs: list![migration, key] }
        }
        $crate::__v1_bind_connection_components! {
            @component [$q, $choices, $parts; Link] [LinkPathExpiryOperation, V1Owner]
            [<$link_row as $crate::v1::LinkPathSlots>::expiry]
            needs [List![
                Mut<<$link_row as $crate::v1::LinkPathSlots>::expiry>,
                List![
                    Mut<TimerTable<ClockOf<Q>, ConnectionPriority>>,
                    WakerOf<<$link_row as $crate::v1::LinkPathSlots>::expiry>,
                ],
                Ref<LinkPathRole<InstantOf<Choices>>>,
                OwnAddress<KeyAddress<Root, Link>>,
                OwnKey<LinkIdOf<Choices>>,
                Requests<NodeRequest<Root, Path>>,
                Clock<ClockOf<Q>>,
            ]]
            fields [
                V1Owner: [
                    Link: [expiry: <$link_row as $crate::v1::LinkPathSlots>::expiry, role: LinkPathRole<InstantOf<Choices>>],
                ],
                TimerOwner: [Root: [timers: TimerTable<ClockOf<Q>, ConnectionPriority>]],
            ]
            |list_pat![state, timer, role, address, key, requests, clock]| {
                let path = ::nitori_driver::driver::child_key_step::<Root, Path, _>(address.route())
                    .expect("a link path is below a logical path");
                let parent = KeyAddress::<Root, Root>::child::<Path, _>(path.key.clone());
                ComponentView { state, needs: list![timer, role, parent, key, requests, clock] }
            }
        }
    };

    (@client_zero_rtt [$q:ty, $choices:ty, $parts:ty; $row:ty]) => {
        $crate::__v1_bind_connection_components! {
            @declare [$q, $choices, $parts; Root, $row, ConnectionRootSlots]
            own_zero_rtt_keys => ClientZeroRttKeysOperation,
        }
    };

    (@declare [$q:ty, $choices:ty, $parts:ty; $kind:ident, $row:ty, $slots:ident]
        $($field:ident => $plan:ident,)*
    ) => {
        $(
            $crate::__v1_bind_connection_components! {
                @passive [$q, $choices, $parts; $kind] [$plan, V1Owner]
                $field: <$row as $crate::v1::$slots>::$field
            }
        )*
    };

    (@passive [$q:ty, $choices:ty, $parts:ty; $kind:ident] [$plan:ident, $owner:ident]
        $field:ident: $state:ty
    ) => {
        $crate::__v1_bind_connection_components! {
            @component [$q, $choices, $parts; $kind] [$plan, $owner] [$state]
            needs [Mut<$state>]
            fields [$owner: [$kind: [$field: $state]]]
            |state| ComponentView { state, needs: List0 }
        }
    };

    (@component [$q:ty, $choices:ty, $parts:ty; $kind:ident] [$plan:ident, $owner:ident] [$state:ty]
        needs [$($needs:tt)+]
        fields [$($fields:tt)*]
        |$loan:pat_param| $view:expr
    ) => {
        #[doc(hidden)]
        pub struct $plan;

        #[allow(dead_code, unused_imports, reason = "each component lends its own subset of fields")]
        const _: () = {
            use ::nitori_driver::{
                call::{BindComponent, BindLoan, ClockOf, ContextOf, PartsOf, RootMut},
                component::{Component, ComponentView},
                need::{Clock, EmptyPos, Mut, OwnAddress, OwnKey, Ref, Requests, WakerOf},
                nitori_hetero::{List, list, list::List0, list_pat},
                request::NodeRequest,
                structure::KeyAddress,
            };
            use ::nitori_driver_timer::TimerTable;
            use $crate::{
                clock::{ConnectionChoices, InstantOf, LinkIdOf},
                kind::ConnectionPriority,
                part::DriverPart,
                role::LinkPathRole,
                share::PathKey,
                v1::{
                    Part as V1,
                    amplification::AntiAmplification,
                    link::{LinkClone, LinkFacts},
                    migration::rules::{ConnectionMigrationOf, LinkPathMigrationOf},
                },
            };

            type Q = $q;
            type Choices = $choices;
            type Protocol = $parts;
            type Root = $crate::kind::Connection<Choices, Protocol>;
            type Entry = $crate::kind::LinkEntry<Choices, Protocol>;
            type Path = $crate::kind::LogicalPath<Choices, Protocol>;
            type Link = $crate::kind::LinkPath<Choices, Protocol>;
            type Recovery = $crate::kind::Recovery<Choices, Protocol>;
            type V1Owner = DriverPart<V1, Choices, Protocol>;
            type TimerOwner = ::nitori_driver_timer::Part<Q>;
            type State = $state;
            type Needs = <State as Component<$owner, PartsOf<Q>, $kind>>::Needs;

            struct Inputs;
            ::nitori_driver::__migration_lend! {
                tree {
                    [Inputs] on [$kind] needs [$($needs)+];
                    layout {
                        impl for Q: Root, ClockOf<Q>, ConnectionPriority;
                        parts [V1Owner, TimerOwner];
                        views {
                            RootView for Root;
                            EntryView for Entry under Root key LinkIdOf<Choices>;
                            PathView for Path under Root key PathKey<Protocol>;
                            LinkView for Link under Path key LinkIdOf<Choices>;
                            RecoveryView for Recovery under Link;
                        }
                    }
                    fields [$($fields)*];
                }
            }

            impl BindComponent<Q, $kind, $owner, State> for $plan {
                fn bind<R>(
                    root: RootMut<'_, Q>,
                    at: &KeyAddress<Root, $kind>,
                    context: &mut ContextOf<Q>,
                    f: impl for<'a> FnOnce(ComponentView<'a, State, Needs, EmptyPos>) -> R,
                ) -> Option<R> {
                    <Inputs as BindLoan<Q, $kind, $($needs)+>>::bind(root, at, context, |$loan| f($view))
                }
            }
        };
    };
}
