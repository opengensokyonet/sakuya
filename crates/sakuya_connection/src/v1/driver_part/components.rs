//! Declared component loans for the v1 connection shares.

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_connection_components {
    ($q:ty, $choices:ty, $parts:ty;
        $root_row:ty, $path_row:ty, $link_row:ty, $recovery_row:ty $(; $client:ident)?
    ) => {
        // Components with no wake or end inputs use the shared empty loan.
        $crate::__v1_bind_connection_components! {
            @passive
            HandshakeConfirmationOperation,
            HandshakeCancellationOperation,
            AntiAmplificationFactorOperation,
            LocalTransportParametersOperation,
            PeerTransportParametersOperation,
            ResumedParametersPolicyOperation,
            InitialKeysOperation,
            HandshakeKeysOperation,
            PacketProtectionOperation,
            AeadUsageOperation,
            CryptoReceiverOperation,
            CryptoSenderOperation,
            InitialPathReceiverOperation,
            FirstFlightOperation,
            LogicalPathReceivingLimitsOperation,
            FirstLinkOperation,
            FirstLocalConnectionIdOperation,
            LocalConnectionIdIssuerOperation,
            DestinationConnectionIdConfigOperation,
            ConnectionResetTokenRegistryOperation,
            InitialDestinationConnectionIdsOperation,
            PeerHandshakeConnectionIdOperation,
            ConnectionRecoveryFactoryOperation,
            RecoveryThresholdsOperation,
            RecoveryPeerLimitsOperation,
            AckRangeLimitOperation,
            CloseReasonOperation,
            ImmediateClosePolicyOperation,
            CloseRequestOperation,
            DatagramAcceptanceOperation,
            LinkPathSendingLimitsOperation,
            SideStateOperation,
            NewTokensOperation,
            ConnectionExporterOperation,
            SendStrategyOperation,
            SendStrategyPublisherOperation,
            StreamSetConfigOperation,
            LogicalPathInputOperation,
            ConnectionIdsOperation,
            KeyPhaseNumbersOperation,
            PacketNumbersOperation,
            ReceiveJournalsOperation,
            ConnectionMigrationOperation,
            SendJournalsOperation,
            PathResetSignalOperation,
            PacketNumberSpaceRetirementOperation,
            ZeroRttRejectionOperation,
            PreferredAddressMigrationOperation,
            LinkPathRoleOperation,
            PendingProbePingsOperation,
            PendingPathResponseOperation,
            PendingPmtuProbeOperation,
            LocalConnectionIdUsedByPeerOperation,
            ClosePacketOperation,
            RecoveryRttOperation,
            RecoveryCongestionOperation,
            LinkPathCongestionOperation,
            LinkPathEcnOperation,
            RecoveryLossDetectionOperation,
            TimerTableOperation,
            LinkCloneOperation,
            LinkFactsOperation,
            AntiAmplificationOperation,
        }

        $(
            $crate::__v1_bind_connection_components! {
                @$client [$q, $choices, $parts; $root_row]
            }
        )?

        $crate::__v1_bind_connection_components! {
            @component [$q, $choices, $parts; Root] [ConnectionEventsOperation]
            needs [List![Mut<<$root_row as $crate::v1::ConnectionRootSlots>::events>, Clock<ClockOf<Q>>]]
            fields [V1Owner: [Root: [events: <$root_row as $crate::v1::ConnectionRootSlots>::events]]]
        }

        $crate::__v1_bind_connection_components! {
            @component [$q, $choices, $parts; Link] [LinkPathMigrationOperation]
            needs [List![
                Mut<ConnectionMigrationOf<Choices>>,
                OwnKey<LinkIdOf<Choices>>,
            ]]
            fields [V1Owner: [Path: [migration: ConnectionMigrationOf<Choices>]]]
        }
        $crate::__v1_bind_connection_components! {
            @component [$q, $choices, $parts; Link] [LinkPathExpiryOperation]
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
        }
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            LinkPathExpiryInputs on Link: [List![
                Mut<LinkPathExpiry<InstantOf<Choices>>>,
                Ref<LinkPathRole<InstantOf<Choices>>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                WakerOf<LinkPathExpiry<InstantOf<Choices>>>,
            ]];
        }
    };

    (@client_zero_rtt [$q:ty, $choices:ty, $parts:ty; $row:ty]) => {
        $crate::__v1_bind_connection_components! {
            @passive ClientZeroRttKeysOperation,
        }
    };

    (@passive $($plan:ident,)*) => {
        $(
            #[doc(hidden)]
            pub type $plan = ::nitori_driver::call::NoNeeds;
        )*
    };

    (@component [$q:ty, $choices:ty, $parts:ty; $kind:ident] [$plan:ident]
        needs [$($needs:tt)+]
        fields [$($fields:tt)*]
    ) => {
        #[doc(hidden)]
        pub struct $plan;

        #[allow(dead_code, unused_imports, reason = "each component lends its own subset of fields")]
        const _: () = {
            use ::nitori_driver::{
                call::ClockOf,
                need::{Clock, Mut, OwnAddress, OwnKey, Ref, Requests, WakerOf},
                nitori_hetero::List,
                request::NodeRequest,
                structure::KeyAddress,
            };
            use ::nitori_driver_timer::TimerTable;
            use $crate::{
                clock::{InstantOf, LinkIdOf},
                kind::ConnectionPriority,
                part::DriverPart,
                role::LinkPathRole,
                share::PathKey,
                v1::{Part as V1, migration::rules::ConnectionMigrationOf},
            };

            type Q = $q;
            type Choices = $choices;
            type Protocol = $parts;
            type Root = $crate::kind::Connection<Choices, Protocol>;
            type Path = $crate::kind::LogicalPath<Choices, Protocol>;
            type Link = $crate::kind::LinkPath<Choices, Protocol>;
            type V1Owner = DriverPart<V1, Choices, Protocol>;
            type TimerOwner = ::nitori_driver_timer::Part<Q>;
            ::nitori_driver::__migration_lend! {
                tree {
                    [$plan] on [$kind] needs [$($needs)+];
                    layout {
                        impl for Q: Root, ClockOf<Q>, ConnectionPriority;
                        parts [V1Owner, TimerOwner];
                        views {
                            RootView for Root;
                            PathView for Path under Root key PathKey<Protocol>;
                            LinkView for Link under Path key LinkIdOf<Choices>;
                        }
                    }
                    fields [$($fields)*];
                }
            }
        };
    };
}
