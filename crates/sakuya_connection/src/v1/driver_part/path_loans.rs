//! Declared loans across the connection's paths, links, and recovery nodes.

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_path_inputs {
    ($q:ty, $choices:ty, $parts:ty;
        reactions $reactions:tt; checks $checks:tt; $($loans:tt)*
    ) => {
        $crate::__v1_bind_path_inputs! {
            @declare $q, $choices, $parts; []; reactions $reactions; checks $checks; $($loans)*
        }
    };
    ($q:ty, $choices:ty, $parts:ty; reactions [$($reactions:tt)*]; $($loans:tt)*) => {
        $crate::__v1_bind_path_inputs! { @parts $q, $choices, $parts; []; reactions [$($reactions)*]; $($loans)* }
    };
    ($q:ty, $choices:ty, $parts:ty; $($loans:tt)*) => {
        $crate::__v1_bind_path_inputs! { @parts $q, $choices, $parts; []; $($loans)* }
    };
    (@parts $q:ty, $choices:ty, $parts:ty; $extensions:tt;
        reactions $reactions:tt; $($loans:tt)*
    ) => {
        $crate::__v1_bind_path_inputs! {
            @declare $q, $choices, $parts; $extensions; reactions $reactions; checks []; $($loans)*
        }
    };
    (@declare $q:ty, $choices:ty, $parts:ty; $extensions:tt;
        reactions $reactions:tt;
        checks [$($check:item)*];
        $($vis:vis $plan:ident on $kind:ident: [$($needs:tt)*];)*
    ) => {
        $(#[doc(hidden)] $vis struct $plan;)*
        #[allow(dead_code, unused_imports, reason = "each plan selects its own columns")]
        const _: () = {
            use ::nitori_driver::{
                call::{BindLoan, ClockOf, ContextOf, RootMut},
                driver::{ScopedOperation, child_key_step},
                need::{At, Clock, EachChild, Fire, Mut, OwnAddress, OwnKey, Ref, Requests, SequentialNeeds, Under, View, WakerOf},
                nitori_hetero::List,
                request::NodeRequest,
                structure::KeyAddress,
            };
            use ::sakuya_wire_v1::transport_parameters::TransportParameterSlots;
            use $crate::{
                clock::{ConnectionChoices, InstantOf, LinkIdOf},
                role::{LinkPathRole, LinkPathRoleChanged},
                share::PathKey,
                v1::{
                    CloseCauseOf, CryptoReceiveBufferOf, CryptoSendBufferOf, EventsOf, MakerChoices,
                    Part as V1, Side,
                    aead_usage::AeadUsage,
                    application_handles::connection::ConnectionHandleStateOf,
                    advancing::{ConnectionExporter, cancel_driver::HandshakeCancellation},
                    amplification::AntiAmplification,
                    close::CloseReasonRecord,
                    close_packet::ClosePacket,
                    close_request::DatagramAcceptance,
                    common_choices::V1Choices,
                    component_events::{AckPendingChanged, CongestionChanged, RetryReceived},
                    confirmation::HandshakeConfirmation,
                    connection_ids::{
                        ConnectionIdsOf, InitialDestinationConnectionIds, LinkPathResetTokenRegistrar,
                        LocalConnectionIdIssuer, LocalConnectionIdUsedByPeer, PeerHandshakeConnectionId, ResetTokenRegistrarOf,
                    },
                    crypto::{CryptoReceiver, send::CryptoSender},
                    ecn::LinkPathEcnState,
                    events::ConnectionEventSink,
                    input::LogicalPathInput,
                    keys::{HandshakeKeys, InitialKeys, OneRttKeys, PacketProtectionBackend},
                    idle::IdleTimeout,
                    key_phase::KeyPhaseNumbers,
                    link::{LinkClone, LinkFacts},
                    loss_detection::RecoveryLossDetection,
                    migration::rules::{ConnectionMigrationOf, LinkPathMigrationOf},
                    operations::{
                        AckRangeLimit, ConnectionIdTimer, ConnectionRecoveryFactory, ExporterOf, LinkPathExpiry, LossTimeChanged, LossTimer, PathAckObligations, PathReceiveJournals,
                        PathResetSignal, PreferredAddressMigration, RecoveryCongestion, RecoveryPmtu, RecoveryRtt, RecoveryThresholds,
                        SendIntentsUnfulfilled,
                    },
                    parameters::{LocalTransportParameters, PeerTransportParameters},
                    path_validation::PathValidationOf,
                    path_response::PendingPathResponse,
                    pmtu_probe::PendingPmtuProbe,
                    pto::ProbeTimeout,
                    recovery::{
                        CongestionPartOf, LinkPathCongestionState, PmtuOf, RecoveryFactoryOf,
                        RecoveryPeerLimits, RttOf, projection::{CongestionDeadlineChanged, CongestionTimer, FeedbackJournals as PathSendJournalsOf, ProbeTimeoutInputsChanged, RemoveRejectedEarlyData, RetireRecoverySpace},
                    },
                    send::PendingProbePings,
                    send_planning::{
                        DriverLinkPathPlannerOf, PublisherOf, SendStrategyCore, SendStrategyOf,
                        SendStrategyPublisher,
                    },
                    sending::LinkPathSendingLimits,
                    spaces::{PacketNumbers, RetirePathSpace},
                    state_choices::{AckObligationOf, StateMakerChoices, StateSide},
                    streams::native_set::DriverStreamSetOf,
                    zero_rtt_rejection::ZeroRttRejection,
                },
            };
            type PathAckObligationsOf<T> = PathAckObligations<InstantOf<T>, AckObligationOf<T>>;
            type Q = $q;
            type Choices = $choices;
            type Protocol = $parts;
            type Root = $crate::kind::Connection<Choices, Protocol>;
            type Established = $crate::kind::Established<Choices, Protocol>;
            type Entry = $crate::kind::LinkEntry<Choices, Protocol>;
            type Path = $crate::kind::LogicalPath<Choices, Protocol>;
            type Link = $crate::kind::LinkPath<Choices, Protocol>;
            type Recovery = $crate::kind::Recovery<Choices, Protocol>;
            type Crypto = <Choices as StateMakerChoices>::Crypto;
            type Receiver = <Choices as MakerChoices>::Receiver;
            type OwnZeroRttKeysOf<T> = <<T as V1Choices>::Side as StateSide>::OwnZeroRttKeys<
                <T as StateMakerChoices>::Crypto, InstantOf<T>,
            >;
            type SideChoice = <Choices as V1Choices>::Side;
            type Transport = <Choices as ConnectionChoices>::Link;
            type V1Owner = $crate::part::DriverPart<V1, Choices, Protocol>;
            type TimerPart = nitori_driver_timer::Part<Q>;

            $($check)*

            $(
                $crate::__v1_bind_path_inputs! { @loan [$plan] [$kind] [$($needs)*] $extensions $reactions }

                impl ScopedOperation<Q, $kind> for $plan {
                    type View<'a> = View<'a, $($needs)*, <Self as BindLoan<Q, $kind, $($needs)*>>::Position>;

                    fn lend<R>(
                        root: RootMut<'_, Q>,
                        at: &KeyAddress<Root, $kind>,
                        context: &mut ContextOf<Q>,
                        f: impl for<'a> FnOnce(Self::View<'a>) -> R,
                    ) -> Option<R> {
                        <Self as BindLoan<Q, $kind, $($needs)*>>::bind(root, at, context, f)
                    }
                }
            )*
        };
    };
    (@parts $q:ty, $choices:ty, $parts:ty; $extensions:tt; $($loans:tt)*) => {
        $crate::__v1_bind_path_inputs! { @parts $q, $choices, $parts; $extensions; reactions []; $($loans)* }
    };
    (@loan [$plan:ident] [$kind:ident] [$($needs:tt)*]
        [$($owner:ty => [$($fields:tt)*]),* $(,)?] $reactions:tt
    ) => {
        ::nitori_driver::__migration_lend! {
            tree {
                [$plan] on [$kind] needs [$($needs)*];
                layout {
                    impl for Q: Root, ClockOf<Q>, $crate::kind::ConnectionPriority;
                    parts [V1Owner, TimerPart $(, $owner)*];
                    views {
                        RootView for Root;
                        EstablishedView for Established under Root;
                        EntryView for Entry under Root key LinkIdOf<Choices>;
                        PathView for Path under Root key PathKey<Protocol>;
                        LinkView for Link under Path key LinkIdOf<Choices>;
                        RecoveryView for Recovery under Link;
                    }
                    locators {
                        [LinkClone<Transport>] on [Entry]
                            => |_, from| $crate::kind::link_entry_at::<Choices, Protocol>(from);
                        [PacketNumbers] on [Path] => |_, from| {
                            let path = child_key_step::<Root, Path, _>(from)
                                .expect("PacketNumbers requires the borrow origin to be a logical path or one of its descendants");
                            KeyAddress::<Root, Root>::child::<Path, _>(path.key.clone())
                        };
                        [LinkPathRole<InstantOf<Choices>>] on [Link] => |_, from| {
                            let path = child_key_step::<Root, Path, _>(from)
                                .expect("the borrow origin must be below a logical path");
                            let link = child_key_step::<Path, Link, _>(path.below)
                                .expect("the borrow origin must be at or below a link path");
                            KeyAddress::<Root, Root>::below::<Path, _, _>(
                                path.key.clone(), KeyAddress::<Path, Path>::child::<Link, _>(link.key.clone()),
                            )
                        };
                        [HandshakeConfirmation] on [Root] => |_, _| KeyAddress::<Root, Root>::here();
                    }
                }
                fields [V1Owner: [
                    Root: [
                        handshake_cancellation: HandshakeCancellation,
                        connection_exporter: ConnectionExporter<ExporterOf<Choices>>,
                        handle_state: ConnectionHandleStateOf<Choices, Protocol>,
                        handshake_confirmation: HandshakeConfirmation,
                        peer_transport_parameters: PeerTransportParameters<TransportParameterSlots<Protocol>>,
                        local_transport_parameters: LocalTransportParameters<V1>,
                        close_reason: CloseReasonRecord<CloseCauseOf<Choices, Protocol>>,
                        link_path_sending_limits: LinkPathSendingLimits,
                        recovery_peer_limits: RecoveryPeerLimits,
                        recovery_factory: ConnectionRecoveryFactory<RecoveryFactoryOf<Choices, Protocol>>,
                        recovery_thresholds: RecoveryThresholds,
                        idle_timeout: IdleTimeout<InstantOf<Choices>>,
                        aead_usage: AeadUsage,
                        ack_range_limit: AckRangeLimit,
                        initial_keys: InitialKeys<<Choices as StateMakerChoices>::Crypto>,
                        handshake_keys: HandshakeKeys<<Choices as StateMakerChoices>::Crypto>,
                        own_zero_rtt_keys: OwnZeroRttKeysOf<Choices>,
                        keys: OneRttKeys<<Choices as StateMakerChoices>::Crypto, InstantOf<Choices>>,
                        events: ConnectionEventSink<EventsOf<Choices, Protocol>>,
                        local_connection_id_issuer: LocalConnectionIdIssuer<<Choices as StateMakerChoices>::ConnectionIdIssuer>,
                        initial_destination_connection_ids: InitialDestinationConnectionIds,
                        peer_handshake_connection_id: PeerHandshakeConnectionId,
                        packet_protection: PacketProtectionBackend<Crypto>,
                        side_state: <SideChoice as Side>::Own,
                        new_tokens: <SideChoice as StateSide>::NewTokens,
                        crypto_receiver: CryptoReceiver<CryptoReceiveBufferOf<Choices>>,
                        crypto_sender: CryptoSender<CryptoSendBufferOf<Choices>>,
                        datagram_acceptance: DatagramAcceptance,
                        send_strategy: SendStrategyCore<SendStrategyOf<Choices, Protocol>>,
                        send_strategy_publisher: SendStrategyPublisher<PublisherOf<Choices, Protocol>>,
                    ],
                    Established: [
                        stream_set: DriverStreamSetOf<Choices, Protocol>,
                    ],
                    Entry: [
                        link_clone: LinkClone<Transport>,
                        link_facts: LinkFacts,
                        anti_amplification: AntiAmplification,
                    ],
                    Path: [
                        key_phase_numbers: KeyPhaseNumbers,
                        packet_numbers: PacketNumbers,
                        ack_obligations: PathAckObligationsOf<Choices>,
                        zero_rtt_rejection: ZeroRttRejection,
                        connection_id_timer: ConnectionIdTimer<InstantOf<Choices>>,
                        connection_ids: ConnectionIdsOf<Choices>,
                        preferred_address_migration: PreferredAddressMigration<LinkIdOf<Choices>>,
                        path_input: LogicalPathInput<<Choices as ConnectionChoices>::Link, <Choices as MakerChoices>::Receiver>,
                        reset_signal: PathResetSignal,
                        receive_journals: PathReceiveJournals<InstantOf<Choices>>,
                        send_journals: PathSendJournalsOf<Choices, Protocol>,
                        migration: ConnectionMigrationOf<Choices>,
                    ],
                    Link: [
                        expiry: LinkPathExpiry<InstantOf<Choices>>,
                        role: LinkPathRole<InstantOf<Choices>>,
                        migration: LinkPathMigrationOf<Choices>,
                        local_connection_id_used_by_peer: LocalConnectionIdUsedByPeer,
                        path_validation: PathValidationOf<Choices>,
                        pending_path_response: PendingPathResponse,
                        close_packet: ClosePacket,
                        pending_pmtu_probe: PendingPmtuProbe,
                        planner: DriverLinkPathPlannerOf<Choices, Protocol>,
                        reset_token_registrar: LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<Choices>>,
                        pending_probe_pings: PendingProbePings,
                    ],
                    Recovery: [
                        rtt: RecoveryRtt<RttOf<Choices, Protocol>>,
                        congestion: RecoveryCongestion<CongestionPartOf<Choices, Protocol>>,
                        pmtu: RecoveryPmtu<PmtuOf<Choices, Protocol>, InstantOf<Choices>>,
                        link_path_congestion: LinkPathCongestionState<InstantOf<Choices>>,
                        ecn: LinkPathEcnState<InstantOf<Choices>>,
                        loss_detection: RecoveryLossDetection<Choices, Protocol>,
                        probe_timeout: ProbeTimeout<InstantOf<Choices>>,
                        congestion_timer: CongestionTimer<InstantOf<Choices>>,
                        loss_timer: LossTimer<InstantOf<Choices>>,
                    ],
                ], TimerPart: [Root: [
                    timers: nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>
                ]] $(, $owner: [$($fields)*])*];
                reactions $reactions;
            }
        }
    };
}

/// Assemble a send phase's arguments inside its declared loan.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_send_loan {
    (@filter $q:ty, $kind:ty; $plan:ident from $inputs:ident;
        [$lt:lifetime => $view:ty] |$fields:pat_param, $run:ident| $body:block
    ) => {
        $crate::__v1_send_loan! {
            @adapt [.flatten()] $q, $kind; $plan from $inputs;
            [$lt => $view] |$fields, $run| $body
        }
    };
    ($q:ty, $kind:ty; $plan:ident from $inputs:ident;
        [$lt:lifetime => $view:ty] |$fields:pat_param, $run:ident| $body:block
    ) => {
        $crate::__v1_send_loan! {
            @adapt [] $q, $kind; $plan from $inputs;
            [$lt => $view] |$fields, $run| $body
        }
    };
    (@adapt [$($finish:tt)*] $q:ty, $kind:ty; $plan:ident from $inputs:ident;
        [$lt:lifetime => $view:ty] |$fields:pat_param, $run:ident| $body:block
    ) => {
        #[doc(hidden)]
        struct $plan;

        impl ::nitori_driver::driver::ScopedOperation<$q, $kind> for $plan {
            type View<$lt> = $view;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<::nitori_driver::call::RootOf<$q>, $kind>,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                $run: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                <$inputs as ::nitori_driver::driver::ScopedOperation<$q, $kind>>::lend(
                    root, at, context, |$fields| $body,
                )$($finish)*
            }
        }

        impl ::nitori_driver::driver::PlanDepth<$q, $kind> for $plan {
            const DEPTH: usize = 1 + <$inputs as ::nitori_driver::driver::PlanDepth<$q, $kind>>::DEPTH;
        }
    };
}

/// Keep a live address for a consumer that can repeat or skip short loans.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_loan_scope {
    ($q:ty, $root:ty, $kind:ty; $vis:vis $plan:ident, $loan:ident; depth [$depth:expr]) => {
        #[doc(hidden)]
        $vis struct $plan;

        $crate::__v1_bind_loan_scope!(@plan $q, $root, $kind; $plan, $vis $loan; depth [$depth]);
    };
    (@plan $q:ty, $root:ty, $kind:ty; $plan:ty, $vis:vis $loan:ident; depth [$depth:expr]) => {
        #[doc(hidden)]
        $vis struct $loan<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
            at: ::nitori_driver::structure::KeyAddress<$root, $kind>,
            context: &'a mut ::nitori_driver::call::ContextOf<$q>,
        }

        impl ::nitori_driver::driver::ScopedOperation<$q, $kind> for $plan {
            type View<'a> = $loan<'a>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<$root, $kind>,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                consume: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                ::nitori_driver::structure::resolve_node(&root, at.route())?;
                Some(consume($loan { root, at: at.clone(), context }))
            }
        }

        impl ::nitori_driver::driver::PlanDepth<$q, $kind> for $plan {
            const DEPTH: usize = $depth;
        }
    };
}
