//! The v1 logical path's named construction plan.

/// Lends the fields used to build paths and update their connection IDs.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_path_loans {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            WakePlannerAtLink on Link: [List![Mut<DriverLinkPathPlannerOf<Choices, Protocol>>]];
            WakePlannerAtRecovery on Recovery: [List![Mut<DriverLinkPathPlannerOf<Choices, Protocol>>]];
            StartAckTimerInputs on Path: [List![
                Mut<PathAckObligationsOf<Choices>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                WakerOf<PathAckObligationsOf<Choices>>,
            ]];
        }
        $crate::__v1_bind_path_loans! { @planner_reaction $q, $choices, $parts, LinkPath;
            ProbePingsChangedReaction => ProbePingsChanged,
            PathResponsePendingChangedReaction => PathResponsePendingChanged,
        }
        $crate::__v1_bind_path_loans! { @planner_reaction $q, $choices, $parts, Recovery;
            CongestionChangedReaction => CongestionChanged,
        }
        $crate::__v1_bind_path_loans! { @bind $q, $choices, $parts;
            BuildEntryInputs on Root needs [List![
                Mut<FirstLinkStart>, Ref<AntiAmplificationFactor>, Mut<FirstFlightStart<Choices>>
            ]];
            BuildPathInputs on Root needs [List![
                Mut<InitialPathReceiver<Receiver>>, Ref<LogicalPathReceivingLimits>,
                Mut<FirstFlightStart<Choices>>, Ref<DestinationConnectionIdConfig<DestinationConnectionIdConfigOf<Choices>>>,
                Ref<LocalTransportParameters<V1>>, Ref<FirstLocalConnectionId>,
                Ref<InitialDestinationConnectionIds>, Mut<LocalConnectionIdIssuer<Issuer>>,
                Mut<PeerHandshakeConnectionId>, Ref<InitialKeys<Crypto>>, Ref<HandshakeKeys<Crypto>>,
                Ref<RecoveryThresholds>
            ]];
            BuildLinkPathInputs on Path needs [List![
                Ref<ConnectionResetTokenRegistry<Registry>>, Ref<PathResetSignal>,
                Mut<SendStrategyCore<SendStrategyOf<Choices, Protocol>>>
            ]];
            BuildRecoveryInputs on Root needs [List![
                Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<Choices, Protocol>>>,
                Ref<InitialKeys<Crypto>>, Ref<HandshakeKeys<Crypto>>
            ]];
            ConfigurePreferredAddressInputs on Root needs [List![
                Mut<LocalConnectionIdIssuer<Issuer>>, Ref<FirstLocalConnectionId>,
                Mut<LocalTransportParameters<V1>>
            ]];
            NoteLinkStartInputs on LinkPath needs [List![
                Mut<LinkPathMigrationOf<Choices>>, Clock<LentClock>
            ]];
            AwaitPreferredValidationInputs on LinkPath needs [List![
                Mut<PreferredAddressMigration<LinkIdOf<Choices>>>,
                OwnKey<LinkIdOf<Choices>>, Mut<LinkPathMigrationOf<Choices>>
            ]];
            ReleaseEndedLinkInputs on LinkPath needs [List![
                OwnKey<LinkIdOf<Choices>>, Requests<NodeRequest<Root, Root>>
            ]];
            DestinationConnectionIdFields on Path needs [Mut<ConnectionIdsOf<Choices>>];
            LocalConnectionIdFields on Path needs [List![
                Mut<ConnectionIdsOf<Choices>>, Mut<LocalConnectionIdIssuer<Issuer>>
            ]];
            ReadConnectionIdRetirementPto on Path needs [List![
                Ref<RecoveryThresholds>, Ref<RecoveryPeerLimits>, Ref<IdleTimeout<InstantOf<Choices>>>,
                Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<Choices, Protocol>>>>
            ]];
            ConnectionIdDeadlineFields on Path needs [List![
                Mut<ConnectionIdTimer<InstantOf<Choices>>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Composition>, nitori_driver::call::PriorityOf<Composition>>>,
                WakerOf<ConnectionIdTimer<InstantOf<Choices>>>,
                Clock<LentClock>, Ref<ConnectionIdsOf<Choices>>
            ]];
            ConnectionIdTimerInputs on Path needs [List![
                Mut<ConnectionIdTimer<InstantOf<Choices>>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Composition>, nitori_driver::call::PriorityOf<Composition>>>,
                WakerOf<ConnectionIdTimer<InstantOf<Choices>>>,
                Clock<LentClock>, Mut<ConnectionIdsOf<Choices>>, Mut<LocalConnectionIdIssuer<Issuer>>
            ]];
            AddLinkConnectionIdFields on LinkPath needs [List![
                Mut<LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<Choices>>>,
                Mut<ConnectionIdsOf<Choices>>, OwnKey<LinkIdOf<Choices>>
            ]];
        }
    };
    (@planner_reaction $q:ty, $choices:ty, $parts:ty, $kind:ident;
        $($plan:ident => $point:ident),+ $(,)?
    ) => {
        const _: () = {
            use ::nitori_driver::{
                driver::{ReactionPlan, check_reactions},
                need::EmptyPos,
                nitori_hetero::{List, list, list_pat},
                react::Reaction,
            };
            use $crate::v1::{component_events::{$($point),+}, operations::WakeLinkPlanner};
            type Planner = $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>;
            type Kind = $crate::kind::$kind<$choices, $parts>;
            type Wake = WakeLinkPlanner<$choices, $parts>;
            $(
                const _: fn() = check_reactions::<$q, Kind, $point, List![Wake]>;
                impl ReactionPlan for $plan {
                    type Point = $point;
                    type Loan<'a> = List![&'a mut Planner];

                    fn run(list_pat![planner]: &mut Self::Loan<'_>, (): ()) {
                        <Wake as Reaction<$point>>::run::<EmptyPos>(list![&mut **planner], ());
                    }
                }
            )+
        };
    };
    (
        @bind $q:ty, $choices:ty, $parts:ty;
        $($plan:ident on $kind:ident needs [$($needs:tt)*];)*
    ) => {
        $(struct $plan;)*
        const _: () = {
            use ::nitori_driver::{
                need::{Clock, Mut, OwnKey, Ref, Requests, Under, WakerOf},
                nitori_hetero::List,
                request::NodeRequest,
            };
            use $crate::{
                clock::{ConnectionChoices, InstantOf, LinkIdOf}, share::PathKey,
                v1::{
                    Part as V1, MakerChoices,
                    amplification::AntiAmplificationFactor,
                    confirmation::HandshakeConfirmation,
                    connection_ids::{
                        ConnectionIdsOf, ConnectionResetTokenRegistry, DestinationConnectionIdConfig,
                        DestinationConnectionIdConfigOf, FirstLocalConnectionId,
                        InitialDestinationConnectionIds, LinkPathResetTokenRegistrar, LocalConnectionIdIssuer, PeerHandshakeConnectionId,
                        ResetTokenRegistrarOf,
                    },
                    first_flight::FirstFlightStart,
                    idle::IdleTimeout,
                    input::{InitialPathReceiver, LogicalPathReceivingLimits},
                    keys::{HandshakeKeys, InitialKeys},
                    link::FirstLinkStart,
                    migration::rules::LinkPathMigrationOf,
                    operations::{
                        ConnectionIdDeadlinesChanged, ConnectionIdTimer, ConnectionRecoveryFactory, PathResetSignal,
                        PreferredAddressMigration, RecoveryRtt, RecoveryThresholds, RefreshConnectionIdTimer,
                    },
                    parameters::LocalTransportParameters,
                    recovery::{RecoveryFactoryOf, RecoveryPeerLimits, RttOf},
                    send_planning::{SendStrategyCore, SendStrategyOf},
                    state_choices::StateMakerChoices,
                },
            };

            type Composition = $q;
            type Choices = $choices;
            type Protocol = $parts;
            type Root = $crate::kind::Connection<Choices, Protocol>;
            type Path = $crate::kind::LogicalPath<Choices, Protocol>;
            type LinkPath = $crate::kind::LinkPath<Choices, Protocol>;
            type Recovery = $crate::kind::Recovery<Choices, Protocol>;
            type Owner = $crate::part::DriverPart<V1, Choices, Protocol>;
            type Timer = nitori_driver_timer::Part<Composition>;
            type LentClock = <Choices as ConnectionChoices>::Clock;
            type Crypto = <Choices as StateMakerChoices>::Crypto;
            type Issuer = <Choices as StateMakerChoices>::ConnectionIdIssuer;
            type Receiver = <Choices as MakerChoices>::Receiver;
            type Registry = <Choices as StateMakerChoices>::ResetTokenRegistry;

            const _: fn() = ::nitori_driver::driver::check_reactions::<
                Composition, Path, ConnectionIdDeadlinesChanged, List![RefreshConnectionIdTimer<Choices>]
            >;

            $(
                ::nitori_driver::__migration_lend! {
                    tree {
                        [$plan] on [$kind] needs [$($needs)*];
                        layout {
                            impl for Composition: Root, LentClock, $crate::kind::ConnectionPriority;
                            parts [Owner, Timer];
                            views {
                                RootView for Root;
                                PathView for Path under Root key PathKey<Protocol>;
                                LinkView for LinkPath under Path key LinkIdOf<Choices>;
                                RecoveryView for Recovery under LinkPath;
                            }
                        }
                        fields [Owner: [
                            Root: [
                                anti_amplification_factor: AntiAmplificationFactor,
                                handshake_confirmation: HandshakeConfirmation,
                                initial_path_receiver: InitialPathReceiver<Receiver>,
                                logical_path_receiving_limits: LogicalPathReceivingLimits,
                                first_flight: FirstFlightStart<Choices>,
                                first_link: FirstLinkStart,
                                first_local_connection_id: FirstLocalConnectionId,
                                local_connection_id_issuer: LocalConnectionIdIssuer<Issuer>,
                                destination_connection_id_config: DestinationConnectionIdConfig<DestinationConnectionIdConfigOf<Choices>>,
                                reset_token_registry: ConnectionResetTokenRegistry<Registry>,
                                initial_destination_connection_ids: InitialDestinationConnectionIds,
                                peer_handshake_connection_id: PeerHandshakeConnectionId,
                                local_transport_parameters: LocalTransportParameters<V1>,
                                initial_keys: InitialKeys<Crypto>,
                                handshake_keys: HandshakeKeys<Crypto>,
                                recovery_factory: ConnectionRecoveryFactory<RecoveryFactoryOf<Choices, Protocol>>,
                                recovery_thresholds: RecoveryThresholds,
                                recovery_peer_limits: RecoveryPeerLimits,
                                idle_timeout: IdleTimeout<InstantOf<Choices>>,
                                send_strategy: SendStrategyCore<SendStrategyOf<Choices, Protocol>>,
                            ],
                            Path: [
                                connection_ids: ConnectionIdsOf<Choices>,
                                connection_id_timer: ConnectionIdTimer<InstantOf<Choices>>,
                                reset_signal: PathResetSignal,
                                preferred_address_migration: PreferredAddressMigration<LinkIdOf<Choices>>,
                            ],
                            LinkPath: [
                                migration: LinkPathMigrationOf<Choices>,
                                reset_token_registrar: LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<Choices>>,
                            ],
                            Recovery: [rtt: RecoveryRtt<RttOf<Choices, Protocol>>],
                        ], Timer: [Root: [
                            timers: nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Composition>, nitori_driver::call::PriorityOf<Composition>>
                        ]]];
                    }
                }

                impl ::nitori_driver::driver::ScopedOperation<Composition, $kind> for $plan {
                    type View<'a> = ::nitori_driver::need::View<
                        'a, $($needs)*,
                        <Self as ::nitori_driver::call::BindLoan<Composition, $kind, $($needs)*>>::Position,
                    >;
                    fn lend<R>(
                        root: ::nitori_driver::call::RootMut<'_, Composition>,
                        at: &::nitori_driver::structure::KeyAddress<Root, $kind>,
                        context: &mut ::nitori_driver::call::ContextOf<Composition>,
                        f: impl for<'a> FnOnce(Self::View<'a>) -> R,
                    ) -> Option<R> {
                        <Self as ::nitori_driver::call::BindLoan<Composition, $kind, $($needs)*>>::bind(
                            root, at, context, f,
                        )
                    }
                }
            )*
        };
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_logical_path_construction {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($composition:ty, $choices:ty, $parts:ty, $row:ty, $storage:ident)
    ) => {
        $($callback)+! {
            $($state)* => [
                build child [BuildLogicalPath] on [$crate::kind::LogicalPath<$choices, $parts>] {
                    |root, _at, start, args, context| {
                        use ::nitori_driver::{
                            call::PartsOf,
                            component::Build,
                            driver::ScopedOperation,
                            nitori_hetero::{list_pat, list::List0},
                            need::EmptyPos,
                            structure::KeyAddress,
                        };
                        use $crate::v1::LogicalPathSlots;

                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        type Owner = $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>;
                        type DriverParts = PartsOf<$composition>;

                        let own = ::nitori_driver::component::part_args::<Owner, DriverParts>(args)
                            .expect("the composition declares the v1 part");
                        <BuildPathInputs as ScopedOperation<$composition, Root>>::lend(
                            root, &KeyAddress::here(), context,
                            |list_pat![
                                receiver, limits, first_flight, config, parameters, first_local, initial_ids,
                                issuer, peer_handshake, initial_keys, handshake_keys, recovery_thresholds
                            ]| {
                                let input = <<$row as LogicalPathSlots>::path_input as
                                    Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                        start, own, args,
                                        ::nitori_driver::nitori_hetero::list![
                                            receiver,
                                            limits,
                                            &mut *first_flight,
                                        ],
                                    );
                                let connection_ids = <<$row as LogicalPathSlots>::connection_ids as
                                    Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                        start, own, args,
                                        ::nitori_driver::nitori_hetero::list![
                                            config,
                                            parameters,
                                            first_local,
                                            initial_ids,
                                            issuer,
                                            &mut *first_flight,
                                            peer_handshake,
                                        ],
                                    );
                                let key_phase_numbers = <<$row as LogicalPathSlots>::key_phase_numbers as
                                    Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                        start, own, args, List0,
                                    );
                                let packet_numbers = <<$row as LogicalPathSlots>::packet_numbers as
                                    Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                        start, own, args,
                                        ::nitori_driver::nitori_hetero::list![initial_keys, handshake_keys],
                                    );
                                let receive_journals = <<$row as LogicalPathSlots>::receive_journals as
                                    Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                        start, own, args,
                                        ::nitori_driver::nitori_hetero::list![
                                            initial_keys,
                                            handshake_keys,
                                            &mut *first_flight,
                                        ],
                                    );
                                let ack_obligations = <<$row as LogicalPathSlots>::ack_obligations as
                                    Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                        start, own, args,
                                        ::nitori_driver::nitori_hetero::list![
                                            initial_keys,
                                            handshake_keys,
                                            &mut *first_flight,
                                            parameters,
                                            recovery_thresholds,
                                        ],
                                    );
                                let connection_id_timer = <<$row as LogicalPathSlots>::connection_id_timer as
                                    Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                        start, own, args, List0,
                                    );
                                let migration = <<$row as LogicalPathSlots>::migration as
                                    Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                        start, own, args, List0,
                                    );
                                let send_journals = <<$row as LogicalPathSlots>::send_journals as
                                    Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                        start, own, args,
                                        ::nitori_driver::nitori_hetero::list![initial_keys, handshake_keys],
                                    );
                                let reset_signal = <<$row as LogicalPathSlots>::reset_signal as
                                    Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                        start, own, args, List0,
                                    );
                                let packet_number_space_retirement = <<
                                    $row as LogicalPathSlots
                                >::packet_number_space_retirement as Build<Owner, DriverParts, Path>>::build::<
                                    EmptyPos,
                                >(start, own, args, List0);
                                let zero_rtt_rejection = <<$row as LogicalPathSlots>::zero_rtt_rejection as
                                    Build<Owner, DriverParts, Path>>::build::<EmptyPos>(
                                        start, own, args, List0,
                                    );
                                let preferred_address_migration = <<
                                    $row as LogicalPathSlots
                                >::preferred_address_migration as Build<Owner, DriverParts, Path>>::build::<
                                    EmptyPos,
                                >(start, own, args, List0);

                                $storage::from_fields(
                                    input,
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
                                )
                            },
                        )
                    }
                }
            ]
        }
    };
}
