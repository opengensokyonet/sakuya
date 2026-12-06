//! Declare the independently borrowed phases of the link sender.

mod closing;
mod phases;

/// Declare the link sender's capability beside a composition, where the
/// concrete side components and contribution owners are known.
/// A phase borrows only its own branch. Starting from a fresh traversal
/// lets the sender choose and repeat phases as each poll requires.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_link_sender {
    ([$q:ty], [$($t:tt)+], [$($p:tt)+], [$($owner:tt)+],
        [$($own:tt)+], [$($tokens:tt)+], [$($early:tt)+] $(,)?
        ; empty_content_before [$([$($empty_before:tt)+]),* $(,)?];
        empty_content_after [$([$($empty_after:tt)+]),* $(,)?];
        empty_writers [$($empty_writers:ty),* $(,)?];
        writer_before [$([$($before:tt)+] [$before_part:ty] $before_writer:tt),*];
        writer_after [$([$($after:tt)+] [$after_part:ty] $after_writer:tt),*];
        retained [$($retained:tt)+];
        $(plan [$plan:ty];)?
    ) => {
        $crate::__v1_link_sender! {
            @gen [[] [] [] []];
            [$q], [$($t)+], [$($p)+], [$($owner)+],
            [$($own)+], [$($tokens)+], [$($early)+];
            empty_content_before [$([$($empty_before)+]),*];
            empty_content_after [$([$($empty_after)+]),*];
            empty_writers [$($empty_writers),*];
            writer_before [$([$($before)+] [$before_part] $before_writer),*];
            writer_after [$([$($after)+] [$after_part] $after_writer),*];
            retained [$($retained)+];
            $(plan [$plan];)?
        }
    };
    (@gen $gen:tt;
        [$q:ty], [$($t:tt)+], [$($p:tt)+], [$($owner:tt)+],
        [$($own:tt)+], [$($tokens:tt)+], [$($early:tt)+] $(,)?
        ; empty_content_before [$([$($empty_before:tt)+]),* $(,)?];
        empty_content_after [$([$($empty_after:tt)+]),* $(,)?];
        empty_writers [$($empty_writers:ty),* $(,)?];
        writer_before [$([$($before:tt)+] [$before_part:ty] $before_writer:tt),*];
        writer_after [$([$($after:tt)+] [$after_part:ty] $after_writer:tt),*];
        retained [$($retained:tt)+];
        $(plan [$plan:ty];)?
    ) => {
        $crate::__v1_link_sender! {
            @find_writer $gen [];
            $(([$($before)+] $before_writer))* $(([$($after)+] $after_writer))*;
            [$q], [$($t)+], [$($p)+], [$($owner)+],
            [$($own)+], [$($tokens)+], [$($early)+];
            empty_content_before [$([$($empty_before)+]),*];
            empty_content_after [$([$($empty_after)+]),*];
            empty_writers [$($empty_writers),*];
            writer_before [$([$($before)+] [$before_part] $before_writer),*];
            writer_after [$([$($after)+] [$after_part] $after_writer),*];
            retained [$($retained)+];
            plan [$($plan)?];
        }
    };
    (@find_writer $gen:tt $writer:tt; ($owner:tt [empty]) $($rest:tt)*) => {
        $crate::__v1_link_sender! { @find_writer $gen $writer; $($rest)* }
    };
    (@find_writer $gen:tt []; ($owner:tt [write $queues:ty]) $($rest:tt)*) => {
        $crate::__v1_link_sender! { @find_writer $gen [$owner [$queues]]; $($rest)* }
    };
    (
        @find_writer $gen:tt [$([$($extra_owner:tt)+] [$queues:ty])?]; ;
        [$q:ty], [$($t:tt)+], [$($p:tt)+], [$($owner:tt)+],
        [$($own:tt)+], [$($tokens:tt)+], [$($early:tt)+];
        empty_content_before $empty_before:tt;
        empty_content_after $empty_after:tt;
        empty_writers $empty_writers:tt;
        writer_before $writer_before:tt;
        writer_after $writer_after:tt;
        retained [$($retained:tt)+];
        plan $plan:tt;
    ) => {
        use $crate::composition::__private::nitori_driver::{
            capability::Capability as SendCapability,
            call::BindLoan as SendBindLoan,
        };

        $crate::__v1_link_sender! {
            @declare $gen [$q], [$($t)+], [$($p)+], [$($owner)+];
            empty_content_before $empty_before;
            empty_content_after $empty_after;
            empty_writers $empty_writers;
            writer_before $writer_before; writer_after $writer_after;
            writer_extension [$([$($extra_owner)+] [$queues])?];
            plan $plan;
            handover_fields: [SequentialNeeds<List![
                Ref<InitialDestinationConnectionIds>,
                List![
                    Ref<LinkPathRole<InstantOf<$($t)+>>>, OwnKey<LinkIdOf<$($t)+>>,
                    Under<HandshakeConfirmation, Ref<LinkClone<<$($t)+ as ConnectionChoices>::Link>>>,
                ],
                List![
                    Ref<InitialKeys<<$($t)+ as StateMakerChoices>::Crypto>>,
                    Ref<HandshakeKeys<<$($t)+ as StateMakerChoices>::Crypto>>,
                    Ref<$($early)+>,
                    Ref<OneRttKeys<<$($t)+ as StateMakerChoices>::Crypto, InstantOf<$($t)+>>>,
                ],
                Clock<<$($t)+ as ConnectionChoices>::Clock>,
                Mut<DatagramAcceptance>,
            ]>];
            read_limits: [Ref<LinkPathSendingLimits>];
            read_state: [List![
                Ref<InitialDestinationConnectionIds>, Ref<LinkPathRole<InstantOf<$($t)+>>>,
                Clock<<$($t)+ as ConnectionChoices>::Clock>,
            ]];
            close: [$crate::composition::__private::nitori_driver::need::Cap<CloseConnection<$($t)+, $($p)+>>];
            seal_facts: [List![
                Under<KeyPhaseNumbers, List![Ref<ClosePacket>, Ref<LinkPathRole<InstantOf<$($t)+>>>]>,
                Under<HandshakeConfirmation, List![
                    Ref<LinkClone<<$($t)+ as ConnectionChoices>::Link>>, Ref<LinkFacts>, Ref<AntiAmplification>,
                ]>,
                Ref<CloseReasonRecord<CloseCauseOf<$($t)+, $($p)+>>>,
                Ref<ConnectionIdsOf<$($t)+>>, Ref<RecoveryPeerLimits>, OwnKey<LinkIdOf<$($t)+>>,
            ]];
            seal_keys: [List![
                Ref<InitialKeys<<$($t)+ as StateMakerChoices>::Crypto>>,
                Ref<HandshakeKeys<<$($t)+ as StateMakerChoices>::Crypto>>,
                Ref<$($early)+>,
                Ref<OneRttKeys<<$($t)+ as StateMakerChoices>::Crypto, InstantOf<$($t)+>>>,
                Ref<PathSendJournalsOf<$($t)+, $($p)+>>, Ref<PacketNumbers>, Ref<HandshakeConfirmation>,
                Ref<$($own)+>, Ref<ConnectionHandleStateOf<$($t)+, $($p)+>>,
                Mut<ConnectionImmediateClosePolicy<ImmediateClosePolicyOf<$($t)+>>>, Mut<AeadUsage>,
            ]];
            reports: [Mut<ConnectionEventSink<EventsOf<$($t)+, $($p)+>>>];
            seal_store: [List![
                Mut<ClosePacket>, Mut<ConnectionIdsOf<$($t)+>>,
                Mut<LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<$($t)+>>>,
            ]];
            close_packet_changed: [Fire<ClosePacketChanged>];
            close_copies_fields: [List![
                Mut<SendStrategyCore<SendStrategyOf<$($t)+, $($p)+>>>,
                Mut<SendStrategyPublisher<PublisherOf<$($t)+, $($p)+>>>,
                Mut<DriverLinkPathPlannerOf<$($t)+, $($p)+>>,
                Ref<ClosePacket>, OwnKey<LinkIdOf<$($t)+>>,
                Under<HandshakeConfirmation, List![Ref<LinkFacts>, Mut<AntiAmplification>]>,
            ]];
            prepare_key: [SequentialNeeds<List![
                List![
                    Mut<OneRttKeys<<$($t)+ as StateMakerChoices>::Crypto, InstantOf<$($t)+>>>,
                    Mut<AeadUsage>, Mut<KeyPhaseNumbers>, Ref<PathSendJournalsOf<$($t)+, $($p)+>>,
                    Ref<HandshakeConfirmation>, Ref<RecoveryThresholds>, Ref<RecoveryPeerLimits>,
                    Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<$($t)+, $($p)+>>>>,
                    Clock<<$($t)+ as ConnectionChoices>::Clock>,
                ],
                Fire<OneRttGenerationChanged>,
            ]>];
            read_datagram_facts: [List![
                OwnKey<LinkIdOf<$($t)+>>, Ref<RecoveryPeerLimits>,
                Ref<LinkPathRole<InstantOf<$($t)+>>>, Ref<HandshakeConfirmation>,
                Under<HandshakeConfirmation, List![
                    Ref<LinkClone<<$($t)+ as ConnectionChoices>::Link>>, Ref<LinkFacts>, Ref<AntiAmplification>,
                ]>,
            ]];
            read_viability: [List![
                Under<HandshakeConfirmation, Ref<LinkPathRole<InstantOf<$($t)+>>>>,
                Under<HandshakeConfirmation, Ref<RecoveryPmtu<PmtuOf<$($t)+, $($p)+>, InstantOf<$($t)+>>>>,
                Under<HandshakeConfirmation, Ref<LinkClone<<$($t)+ as ConnectionChoices>::Link>>>,
            ]];
            read_overheads: [List![
                Ref<ConnectionIdsOf<$($t)+>>, Ref<PacketNumbers>, Ref<PathSendJournalsOf<$($t)+, $($p)+>>,
                Ref<InitialKeys<<$($t)+ as StateMakerChoices>::Crypto>>,
                Ref<HandshakeKeys<<$($t)+ as StateMakerChoices>::Crypto>>,
                Ref<$($early)+>, Ref<OneRttKeys<<$($t)+ as StateMakerChoices>::Crypto, InstantOf<$($t)+>>>,
                Ref<$($own)+>, OwnKey<LinkIdOf<$($t)+>>,
            ]];
            planner: [Mut<DriverLinkPathPlannerOf<$($t)+, $($p)+>>];
            publisher: [Mut<SendStrategyPublisher<PublisherOf<$($t)+, $($p)+>>>];
            pending_pmtu: [Mut<PendingPmtuProbe>];
            fill_fields: [List![
                OwnAddress<KeyAddress<kind::Connection<$($t)+, $($p)+>, kind::LinkPath<$($t)+, $($p)+>>>,
                OwnKey<LinkIdOf<$($t)+>>,
                Mut<DriverLinkPathPlannerOf<$($t)+, $($p)+>>,
                Mut<SendStrategyCore<SendStrategyOf<$($t)+, $($p)+>>>,
                $crate::composition::__private::nitori_driver::capability::PartNeeds<FrameWriters, $q, $($owner)+>,
                // The v1 loan already holds the publisher shared by both writers.
                List![$(Under<HandshakeConfirmation, Mut<$queues>>)?],
                Ref<ClosePacket>, Ref<PacketNumbers>,
                Ref<InitialKeys<<$($t)+ as StateMakerChoices>::Crypto>>,
                Ref<HandshakeKeys<<$($t)+ as StateMakerChoices>::Crypto>>,
                Ref<$($early)+>, Ref<OneRttKeys<<$($t)+ as StateMakerChoices>::Crypto, InstantOf<$($t)+>>>,
                Mut<PathSendJournalsOf<$($t)+, $($p)+>>, Mut<AeadUsage>,
                Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<$($t)+, $($p)+>>>,
                Under<HandshakeConfirmation, List![
                    Mut<RecoveryCongestion<CongestionPartOf<$($t)+, $($p)+>>>,
                    Ref<RecoveryRtt<RttOf<$($t)+, $($p)+>>>,
                    Mut<RecoveryPmtu<PmtuOf<$($t)+, $($p)+>, InstantOf<$($t)+>>>,
                    Mut<LinkPathCongestionState<InstantOf<$($t)+>>>, Mut<LinkPathEcnState<InstantOf<$($t)+>>>,
                ]>,
                Mut<ConnectionEventSink<EventsOf<$($t)+, $($p)+>>>,
                Under<HandshakeConfirmation, List![Ref<LinkFacts>, Mut<AntiAmplification>]>,
                Ref<RecoveryPeerLimits>, Ref<RecoveryThresholds>,
            ]];
            datagram_identity: [List![
                Mut<ConnectionIdsOf<$($t)+>>, Mut<LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<$($t)+>>>,
            ]];
            probe_pings: [Mut<PendingProbePings>];
            validation: [Mut<PathValidationOf<$($t)+>>];
            initial_discard: [List![
                Mut<InitialKeys<<$($t)+ as StateMakerChoices>::Crypto>>, Mut<CryptoSender<CryptoSendBufferOf<$($t)+>>>,
                Mut<ConnectionEventSink<EventsOf<$($t)+, $($p)+>>>,
            ]];
            recovery_fields: [List![
                Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<$($t)+, $($p)+>>>,
                Under<HandshakeConfirmation, List![
                    Mut<RecoveryCongestion<CongestionPartOf<$($t)+, $($p)+>>>,
                    Ref<RecoveryRtt<RttOf<$($t)+, $($p)+>>>,
                    Mut<RecoveryPmtu<PmtuOf<$($t)+, $($p)+>, InstantOf<$($t)+>>>,
                    Mut<LinkPathCongestionState<InstantOf<$($t)+>>>, Mut<LinkPathEcnState<InstantOf<$($t)+>>>,
                ]>,
            ]];
            accept_columns: [List![
                Ref<ZeroRttRejection>, Ref<RecoveryPeerLimits>, Mut<PathSendJournalsOf<$($t)+, $($p)+>>,
                Under<LinkPathRole<InstantOf<$($t)+>>, List![
                    Mut<RecoveryLossDetection<$($t)+, $($p)+>>, Mut<LinkPathEcnState<InstantOf<$($t)+>>>,
                ]>,
                Mut<DatagramAcceptance>, Mut<PacketNumbers>, Mut<PathValidationOf<$($t)+>>,
                Mut<IdleTimeout<InstantOf<$($t)+>>>, Clock<<$($t)+ as ConnectionChoices>::Clock>,
            ]];
            unsent_fields: [List![
                Ref<ZeroRttRejection>, Ref<RecoveryPeerLimits>, Ref<RecoveryThresholds>,
                Under<LinkPathRole<InstantOf<$($t)+>>, Ref<RecoveryRtt<RttOf<$($t)+, $($p)+>>>>,
                Mut<PathSendJournalsOf<$($t)+, $($p)+>>,
                $crate::composition::__private::nitori_driver::need::Cap<
                    ReturnLostFramesInPlace<$($t)+, $($p)+, $q, $($own)+, $($tokens)+, $($retained)+>,
                >,
            ]];
            amplification_notice: [At<LinkClone<<$($t)+ as ConnectionChoices>::Link>, Fire<AmplificationCreditChanged>>];
            destination_connection_ids_changed: [At<PacketNumbers, Fire<DestinationConnectionIdsChanged>>];
            local_connection_ids_changed: [At<PacketNumbers, Fire<LocalConnectionIdsChanged>>];
            cid_deadline_notice: [At<PacketNumbers, Fire<ConnectionIdDeadlinesChanged>>];
            ack_pending_changed: [At<PacketNumbers, Fire<AckPendingChanged>>];
            handshake_done_pending_changed: [At<HandshakeConfirmation, Fire<HandshakeDonePendingChanged>>];
            new_token_pending_changed: [At<HandshakeConfirmation, Fire<NewTokenPendingChanged>>];
            notify_send_intents: [At<HandshakeConfirmation, Fire<SendIntentsChanged>>];
            initial_keys_discarded: [At<HandshakeConfirmation, Fire<KeysDiscarded<Initial>>>];
            crypto_notice: [At<HandshakeConfirmation, Fire<CryptoOutputChanged>>];
            send_keys_changed: [At<HandshakeConfirmation, Fire<SendKeysChanged>>];
            pmtu_deadline_notice: [At<RecoveryRtt<RttOf<$($t)+, $($p)+>>, Fire<PmtuDeadlineChanged>>];
            pmtu_concluded: [At<RecoveryRtt<RttOf<$($t)+, $($p)+>>, Fire<PmtuConcluded>>];
            congestion_deadline_notice: [At<RecoveryRtt<RttOf<$($t)+, $($p)+>>, Fire<CongestionDeadlineChanged>>];
            congestion_changed: [At<RecoveryRtt<RttOf<$($t)+, $($p)+>>, Fire<CongestionChanged>>];
            has_recovery: [Under<LinkPathRole<InstantOf<$($t)+>>, Ref<RecoveryRtt<RttOf<$($t)+, $($p)+>>>>];
            probe_timeout_notice: [At<RecoveryRtt<RttOf<$($t)+, $($p)+>>, Fire<ProbeTimeoutInputsChanged>>];
            idle_deadline_changed: [Fire<IdleDeadlineChanged>];
            validation_timing_changed: [Fire<ValidationTimingChanged>];
            probe_pings_changed: [Fire<ProbePingsChanged>];
            path_response_pending_changed: [Fire<PathResponsePendingChanged>];
            path_challenge_pending_changed: [Fire<PathChallengePendingChanged>];
        }
    };
    (@declare [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]]
        [$q:ty], [$($t:tt)+], [$($p:tt)+], [$($owner:tt)+];
        empty_content_before [$([$($empty_before:tt)+]),*];
        empty_content_after [$([$($empty_after:tt)+]),*];
        empty_writers [$($empty_writers:ty),*];
        writer_before $writer_before:tt; writer_after $writer_after:tt;
        writer_extension $extension_writer:tt;
        plan [$($plan:ty)?];
        $($phase:ident: [$($needs:tt)+];)+
    ) => {
        $crate::__v1_link_sender! { @marker [[$($g_decl_trail)*]] [$q] }

        #[doc(hidden)]
        #[allow(
            clippy::type_complexity,
            reason = "the loan retains the complete send-path phase sequence"
        )]
        pub struct DeclaredSendPathLoan<'t, I: Pos $($g_decl_lead)*>(
            View<'t, <SendPathCapability $($g_args)* as SendCapability>::Needs, I>,
        );

        #[$crate::composition::__private::nitori_driver::export_needs]
        impl<$($g_decl_trail)*> $crate::composition::__private::nitori_driver::capability::Capability for SendPathCapability $($g_args)* {
            type Needs = SequentialNeeds<List![$($($needs)+),+]>;
            type Object<'t, I: Pos> = DeclaredSendPathLoan<'t, I $($g_args_lead)*>;

            fn assemble<'t, I: Pos>(view: View<'t, Self::Needs, I>) -> Self::Object<'t, I> {
                DeclaredSendPathLoan(view)
            }
        }

        macro_rules! __sakuya_declared_sender {
            () => {
                $crate::__v1_link_sender! {
                    @sender_type [$($g_args)*] [$($t)+], [$($p)+]; [$($plan)?]
                }
            };
        }
        macro_rules! __sakuya_send_loan_position {
            () => {
                <<__sakuya_declared_sender!() as SendBindLoan<
                    $q, kind::LinkPath<$($t)+, $($p)+>,
                    $crate::composition::__private::nitori_driver::need::Cap<SendPathCapability $($g_args)*>,
                >>::Position as Pos>::Inner
            };
        }

        impl<$($g_decl_trail)*> DeclaredSendPathLoan<'_, __sakuya_send_loan_position!() $($g_args_lead)*> {
            $crate::__v1_link_sender! { @methods [<__sakuya_send_loan_position!() as Pos>::Inner] [];
                $($phase: [$($needs)+];)+
            }
        }

        $crate::__v1_declared_send_phases! {
            @gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]];
            [$q], [$($t)+], [$($p)+], [$($owner)+];
            empty_content_before [$([$($empty_before)+]),*];
            empty_content_after [$([$($empty_after)+]),*];
            empty_writers [$($empty_writers),*];
            writer_before $writer_before; writer_after $writer_after;
            writer_extension $extension_writer;
        }
        $crate::__v1_declared_send_closing! {
            @gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]];
            [$($t)+], [$($p)+]
        }
    };
    (@marker [[]] [$q:ty]) => {
        #[doc(hidden)]
        pub struct SendPathCapability<Scope = $q>(::core::marker::PhantomData<fn() -> Scope>);
    };
    (@marker [[$($g_decl_trail:tt)+]] [$q:ty]) => {
        #[doc(hidden)]
        pub struct SendPathCapability<$($g_decl_trail)+>(::core::marker::PhantomData<fn() -> Choices>);
    };
    (@sender_type [$($g_args:tt)*] [$($t:tt)+], [$($p:tt)+]; [$plan:ty]) => { $plan };
    (@sender_type [$($g_args:tt)*] [$($t:tt)+], [$($p:tt)+]; []) => {
        $crate::v1::sending::send_path::SendLinkPathWithNeeds<
            $($t)+, $($p)+, SentStateOf<$($t)+, $($p)+>,
            <$($p)+ as $crate::part::PartPosition<$crate::v1::Part>>::Index,
            SendPathCapability $($g_args)*,
        >
    };
    (@methods [$($position:tt)+] [$($skip:tt)*];) => {};
    (@methods [$($position:tt)+] [$($skip:tt)*]; $phase:ident: [$($needs:tt)+]; $($rest:tt)*) => {
        fn $phase<R>(
            &mut self,
            run: impl for<'s> FnOnce(View<'s, $($needs)+, <$($position)+ as Pos>::Head>) -> R,
        ) -> R {
            self.0.reborrow()$($skip)*.next(run).0
        }

        $crate::__v1_link_sender! { @methods [<$($position)+ as Pos>::Tail] [$($skip)* .skip()]; $($rest)* }
    };
}
