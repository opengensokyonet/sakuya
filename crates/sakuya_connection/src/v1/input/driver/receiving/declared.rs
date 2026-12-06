//! Declare and consume a complete receive batch for the native v1 part.

/// Binds the v1 receiving call to the composition's choices and contributions.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_declared_receive {
    (
        $name:ident;
        side [$($own:tt)+]; keys [$($early:tt)+];
        frames [$($receiver:tt)+]; feedback [$($feedback:tt)+];
        migration [$($migration:tt)+];
    ) => {
        $crate::__v1_declared_receive! {
            @gen [[] [] [] []];
            $name;
            side [$($own)+]; keys [$($early)+];
            frames [$($receiver)+]; feedback [$($feedback)+];
            migration [$($migration)+];
        }
    };
    (
        @gen [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]];
        $name:ident;
        side [$($own:tt)+]; keys [$($early:tt)+];
        frames [$($receiver:tt)+]; feedback [$($feedback:tt)+];
        migration [$($migration:tt)+];
    ) => {
        $crate::__v1_receive_branches! {
            @gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]];
            $name, DeclaredReceive;
            @scope [Choices];
            reset => [Ref<PathResetSignal>];
            reset_roles => [Under<HandshakeConfirmation, Ref<LinkPathRole<InstantOf<Choices>>>>];
            roles => [EachChild<PacketNumbers, LinkPathRole<InstantOf<Choices>>, Ref<LinkPathRole<InstantOf<Choices>>>>];
            queue => [Mut<LogicalPathInput<<Choices as ConnectionChoices>::Link, <Choices as MakerChoices>::Receiver>>];
            poll_fields => [List![
                Mut<LogicalPathInput<<Choices as ConnectionChoices>::Link, <Choices as MakerChoices>::Receiver>>,
                Ref<InitialKeys<<Choices as StateMakerChoices>::Crypto>>,
                Ref<HandshakeKeys<<Choices as StateMakerChoices>::Crypto>>,
                Ref<OneRttKeys<<Choices as StateMakerChoices>::Crypto, InstantOf<Choices>>>,
                Ref<$($early)+>, Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>,
            ]];
            judge_fields => [List![
                Ref<PeerHandshakeConnectionId>, Ref<OneRttKeys<<Choices as StateMakerChoices>::Crypto, InstantOf<Choices>>>,
                Ref<KeyPhaseNumbers>, Ref<PathReceiveJournals<InstantOf<Choices>>>,
            ]];
            closing => [Cap<CloseConnection<Choices, Protocol>>];
            read_reason => [Ref<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>];
            events => [Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>];
            now => [Clock<<Choices as ConnectionChoices>::Clock>];
            idle => [Mut<IdleTimeout<InstantOf<Choices>>>];
            path_key_read => [OwnKey<PathKey<Protocol>>];
            open_packet => [List![
                Ref<InitialKeys<<Choices as StateMakerChoices>::Crypto>>,
                Ref<HandshakeKeys<<Choices as StateMakerChoices>::Crypto>>,
                Ref<OneRttKeys<<Choices as StateMakerChoices>::Crypto, InstantOf<Choices>>>,
                Ref<$($early)+>, Ref<PathReceiveJournals<InstantOf<Choices>>>,
                Ref<KeyPhaseNumbers>, Ref<PeerHandshakeConnectionId>, Mut<AeadUsage>,
            ]];
            journals => [SequentialNeeds<List![
                Ref<PathReceiveJournals<InstantOf<Choices>>>,
                Mut<KeyPhaseNumbers>,
                List![
                    Mut<PathReceiveJournals<InstantOf<Choices>>>, Ref<AckRangeLimit>, Mut<PathAckObligationsOf<Choices>>,
                    Mut<TimerTable<<Choices as ConnectionChoices>::Clock, ConnectionPriority>>,
                    WakerOf<PathAckObligationsOf<Choices>>,
                ],
            ]>];
            retire_early => [Cap<ReceiveEarlyRetirement<Choices, Protocol, $($early)+>>];
            learn_peer => [List![Mut<PeerHandshakeConnectionId>, Mut<ConnectionIdsOf<Choices>>]];
            destinations_changed => [Fire<DestinationConnectionIdsChanged>];
            address_arrival => [EachChild<PacketNumbers, LinkPathRole<InstantOf<Choices>>, Mut<LinkPathMigrationOf<Choices>>>];
            current_address => [Mut<ConnectionMigrationOf<Choices>>];
            old_address => [List![
                Mut<ConnectionMigrationOf<Choices>>,
                Under<PacketNumbers, List![
                    Ref<LinkPathRole<InstantOf<Choices>>>, Ref<LinkPathMigrationOf<Choices>>,
                ]>,
            ]];
            receive_generation => [List![
                Mut<OneRttKeys<<Choices as StateMakerChoices>::Crypto, InstantOf<Choices>>>,
                Ref<RecoveryPeerLimits>,
            ]];
            generation_changed => [At<HandshakeConfirmation, Fire<OneRttGenerationChanged>>];
            generation_events => [List![Mut<AeadUsage>, Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>]];
            frames => [Cap<$($receiver)+>];
            ack_changed => [Fire<AckPendingChanged>];
            idle_changed => [At<HandshakeConfirmation, Fire<IdleDeadlineChanged>>];
            discard_initial => [List![
                Mut<InitialKeys<<Choices as StateMakerChoices>::Crypto>>,
                Mut<CryptoSender<CryptoSendBufferOf<Choices>>>,
                Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>,
            ]];
            initial_discarded => [At<HandshakeConfirmation, Fire<KeysDiscarded<Initial>>>];
            crypto_output_changed => [At<HandshakeConfirmation, Fire<CryptoOutputChanged>>];
            link_account => [EachChild<
                HandshakeConfirmation, LinkClone<<Choices as ConnectionChoices>::Link>,
                SequentialNeeds<List![
                    List![Mut<AntiAmplification>, Ref<LinkFacts>],
                    List![Mut<AntiAmplification>, Mut<LinkFacts>],
                    Fire<AmplificationCreditChanged>,
                ]>,
            >];
            initial_keys => [Ref<InitialKeys<<Choices as StateMakerChoices>::Crypto>>];
            closing_datagram => [EachChild<PacketNumbers, LinkPathRole<InstantOf<Choices>>,
                SequentialNeeds<List![
                    List![Ref<LinkPathRole<InstantOf<Choices>>>, Mut<ClosePacket>],
                    Fire<ClosePacketChanged>,
                ]>,
            >];
            migration => [Cap<$($migration)+>];
            admission => [List![
                OwnKey<PathKey<Protocol>>, Ref<ConnectionIdsOf<Choices>>,
                Ref<LocalTransportParameters<Part>>, Mut<ConnectionMigrationOf<Choices>>,
                Requests<NodeRequest<kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>>>,
                Requests<NodeRequest<kind::Connection<Choices, Protocol>, kind::LogicalPath<Choices, Protocol>>>,
                Under<PacketNumbers, List![
                    OwnKey<LinkIdOf<Choices>>, Ref<LinkPathRole<InstantOf<Choices>>>,
                    Ref<LinkPathMigrationOf<Choices>>, Ref<LocalConnectionIdUsedByPeer>,
                ]>,
                Under<HandshakeConfirmation, List![OwnKey<LinkIdOf<Choices>>, Ref<LinkFacts>]>,
            ]];
            validate_unprotected_fields => [List![
                Ref<InitialDestinationConnectionIds>, Ref<PeerHandshakeConnectionId>,
                Ref<PacketProtectionBackend<<Choices as StateMakerChoices>::Crypto>>,
            ]];
            retry_journals => [List![OwnKey<PathKey<Protocol>>, Mut<PathSendJournalsOf<Choices, Protocol>>]];
            retry_feedback => [Cap<$($feedback)+>];
            retry_decision => [Mut<$($own)+>];
            retry_install => [List![
                Ref<PacketProtectionBackend<<Choices as StateMakerChoices>::Crypto>>,
                Mut<InitialKeys<<Choices as StateMakerChoices>::Crypto>>,
                Mut<InitialDestinationConnectionIds>, Mut<ConnectionIdsOf<Choices>>,
            ]];
            retry_recovery => [Cap<ReceiveRetryRecovery<Choices, Protocol>>];
            initial_installed => [At<HandshakeConfirmation, Fire<KeysInstalled<Initial>>>];
            announce_retry => [At<HandshakeConfirmation, Fire<RetryReceived>>];
            send_keys_changed => [At<HandshakeConfirmation, Fire<SendKeysChanged>>];
        }

        // The link scopes in this capability bind to LogicalPath's LinkPath
        // store, whose key is LinkIdOf<Choices>.
        fn receive_link_key<T: 'static, K: 'static>(over: &T) -> &K {
            (over as &dyn ::core::any::Any).downcast_ref()
                .expect("the link-path scope uses link identifiers")
        }

        $crate::__v1_declared_receive_queue!(@gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]]);
        $crate::__v1_declared_receive_packet!(@gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]]);
        $crate::__v1_declared_receive_retry!(@gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]]; [$($feedback)+]);
        $crate::__v1_declared_receive_path!(@gen [[$($g_decl_trail)*] [$($g_decl_lead)*] [$($g_args)*] [$($g_args_lead)*]]);
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_declared_receive_retry {
    ([$($feedback:tt)+]) => {
        $crate::__v1_declared_receive_retry!(@gen [[] [] [] []]; [$($feedback)+]);
    };
    (@gen [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]]; [$($feedback:tt)+]) => {
        impl<I: $crate::composition::__private::nitori_driver::need::Pos $($g_decl_lead)*>
            $crate::v1::input::driver::ReceiveRetryPhases<Choices, Protocol>
            for DeclaredReceive<'_, I $($g_args_lead)*>
        {
            fn validate_unprotected<R>(
                &mut self,
                read: impl FnOnce(
                    $crate::composition::__private::nitori_driver::need::View<
                        '_,
                        $crate::v1::input::driver::ValidateUnprotected<Choices>,
                        $crate::composition::__private::nitori_driver::need::EmptyPos,
                    >,
                ) -> R,
            ) -> R {
                self.validate_unprotected_fields(read)
            }

            fn return_retry_frames(
                &mut self,
                over: &$crate::clock::LinkIdOf<Choices>,
                at: $crate::clock::InstantOf<Choices>,
            ) -> Option<::core::time::Duration> {
                use ::sakuya_recovery_v1::{
                    packet_number_space::PacketNumberSpaceKind, send_journals::SentPacketState,
                };
                use $crate::feedback::SummaryFeedback;
                let mut initial = None;
                for space in PacketNumberSpaceKind::ALL {
                    let records = self.retry_journals(|fields| {
                        $crate::v1::input::driver::take_retry_records::<
                            Choices,
                            Protocol,
                            $crate::composition::__private::nitori_driver::need::EmptyPos,
                        >(fields, over, space)
                    });
                    for record in records {
                        if space == PacketNumberSpaceKind::Initial
                            && let SentPacketState::Sent(sent) = record.state
                        {
                            initial = Some(
                                initial.map_or(sent, |first: $crate::clock::InstantOf<Choices>| {
                                    first.min(sent)
                                }),
                            );
                        }
                        if !record.content_handed_back {
                            for summary in &record.summaries {
                                self.retry_feedback(|mut feedback| {
                                    feedback.dispatch(
                                        SummaryFeedback::Lost(summary).into_run(),
                                        (at, space),
                                    );
                                });
                            }
                        }
                    }
                }
                initial.filter(|sent| *sent < at).map(|sent| at - sent)
            }

            fn retry_state<R>(
                &mut self,
                decide: impl FnOnce(&mut $crate::v1::input::driver::RetrySideState<Choices>) -> R,
            ) -> R {
                self.retry_decision(decide)
            }

            fn install_retry(&mut self, source: ::sakuya_wire_v1::connection_id::ConnectionId) {
                self.retry_install(|fields| {
                    $crate::v1::input::driver::install_retry::<
                        Choices,
                        $crate::composition::__private::nitori_driver::need::EmptyPos,
                    >(fields, source)
                });
            }

            fn restart_link_recovery(
                &mut self,
                over: &$crate::clock::LinkIdOf<Choices>,
                initial_rtt: Option<::core::time::Duration>,
            ) {
                self.retry_recovery(|restart| restart(over, initial_rtt));
            }

            fn retry_initial_keys_installed(&mut self) {
                // The receive call holds its live path for the entire Retry batch.
                self.initial_installed(|mut firing| firing.fire(()));
            }

            fn retry_destination_ids_changed(&mut self) {
                // The receive call holds its live path for the entire Retry batch.
                self.destinations_changed(|mut firing| firing.fire(()));
            }

            fn retry_received(&mut self) {
                // The receive call holds its live path for the entire Retry batch.
                self.announce_retry(|mut firing| firing.fire(()));
            }

            fn retry_send_keys_changed(&mut self) {
                // The receive call holds its live path for the entire Retry batch.
                self.send_keys_changed(|mut firing| firing.fire(()));
            }
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_declared_receive_path {
    () => {
        $crate::__v1_declared_receive_path!(@gen [[] [] [] []]);
    };
    (@gen [[$($g_decl_trail:tt)*] [$($g_decl_lead:tt)*] [$($g_args:tt)*] [$($g_args_lead:tt)*]]) => {
        impl<I: Pos $($g_decl_lead)*> $crate::v1::input::driver::ReceivePathPhases<Choices, Protocol>
            for DeclaredReceive<'_, I $($g_args_lead)*>
        {
            fn receive_now(&mut self) -> InstantOf<Choices> {
                self.now(|clock| clock.now())
            }

            fn receive_queue<R>(
                &mut self,
                use_queue: impl FnOnce(&mut $crate::v1::input::driver::PathInput<Choices>) -> R,
            ) -> R {
                self.queue(use_queue)
            }

            fn count_arrival(&mut self, over: &LinkIdOf<Choices>, size: usize) -> bool {
                self.link_account(|mut entries| {
                    entries.with_key(receive_link_key(over), |steps| {
                        let (changed, steps) = steps.next(|list_pat![credit, facts]| {
                            $crate::v1::input::driver::count_received_on_link(credit, facts, size)
                        });
                        if changed {
                            steps.skip().next(|mut firing| firing.fire(()));
                        }
                    }).is_some()
                })
            }

            fn apply_processed(
                &mut self, over: &LinkIdOf<Choices>,
                destination: ::sakuya_wire_v1::connection_id::ConnectionId,
                may_move_peer: bool, at: InstantOf<Choices>,
            ) -> bool {
                self.migration(|mut fields| $crate::v1::migration::rules::native::apply_processed_packet::<
                    Choices, Protocol,
                >(&mut fields, over, destination, may_move_peer, at))
            }

            fn apply_validation(&mut self, at: InstantOf<Choices>) -> Result<
                bool, $crate::v1::migration::rules::PathValidationClose,
            > {
                self.migration(|mut fields| $crate::v1::migration::rules::native::apply_validation::<
                    Choices, Protocol,
                >(&mut fields, at))
            }

            fn request_link_path(
                &mut self, link: <Choices as ConnectionChoices>::Link,
                destination: ::sakuya_wire_v1::connection_id::ConnectionId,
                at: InstantOf<Choices>,
            ) -> bool {
                use $crate::composition::__private::nitori_driver::need::Members as _;
                use $crate::v1::migration::rules::native::{AdmitLinkPath, MigrationPath, RequestLinkPath, request_link_path};
                self.admission(|list_pat![path, ids, parameters, migration, root_requests, path_requests, links, entries]| {
                    let paths = links.iter().map(|(_, list_pat![link, role, migration, used])| MigrationPath {
                        link, role, migration, used,
                        entry: entries.iter().find_map(|(_, list_pat![key, entry])| (key == link).then_some(*entry)),
                    }).collect();
                    request_link_path::<Choices, Protocol, $crate::v1::driver_declarations::DisableActiveMigrationIndex>(
                        RequestLinkPath {
                            admission: AdmitLinkPath { paths, ids, parameters, migration },
                            path, root_requests, path_requests,
                        },
                        link, destination, at,
                    )
                })
            }

            fn validate_after_handshake(&mut self, over: &LinkIdOf<Choices>) {
                if !self.initial_keys($crate::v1::input::driver::receive_can_validate_link::<Choices>) {
                    return;
                }
                self.link_account(|mut entries| {
                    entries.with_key(receive_link_key(over), |steps| {
                        let (changed, steps) = steps.skip().next(|list_pat![credit, facts]| {
                            $crate::v1::input::driver::validate_received_link(credit, facts)
                        });
                        if changed {
                            steps.next(|mut firing| firing.fire(()));
                        }
                    });
                });
            }

            fn note_closing_datagram(&mut self, over: &LinkIdOf<Choices>) {
                self.closing_datagram(|mut paths| {
                    paths.with_key(receive_link_key(over), |steps| {
                        let (changed, steps) = steps.next(|list_pat![role, packet]| {
                            $crate::v1::input::driver::count_closing_arrival(role, packet)
                        });
                        if changed {
                            steps.next(|mut firing| firing.fire(()));
                        }
                    });
                });
            }
        }
    };
}
