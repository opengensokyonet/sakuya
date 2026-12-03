//! Loans of the v1 connection's root state.

/// Binds the fields used in the handshake and at the root's close.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_handshake_inputs {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_handshake_inputs! { @bind $q, $choices, $parts;
            HandshakeExchangeInputs: [SequentialNeeds<List![
                Mut<CryptoReceiver<CryptoReceiveBufferOf<Choices>>>,
                Mut<CryptoSender<CryptoSendBufferOf<Choices>>>,
                List![
                    Ref<FirstLocalConnectionId>,
                    Ref<InitialDestinationConnectionIds>,
                    Mut<LocalTransportParameters<V1>>,
                ],
                List![
                    Ref<PeerHandshakeConnectionId>, Ref<InitialDestinationConnectionIds>,
                ],
            ]>];
            HandshakeCloseRecord: [Mut<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>];
            HandshakeRequests: [Requests<NodeRequest<Root, Root>>];
            HandshakePeerParameters: [List![
                Mut<PeerTransportParameters<TransportParameterSlots<Protocol>>>,
                Mut<RecoveryPeerLimits>,
            ]];
            HandshakeEvents: [List![
                Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>, Clock<ClockOf<Composition>>,
            ]];
            InstallHandshakeKeys: [List![
                Ref<PacketProtectionBackend<Crypto>>, Mut<HandshakeKeys<Crypto>>,
                Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>, Clock<ClockOf<Composition>>,
            ]];
            HandshakeKeyInputs: [SequentialNeeds<List![
                List![
                    Ref<PacketProtectionBackend<Crypto>>, Mut<OwnZeroRttKeysOf<Choices>>,
                    Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>, Clock<ClockOf<Composition>>,
                ],
                List![
                    Ref<PacketProtectionBackend<Crypto>>, Mut<OneRttKeys<Crypto, InstantOf<Choices>>>,
                    Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>, Clock<ClockOf<Composition>>,
                ],
                List![
                    Ref<PacketProtectionBackend<Crypto>>,
                    Mut<OneRttKeys<Crypto, InstantOf<Choices>>>, Mut<OwnZeroRttKeysOf<Choices>>,
                ],
            ]>];
            HandshakeCompletionInputs: [SequentialNeeds<List![
                Mut<ConnectionHandleStateOf<Choices, Protocol>>,
                List![
                    Mut<ConnectionExporter<ExporterOf<Choices>>>, Mut<ConnectionHandleStateOf<Choices, Protocol>>,
                ],
                Under<HandshakeConfirmation, List![
                    Ref<LinkPathRole<InstantOf<Choices>>>, OwnKey<LinkIdOf<Choices>>,
                ]>,
            ]>];
            HandshakeConfirmationState: [Mut<HandshakeConfirmation>];
            HandshakeSideState: [Mut<<SideChoice as Side>::Own>];
            HandshakeNewTokens: [Mut<<SideChoice as StateSide>::NewTokens>];
            RefreshKeyRetirement: [List![
                Mut<OneRttKeys<Crypto, InstantOf<Choices>>>, Ref<RecoveryThresholds>,
                Ref<IdleTimeout<InstantOf<Choices>>>,
                Under<HandshakeConfirmation, Ref<RecoveryRtt<RttOf<Choices, Protocol>>>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Composition>, nitori_driver::call::PriorityOf<Composition>>>,
                WakerOf<OneRttKeys<Crypto, InstantOf<Choices>>>, Clock<ClockOf<Composition>>,
            ]];
            DiscardHandshakeState: [List![
                Mut<HandshakeKeys<Crypto>>, Mut<CryptoSender<CryptoSendBufferOf<Choices>>>,
                Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>, Clock<ClockOf<Composition>>,
            ]];
            ApplicationCloseRequest: [Ref<CloseRequestCell<ApplicationErrorOf<Choices>>>];
            ReadCloseDisposition: [List![Ref<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>, Ref<DatagramAcceptance>]];
            CloseHandleInputs: [List![
                Mut<ConnectionHandleStateOf<Choices, Protocol>>,
                Ref<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
            ]];
            ReportCloseInputs: [List![
                Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>,
                Ref<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
                Clock<ClockOf<Composition>>,
            ]];
            CancelHandshakeInputs: [List![Ref<HandshakeCancellation>]];
            ReleaseExporterInputs: [List![Mut<ConnectionExporter<ExporterOf<Choices>>>]];
        }
    };

    (@bind $q:ty, $choices:ty, $parts:ty; $($plan:ident: [$($needs:tt)*];)*) => {
        $(struct $plan;)*
        #[allow(dead_code, unused_imports, reason = "the plans select the fields they use")]
        const _: () = {
            use ::nitori_driver::{
                call::{BindLoan, ClockOf, ContextOf, RootMut},
                driver::ScopedOperation,
                need::{Clock, Mut, OwnKey, Ref, Requests, SequentialNeeds, Under, View, WakerOf},
                nitori_hetero::List,
                request::NodeRequest,
                structure::KeyAddress,
            };
            use ::sakuya_wire_v1::transport_parameters::TransportParameterSlots;
            use $crate::{
                clock::{InstantOf, LinkIdOf},
                role::LinkPathRole,
                share::PathKey,
                v1::{
                    ApplicationErrorOf, CloseCauseOf, EventsOf, Part as V1, Side,
                    advancing::{ConnectionExporter, cancel_driver::HandshakeCancellation},
                    application_handles::connection::{ConnectionHandleStateOf, ExporterOf},
                    close::CloseReasonRecord,
                    close_request::{CloseRequestCell, DatagramAcceptance},
                    common_choices::V1Choices,
                    confirmation::HandshakeConfirmation,
                    connection_ids::{FirstLocalConnectionId, InitialDestinationConnectionIds, PeerHandshakeConnectionId},
                    crypto::{CryptoReceiver, send::CryptoSender},
                    events::ConnectionEventSink,
                    idle::IdleTimeout,
                    keys::{HandshakeKeys, OneRttKeys, PacketProtectionBackend},
                    operations::{RecoveryRtt, RecoveryThresholds},
                    parameters::{LocalTransportParameters, PeerTransportParameters},
                    recovery::{RecoveryPeerLimits, RttOf},
                    state_choices::{CryptoReceiveBufferOf, CryptoSendBufferOf, StateMakerChoices, StateSide},
                },
            };
            type Composition = $q;
            type Choices = $choices;
            type Protocol = $parts;
            type Root = $crate::kind::Connection<Choices, Protocol>;
            type Path = $crate::kind::LogicalPath<Choices, Protocol>;
            type LinkPath = $crate::kind::LinkPath<Choices, Protocol>;
            type Recovery = $crate::kind::Recovery<Choices, Protocol>;
            type TimerPart = nitori_driver_timer::Part<Composition>;
            type V1Owner = $crate::part::DriverPart<V1, Choices, Protocol>;
            type Crypto = <Choices as StateMakerChoices>::Crypto;
            type SideChoice = <Choices as V1Choices>::Side;
            type OwnZeroRttKeysOf<T> = <<T as V1Choices>::Side as StateSide>::OwnZeroRttKeys<
                <T as StateMakerChoices>::Crypto, InstantOf<T>,
            >;

            $(
                ::nitori_driver::__migration_lend! {
                    tree {
                        [$plan] on [Root] needs [$($needs)*];
                        layout {
                            impl for Composition: Root, ClockOf<Composition>, $crate::kind::ConnectionPriority;
                            parts [V1Owner, TimerPart];
                            views {
                                RootView for Root;
                                PathView for Path under Root key PathKey<Protocol>;
                                LinkView for LinkPath under Path key LinkIdOf<Choices>;
                                RecoveryView for Recovery under LinkPath;
                            }
                        }
                        fields [V1Owner: [
                            Root: [
                                handshake_confirmation: HandshakeConfirmation,
                                handshake_cancellation: HandshakeCancellation,
                                local_transport_parameters: LocalTransportParameters<V1>,
                                peer_transport_parameters: PeerTransportParameters<TransportParameterSlots<Protocol>>,
                                handshake_keys: HandshakeKeys<Crypto>,
                                own_zero_rtt_keys: OwnZeroRttKeysOf<Choices>,
                                keys: OneRttKeys<Crypto, InstantOf<Choices>>,
                                packet_protection: PacketProtectionBackend<Crypto>,
                                crypto_receiver: CryptoReceiver<CryptoReceiveBufferOf<Choices>>,
                                crypto_sender: CryptoSender<CryptoSendBufferOf<Choices>>,
                                first_local_connection_id: FirstLocalConnectionId,
                                initial_destination_connection_ids: InitialDestinationConnectionIds,
                                peer_handshake_connection_id: PeerHandshakeConnectionId,
                                recovery_peer_limits: RecoveryPeerLimits,
                                recovery_thresholds: RecoveryThresholds,
                                idle_timeout: IdleTimeout<InstantOf<Choices>>,
                                close_reason: CloseReasonRecord<CloseCauseOf<Choices, Protocol>>,
                                close_request: CloseRequestCell<ApplicationErrorOf<Choices>>,
                                datagram_acceptance: DatagramAcceptance,
                                handle_state: ConnectionHandleStateOf<Choices, Protocol>,
                                events: ConnectionEventSink<EventsOf<Choices, Protocol>>,
                                side_state: <SideChoice as Side>::Own,
                                new_tokens: <SideChoice as StateSide>::NewTokens,
                                connection_exporter: ConnectionExporter<ExporterOf<Choices>>,
                            ],
                            LinkPath: [role: LinkPathRole<InstantOf<Choices>>],
                            Recovery: [rtt: RecoveryRtt<RttOf<Choices, Protocol>>],
                        ], TimerPart: [Root: [
                            timers: nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Composition>, nitori_driver::call::PriorityOf<Composition>>
                        ]]];
                    }
                }

                impl ScopedOperation<Composition, Root> for $plan {
                    type View<'a> = View<'a, $($needs)*, <Self as BindLoan<Composition, Root, $($needs)*>>::Position>;

                    fn lend<R>(
                        root: RootMut<'_, Composition>,
                        at: &KeyAddress<Root, Root>,
                        context: &mut ContextOf<Composition>,
                        f: impl for<'a> FnOnce(Self::View<'a>) -> R,
                    ) -> Option<R> {
                        <Self as BindLoan<Composition, Root, $($needs)*>>::bind(root, at, context, f)
                    }
                }
            )*
        };
    };
}

/// Keeps the live root and context for consumers that choose successive loans.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_live_root {
    ($q:ty, $kind:ty, $plan:ident, $loan:ident) => {
        #[doc(hidden)]
        pub struct $plan;
        #[doc(hidden)]
        pub struct $loan<'a> {
            root: ::nitori_driver::call::RootMut<'a, $q>,
            at: ::nitori_driver::structure::KeyAddress<::nitori_driver::call::RootOf<$q>, $kind>,
            context: &'a mut ::nitori_driver::call::ContextOf<$q>,
        }

        impl ::nitori_driver::driver::ScopedOperation<$q, $kind> for $plan {
            type View<'a> = $loan<'a>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $kind,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                ::nitori_driver::structure::resolve_node(&root, at.route())?;
                Some(f($loan {
                    root,
                    at: at.clone(),
                    context,
                }))
            }
        }

        impl $loan<'_> {
            fn lend<Plan, R>(&mut self, f: impl for<'a> FnOnce(Plan::View<'a>) -> R) -> R
            where
                Plan: ::nitori_driver::driver::ScopedOperation<$q, $kind>,
            {
                let result = Plan::lend(self.root.reborrow(), &self.at, self.context, f);
                ::nitori_driver::driver::expect_live_plan::<$kind, Plan, _>(result, "root loan")
            }
        }
    };
}
