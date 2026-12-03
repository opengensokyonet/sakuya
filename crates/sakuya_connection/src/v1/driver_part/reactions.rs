//! Reactions to a root close, in the order of the protocol shares.

/// Binds the root close, send-key, and idle-timeout phases.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_closing_reactions {
    ($q:ty, $choices:ty, $parts:ty $(; observe [$($observer:tt)+] [$($reaction:tt)+])?) => {
        $crate::__v1_bind_closing_reactions! { @bind $q, $choices, $parts;
            [$([ $($observer)+ ] => [ $($reaction)+ ])?];
            [
                [$crate::v1::operations::UpdateHandleCloseReason<Choices, Protocol>],
                [$crate::v1::operations::CancelHandshake],
                [$crate::v1::operations::ReleaseExporter<ExporterOf<Choices>>],
                [$crate::v1::operations::ReportCloseReason<Choices, Protocol>],
                [$crate::v1::operations::WakePreferredAddressMigration<Choices, $crate::v1::component_events::CloseReasonWritten>],
                [$crate::v1::operations::RefreshSendStrategy<Choices, Protocol, $crate::v1::component_events::CloseReasonWritten>],
            ];
            [$crate::v1::operations::RefreshSendStrategy<Choices, Protocol, $crate::v1::send_planning::SendKeysChanged>]
        }
    };
    (@bind $q:ty, $choices:ty, $parts:ty;
        [$([$($observer:tt)+] => [$($other:tt)+])?];
        [$([$($close:tt)+],)+];
        [$($keys:tt)+]
    ) => {
        $crate::__v1_bind_path_inputs! { @declare $q, $choices, $parts;
            [$($($observer)+ => [])?];
            reactions [V1Owner: [Root: [
                $($crate::v1::component_events::CloseReasonWritten => $($close)+,)+
                $crate::v1::send_planning::SendKeysChanged => $($keys)+,
            ]] $(, $($observer)+: [Root: [
                $crate::v1::component_events::CloseReasonWritten => $($other)+,
            ]])?];
            checks [
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Root, $crate::v1::component_events::CloseReasonWritten,
                    List![$($($close)+),+ $(, $($other)+)?],
                >;
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Root, $crate::v1::send_planning::SendKeysChanged, List![$($keys)+],
                >;
            ];
            FireClosing on Root: [Fire<$crate::v1::component_events::CloseReasonWritten>];
            FireSendKeysChanged on Root: [Fire<$crate::v1::send_planning::SendKeysChanged>];
            NotifySendKeys on Link: [At<HandshakeConfirmation, Fire<$crate::v1::send_planning::SendKeysChanged>>];
            NotifySendClosing on Link: [At<HandshakeConfirmation, Fire<$crate::v1::component_events::CloseReasonWritten>>];
            NotifyReceiveSendKeys on Path: [At<HandshakeConfirmation, Fire<$crate::v1::send_planning::SendKeysChanged>>];
            pub IdleTimeoutOperation on Root: [SequentialNeeds<List![
                List![
                    Mut<IdleTimeout<InstantOf<Choices>>>,
                    Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                    WakerOf<IdleTimeout<InstantOf<Choices>>>, Clock<ClockOf<Q>>,
                ],
                Mut<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
                Fire<$crate::v1::component_events::CloseReasonWritten>,
                Requests<NodeRequest<Root, Root>>,
            ]>];
            WakeClosingPaths on Root: [Under<HandshakeConfirmation, Mut<PreferredAddressMigration<LinkIdOf<Choices>>>>];
            StartSendStrategyInputs on Root: [List![
                Mut<SendStrategyCore<SendStrategyOf<Choices, Protocol>>>,
                Ref<InitialKeys<<Choices as StateMakerChoices>::Crypto>>,
                Ref<HandshakeKeys<<Choices as StateMakerChoices>::Crypto>>,
                Ref<OwnZeroRttKeysOf<Choices>>,
                Ref<OneRttKeys<<Choices as StateMakerChoices>::Crypto, InstantOf<Choices>>>,
                Ref<HandshakeConfirmation>,
                Ref<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
            ]];
            RefreshClosingStrategy on Root: [List![
                Mut<SendStrategyCore<SendStrategyOf<Choices, Protocol>>>,
                Ref<InitialKeys<<Choices as StateMakerChoices>::Crypto>>,
                Ref<HandshakeKeys<<Choices as StateMakerChoices>::Crypto>>,
                Ref<OwnZeroRttKeysOf<Choices>>,
                Ref<OneRttKeys<<Choices as StateMakerChoices>::Crypto, InstantOf<Choices>>>,
                Ref<HandshakeConfirmation>,
                Ref<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
                Under<HandshakeConfirmation, Mut<DriverLinkPathPlannerOf<Choices, Protocol>>>,
            ]];
        }
    };
}

/// Bind a declared projection as the inputs of a reaction.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_reaction_plan {
    ($q:ty, $kind:ty, $plan:ty, $needs:ty) => {
        impl ::nitori_driver::call::BindLoan<$q, $kind, $needs> for $plan {
            fn bind<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $kind,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(
                    ::nitori_driver::need::View<'a, $needs, ::nitori_driver::need::EmptyPos>,
                ) -> R,
            ) -> Option<R> {
                <Self as ::nitori_driver::driver::ScopedOperation<$q, $kind>>::lend(
                    root, at, context, f,
                )
            }
        }
    };
}

/// Register the reactions fired when the handshake becomes confirmed.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_confirmation_operations {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $discard:ty $(, [$($observer:ident)::+])?)
    ) => {
        $($callback)+! {
            $($state)* => [
                reaction [FireHandshakeConfirmed] [HandshakeConfirmedFiring]
                    point [$crate::v1::component_events::HandshakeConfirmed]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped shares {
                        [$crate::__v1_confirmation_operations]($q, $choices, $parts, $discard)
                        $(, [$($observer)::+](handshake_confirmed))?
                    }
            ]
        }
    };
    (reactions [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty, $discard:ty)) => {
        $($callback)+! {
            $($state)* => [
                [$crate::v1::operations::DiscardHandshake<$choices, $parts, $q>] with [$discard]
                [$crate::v1::operations::RefreshSendStrategy<$choices, $parts, $crate::v1::component_events::HandshakeConfirmed>] with [RefreshClosingStrategy]
                [$crate::v1::operations::WakePreferredAddressMigration<$choices, $crate::v1::component_events::HandshakeConfirmed>] with [WakeClosingPaths]
            ]
        }
    };
}

/// Let the native test driver confirm the handshake in a single driver batch.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_confirm_handshake {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_loan_scope!(
            $q, $crate::kind::Connection<$choices, $parts>, $crate::kind::Connection<$choices, $parts>;
            pub ConfirmHandshake, ConfirmHandshakeLoan;
            depth [1 + <FireHandshakeConfirmed as ::nitori_driver::driver::PlanDepth<
                $q, $crate::kind::Connection<$choices, $parts>,
            >>::DEPTH]
        );

        impl ConfirmHandshakeLoan<'_> {
            /// Confirm once and run the registered confirmation reactions.
            pub fn confirm(&mut self) -> bool {
                use ::nitori_driver::driver::{ScopedOperation, expect_live_plan};
                type Root = $crate::kind::Connection<$choices, $parts>;
                let changed = <HandshakeConfirmationState as ScopedOperation<$q, Root>>::lend(
                    self.root.reborrow(), &self.at, self.context, |state| state.confirm().is_some(),
                );
                if !expect_live_plan::<Root, HandshakeConfirmationState, _>(changed, "confirmation") {
                    return false;
                }
                <FireHandshakeConfirmed as ScopedOperation<$q, Root>>::lend(
                    self.root.reborrow(), &self.at, self.context, |mut firing| firing.fire(()),
                ).flatten().expect("the connection must lend its confirmation reactions");
                true
            }
        }
    };
}

/// Bind the role change, releasing the planner before notifying unfulfilled intents.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_planner_role {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            reactions [V1Owner: [
                Link: [
                    $crate::role::LinkPathRoleChanged =>
                        $crate::v1::operations::UpdateLinkPathExpiry<Choices, $crate::role::LinkPathRoleChanged, Q>,
                    $crate::role::LinkPathRoleChanged =>
                        $crate::v1::operations::UpdatePlannerRole<Choices, Protocol, Q>,
                ],
            ]];
            checks [
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Link, $crate::role::LinkPathRoleChanged,
                    List![
                        $crate::v1::operations::UpdateLinkPathExpiry<Choices, $crate::role::LinkPathRoleChanged, Q>,
                        $crate::v1::operations::UpdatePlannerRole<Choices, Protocol, Q>,
                    ],
                >;
                const _: fn() = ::nitori_driver::driver::check_reactions::<
                    Q, Link, SendIntentsUnfulfilled<Choices, Protocol>, List![],
                >;
            ];
            pub FireLinkPathRoleChanged on Link: [Fire<$crate::role::LinkPathRoleChanged>];
            ClosingPathSweep on Root: [EachChild<HandshakeConfirmation, PacketNumbers,
                EachChild<PacketNumbers, LinkPathRole<InstantOf<Choices>>, SequentialNeeds<List![
                    Mut<LinkPathRole<InstantOf<Choices>>>,
                    Fire<$crate::role::LinkPathRoleChanged>,
                    List![Requests<NodeRequest<Root, Path>>, Requests<NodeRequest<Root, Link>>],
                ]>>>
            ];
        }
    };
}

/// Binds the root and logical-path planner notifications.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_planner_notices {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_planner_notices! { @bind $q, $choices, $parts;
            root [
                [$crate::v1::component_events::HandshakeDonePendingChanged] => FireHandshakeDonePendingChanged, NotifySendHandshakeDone;
                [$crate::v1::component_events::NewTokenPendingChanged] => FireNewTokenPendingChanged, NotifySendNewToken;
                [$crate::v1::component_events::SendIntentsChanged] => FireSendIntentsChanged, NotifySendIntents;
            ];
            path [
                [$crate::v1::component_events::AckPendingChanged] => FireAckPendingChanged, NotifySendAckPending;
                [$crate::v1::component_events::DestinationConnectionIdsChanged] => FireDestinationConnectionIdsChanged, NotifySendDestinationIds;
                [$crate::v1::component_events::LocalConnectionIdsChanged] => FireLocalConnectionIdsChanged, NotifySendLocalIds;
            ];
        }
    };
    (@bind $q:ty, $choices:ty, $parts:ty;
        root [$([$($root_point:tt)+] => $root_plan:ident, $root_send:ident;)*];
        path [$([$($path_point:tt)+] => $path_plan:ident, $path_send:ident;)*];
    ) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            reactions [V1Owner: [
                Root: [
                    $($($root_point)+ =>
                        $crate::v1::operations::WakeLinkPlanners<Choices, Protocol, $($root_point)+, HandshakeConfirmation>,)*
                ],
                Path: [
                    $($($path_point)+ =>
                        $crate::v1::operations::WakeLinkPlanners<Choices, Protocol, $($path_point)+, PacketNumbers>,)*
                ],
            ]];
            checks [
                $(
                    const _: fn() = ::nitori_driver::driver::check_reactions::<Q, Root, $($root_point)+,
                        List![$crate::v1::operations::WakeLinkPlanners<Choices, Protocol, $($root_point)+, HandshakeConfirmation>],
                    >;
                )*
                $(
                    const _: fn() = ::nitori_driver::driver::check_reactions::<Q, Path, $($path_point)+,
                        List![$crate::v1::operations::WakeLinkPlanners<Choices, Protocol, $($path_point)+, PacketNumbers>],
                    >;
                )*
            ];
            $($root_plan on Root: [Fire<$($root_point)+>];)*
            $($path_plan on Path: [Fire<$($path_point)+>];)*
            $($root_send on Link: [At<HandshakeConfirmation, Fire<$($root_point)+>>];)*
            $($path_send on Link: [At<PacketNumbers, Fire<$($path_point)+>>];)*
            NotifyCloseSealIds on Link: [At<PacketNumbers, Fire<$crate::v1::component_events::DestinationConnectionIdsChanged>>];
        }
    };
}

/// Declares the v1-only contribution to CRYPTO output changes.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_root_crypto_contents {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                reaction [FireCryptoOutputChanged] [CryptoOutputFiring]
                    point [$crate::v1::component_events::CryptoOutputChanged]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::ObserveDescendantContents<
                            $choices, $parts, $q,
                        >] with [BorrowRootCryptoContents]
                    }
            ]
        }
    };
}

/// Selects the pending-content columns for a v1-only composition.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_root_crypto_contents {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_path_inputs! {
            $q, $choices, $parts;
            RootCryptoPaths on Root: [EachChild<
                HandshakeConfirmation,
                KeyPhaseNumbers,
                EachChild<KeyPhaseNumbers, LinkPathRole<InstantOf<Choices>>, List![
                    Mut<DriverLinkPathPlannerOf<Choices, Protocol>>,
                    Ref<PathAckObligationsOf<Choices>>,
                    Ref<PathReceiveJournals<InstantOf<Choices>>>,
                    Ref<CryptoSender<CryptoSendBufferOf<Choices>>>,
                    Ref<<SideChoice as Side>::Own>,
                    Ref<<SideChoice as StateSide>::NewTokens>,
                    Ref<ConnectionIdsOf<Choices>>,
                    Ref<PendingProbePings>,
                    Ref<PendingPathResponse>,
                    Ref<PendingPmtuProbe>,
                    Ref<PathValidationOf<Choices>>,
                    Ref<ClosePacket>,
                ]>,
            >];
        }

        /// The paths and their planner content used to announce fresh CRYPTO.
        pub struct RootCryptoContents<'a> {
            paths: <RootCryptoPaths as ::nitori_driver::driver::ScopedOperation<
                $q, $crate::kind::Connection<$choices, $parts>,
            >>::View<'a>,
        }

        struct BorrowRootCryptoContents;

        impl ::nitori_driver::driver::PlanDepth<$q, $crate::kind::Connection<$choices, $parts>>
            for BorrowRootCryptoContents
        {
            const DEPTH: usize = 0;
        }

        impl ::nitori_driver::driver::ScopedOperation<
            $q, $crate::kind::Connection<$choices, $parts>,
        > for BorrowRootCryptoContents {
            type View<'a> = RootCryptoContents<'a>;

            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<
                    ::nitori_driver::call::RootOf<$q>,
                    $crate::kind::Connection<$choices, $parts>,
                >,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                <RootCryptoPaths as ::nitori_driver::driver::ScopedOperation<
                    $q, $crate::kind::Connection<$choices, $parts>,
                >>::lend(root, at, context, |paths| f(RootCryptoContents { paths }))
            }
        }

        impl $crate::v1::recovery::projection::ComponentProjection<
            $crate::v1::operations::ObserveDescendantContents<
                $choices, $parts, $q,
            >,
        > for $q {
            type Loan<'a> = RootCryptoContents<'a>;
        }

        impl $crate::v1::sending::planned_batch::DescendantContentPhases<$choices, $parts, $q>
            for RootCryptoContents<'_>
        {
            fn for_each_planner(
                &mut self,
                mut visit: impl FnMut(
                    &mut $crate::v1::send_planning::DriverLinkPathPlannerOf<$choices, $parts>,
                    $crate::v1::send::pending_driver::GatherV1Content<'_, $choices>,
                ),
            ) {
                use ::nitori_driver::nitori_hetero::{list, list_pat};
                self.paths.for_each_mut(|_, mut links| {
                    links.for_each_mut(|_, list_pat![
                        planner, obligations, journals, crypto, side, new_tokens, ids,
                        probe_pings, path_response, pmtu_probe, validation, close,
                    ]| {
                        visit(planner, list![
                            obligations, journals, crypto, side, new_tokens, ids,
                            probe_pings, path_response, pmtu_probe, validation, close,
                        ]);
                    });
                });
            }
        }

        $crate::__v1_bind_reaction_plan!(
            $q, $crate::kind::Connection<$choices, $parts>, BorrowRootCryptoContents,
            $crate::v1::recovery::projection::ComponentInputs<
                $q, $crate::v1::operations::ObserveDescendantContents<
                    $choices, $parts, $q,
                >,
            >
        );
    };
}
