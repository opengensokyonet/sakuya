//! Reactions to a root close, in the order of the protocol shares.

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_closing_reactions {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($choices:ty, $parts:ty, $row:ty, $view:ty $(, [$($observer:ident)::+])?)
    ) => {
        $($callback)+! {
            $($state)* => [
                reaction [FireSendKeysChanged] [SendKeysFiring] point [$crate::v1::send_planning::SendKeysChanged]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped shares {
                        [$crate::__v1_closing_reactions]($choices, $parts, send_keys_changed)
                    }
                reaction [FireClosing] [ClosingFiring] point [$crate::v1::component_events::CloseReasonWritten]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped shares {
                        [$crate::__v1_closing_reactions]($choices, $parts)
                        $(, [$($observer)::+](close_reason_written))?
                    }
            ]
        }
    };
    (reactions [$($callback:tt)+] ($($state:tt)*) ($choices:ty, $parts:ty, send_keys_changed)) => {
        $($callback)+! {
            $($state)* => [
                [$crate::v1::operations::RefreshSendStrategy<$choices, $parts, $crate::v1::send_planning::SendKeysChanged>] with [RefreshClosingStrategy]
            ]
        }
    };
    (reactions [$($callback:tt)+] ($($state:tt)*) ($choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                [$crate::v1::operations::UpdateHandleCloseReason<$choices, $parts>] with [CloseHandleInputs]
                [$crate::v1::operations::CancelHandshake] with [CancelHandshakeInputs]
                [$crate::v1::operations::ReleaseExporter<$crate::v1::operations::ExporterOf<$choices>>] with [ReleaseExporterInputs]
                [$crate::v1::operations::ReportCloseReason<$choices, $parts>] with [ReportCloseInputs]
                [$crate::v1::operations::WakePreferredAddressMigration<$choices, $crate::v1::component_events::CloseReasonWritten>] with [WakeClosingPaths]
                [$crate::v1::operations::RefreshSendStrategy<$choices, $parts, $crate::v1::component_events::CloseReasonWritten>] with [RefreshClosingStrategy]
            ]
        }
    };
}

/// Binds the descendant projections used by root close reactions.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_closing_reactions {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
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

/// Declares the validation notice and the role's ordered updates.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_link_path_reactions {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $row:ty, $path_row:ty, $view:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                reaction [FireLinkPathRoleChanged] [LinkPathRoleChangedLoan]
                    point [$crate::role::LinkPathRoleChanged]
                    on [$crate::kind::LinkPath<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::UpdateLinkPathExpiry<
                            $choices, $crate::v1::spaces::PacketNumbers, $crate::role::LinkPathRoleChanged, $q,
                        >] with [LinkPathExpiryInputs]
                        [$crate::v1::operations::UpdatePlannerRole<$choices, $parts, $q>] with [UpdatePlannerRolePlan]
                    }
                reaction [PathValidationConcludedReaction] [PathValidationConcludedLoan]
                    point [$crate::v1::component_events::PathValidationConcluded]
                    on [$crate::kind::LinkPath<$choices, $parts>] from [$view] {
                        [$crate::v1::operations::WakeValidation<$choices>]
                        wake WakeValidationValues output [scalar] {
                            mut parent.path_input: <$path_row as $crate::v1::LogicalPathSlots>::path_input,
                        }
                    }
            ]
        }
    };

}

/// Bind the role change, releasing the planner before notifying unfulfilled intents.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_planner_role {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            LinkPathExpiryInputs on Link: [List![
                Mut<LinkPathExpiry<InstantOf<Choices>, PacketNumbers>>,
                Ref<LinkPathRole<InstantOf<Choices>>>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                WakerOf<LinkPathExpiry<InstantOf<Choices>, PacketNumbers>>,
            ]];
            UpdatePlannerRolePlan on Link: [SequentialNeeds<List![
                List![
                    Mut<DriverLinkPathPlannerOf<Choices, Protocol>>,
                    Ref<LinkPathRole<InstantOf<Choices>>>,
                    Mut<SendStrategyCore<SendStrategyOf<Choices, Protocol>>>,
                ],
                Fire<SendIntentsUnfulfilled<Choices, Protocol>>,
            ]>];
        }
        const _: fn() = ::nitori_driver::driver::check_reactions::<
            $q,
            $crate::kind::LinkPath<$choices, $parts>,
            $crate::v1::operations::SendIntentsUnfulfilled<$choices, $parts>,
            ::nitori_driver::nitori_hetero::List![],
        >;
    };
}

/// Declares root-wide or logical-path-local wake reactions.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_planner_notices {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                reaction [FireHandshakeDonePendingChanged] [HandshakeDonePendingFiring]
                    point [$crate::v1::component_events::HandshakeDonePendingChanged]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::WakeLinkPlanners<$choices, $parts, $crate::v1::component_events::HandshakeDonePendingChanged, $crate::v1::confirmation::HandshakeConfirmation>] with [WakeRootPlanners]
                    }
                reaction [FireNewTokenPendingChanged] [NewTokenPendingFiring]
                    point [$crate::v1::component_events::NewTokenPendingChanged]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::WakeLinkPlanners<$choices, $parts, $crate::v1::component_events::NewTokenPendingChanged, $crate::v1::confirmation::HandshakeConfirmation>] with [WakeRootPlanners]
                    }
                reaction [FireSendIntentsChanged] [SendIntentsFiring]
                    point [$crate::v1::component_events::SendIntentsChanged]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::WakeLinkPlanners<$choices, $parts, $crate::v1::component_events::SendIntentsChanged, $crate::v1::confirmation::HandshakeConfirmation>] with [WakeRootPlanners]
                    }
                reaction [FireAckPendingChanged] [AckPendingFiring]
                    point [$crate::v1::component_events::AckPendingChanged]
                    on [$crate::kind::LogicalPath<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::WakeLinkPlanners<$choices, $parts, $crate::v1::component_events::AckPendingChanged, $crate::v1::spaces::PacketNumbers>] with [WakePathPlanners]
                    }
                reaction [FireDestinationConnectionIdsChanged] [DestinationIdsFiring]
                    point [$crate::v1::component_events::DestinationConnectionIdsChanged]
                    on [$crate::kind::LogicalPath<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::WakeLinkPlanners<$choices, $parts, $crate::v1::component_events::DestinationConnectionIdsChanged, $crate::v1::spaces::PacketNumbers>] with [WakePathPlanners]
                    }
                reaction [FireLocalConnectionIdsChanged] [LocalIdsFiring]
                    point [$crate::v1::component_events::LocalConnectionIdsChanged]
                    on [$crate::kind::LogicalPath<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::WakeLinkPlanners<$choices, $parts, $crate::v1::component_events::LocalConnectionIdsChanged, $crate::v1::spaces::PacketNumbers>] with [WakePathPlanners]
                    }
            ]
        }
    };
}

/// Connects the root and logical-path projections to their wake reactions.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_planner_notices {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_bind_path_inputs! { $q, $choices, $parts;
            WakeRootPlanners on Root: [Under<HandshakeConfirmation, Mut<DriverLinkPathPlannerOf<Choices, Protocol>>>];
            WakePathPlanners on Path: [Under<PacketNumbers, Mut<DriverLinkPathPlannerOf<Choices, Protocol>>>];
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
