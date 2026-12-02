//! Reactions to the peer's parameters and receiving key generations.

/// Declares the ordered reactions to newly known peer transport parameters.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_peer_parameter_reactions {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $timers:ty $(, [$($extra:ident)::+]($($args:tt)*))*)
    ) => {
        $($callback)+! {
            $($state)* => [
                scoped [RefreshPeerStreams] [RefreshPeerStreamsLoan<'a>]
                    on [$crate::kind::Connection<$choices, $parts>] {
                        phases { notify => [FireSendIntentsChanged], }
                    }
                reaction [FirePeerTransportParametersKnown] [PeerParametersKnownFiring]
                    point [$crate::v1::component_events::PeerTransportParametersKnown]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped shares {
                        [$crate::__v1_peer_parameter_reactions]($q, $choices, $parts, $timers)
                        $(, [$($extra)::+]($($args)*))*
                    }
            ]
        }
    };
    (reactions [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty, $timers:ty)) => {
        $($callback)+! {
            $($state)* => [
                [$crate::v1::operations::LearnPreferredAddressId<$choices, $parts, $q>]
                    with [BorrowPreferredAddressPaths]
                [$crate::v1::recovery::projection::RefreshTimersFromPeer<$choices, $parts, $q>]
                    with [$timers]
                [$crate::v1::streams::native_set::RefreshStreamSetFromPeer<$choices, $parts, $q>]
                    with [RefreshPeerStreams]
            ]
        }
    };
}

/// Binds the optional established stream set and the root publisher.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_peer_parameter_reactions {
    ($q:ty, $choices:ty, $parts:ty) => {
        impl
            $crate::v1::streams::native_set::RefreshStreamSetPlans<
                ::sakuya_wire_v1::transport_parameters::TransportParameterSlots<$parts>,
                $crate::v1::streams::native_set::DriverStreamSetOf<$choices, $parts>,
                $crate::v1::send_planning::PublisherOf<$choices, $parts>,
            > for $q
        {
            type Needs = ::nitori_driver::driver::ScopedNeed<
                $q,
                $crate::kind::Connection<$choices, $parts>,
                RefreshPeerStreams,
            >;

            fn with_fields<I: ::nitori_driver::need::Pos, R>(
                loan: &mut ::nitori_driver::need::View<'_, Self::Needs, I>,
                f: impl FnOnce(
                    &$crate::v1::parameters::PeerTransportParameters<
                        ::sakuya_wire_v1::transport_parameters::TransportParameterSlots<$parts>,
                    >,
                    Option<
                        &mut $crate::v1::streams::native_set::DriverStreamSetOf<$choices, $parts>,
                    >,
                    &mut $crate::v1::send_planning::SendStrategyPublisher<
                        $crate::v1::send_planning::PublisherOf<$choices, $parts>,
                    >,
                ) -> R,
            ) -> R {
                let root = loan.root.reborrow().into_parts();
                let ::nitori_driver::nitori_hetero::list_pat![established, _, _] =
                    root.children.into_mut();
                f(
                    &root.data.peer_transport_parameters,
                    established.as_mut().map(|node| &mut node.data.stream_set),
                    &mut root.data.send_strategy_publisher,
                )
            }

            fn send_intents_changed<I: ::nitori_driver::need::Pos>(
                loan: &mut ::nitori_driver::need::View<'_, Self::Needs, I>,
            ) {
                // Peer parameters are being handled on the live root in this batch.
                loan.notify(|mut run| run.fire(()))
                    .expect("peer parameters have a root send-intent notification");
            }
        }
    };
}

/// Declares the root loan that rearms retirement of a previous key generation.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_key_generation_reaction {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty)) => {
        $($callback)+! {
            $($state)* => [
                reaction [FirePreviousKeyDiscarded] [PreviousKeyDiscardedFiring]
                    point [$crate::v1::keys::PreviousKeyDiscarded<$crate::clock::InstantOf<$choices>>]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {}
                reaction [FireOneRttGenerationChanged] [OneRttGenerationFiring]
                    point [$crate::v1::operations::OneRttGenerationChanged]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::UpdateKeyRetirement<$choices, $parts, $q>]
                            with [RefreshKeyRetirement]
                    }
            ]
        }
    };
}
