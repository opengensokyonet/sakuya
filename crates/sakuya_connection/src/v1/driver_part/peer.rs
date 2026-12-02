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
        $crate::__v1_bind_stream_inputs! { $q, $choices, $parts;
            RefreshPeerStreams on Root: [SequentialNeeds<List![
                List![
                    Ref<PeerTransportParameters<TransportParameterSlots<Protocol>>>,
                    Under<HandshakeConfirmation, Mut<DriverStreamSetOf<Choices, Protocol>>>,
                    Mut<SendStrategyPublisher<PublisherOf<Choices, Protocol>>>,
                ],
                Under<HandshakeConfirmation, Mut<DriverLinkPathPlannerOf<Choices, Protocol>>>,
            ]>];
        }
        const _: fn() = || {
            use ::nitori_driver::{driver::check_reactions, nitori_hetero::List};
            use $crate::v1::{component_events::SendIntentsChanged, operations::WakeLinkPlanners};
            // The stream refresh runs this runner after releasing its stream-set inputs.
            check_reactions::<
                $q,
                $crate::kind::Connection<$choices, $parts>,
                SendIntentsChanged,
        List![WakeLinkPlanners<$choices, $parts>],
            >();
        };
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
