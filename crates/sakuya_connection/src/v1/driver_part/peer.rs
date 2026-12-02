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
                    .flatten()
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
                scoped [RefreshKeyRetirement] [::nitori_driver::need::View<'a,
                    <$crate::v1::operations::UpdateKeyRetirement<$choices, $parts> as
                        ::nitori_driver::react::Reaction<$crate::v1::operations::OneRttGenerationChanged>>::Needs,
                    ::nitori_driver::need::EmptyPos,
                >] on [$crate::kind::Connection<$choices, $parts>] {
                    |root, _at, context| {
                        let root = root.into_parts();
                        use ::nitori_driver::{
                            driver::{child_storage_ref, root_context, waker_source},
                            nitori_hetero::list,
                            };
                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        type Link = $crate::kind::LinkPath<$choices, $parts>;
                        type Recovery = $crate::kind::Recovery<$choices, $parts>;
                        let waker = waker_source(&root).component(&root.data.keys);
                        let ::nitori_driver::nitori_hetero::list_pat![_, _, paths] = root.children.into_read();
                        let rtts = paths.iter()
                            .flat_map(|(_, path)| child_storage_ref::<Path, Link, _, _>(path).iter())
                            .filter_map(|(_, link)| child_storage_ref::<Link, Recovery, _, _>(link).as_ref())
                            .map(|recovery| &recovery.data.rtt)
                            .collect();
                        let clock = root_context::<$q>(context).clock;
                        Some(list![
                            &mut root.data.keys, &root.data.recovery_thresholds, &root.data.idle_timeout,
                            rtts, list![&mut root.data.timers, waker, clock],
                        ])
                    }
                }
                reaction [FirePreviousKeyDiscarded] [PreviousKeyDiscardedFiring]
                    point [$crate::v1::keys::PreviousKeyDiscarded<$crate::clock::InstantOf<$choices>>]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {}
                reaction [FireOneRttGenerationChanged] [OneRttGenerationFiring]
                    point [$crate::v1::operations::OneRttGenerationChanged]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::UpdateKeyRetirement<$choices, $parts>]
                            with [RefreshKeyRetirement]
                    }
            ]
        }
    };
}

/// Connects the previous-generation rearm projection to its reaction.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_key_generation_reaction {
    ($q:ty, $choices:ty, $parts:ty, $row:ty) => {
        $crate::__v1_bind_reaction_plan!(
            $q, $crate::kind::Connection<$choices, $parts>, RefreshKeyRetirement,
            ::nitori_driver::nitori_hetero::List![
                ::nitori_driver::need::Mut<<$row as $crate::v1::ConnectionRootSlots>::keys>,
                ::nitori_driver::need::Ref<<$row as $crate::v1::ConnectionRootSlots>::recovery_thresholds>,
                ::nitori_driver::need::Ref<<$row as $crate::v1::ConnectionRootSlots>::idle_timeout>,
                $crate::v1::operations::RetirementRtts<$choices, $parts>,
                ::nitori_driver::nitori_hetero::List![
                    ::nitori_driver::need::Mut<::nitori_driver_timer::TimerTable<
                        <$choices as $crate::clock::ConnectionChoices>::Clock,
                        $crate::kind::ConnectionPriority,
                    >>,
                    ::nitori_driver::need::WakerOf<<$row as $crate::v1::ConnectionRootSlots>::keys>,
                    ::nitori_driver::need::Clock<<$choices as $crate::clock::ConnectionChoices>::Clock>,
                ]
            ]
        );
    };
}
