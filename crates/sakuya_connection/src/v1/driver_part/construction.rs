//! Explicit construction of the v1 root in share order.

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_connection_root_constructor {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($composition:ty, $choices:ty, $parts:ty, $row:ty, $storage:ident)
    ) => {
        $crate::__v1_connection_root_fields! {
            [$crate::__v1_connection_root_constructor]
            [[$($callback)+] ($($state)*) $composition, $choices, $parts, $row, $storage]
        }
    };
    ([$($context:tt)*] [$($field:ident),+ $(,)?]) => {
        $crate::__v1_connection_root_constructor! {
            @split [$($context)*] [] [$($field),+]
        }
    };
    (
        @split [[$($callback:tt)+] ($($state:tt)*)
            $composition:ty, $choices:ty, $parts:ty, $row:ty, $storage:ident]
        [$($before:ident,)*] [send_strategy, send_strategy_publisher, $($after:ident),+]
    ) => {
        $($callback)+! {
            $($state)* => [
                build root [BuildConnectionRoot] on [$crate::kind::Connection<$choices, $parts>] {
                    |start, args| {
                        use ::nitori_driver::{
                            call::PartsOf, component::Build,
                            need::EmptyPos, nitori_hetero::{list::List0, list_pat},
                        };

                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type Owner = $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>;
                        type DriverParts = PartsOf<$composition>;
                        type Timers = ::nitori_driver_timer::TimerTable<
                            <$choices as $crate::clock::ConnectionChoices>::Clock,
                            $crate::kind::ConnectionPriority,
                        >;

                        let own = ::nitori_driver::component::part_args::<Owner, DriverParts>(args)
                            .expect("the composition declares the v1 part");
                        $(let $before = <<
                            $row as $crate::v1::ConnectionRootSlots
                        >::$before as Build<Owner, DriverParts, Root>>::build::<EmptyPos>(
                            start, own, args, List0,
                        );)*
                        let list_pat![send_strategy, send_strategy_publisher] =
                            <$crate::v1::send_planning::BuildSendStrategy<$choices, $parts>
                                as Build<Owner, DriverParts, Root>>::build::<EmptyPos>(
                                start, own, args, List0,
                            );
                        $(let $after = <<
                            $row as $crate::v1::ConnectionRootSlots
                        >::$after as Build<Owner, DriverParts, Root>>::build::<EmptyPos>(
                            start, own, args, List0,
                        );)+
                        let timers = <Timers as Build<
                            ::nitori_driver_timer::Part<$composition>, DriverParts, Root,
                        >>::build::<EmptyPos>(start, &(), args, List0);

                        $storage::from_fields(
                            $($before,)* send_strategy, send_strategy_publisher, $($after,)+ timers,
                        )
                    }
                }
            ]
        }
    };
    (@split [$($context:tt)*] [$($before:ident,)*] [$field:ident, $($rest:tt)+]) => {
        $crate::__v1_connection_root_constructor! {
            @split [$($context)*] [$($before,)* $field,] [$($rest)+]
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_link_path_construction {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($composition:ty, $choices:ty, $parts:ty, $row:ty, $storage:ident)
    ) => {
        $($callback)+! {
            $($state)* => [
                build child [BuildLinkPath] on [$crate::kind::LinkPath<$choices, $parts>] {
                    |root, at, start, args, context| {
                        use ::nitori_driver::{
                            call::PartsOf, component::Build,
                            driver::{ScopedOperation, child_key_step},
                            nitori_hetero::{list_pat, list::List0},
                            need::EmptyPos, structure::KeyAddress,
                        };

                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type LogicalPath = $crate::kind::LogicalPath<$choices, $parts>;
                        type Kind = $crate::kind::LinkPath<$choices, $parts>;
                        type Owner = $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>;
                        type DriverParts = PartsOf<$composition>;

                        let route = child_key_step::<Root, LogicalPath, _>(at.route())?;
                        let link = child_key_step::<LogicalPath, Kind, _>(route.below)?.key;
                        let own = ::nitori_driver::component::part_args::<Owner, DriverParts>(args)
                            .expect("the composition declares the v1 part");
                        <BuildLinkPathInputs as ScopedOperation<$composition, LogicalPath>>::lend(
                            root, &KeyAddress::child::<LogicalPath, _>(start.path().clone()), context,
                            |list_pat![reset_token_registry, reset_signal, send_strategy]| {
                                macro_rules! build {
                                    ($field:ident, $needs:expr) => {
                                        <<$row as $crate::v1::LinkPathSlots>::$field as
                                            Build<Owner, DriverParts, Kind>>::build::<EmptyPos>(
                                            start, own, args, $needs,
                                        )
                                    };
                                }
                                let role = build!(role, List0);
                                let expiry = build!(expiry, List0);
                                let probe_pings = build!(pending_probe_pings, List0);
                                let path_response = build!(pending_path_response, List0);
                                let pmtu_probe = build!(pending_pmtu_probe, List0);
                                let local_id = build!(local_connection_id_used_by_peer, List0);
                                let reset_token = build!(reset_token_registrar, ::nitori_driver::nitori_hetero::list![
                                    reset_token_registry, reset_signal, link.clone(),
                                ]);
                                let validation = build!(path_validation, List0);
                                let migration = build!(migration, List0);
                                let close = build!(close_packet, List0);
                                let planner = build!(planner, ::nitori_driver::nitori_hetero::list![
                                    send_strategy, link.clone(),
                                ]);
                                $storage::from_fields(
                                    role, expiry, probe_pings, path_response, pmtu_probe, local_id,
                                    reset_token, validation, migration, close, planner,
                                )
                            },
                        )
                    }
                }
            ]
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_recovery_construction {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($composition:ty, $choices:ty, $parts:ty, $row:ty, $storage:ident)
    ) => {
        $($callback)+! {
            $($state)* => [
                build child [BuildRecovery] on [$crate::kind::Recovery<$choices, $parts>] {
                    |root, _at, start, args, context| {
                        use ::nitori_driver::{
                            call::PartsOf, component::Build,
                            driver::ScopedOperation,
                            nitori_hetero::list::List0,
                            need::EmptyPos, nitori_hetero::{list, list_pat},
                            structure::KeyAddress,
                        };

                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type Kind = $crate::kind::Recovery<$choices, $parts>;
                        type Owner = $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>;
                        type DriverParts = PartsOf<$composition>;

                        let own = ::nitori_driver::component::part_args::<Owner, DriverParts>(args)
                            .expect("the composition declares the v1 part");
                        <BuildRecoveryInputs as ScopedOperation<$composition, Root>>::lend(
                            root, &KeyAddress::here(), context,
                            |list_pat![recovery_factory, initial_keys, handshake_keys]| {
                                let list_pat![rtt, congestion, pmtu] =
                                    <$crate::v1::recovery::BuildRecovery<$choices, $parts> as
                                        Build<Owner, DriverParts, Kind>>::build::<EmptyPos>(
                                        start, own, args, list![recovery_factory],
                                    );
                                macro_rules! build {
                                    ($field:ident, $needs:expr) => {
                                        <<$row as $crate::v1::RecoverySlots>::$field as
                                            Build<Owner, DriverParts, Kind>>::build::<EmptyPos>(
                                            start, own, args, $needs,
                                        )
                                    };
                                }
                                let link_congestion = build!(link_path_congestion, List0);
                                let ecn = build!(ecn, List0);
                                let loss = build!(loss_detection, ::nitori_driver::nitori_hetero::list![
                                    initial_keys, handshake_keys,
                                ]);
                                let probe = build!(probe_timeout, List0);
                                let congestion_timer = build!(congestion_timer, List0);
                                let loss_timer = build!(loss_timer, List0);
                                $storage::from_fields(
                                    rtt, congestion, pmtu, link_congestion, ecn, loss, probe,
                                    congestion_timer, loss_timer,
                                )
                            },
                        )
                    }
                }
            ]
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_established_construction {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($composition:ty, $choices:ty, $parts:ty, $row:ty, $storage:ident)
    ) => {
        $($callback)+! {
            $($state)* => [
                build child [BuildEstablished] on [$crate::kind::Established<$choices, $parts>] {
                    |root, _at, start, args, context| {
                        use ::nitori_driver::{
                            call::PartsOf, component::Build, driver::OperationView,
                            need::EmptyPos, structure::KeyAddress,
                        };

                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type Kind = $crate::kind::Established<$choices, $parts>;
                        type Owner = $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>;
                        type DriverParts = PartsOf<$composition>;

                        let parent = <$composition as OperationView<Root>>::view(
                            root, &KeyAddress::here(), context,
                        )?;
                        let established = <<
                            $row as $crate::v1::EstablishedSlots
                        >::established_lifecycle as Build<Owner, DriverParts, Kind>>::build::<EmptyPos>(
                            start,
                            ::nitori_driver::component::part_args::<Owner, DriverParts>(args)
                                .expect("the composition declares the v1 part"),
                            args,
                            ::nitori_driver::nitori_hetero::list![parent.handle_state],
                        );
                        // Read peer support through the composition’s reset-parameter readers.
                        let streams: <$row as $crate::v1::EstablishedSlots>::stream_set =
                            $crate::v1::streams::native_set::build_stream_set::<$choices, $parts, _, _>(
                                parent.local_transport_parameters, parent.peer_transport_parameters,
                                parent.stream_set_config, parent.events, parent.send_strategy, |slots| $crate::v1::streams::native_set::peer_reset_support::read_peer_reset_support::<$composition, _, _>(slots),
                            );
                        Some($storage::from_fields(established, streams))
                    }
                }
            ]
        }
    };
}
