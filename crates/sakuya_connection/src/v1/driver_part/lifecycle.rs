//! Startup and root request plans for native version 1 connections.

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_connection_root_lifecycle {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($choices:ty, $parts:ty, $row:ty, $view:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                call [$crate::v1::operations::ConfigurePreferredAddress<$choices, $parts>]
                    [ConfigurePreferredAddressLoan]
                    needs [<$crate::v1::operations::ConfigurePreferredAddress<$choices, $parts> as
                        ::nitori_driver::react::Reaction<::nitori_driver::react::NodeStarted<
                            $crate::kind::Connection<$choices, $parts>,
                        >>>::Needs] on [$crate::kind::Connection<$choices, $parts>]
                    from [$view] output [list] {
                        configure ConfigurePreferredAddressFields {
                            mut local_connection_id_issuer: <$row as $crate::v1::ConnectionRootSlots>::local_connection_id_issuer,
                            ref first_local_connection_id: <$row as $crate::v1::ConnectionRootSlots>::first_local_connection_id,
                            mut local_transport_parameters: <$row as $crate::v1::ConnectionRootSlots>::local_transport_parameters,
                        }
                    }
                call [$crate::v1::operations::RefreshSendStrategy<$choices, $parts>]
                    [StartSendStrategyLoan]
                    needs [<$crate::v1::operations::RefreshSendStrategy<$choices, $parts> as
                        ::nitori_driver::react::Reaction<::nitori_driver::react::NodeStarted<
                            $crate::kind::Connection<$choices, $parts>,
                        >>>::Needs] on [$crate::kind::Connection<$choices, $parts>]
                    from [$view] output [list] {
                        refresh RefreshSendStrategyFields {
                            mut send_strategy: <$row as $crate::v1::ConnectionRootSlots>::send_strategy,
                            ref initial_keys: <$row as $crate::v1::ConnectionRootSlots>::initial_keys,
                            ref handshake_keys: <$row as $crate::v1::ConnectionRootSlots>::handshake_keys,
                            ref own_zero_rtt_keys: <$row as $crate::v1::ConnectionRootSlots>::own_zero_rtt_keys,
                            ref keys: <$row as $crate::v1::ConnectionRootSlots>::keys,
                            ref handshake_confirmation: <$row as $crate::v1::ConnectionRootSlots>::handshake_confirmation,
                            ref close_reason: <$row as $crate::v1::ConnectionRootSlots>::close_reason,
                        }
                    }
                lifecycle started [StartConnection] [StartConnectionLoan]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::ConfigurePreferredAddress<$choices, $parts>]
                            with [$crate::v1::operations::ConfigurePreferredAddress<$choices, $parts>]
                        [$crate::v1::operations::RefreshSendStrategy<$choices, $parts>]
                            with [$crate::v1::operations::RefreshSendStrategy<$choices, $parts>]
                    }
            ]
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_connection_root_handler {
    ($composition:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_connection_root_handler!(
            $composition, $choices, $parts,
            $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>, handshake_confirmation
        );
    };
    ($composition:ty, $choices:ty, $parts:ty, $owner:ty, $confirmation:ident) => {
        struct ConnectionRootHandler;
        const _: () = {
            use $crate::{
                clock::{ConnectionChoices, InstantOf, LinkIdOf},
                role::LinkPathRole,
                share::PathKey,
                v1::confirmation::HandshakeConfirmation,
            };
            type Composition = $composition;
            type Connection = $crate::kind::Connection<$choices, $parts>;
            type LogicalPath = $crate::kind::LogicalPath<$choices, $parts>;
            type LinkPath = $crate::kind::LinkPath<$choices, $parts>;

            ::nitori_driver::__migration_lend! {
                tree {
                    [ConnectionRootHandler] on [Connection] needs [
                        ::nitori_driver::need::Under<
                            HandshakeConfirmation,
                            ::nitori_driver::nitori_hetero::List![
                                ::nitori_driver::need::OwnKey<LinkIdOf<$choices>>,
                                ::nitori_driver::need::Ref<LinkPathRole<InstantOf<$choices>>>
                            ]
                        >
                    ];
                    layout {
                        impl for Composition: Connection, <$choices as ConnectionChoices>::Clock,
                            $crate::kind::ConnectionPriority;
                        parts [$owner];
                        views {
                            RootView for Connection;
                            PathView for LogicalPath under Connection key PathKey<$parts>;
                            LinkView for LinkPath under LogicalPath key LinkIdOf<$choices>;
                        }
                    }
                    fields [$owner: [
                        Connection: [$confirmation: HandshakeConfirmation],
                        LinkPath: [role: LinkPathRole<InstantOf<$choices>>],
                    ]];
                }
            }
        };
    };

}

/// Declares the ordered reactions of a link path's start and end.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_link_path_lifecycle {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $row:ty, $path_row:ty, $view:ty)
    ) => {
        $($callback)+! {
            $($state)* => [
                call [$crate::v1::operations::NoteLinkPathStarted<$choices, $parts>]
                    [NoteLinkStartLoan]
                    needs [<$crate::v1::operations::NoteLinkPathStarted<$choices, $parts> as
                        ::nitori_driver::react::Reaction<::nitori_driver::react::NodeStarted<
                            $crate::kind::LinkPath<$choices, $parts>,
                        >>>::Needs] on [$crate::kind::LinkPath<$choices, $parts>]
                    from [$view] output [list] {
                        lend NoteLinkStartFields {
                            mut migration: <$row as $crate::v1::LinkPathSlots>::migration,
                            ref clock: ::nitori_driver::need::LentClock<
                                <$choices as $crate::clock::ConnectionChoices>::Clock,
                            >,
                        }
                    }
                call [$crate::v1::operations::AwaitPreferredAddressValidation<$choices, $parts>]
                    [AwaitPreferredValidationLoan]
                    needs [<$crate::v1::operations::AwaitPreferredAddressValidation<$choices, $parts> as
                        ::nitori_driver::react::Reaction<::nitori_driver::react::NodeStarted<
                            $crate::kind::LinkPath<$choices, $parts>,
                        >>>::Needs] on [$crate::kind::LinkPath<$choices, $parts>]
                    from [$view] output [list] {
                        lend AwaitPreferredValidationFields {
                            mut parent.preferred_address_migration: <$path_row as $crate::v1::LogicalPathSlots>::preferred_address_migration,
                            clone key: $crate::clock::LinkIdOf<$choices>,
                            mut migration: <$row as $crate::v1::LinkPathSlots>::migration,
                        }
                    }
                call [$crate::kind::ReleaseLinkEntry<$choices, $parts>] [ReleaseEndedLinkLoan]
                    needs [<$crate::kind::ReleaseLinkEntry<$choices, $parts> as
                        ::nitori_driver::react::Reaction<::nitori_driver::react::NodeEnding<
                            $crate::kind::LinkPath<$choices, $parts>,
                        >>>::Needs] on [$crate::kind::LinkPath<$choices, $parts>]
                    from [$view] output [list] {
                        lend ReleaseEndedLinkFields {
                            clone key: $crate::clock::LinkIdOf<$choices>,
                            copy parent.parent.requests: ::nitori_driver::need::RequestBox<'a,
                                ::nitori_driver::request::NodeRequest<
                                    $crate::kind::Connection<$choices,$parts>,
                                    $crate::kind::Connection<$choices,$parts>,
                                >,
                            >,
                        }
                    }
                lifecycle started [StartLinkPath] [StartLinkPathFiring]
                    on [$crate::kind::LinkPath<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::UpdateLinkPathExpiry<
                            $choices, <$path_row as $crate::v1::LogicalPathSlots>::packet_numbers,
                        >] with [$crate::v1::operations::UpdateLinkPathExpiry<
                            $choices, <$path_row as $crate::v1::LogicalPathSlots>::packet_numbers,
                        >]
                        [$crate::v1::operations::AddLinkPathToConnectionIds<$choices, $parts, $q>]
                            with [$crate::v1::operations::LinkPathConnectionIdsPlan<$choices, $parts>]
                        [$crate::v1::operations::NoteLinkPathStarted<$choices, $parts>]
                            with [$crate::v1::operations::NoteLinkPathStarted<$choices, $parts>]
                        [$crate::v1::operations::AwaitPreferredAddressValidation<$choices, $parts>]
                            with [$crate::v1::operations::AwaitPreferredAddressValidation<$choices, $parts>]
                    }
                lifecycle ending [EndLinkPath] [EndLinkPathFiring]
                    on [$crate::kind::LinkPath<$choices, $parts>] from_scoped {
                        [$crate::v1::recovery::projection::ReturnEndingLink<$choices, $parts, $q>]
                            with [ReturnEndingLinkPlan]
                        [$crate::kind::ReleaseLinkEntry<$choices, $parts>]
                            with [$crate::kind::ReleaseLinkEntry<$choices, $parts>]
                    }
            ]
        }
    };
}
