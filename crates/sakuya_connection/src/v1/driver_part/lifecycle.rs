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
                lifecycle started [StartConnection] [StartConnectionLoan]
                    on [$crate::kind::Connection<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::ConfigurePreferredAddress<$choices, $parts>]
                            with [ConfigurePreferredAddressInputs]
                        [$crate::v1::operations::StartSendStrategy<$choices, $parts>]
                            with [StartSendStrategyInputs]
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

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_link_path_handler {
    ($composition:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_link_path_handler!(
            $composition, $choices, $parts,
            $crate::part::DriverPart<$crate::v1::Part, $choices, $parts>
        );
    };
    ($composition:ty, $choices:ty, $parts:ty, $owner:ty) => {
        struct LinkPathHandler;
        const _: () = {
            use ::nitori_driver::need::{At, Ref};
            use $crate::{
                clock::{ConnectionChoices, LinkIdOf},
                share::PathKey,
                v1::link::LinkClone,
            };
            type Composition = $composition;
            type Connection = $crate::kind::Connection<$choices, $parts>;
            type LinkEntry = $crate::kind::LinkEntry<$choices, $parts>;
            type LogicalPath = $crate::kind::LogicalPath<$choices, $parts>;
            type LinkPath = $crate::kind::LinkPath<$choices, $parts>;

            ::nitori_driver::__migration_lend! {
                tree {
                    [LinkPathHandler] on [LinkPath] needs [
                        At<LinkClone<<$choices as ConnectionChoices>::Link>, Ref<LinkClone<<$choices as ConnectionChoices>::Link>>>
                    ];
                    layout {
                        impl for Composition: Connection, <$choices as ConnectionChoices>::Clock,
                            $crate::kind::ConnectionPriority;
                        parts [$owner];
                        views {
                            RootView for Connection;
                            EntryView for LinkEntry under Connection key LinkIdOf<$choices>;
                            PathView for LogicalPath under Connection key PathKey<$parts>;
                            LinkView for LinkPath under LogicalPath key LinkIdOf<$choices>;
                        }
                        locators {
                            [LinkClone<<$choices as ConnectionChoices>::Link>] on [LinkEntry]
                                => |_, from| $crate::kind::link_entry_at::<$choices, $parts>(from);
                        }
                    }
                    fields [$owner: [LinkEntry: [link_clone: LinkClone<<$choices as ConnectionChoices>::Link>]]];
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
                lifecycle started [StartLinkPath] [StartLinkPathFiring]
                    on [$crate::kind::LinkPath<$choices, $parts>] from_scoped {
                        [$crate::v1::operations::UpdateLinkPathExpiry<
                            $choices, $crate::v1::spaces::PacketNumbers,
                            ::nitori_driver::react::NodeStarted<$crate::kind::LinkPath<$choices, $parts>>, $q,
                        >] with [LinkPathExpiryInputs]
                        [$crate::v1::operations::AddLinkPathToConnectionIds<$choices, $parts>]
                            with [AddLinkPathConnectionIds]
                        [$crate::v1::operations::NoteLinkPathStarted<$choices, $parts>]
                            with [NoteLinkStartInputs]
                        [$crate::v1::operations::AwaitPreferredAddressValidation<$choices, $parts>]
                            with [AwaitPreferredValidationInputs]
                    }
                lifecycle ending [EndLinkPath] [EndLinkPathFiring]
                    on [$crate::kind::LinkPath<$choices, $parts>] from_scoped {
                        [$crate::v1::recovery::projection::ReturnEndingLink<$choices, $parts, $q>]
                            with [ReturnEndingLinkPlan]
                        [$crate::kind::ReleaseLinkEntry<$choices, $parts>]
                            with [ReleaseEndedLinkInputs]
                    }
            ]
        }
    };
}
