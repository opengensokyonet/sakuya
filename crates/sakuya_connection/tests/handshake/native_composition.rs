//! The v1 declarations shared by the native handshake fixtures.

macro_rules! native_composition {
    (
        mod $module:ident for $driver:ty, $choices:ty, $protocol:ty;
        side client;
        $($rest:tt)*
    ) => {
        crate::native_composition::native_composition! {
            @compose mod $module for $driver, $choices, $protocol;
            side client [ClientOnlyState<common::TestTokenSink, ContinueOnRetry, ()>];
            $($rest)*
        }
    };
    (
        mod $module:ident for $driver:ty, $choices:ty, $protocol:ty;
        $($rest:tt)*
    ) => {
        crate::native_composition::native_composition! {
            @compose mod $module for $driver, $choices, $protocol;
            side server [NewTokenSource<common::TestNewTokenIssuer>];
            $($rest)*
        }
    };
    (
        @compose mod $module:ident for $driver:ty, $choices:ty, $protocol:ty;
        side $side:ident [$($state:tt)+];
        $(watch [$watch:ty]; $(watch_handshake [$op:ty];)?)?
        $(watch_calls [$($watch_call:tt)*];)?
        $(extra_parts [$($extra:ident),+ $(,)?];)?
        operations { $($operations:tt)* }
    ) => {
        #[allow(
            clippy::type_complexity,
            clippy::too_many_arguments,
            reason = "composition! generates the constructors and concrete loan types"
        )]
        mod $module {
            use super::*;
            use common::TestLinkId;
            use nitori_driver::{
                capability::Capability,
                need::{EmptyPos, Members as _},
                nitori_hetero::list_pat,
            };
            use sakuya_connection::v1::{
                component_events::level::Initial,
                driver_declarations::*,
                feedback::{
                    ReturnFrameFeedback, ReturnSurvivingFeedback,
                    __nitori_Capability_ReturnSurvivingFeedback,
                    __nitori_Contribute_ReturnFrameFeedback,
                },
            };

            type Q = $driver;
            type Choices = $choices;
            type Protocol = $protocol;

            crate::native_composition::native_composition! {
                @watch [$($watch)?] [$($($op)?)?] [$($($watch_call)*)?];
            }

            sakuya_connection::__v1_native_calls! {
                for [Q, Choices, Protocol, TestClock, TestLinkId];
                side $side [$($state)+];
                $(watch [$watch] handshake [$($op)?];)?
                extra_parts [$($($extra),+)?];
                scoped {
                    [ReceiveBatch] on [kind::LogicalPath<Choices, Protocol>]
                        needs [Cap<ReceiveCapability>];
                    [RunLinkPathSend] on [kind::LinkPath<Choices, Protocol>]
                        needs [Cap<SendPathCapability>];
                    [EnqueueInitialPath] on [kind::Connection<Choices, Protocol>] needs [
                        List![
                            Requests<NodeRequest<kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>>>,
                            Requests<NodeRequest<kind::Connection<Choices, Protocol>, kind::LinkPath<Choices, Protocol>>>,
                        ]
                    ];
                    $($operations)*
                }
            }
        }
    };
    (@watch [] [] [];) => {};
    (@watch [$watch:ty] [] [$($calls:tt)*];) => {
        crate::native_composition::native_composition! {
            @watch_part [$watch]; root []; link [$($calls)*];
        }
    };
    (@watch [$watch:ty] [$op:ty] [$($calls:tt)*];) => {
        crate::native_composition::native_composition! {
            @watch_part [$watch]; root [WatchHandshake]; link [$($calls)*];
        }
    };
    (@watch_part [$watch:ty]; root [$($root:ident)?]; link [$($calls:tt)*];) => {
        // The extra driver part retains the watch protocol identity and its args slot.
        pub struct WatchDriver;

        impl ::nitori_driver::id::Numbered for WatchDriver {
            type Number = <$watch as ::nitori_driver::id::Numbered>::Number;
        }

        ::nitori_driver::part! {
            impl<L> ::nitori_driver::component::Part<L> for WatchDriver {
                type Args = ();
                components [];
                calls [
                    $(kind::Connection<Choices, Protocol>: [$root],)?
                    kind::LinkPath<Choices, Protocol>: [$($calls)*],
                ];
            }
        }
    };
}

pub(super) use native_composition;
