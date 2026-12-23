//! The v1 declarations shared by the native handshake fixtures.

macro_rules! native_composition {
    (
        mod $module:ident for $driver:ty, $choices:ty, $protocol:ty;
        side client;
        $($rest:tt)*
    ) => {
        crate::native_composition::native_composition! {
            @compose mod $module for $driver, $choices, $protocol;
            side client [ClientOnlyState<common::TestTokenSink, ContinueOnRetry>];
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
        $(watch [$watch:ty]; $(external [$plan:ident];)?)?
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
            };

            type Q = $driver;
            type Choices = $choices;
            type Protocol = $protocol;

            crate::native_composition::native_composition! {
                @watch [$($watch)?] [$($($watch_call)*)?];
            }
            $($(
                crate::native_composition::native_composition! { @external $side [$plan]; }
            )?)?

            sakuya_connection::__v1_native_calls! {
                for [Q, Choices, Protocol, TestClock, TestLinkId];
                side $side [$($state)+];
                $(watch [$watch] handshake [];)?
                extra_parts [$($($extra),+)?];
                scoped {
                    [ReceiveBatch] on [kind::LogicalPath<Choices, Protocol>]
                        needs [Cap<ReceiveCapability>];
                    run_link_path_send [RunLinkPathSend] on [kind::LinkPath<Choices, Protocol>]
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
    // Only the fixtures that drive a handshake need a host composition.
    // The watch part has no parameters, but still occupies a check slot.
    (@external client [$plan:ident];) => {
        crate::native_composition::native_composition! {
            @connection [$plan] [sakuya_wire::parts::List![
                sakuya_connection::v1::advancing::client_driver::CheckV1ZeroRtt<Protocol>,
                sakuya_connection::v1::parameters::NoParameters,
            ]];
        }
    };
    (@external server [$plan:ident];) => {
        sakuya_connection::__v1_server_handshake! {
            ServerHandshake; for [Q, Choices, Protocol];
            issuer [common::TestNewTokenIssuer];
            writers [WriteParametersCapability]; resumers [ResumeParametersCapability];
        }
        crate::native_composition::native_composition! { @connection [$plan] [()]; }
    };
    (@connection [$plan:ident] [$check:ty];) => {
        impl sakuya_connection::v1::handshake::HandshakeAccess<Choices, Protocol> for Q {
            type Plan = $plan;
            type Check = $check;
        }

        impl sakuya_connection::connection_driver::ConnectionComposition for Q {
            type Choices = Choices;
            type Protocol = Protocol;
            type Driver = Self;

            fn connection(
                clock: TestClock,
                connection: sakuya_connection::start::ConnectionArgsOf<Choices, Protocol>,
                path: sakuya_connection::share::PathKey<Protocol>,
                link: <Choices as ConnectionChoices>::Link,
            ) -> sakuya_connection::v1::handshake::Started<Self> {
                use nitori_driver::nitori_hetero::list::Append as _;
                use sakuya_connection::start::PartStarts;
                let (starts, args) =
                    <Protocol as PartStarts<Choices, Protocol>>::split_inputs(connection);
                sakuya_connection::connection_driver::ConnectionDriver::<Self>::start(
                    clock, starts, args.append(()), path, link,
                )
            }

            fn drop_driver(driver: core::mem::ManuallyDrop<nitori_driver::driver::Driver<Self>>) {
                drop(core::mem::ManuallyDrop::into_inner(driver));
            }
        }

        sakuya_connection::stream_access!(impl for Q);
    };
    (@watch [] [];) => {};
    (@watch [$watch:ty] [$($calls:tt)*];) => {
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
                    kind::LinkPath<Choices, Protocol>: [$($calls)*],
                ];
            }
        }
    };
}

pub(super) use native_composition;
