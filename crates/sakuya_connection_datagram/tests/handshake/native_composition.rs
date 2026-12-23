//! The native connection declarations shared by the DATAGRAM driver fixtures.

macro_rules! native_datagram_composition {
    (
        $driver:ident, $protocol:ty;
        order [$order:ident];
        scoped { $($scoped:tt)* }
    ) => {
        sakuya_connection_datagram::__datagram_part_entry!([native_datagram_bound] [
            $driver, $protocol;
            order [$order];
            scoped { $($scoped)* }
        ]);
    };
}

macro_rules! native_datagram_bound {
    (
        $driver:ident, $protocol:ty;
        order [$order:ident];
        scoped { $($scoped:tt)* }
        [ext { $($fields:tt)* } [$($part:tt)+] [$($writer:tt)+] [[$($retained:tt)+]]]
    ) => {
        use common::TestLinkId;
        use sakuya_connection::v1::driver_declarations::*;

        type Q = $driver;
        type Target = $driver;
        type Choices = ServerChoices;
        type Protocol = $protocol;

        // the extension implements `DatagramAccess` for the target
        impl sakuya_connection::connection_driver::ConnectionComposition for $driver {
            type Choices = ServerChoices;
            type Protocol = $protocol;
            type Driver = Self;

            fn connection(
                clock: TestClock,
                connection: sakuya_connection::start::ConnectionArgsOf<ServerChoices, $protocol>,
                path: sakuya_connection::share::PathKey<$protocol>,
                link: common::TestLink,
            ) -> sakuya_connection::v1::handshake::Started<Self> {
                use nitori_driver::nitori_hetero::list::Append as _;
                let (starts, args) =
                    <$protocol as sakuya_connection::start::PartStarts<ServerChoices, $protocol>>::split_inputs(connection);
                sakuya_connection::connection_driver::ConnectionDriver::<Self>::start(
                    clock, starts, args.append(()), path, link,
                )
            }

            fn drop_driver(
                driver: core::mem::ManuallyDrop<nitori_driver::driver::Driver<Self::Driver>>,
            ) {
                drop(core::mem::ManuallyDrop::into_inner(driver));
            }
        }

        $($fields)*
        pub(super) type DatagramOwner = $($part)+;
        pub(super) type NativeQueues = DriverDatagramQueuesOf<Choices, Protocol>;

        sakuya_connection::__v1_native_calls! {
            for [Q, Choices, Protocol, TestClock, TestLinkId];
            side server [NewTokenSource<common::TestNewTokenIssuer>];
            manual_paths [
                $order; [$($part)+]
                [sakuya_connection_datagram::Part] [$($writer)+]
            ];
            retained [$($retained)+];
            contributions [];
            extra_parts [];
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
                [ReceiveFrameDispatch] on [kind::LogicalPath<Choices, Protocol>]
                    needs [Cap<FrameDispatchCapability>];
                [FeedbackDispatch] on [kind::LogicalPath<Choices, Protocol>]
                    needs [Cap<FrameFeedbackCapability>];
                $($scoped)*
            }
        }
    };
}
