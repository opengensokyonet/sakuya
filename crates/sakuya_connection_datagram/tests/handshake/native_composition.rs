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
        use nitori_driver::{
            capability::Capability,
            need::{EmptyPos, Members as _},
        };
        use sakuya_connection::v1::driver_declarations::*;

        type Q = $driver;
        type Choices = ServerChoices;
        type Protocol = $protocol;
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
                [HandshakeParameters] on [kind::Connection<Choices, Protocol>]
                    needs [Cap<DeclaredHandshakeBatch>];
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
