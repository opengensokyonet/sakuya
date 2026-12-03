//! The native connection declarations shared by the DATAGRAM driver fixtures.

macro_rules! native_datagram_composition {
    (
        $driver:ident, $protocol:ty, $binding:ty;
        order [$order:ident, $position:literal];
        scoped { $($scoped:tt)* }
    ) => {
        use common::TestLinkId;
        use nitori_driver::{
            capability::{Capability, PartContribution},
            need::{EmptyPos, Members as _},
        };
        use sakuya_connection::v1::driver_declarations::*;
        use sakuya_connection_datagram::{
            DatagramQueuesConfig, DatagramQueuesConfigOf, DatagramQueuesOf,
            DatagramQueuesRemainsOf, DatagramResumedParametersPolicyOf,
            driver::{
                BuildDatagramQueues, DriverDatagramQueues, ReceiveDatagram, WriteDatagram,
            },
            driver_declarations::*,
        };

        type Q = $driver;
        type Choices = ServerChoices;
        type Protocol = $protocol;
        pub(super) type DatagramOwner = DatagramDriverPart<Choices, Protocol, Q>;
        pub(super) type NativeQueues = DriverDatagramQueues<DatagramQueuesOf<Choices, Protocol>>;

        sakuya_connection::__v1_native_calls! {
            for [Q, Choices, Protocol, TestClock, TestLinkId];
            side server [NewTokenSource<common::TestNewTokenIssuer>];
            extension [$order; DatagramDriverPart<Choices, Protocol, Q>];
            writer_extension [
                $order; contribution [DatagramDriverPart<Choices, Protocol, Q>]; queues [DriverDatagramQueues<DatagramQueuesOf<Choices, Protocol>>]
            ];
            retained [::sakuya_connection_datagram::driver::DatagramRetainedFeedback<Choices, Protocol>];
            contributions [
                PartContribution<
                    DatagramDriverPart<Choices, Protocol, Q>,
                    DatagramQueueBinding,
                    DatagramQueueContribution<$binding>,
                >,
                PartContribution<
                    DatagramDriverPart<Choices, Protocol, Q>,
                    FrameReceivers,
                    ReceiveDatagram<Choices, Protocol, sakuya_wire::parts::In<$position>>,
                >,
                PartContribution<
                    DatagramDriverPart<Choices, Protocol, Q>,
                    FrameWriters,
                    WriteDatagram<
                        Choices,
                        Protocol,
                        (sakuya_wire::parts::In<$position>, sakuya_wire::parts::In<0>),
                        (sakuya_wire::parts::In<$position>, sakuya_wire::parts::In<0>),
                    >,
                >,
            ];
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
