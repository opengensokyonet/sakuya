// Construction fixtures for external expansions on the ordinary connection dependency.

#[path = "../common/mod.rs"]
mod common;
#[macro_use]
#[allow(unused_macros, reason = "only the construction fixtures are needed")]
#[path = "../common/handshake.rs"]
mod fixtures;

use std::num::NonZeroUsize;

use bytes::Bytes;
use common::{TestClock, TestLink, TestLinkId, TestReceiver, ms};
use fixtures::*;
use kasen_handshake::message::MessageLimits;
use nitori_driver::structure::KeyAddress;
use sakuya_connection::{
    clock::ConnectionChoices,
    share::SoleLogicalPath,
    v1::{
        self, Side,
        advancing::HandshakeStart,
        amplification::{AddressValidation, AntiAmplificationFactor},
        close_request::CloseRequestCell,
        connection_ids::FirstLocalConnectionId,
        crypto::CryptoReceiveCapacities,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        input::InitialPathReceiver,
        link::LinkFacts,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_datagram as datagram;
use sakuya_connection_reset_stream_at as reset;
use sakuya_packet_protection_ring::RingBackend;
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{
    stream_count::StreamCount,
    transport_parameters::{
        TransportParameters,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamsBidi, MaxIdleTimeout,
        },
    },
};

handshake_args!();

type Events = common::events::RecordingEvents<sakuya_wire::parts::Sum![datagram::DatagramEvent]>;
choices!(
    pub ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    Events
);
choices!(
    pub ServerChoices,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    Events
);

impl datagram::DatagramChoices for ClientChoices {}
impl datagram::DatagramChoices for ServerChoices {}
impl reset::ResetStreamAtChoices for ClientChoices {}
impl reset::ResetStreamAtChoices for ServerChoices {}

fn client_args(
    engine: ClientEngine,
    receiver: TestReceiver,
    routing: &Routing,
) -> v1::ConnectionArgs<ClientChoices, Protocol> {
    args(
        HandshakeStart::new(engine, MessageLimits::default()),
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        routing,
        first_local(&CLIENT_CID, 0xc1),
    )
}

fn server_args(
    engine: ServerEngine,
    first_flight: FirstFlight<ServerChoices>,
    receiver: TestReceiver,
    routing: &Routing,
) -> v1::ConnectionArgs<ServerChoices, Protocol> {
    args(
        HandshakeStart::new(engine, MessageLimits::default()),
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        first_flight,
        receiver,
        routing,
        first_local(&SERVER_CID, 0x5e),
    )
}

macro_rules! extension_declarations {
    (datagram) => {
        use sakuya_connection_datagram::{
            DatagramQueuesConfig, DatagramQueuesConfigOf, DatagramQueuesOf,
            DatagramQueuesRemainsOf, DatagramResumedParametersPolicyOf,
            driver::{
                BoundDatagramQueues, BuildDatagramQueues, DriverDatagramQueues, infer_queue_binding,
            },
            driver_declarations::*,
        };

        pub type QueueBinding = impl BoundDatagramQueues<Choices, Protocol>;

        #[define_opaque(QueueBinding)]
        const _: QueueBinding = infer_queue_binding::<Choices, Protocol, _, _, _>();
    };
    (reset) => {
        use sakuya_connection_reset_stream_at::{
            ResetStreamAtResumedParametersPolicyOf, driver_declarations::*,
        };
    };
}

// The expansion uses the same order for wire part positions, start values, and
// driver args. The timer is a driver-only part following the wire parts.
macro_rules! formal_side {
    (
        $module:ident, $choices:ident, $side:ident [$($side_args:tt)+];
        before [$(($before:ident [$($before_entry:tt)*])),*];
        after [$(($after:ident [$($after_entry:tt)*])),*];
        retained [$($retained:tt)+];
    ) => {
        #[allow(
            clippy::type_complexity,
            clippy::too_many_arguments,
            reason = "the composition generates constructors and concrete loan types"
        )]
        mod $module {
            use nitori_driver::{
                capability::Capability,
                driver::Driver,
                need::{EmptyPos, Members as _},
                nitori_hetero::list_pat,
            };
            use sakuya_connection::v1::driver_declarations::*;

            use super::{KeyAddress, Protocol, SoleLogicalPath, TestClock, TestLink, TestLinkId, v1};

            pub struct Q;
            type Choices = super::$choices;

            $(extension_declarations!($before);)*
            $(extension_declarations!($after);)*

            sakuya_connection::__v1_native_calls! {
                for [Q, Choices, Protocol, TestClock, TestLinkId];
                side $side [$($side_args)+];
                extensions before [$($($before_entry)*),*]; after [$($($after_entry)*),*];
                retained [$($retained)+];
                contributions [];
                extra_parts [];
                scoped {
                    [StartPath] on [kind::Connection<Choices, Protocol>] needs [List![
                        Requests<NodeRequest<
                            kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>,
                        >>,
                        Requests<NodeRequest<
                            kind::Connection<Choices, Protocol>, kind::LinkPath<Choices, Protocol>,
                        >>,
                    ]];
                }
            }

            pub(super) fn new_driver(
                args: v1::ConnectionArgs<Choices, Protocol>,
                link: &TestLinkId,
            ) -> Driver<Q> {
                let (start, args) = args.into_driver_inputs();
                let mut driver = kind::driver_with_initial_path::<Q, Choices, Protocol, StartPath>(
                    TestClock,
                    ::nitori_driver::nitori_hetero::list![$(extension_start!($before),)* start $(, extension_start!($after))*],
                    ::nitori_driver::nitori_hetero::list![$(extension_args!($before),)* args $(, extension_args!($after))*, ()],
                    SoleLogicalPath,
                    TestLink(link.clone()),
                );
                let recovery = KeyAddress::below::<kind::LogicalPath<Choices, Protocol>, _, _>(
                    SoleLogicalPath,
                    KeyAddress::below::<kind::LinkPath<Choices, Protocol>, _, _>(
                        link.clone(),
                        KeyAddress::child::<kind::Recovery<Choices, Protocol>, _>(()),
                    ),
                );
                assert_eq!(driver.operate(&recovery, |_| ()), Ok(Some(())));
                driver
            }
        }
    };
}

macro_rules! extension_start {
    (datagram) => {
        ()
    };
    (reset) => {
        ()
    };
}

macro_rules! extension_args {
    (datagram) => {
        sakuya_connection_datagram::DatagramConnectionArgs::default()
    };
    (reset) => {
        sakuya_connection_reset_stream_at::ResetStreamAtConnectionArgs {
            transport_parameters: ::nitori_driver::nitori_hetero::list![Some(
                sakuya_wire_reset_stream_at::ResetStreamAt
            )],
            resumed_parameters_policy: sakuya_connection::v1::parameters::UseConfiguredParameters,
        }
    };
}

macro_rules! formal_pair {
    (
        before [$($before:ident),*]; after [$($after:ident),*];
        retained [$($retained:tt)+];
    ) => {
        type Protocol = sakuya_wire::parts::List![$($before::Part,)* v1::Part $(, $after::Part)*];

        formal_pair!(
            @entries before []; after [];
            before [$($before),*]; after [$($after),*];
            retained [$($retained)+];
        );
    };
    (
        @entries before [$($before:tt)*]; after [$($after:tt)*];
        before [datagram $(, $remaining:ident)*]; $($tail:tt)*
    ) => {
        formal_pair!(
            @entries
            before [$($before)* (datagram [
                [DatagramDriverPart<Choices, Protocol, Q, QueueBinding>]
                [sakuya_connection_datagram::Part] [write DriverDatagramQueues<DatagramQueuesOf<Choices, Protocol>>]
            ])]; after [$($after)*];
            before [$($remaining),*]; $($tail)*
        );
    };
    (
        @entries before [$($before:tt)*]; after [$($after:tt)*];
        before [reset $(, $remaining:ident)*]; $($tail:tt)*
    ) => {
        formal_pair!(
            @entries
            before [$($before)* (reset [
                [ResetStreamAtDriverPart<Choices, Protocol>]
                [sakuya_connection_reset_stream_at::Part] [empty]
            ])]; after [$($after)*];
            before [$($remaining),*]; $($tail)*
        );
    };
    (
        @entries before [$($before:tt)*]; after [$($after:tt)*];
        before []; after [datagram $(, $remaining:ident)*]; $($tail:tt)*
    ) => {
        formal_pair!(
            @entries before [$($before)*];
            after [$($after)* (datagram [
                [DatagramDriverPart<Choices, Protocol, Q, QueueBinding>]
                [sakuya_connection_datagram::Part] [write DriverDatagramQueues<DatagramQueuesOf<Choices, Protocol>>]
            ])];
            before []; after [$($remaining),*]; $($tail)*
        );
    };
    (
        @entries before [$($before:tt)*]; after [$($after:tt)*];
        before []; after [reset $(, $remaining:ident)*]; $($tail:tt)*
    ) => {
        formal_pair!(
            @entries before [$($before)*];
            after [$($after)* (reset [
                [ResetStreamAtDriverPart<Choices, Protocol>]
                [sakuya_connection_reset_stream_at::Part] [empty]
            ])];
            before []; after [$($remaining),*]; $($tail)*
        );
    };
    (
        @entries before [$($before:tt)*]; after [$($after:tt)*];
        before []; after [];
        retained [$($retained:tt)+];
    ) => {
        formal_side!(
            client, ClientChoices,
            client [ClientOnlyState<super::common::TestTokenSink, super::ContinueOnRetry, ()>];
            before [$($before),*]; after [$($after),*];
            retained [$($retained)+];
        );
        formal_side!(
            server, ServerChoices,
            server [NewTokenSource<super::common::TestNewTokenIssuer>];
            before [$($before),*]; after [$($after),*];
            retained [$($retained)+];
        );
    };
}

#[test]
fn constructs_both_drivers_before_polling() {
    let clock = tls_clock();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client = client_args(client_engine(&clock, 1), receiver, &routing);
    let _client = client::new_driver(client, &link());

    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let server = server_args(
        server_engine(&clock),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
    );
    let _server = server::new_driver(server, &link());
}
