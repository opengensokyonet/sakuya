//! Version 1 handshake and streams over routed in-memory links.
#![recursion_limit = "512"]

use common::{Outer, TestClock, TestLink, TestReceiver, advance_to, ms};
use kasen_handshake::message::MessageLimits;
use nitori_hetero::list;
use sakuya_connection::{
    connection_driver::ConnectionDriver,
    share::SoleLogicalPath,
    v1::{
        self, advancing::HandshakeStart, amplification::AddressValidation,
        first_flight::FirstFlight,
    },
};
use sakuya_test_support::{
    common,
    connection_driver::{ClientChoices, ClientDriver, ServerChoices, ServerDriver},
};
use sakuya_wire_v1::role::Role;

#[path = "common/handshake_native.rs"]
mod fixtures;
use fixtures::{
    CLIENT_DCID, Routing, SERVER_CID, ServerEngine, args, cid, first_local, link,
    server_capacities, server_engine, tls_clock,
};

#[path = "handshake/driver_ack_timer.rs"]
mod driver_ack_timer;
#[path = "handshake/driver_link_ceiling.rs"]
mod driver_link_ceiling;
#[path = "handshake/loopback.rs"]
mod loopback;
#[path = "handshake/negotiation.rs"]
mod negotiation;
#[path = "handshake/open_waiters.rs"]
mod open_waiters;
#[path = "handshake/retransmitted_flights.rs"]
mod retransmitted_flights;
#[path = "handshake/stream_io.rs"]
mod stream_io;
#[path = "handshake/streams.rs"]
mod streams;
#[path = "handshake/termination.rs"]
mod termination;

#[global_allocator]
static ALLOCATOR: sakuya_test_support::measure::CountingAllocator =
    sakuya_test_support::measure::CountingAllocator;

type Parts = sakuya_wire::parts::List![v1::Part];

fn new_client(
    args: v1::ConnectionArgs<ClientChoices, Parts>,
    link: TestLink,
) -> ConnectionDriver<ClientDriver> {
    let (start, args) = args.into_driver_inputs();
    ConnectionDriver::new(
        TestClock,
        list![start],
        list![args, (), ()],
        SoleLogicalPath,
        link,
    )
}

fn new_server(
    args: v1::ConnectionArgs<ServerChoices, Parts>,
    link: TestLink,
) -> ConnectionDriver<ServerDriver> {
    let (start, args) = args.into_driver_inputs();
    ConnectionDriver::new(
        TestClock,
        list![start],
        list![args, false, ()],
        SoleLogicalPath,
        link,
    )
}
