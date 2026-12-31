//! Version 1 handshake and streams over routed in-memory links.
#![recursion_limit = "512"]

use common::{Outer, TestClock, TestLink, TestReceiver, advance_to, ms};
use nitori_hetero::list;
use sakuya_connection::{
    share::SoleLogicalPath,
    v1::{self, amplification::AddressValidation, first_flight::FirstFlight},
};
use sakuya_test_support::{
    common,
    connection_driver::{ClientChoices, ClientDriver, ServerChoices, ServerDriver},
};
use sakuya_wire_v1::role::Role;

#[path = "common/handshake_native.rs"]
mod fixtures;
use fixtures::{
    CLIENT_DCID, Routing, SERVER_CID, ServerConfiguration, args, cid, first_local, link,
    server_capacities, server_configuration, tls_clock,
};

#[allow(dead_code, reason = "only the Initial packet builders are needed here")]
#[path = "native_v1_first_flight/packets.rs"]
mod packets;

#[path = "handshake/authority.rs"]
mod authority;
#[path = "handshake/driver_ack_timer.rs"]
mod driver_ack_timer;
#[path = "handshake/driver_link_ceiling.rs"]
mod driver_link_ceiling;
#[path = "handshake/driver_panic.rs"]
mod driver_panic;
#[path = "handshake/layer_call.rs"]
mod layer_call;
#[path = "handshake/layer_close.rs"]
mod layer_close;
#[path = "handshake/loopback.rs"]
mod loopback;
#[path = "handshake/negotiation.rs"]
mod negotiation;
#[path = "handshake/open_waiters.rs"]
mod open_waiters;
#[path = "handshake/owned_streams.rs"]
mod owned_streams;
#[path = "handshake/reaction_panic.rs"]
mod reaction_panic;
#[path = "handshake/retransmitted_flights.rs"]
mod retransmitted_flights;
#[path = "handshake/stream_ends.rs"]
mod stream_ends;
#[path = "handshake/stream_io.rs"]
mod stream_io;
#[path = "handshake/stream_results.rs"]
mod stream_results;
#[path = "handshake/streams.rs"]
mod streams;
#[path = "handshake/teardown.rs"]
mod teardown;
#[path = "handshake/termination.rs"]
mod termination;

#[global_allocator]
static ALLOCATOR: sakuya_test_support::measure::CountingAllocator =
    sakuya_test_support::measure::CountingAllocator;

type Parts = sakuya_wire::parts::List![v1::Part];

fn new_client(
    args: v1::ConnectionArgs<ClientChoices, Parts>,
    link: TestLink,
) -> sakuya_connection::v1::handshake::Started<ClientDriver> {
    let (start, args) = args.into_driver_inputs();
    sakuya_connection::connection_driver::Connection::start(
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
) -> sakuya_connection::v1::handshake::Started<ServerDriver> {
    let (start, args) = args.into_driver_inputs();
    sakuya_connection::connection_driver::Connection::start(
        TestClock,
        list![start],
        list![args, false, ()],
        SoleLogicalPath,
        link,
    )
}
