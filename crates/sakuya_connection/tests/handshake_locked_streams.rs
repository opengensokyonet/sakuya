//! Stream exchanges and detached handles over the locked stream set.
#![recursion_limit = "512"]

use common::{TestClock, TestLink, TestReceiver};
use nitori_hetero::list;
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionDriver, NativeComposition},
    send_strategy::ranked::RankedSendStrategy,
    share::SoleLogicalPath,
    v1::{self, retry::ContinueOnRetry, streams::locked::LockedStreamSetFamily},
};
use sakuya_packet_protection_ring::RingBackend;
use sakuya_test_support::common;

#[path = "common/handshake_native.rs"]
mod fixtures;
use fixtures::{ClientEngine, ServerEngine};

#[path = "handshake/locked_streams.rs"]
mod locked_streams;
#[allow(
    dead_code,
    reason = "the locked-stream tests use a subset of the handshake fixture"
)]
#[path = "handshake/loopback.rs"]
mod loopback;
#[path = "handshake/stream_io.rs"]
mod stream_io;

#[global_allocator]
static ALLOCATOR: sakuya_test_support::measure::CountingAllocator =
    sakuya_test_support::measure::CountingAllocator;

include!("common/choices.rs");
choices!(
    pub ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    common::events::RecordingEvents,
    common::ending::IntentEndingSendStrategy<I>,
    LockedStreamSetFamily
);
choices!(
    pub ServerChoices,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    common::events::RecordingEvents,
    RankedSendStrategy<I>,
    LockedStreamSetFamily
);

struct Mine;
sakuya_connection::composition!(impl for Mine: ServerChoices => sakuya_v1_test_server);

type Parts = sakuya_wire::parts::List![v1::Part];
use locked_streams::ClientDriver;
type ServerDriver = <Mine as NativeComposition<ServerChoices, Parts>>::Composition;

fn new_client(
    args: v1::ConnectionArgs<ClientChoices, Parts>,
    link: TestLink,
) -> ConnectionDriver<ClientDriver> {
    let (start, args) = args.into_driver_inputs();
    ConnectionDriver::new(
        TestClock,
        list![start],
        list![args, ()],
        SoleLogicalPath,
        link,
    )
}

fn new_server(
    args: v1::ConnectionArgs<ServerChoices, Parts>,
    link: TestLink,
) -> ConnectionDriver<ServerDriver> {
    <Mine as NativeComposition<ServerChoices, Parts>>::connection(
        TestClock,
        list![args],
        SoleLogicalPath,
        link,
    )
}
