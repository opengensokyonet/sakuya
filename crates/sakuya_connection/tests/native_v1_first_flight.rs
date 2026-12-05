//! Receive a server's first flight and subsequent routed input.

#![recursion_limit = "512"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the in-memory routing domain runs on one thread"
)]

use sakuya_test_support::common;

#[path = "common/handshake_native.rs"]
mod fixtures;

#[path = "native_v1_first_flight/packets.rs"]
mod packets;
#[path = "native_v1_first_flight/preread.rs"]
mod preread;
#[cfg(feature = "test-util")]
#[path = "native_v1_first_flight/receiving.rs"]
mod receiving;

type Parts = sakuya_wire::parts::List![sakuya_connection::v1::Part];
