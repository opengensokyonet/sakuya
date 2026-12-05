//! Version 1 close and link termination through the production driver and application handle.

#![recursion_limit = "512"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the in-memory routing domain runs on one thread"
)]

use sakuya_test_support::common;

#[path = "native_v1_close/fixtures.rs"]
mod fixtures;
#[path = "native_v1_close/handles.rs"]
mod handles;
#[path = "common/handshake_native.rs"]
mod handshake;
#[path = "native_v1_close/packets.rs"]
mod packets;
