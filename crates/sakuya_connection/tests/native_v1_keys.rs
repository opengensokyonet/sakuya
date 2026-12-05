//! Version 1 key generations and AEAD usage through the native driver.

#![recursion_limit = "512"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the fixture's routing domain stays on one thread"
)]

use sakuya_test_support::common;

#[allow(dead_code, reason = "only the server fixture is needed")]
#[path = "native_v1_close/fixtures.rs"]
mod fixtures;
#[path = "common/handshake_native.rs"]
mod handshake;
#[path = "native_v1_keys/peer.rs"]
mod peer;
#[path = "native_v1_keys/receive.rs"]
mod receive;
#[path = "native_v1_keys/send.rs"]
mod send;
