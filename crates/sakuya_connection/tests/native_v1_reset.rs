//! Version 1 reset handling and connection ID retirement over a routed link.

#![recursion_limit = "512"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the fixture's routing domain stays on one thread"
)]

use sakuya_test_support::common;

#[path = "native_v1_reset/closure.rs"]
mod closure;
#[allow(dead_code, reason = "only the server fixture is needed")]
#[path = "native_v1_close/fixtures.rs"]
mod fixtures;
#[path = "common/handshake_native.rs"]
mod handshake;
#[allow(
    dead_code,
    reason = "the shared packet fixture also supports the key tests"
)]
#[path = "native_v1_keys/peer.rs"]
mod peer;
