//! Congestion and frame feedback from the native recovery driver.

#![cfg(feature = "test-util")]
#![recursion_limit = "512"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the fixture's routing domain stays on one thread"
)]

use sakuya_test_support::common;

#[path = "native_v1_loss/feedback.rs"]
mod feedback;
#[path = "common/handshake_native.rs"]
mod fixtures;
#[path = "native_v1_loss/spy.rs"]
mod spy;
#[path = "native_v1_packets/wire.rs"]
mod wire;
