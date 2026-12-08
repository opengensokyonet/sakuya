//! The native v1 sender's planner notifications and datagrams.

#![cfg(feature = "test-util")]
#![recursion_limit = "512"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the in-memory routing domain runs on one thread"
)]

use sakuya_test_support::common;

#[path = "native_v1_planning/fixture.rs"]
mod fixture;
use fixture::*;

#[path = "native_v1_planning/ack.rs"]
mod ack;
#[path = "native_v1_planning/batch.rs"]
mod batch;
#[path = "native_v1_planning/ceiling.rs"]
mod ceiling;
#[path = "native_v1_planning/congestion.rs"]
mod congestion;
#[path = "native_v1_planning/probes.rs"]
mod probes;
#[path = "native_v1_planning/strategy_transitions.rs"]
mod strategy_transitions;
