//! A native link path returns the intents its planner ends to the stream set.

#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]

use sakuya_test_support::common;
#[macro_use]
#[allow(unused_macros, reason = "only the construction fixtures are needed")]
#[allow(
    clippy::arc_with_non_send_sync,
    reason = "the in-memory routing domains run on one thread"
)]
#[path = "common/handshake.rs"]
mod fixtures;
#[macro_use]
#[path = "common/native_link.rs"]
mod native_link;

#[path = "native_handshake/send_intent_ending.rs"]
mod send_intent_ending;
