//! DATAGRAM tickets and detached writers using locked queues.
#![recursion_limit = "512"]

include!("handshake/pair.rs");

use datagram::locked::{LockedDatagramQueuesConfig, LockedDatagramQueuesFamily};
type QueueConfig = LockedDatagramQueuesConfig;
type QueueFamily = LockedDatagramQueuesFamily;
type ClientStrategy<I> = common::ending::IntentEndingSendStrategy<I>;

pair!([v1::Part, datagram::Part]; |v1, datagram| list![v1, datagram]; role_change);

#[path = "handshake/locked_cases.rs"]
mod cases;

#[path = "handshake/client_role.rs"]
mod client_role;
