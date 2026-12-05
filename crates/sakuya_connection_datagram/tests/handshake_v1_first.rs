//! DATAGRAM and bidirectional streams over an in-memory connection pair.
#![recursion_limit = "512"]

include!("handshake/pair.rs");

use datagram::owned::{OwnedDatagramQueuesConfig, OwnedDatagramQueuesFamily};
type QueueConfig = OwnedDatagramQueuesConfig;
type QueueFamily = OwnedDatagramQueuesFamily;
type ClientStrategy<I> = panic_planner::PanicStrategy<I>;

pair!([v1::Part, datagram::Part]; |v1, datagram| list![v1, datagram]; ordinary);

#[path = "handshake/datagram.rs"]
mod cases;
#[path = "handshake/panic_planner.rs"]
mod panic_planner;
