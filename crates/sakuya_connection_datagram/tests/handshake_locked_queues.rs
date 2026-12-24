//! The tests of `handshake_v1_first` over the locked queues.
#![recursion_limit = "1024"]

include!("handshake/pair.rs");

use datagram::locked::{LockedDatagramQueuesConfig, LockedDatagramQueuesFamily};
type QueueConfig = LockedDatagramQueuesConfig;
type QueueFamily = LockedDatagramQueuesFamily;
/// A handle of the locked queues borrows the connection only when it is taken.
const BORROWS_FOR_AN_OPERATION: usize = 0;
type ClientStrategy<I> = panic_planner::PanicStrategy<I>;

pair!([v1::Part, datagram::Part]; |v1, datagram| list![v1, datagram]; ordinary);

#[path = "handshake/after_end.rs"]
mod after_end;
#[path = "handshake/datagram.rs"]
mod cases;
#[path = "handshake/continued.rs"]
mod continued;
#[path = "handshake/hooked.rs"]
mod hooked;
#[path = "handshake/panic_planner.rs"]
mod panic_planner;
#[path = "handshake/payload_size.rs"]
mod payload_size;
#[path = "handshake/readers.rs"]
mod readers;
#[path = "handshake/send_and_release.rs"]
mod send_and_release;
#[path = "handshake/unread.rs"]
mod unread;
