//! Exercises the connection driver during the handshake.

#![recursion_limit = "1024"]
#![feature(impl_trait_in_assoc_type)]
#![allow(
    dead_code,
    unused_imports,
    clippy::arc_with_non_send_sync,
    reason = "the handshake targets use different subsets of single-threaded fixtures"
)]

use sakuya_test_support::common;
#[macro_use]
#[allow(unused_macros, reason = "only the construction fixtures are needed")]
#[path = "common/handshake.rs"]
mod fixtures;

include!("handshake/fixtures.rs");

#[cfg(feature = "test-util")]
#[path = "handshake/native_composition.rs"]
mod native_composition;

#[cfg(feature = "test-util")]
#[path = "handshake/driver_client_early_discard.rs"]
mod driver_client_early_discard;
#[cfg(feature = "test-util")]
#[path = "handshake/driver_client_hello.rs"]
mod driver_client_hello;
#[path = "handshake/driver_part.rs"]
mod driver_part;
#[cfg(feature = "test-util")]
#[path = "handshake/driver_server_hello.rs"]
mod driver_server_hello;
#[path = "handshake/driver_start.rs"]
mod driver_start;
