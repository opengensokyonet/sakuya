#![recursion_limit = "1024"]
#![feature(impl_trait_in_assoc_type, type_alias_impl_trait, yield_expr)]
#![allow(
    dead_code,
    unused_imports,
    clippy::arc_with_non_send_sync,
    reason = "the handshake targets use different subsets of single-threaded fixtures"
)]

mod common;
#[macro_use]
#[path = "common/handshake.rs"]
mod fixtures;

include!("handshake/fixtures.rs");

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
#[path = "handshake/server_driver.rs"]
mod server_driver;
