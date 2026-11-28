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

#[path = "handshake/driver_connection_ids.rs"]
mod driver_connection_ids;
#[path = "handshake/driver_recovery.rs"]
mod driver_recovery;
