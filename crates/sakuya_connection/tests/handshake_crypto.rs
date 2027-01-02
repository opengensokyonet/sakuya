//! Checks CRYPTO data handling during the handshake.

#![recursion_limit = "1024"]
#![cfg_attr(feature = "test-util", feature(impl_trait_in_assoc_type))]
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

include!("handshake/fixture_imports.rs");

#[cfg(feature = "test-util")]
#[path = "handshake/native_composition.rs"]
mod native_composition;

handshake_args!();

/// Assigns the handshake observer its part number.
#[cfg(feature = "test-util")]
#[derive(nitori_driver::id::Numbered)]
pub struct HandshakeWatchNumber;

#[cfg(feature = "test-util")]
impl nitori_driver::id::Numbered for watch::Part {
    type Number = <HandshakeWatchNumber as nitori_driver::id::Numbered>::Number;
}

#[path = "handshake/crypto_bridge.rs"]
mod crypto_bridge;
