//! Checks packet recovery during the handshake.

#![recursion_limit = "1024"]
#![feature(impl_trait_in_assoc_type)]
#![allow(
    dead_code,
    unused_imports,
    clippy::arc_with_non_send_sync,
    reason = "the recovery targets use different subsets of single-threaded fixtures"
)]

use sakuya_test_support::common;
#[macro_use]
#[allow(unused_macros, reason = "only the construction fixtures are needed")]
#[path = "common/handshake.rs"]
mod fixtures;

include!("handshake/fixture_imports.rs");

#[path = "handshake/native_composition.rs"]
mod native_composition;

handshake_args!();

choices!(
    pub ServerChoices,
    v1::Server<ServerConfiguration, common::TestNewTokenIssuer>,
    common::events::RecordingEvents
);
/// Assigns the handshake observer its part number.
#[derive(nitori_driver::id::Numbered)]
pub struct HandshakeWatchNumber;

impl nitori_driver::id::Numbered for watch::Part {
    type Number = <HandshakeWatchNumber as nitori_driver::id::Numbered>::Number;
}

#[path = "handshake/driver_recovery.rs"]
mod driver_recovery;
