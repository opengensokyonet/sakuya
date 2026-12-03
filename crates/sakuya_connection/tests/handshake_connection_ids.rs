#![recursion_limit = "1024"]
#![feature(impl_trait_in_assoc_type)]
#![allow(
    dead_code,
    unused_imports,
    clippy::arc_with_non_send_sync,
    reason = "the recovery targets use different subsets of single-threaded fixtures"
)]
// The shared prelude brings in the legacy composition macros for its other consumers.
#![allow(
    unused_macros,
    reason = "the shared handshake prelude includes legacy bindings"
)]

use sakuya_test_support::common;
#[macro_use]
#[allow(unused_macros, reason = "only the construction fixtures are needed")]
#[path = "common/handshake.rs"]
mod fixtures;

include!("handshake/fixture_imports.rs");

handshake_args!();

// the client's strategy plans as the ranked one does, and ends the intents
// a test marks when its link path's role next changes
choices!(
    pub ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    common::events::RecordingEvents,
    common::ending::IntentEndingSendStrategy<I>
);

#[path = "handshake/driver_connection_ids.rs"]
mod driver_connection_ids;
