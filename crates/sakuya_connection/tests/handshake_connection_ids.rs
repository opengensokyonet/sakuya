#![recursion_limit = "1024"]
#![feature(impl_trait_in_assoc_type, yield_expr)]
#![allow(
    dead_code,
    unused_imports,
    clippy::arc_with_non_send_sync,
    reason = "the recovery targets use different subsets of single-threaded fixtures"
)]

mod common;
#[macro_use]
#[allow(unused_macros, reason = "only the construction fixtures are needed")]
#[path = "common/handshake.rs"]
mod fixtures;

include!("handshake/fixture_imports.rs");

handshake_args!();

choices!(
    ServerChoices,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    common::events::RecordingEvents
);
// the client's strategy plans as the ranked one does, and ends the intents
// a test marks when its link path's role next changes
choices!(
    ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    common::events::RecordingEvents,
    common::ending::IntentEndingSendStrategy<I>
);

#[path = "handshake/driver_connection_ids.rs"]
mod driver_connection_ids;
