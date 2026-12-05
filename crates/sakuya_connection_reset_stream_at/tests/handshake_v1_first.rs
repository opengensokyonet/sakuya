//! Reliable stream reset in a composition that lists version 1 first.
#![recursion_limit = "512"]

#[path = "../../sakuya_connection/tests/common/mod.rs"]
mod common;
#[path = "../../sakuya_connection/tests/common/handshake_native.rs"]
mod fixtures;
include!("../../sakuya_connection/tests/common/choices.rs");
#[path = "handshake/client.rs"]
mod client;
#[path = "handshake/extension_args.rs"]
mod extension_args;
use extension_args::extension_args;

macro_rules! native_stream_set_order {
    () => {
        native_stream_set!(
            v1_first,
            [v1::Part, reset_stream_at::Part],
            start,
            [start, ()],
            [v1, extension],
            v1,
            extension
        );
    };
}

#[path = "handshake/native_set.rs"]
mod native_set;
