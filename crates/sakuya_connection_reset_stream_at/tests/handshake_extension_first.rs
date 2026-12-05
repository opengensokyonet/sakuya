//! Reliable stream reset in a composition that lists the extension first.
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
            extension_first,
            [reset_stream_at::Part, v1::Part],
            start,
            [(), start],
            [extension, v1],
            v1,
            extension
        );
    };
}

#[path = "handshake/native_set.rs"]
mod native_set;
