//! Exercise version 1 path migration through routed packets and the native driver.

#![recursion_limit = "512"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the in-memory routing domain runs on one thread"
)]

use sakuya_test_support::common;

#[path = "common/handshake_native.rs"]
mod fixtures;
#[macro_use]
#[path = "common/native_link.rs"]
mod native_link;

#[path = "native_v1_migration/admission.rs"]
mod admission;
#[path = "native_v1_migration/connection.rs"]
mod connection;
#[path = "native_v1_migration/ecn.rs"]
mod ecn;
#[path = "native_v1_migration/minimum.rs"]
mod minimum;
#[path = "native_v1_migration/validation.rs"]
mod validation;
