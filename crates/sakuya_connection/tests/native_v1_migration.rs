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

#[path = "native_v1_migration/address_changes.rs"]
mod address_changes;
#[path = "native_v1_migration/admission.rs"]
mod admission;
#[path = "native_v1_migration/answers.rs"]
mod answers;
#[path = "native_v1_migration/availability.rs"]
mod availability;
#[path = "native_v1_migration/candidate_records.rs"]
mod candidate_records;
#[path = "native_v1_migration/closing_pause.rs"]
mod closing_pause;
#[path = "native_v1_migration/connection.rs"]
mod connection;
#[path = "native_v1_migration/ecn.rs"]
mod ecn;
#[path = "native_v1_migration/ended_recovery.rs"]
mod ended_recovery;
#[path = "native_v1_migration/failing_random.rs"]
mod failing_random;
#[path = "native_v1_migration/fallback.rs"]
mod fallback;
#[path = "native_v1_migration/last_connection_id.rs"]
mod last_connection_id;
#[path = "native_v1_migration/late_ce.rs"]
mod late_ce;
#[path = "native_v1_migration/late_validation.rs"]
mod late_validation;
#[path = "native_v1_migration/minimum.rs"]
mod minimum;
#[path = "native_v1_migration/minimum_goes_on.rs"]
mod minimum_goes_on;
#[path = "native_v1_migration/moved_recovery.rs"]
mod moved_recovery;
#[path = "native_v1_migration/peer_close.rs"]
mod peer_close;
#[path = "native_v1_migration/permits.rs"]
mod permits;
#[path = "native_v1_migration/persistent_congestion.rs"]
mod persistent_congestion;
#[path = "native_v1_migration/port_change.rs"]
mod port_change;
#[path = "native_v1_migration/probe.rs"]
mod probe;
#[path = "native_v1_migration/probe_races.rs"]
mod probe_races;
#[path = "native_v1_migration/retired_ids.rs"]
mod retired_ids;
#[path = "native_v1_migration/short_acks.rs"]
mod short_acks;
#[path = "native_v1_migration/two_fallbacks.rs"]
mod two_fallbacks;
#[path = "native_v1_migration/validation.rs"]
mod validation;
#[path = "native_v1_migration/validation_node.rs"]
mod validation_node;
#[path = "native_v1_migration/zero_length_reset.rs"]
mod zero_length_reset;
