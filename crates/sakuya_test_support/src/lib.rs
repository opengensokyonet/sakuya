//! What sakuya's own tests and test programs share; nothing here is for a
//! production composition.
//!
//! - [`verify`]: a certificate verifier for test roots, which checks the
//!   path, names and signatures as usual but skips Certificate
//!   Transparency, since test certificates carry no SCTs.
//! - [`pki`]: Ed25519 test roots and leaf certificates, built in memory.
//! - [`measure`]: counters of heap allocations and of a task's polls and
//!   wakes, for measuring a run.
//! - [`network`]: a network in memory between a server and its clients,
//!   with link bindings an endpoint takes and impairments (loss,
//!   reordering, duplication, corruption, blackholes, path MTU changes,
//!   rebinding) that follow from a seed, on tokio's paused time.
//! - `common` and `connection_driver`, with the `connection-driver`
//!   feature: the fixtures of `sakuya_connection`'s integration tests and the
//!   native client and server driver compositions they share, so that each
//!   composition is proved once here instead of in every test target.
//! - `handshake_state`, with the `handshake-state` feature: observations
//!   and controls shared by the legacy handshake fixtures.
//! - `legacy_handshake`, with the `connection-driver` feature: the legacy
//!   client shared by the connection's handshake and native driver tests.
//!
//! The impairment tests of this package receive the connections' events with
//! `sakuya_qlog_v1` and read the files back.

#![deny(unsafe_code)]
#![cfg_attr(
    all(feature = "connection-driver", not(test)),
    recursion_limit = "1024"
)]
#![cfg_attr(
    all(feature = "connection-driver", not(test)),
    feature(impl_trait_in_assoc_type, type_alias_impl_trait, yield_expr)
)]
#![warn(missing_docs)]

#[cfg(all(feature = "connection-driver", not(test)))]
extern crate self as sakuya_test_support;

#[cfg(all(feature = "connection-driver", not(test)))]
#[path = "../../sakuya_connection/tests/common/mod.rs"]
#[allow(
    missing_docs,
    clippy::arc_with_non_send_sync,
    reason = "the integration tests' fixtures, shared as they are; their routing domains run on one thread"
)]
pub mod common;
#[cfg(all(feature = "connection-driver", not(test)))]
pub mod connection_driver;
#[cfg(feature = "handshake-state")]
pub mod handshake_state;
#[cfg(all(feature = "connection-driver", not(test)))]
pub mod legacy_handshake;
pub mod measure;
pub mod network;
pub mod pki;
pub mod verify;
