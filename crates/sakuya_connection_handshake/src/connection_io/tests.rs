//! The capabilities on real connections, each by itself and under the
//! handshake functions of kasen.

#[path = "../../../sakuya_connection/tests/common/handshake_native.rs"]
mod fixtures;

mod access;
mod after_completion;
mod capabilities;
mod configuration;
mod direct;
mod foreign;
mod functions;
mod host;
mod send;
