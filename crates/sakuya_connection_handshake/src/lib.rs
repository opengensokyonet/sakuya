//! Client and server handshakes for QUIC connections using kasen.
//!
//! The host runs the handshake alongside the connection. The handshake
//! keeps the TLS engine and its work in progress while the connection
//! transports CRYPTO data and applies the negotiated results.
//!
//! Use [`quic::ClientHandshake`] or [`quic::ServerHandshake`] to run with
//! a native connection. Pass the handshake authority from
//! [`Started`](sakuya_connection::v1::handshake::Started), the TLS engine
//! and the limits of the messages it reads to `new` when the receiver
//! already has all required CRYPTO windows. Use `with_windows`
//! to supply checked windows when only Initial is open. Poll with the
//! driver directly or use `run_shared` with a matching connection handle.
//! Before advancing the engine the flow checks that the CRYPTO windows hold
//! the messages it reads. A window that is too small can be raised on the same
//! flow, which then goes on: [the module](quic#receive-windows) tells how to
//! choose the sizes.
//!
//! For a custom transport, each side has two
//! operations. Start with [`client::Handshake`] or
//! [`server::Handshake`], then move the returned engine state into that
//! side's `Tickets` operation. Poll each operation with a
//! [`nitori_call::LentCall`]. The view supplied at each poll can borrow a
//! directly held driver or provide short access through a shared connection.
//! The transport must release a shared borrow before running engine code,
//! including while it waits for a signature.
//!
//! Handshake completion makes the negotiated results available to the
//! application. A server can finish issuing tickets. A client must continue
//! processing incoming post-handshake messages for the life of the open
//! connection, including when it chooses not to store tickets.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(test, recursion_limit = "1024")]
#![feature(impl_trait_in_assoc_type)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod client;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "only the tests use it until the host's side of the handshake functions is added; remove this then"
    )
)]
mod connection_io;
pub mod first_flight;
pub mod quic;
pub mod server;

/// The fixtures of `sakuya_connection`'s tests name it so.
#[cfg(test)]
use sakuya_test_support::common;

#[cfg(test)]
mod tests;
