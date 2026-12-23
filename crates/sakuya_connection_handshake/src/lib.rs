//! Client and server handshakes for QUIC connections using kasen.
//!
//! The host runs the handshake alongside the connection, with the handshake
//! functions of kasen,
//! [`client::handshake`](fn@kasen_handshake::client::handshake) and
//! [`server::handshake`](fn@kasen_handshake::server::handshake), or with one of
//! its own. A function has the TLS state and its work in progress, while the
//! connection transports CRYPTO data and applies the negotiated results.
//! [`connection_io`] has the connection as such a function takes it.
//!
//! # With a shared connection
//!
//! The function takes a
//! [`SharedHandshakeIo`](connection_io::SharedHandshakeIo) by value, and
//! borrows the connection for one operation at a time.
//!
//! ```
//! use kasen_handshake::handshake::RunHandshakeError;
//! use sakuya_connection::{
//!     shared::SharedConnection,
//!     v1::{
//!         application_handles::connection::ConnectionHandle,
//!         crypto::HandshakeWindow,
//!         handshake::{Handshake, HandshakeConnection},
//!     },
//! };
//! use sakuya_connection_handshake::connection_io::{
//!     ConnectionFamily, HandshakeIo, SharedHandshakeIo,
//! };
//! # use kasen_handshake::server::{
//! #     choice::PreferenceTable,
//! #     handshake::{ServerConnection, ServerHandshakeConfiguration, SharedServerAlertError},
//! #     identity::CertifiedKey,
//! #     layers::PassThroughLayers,
//! #     peer::NoCertificateRequest,
//! #     targets::SniTargets,
//! # };
//! # use nitori_crypto_aws_lc::{AwsLcBackend, Ed25519SigningKey};
//! # use sakuya_test_support::tls::{ServerTickets, TlsClock};
//! # type Targets = SniTargets<&'static str>;
//! # type Identity = CertifiedKey<Ed25519SigningKey>;
//! # type Alert = SharedServerAlertError<PassThroughLayers, Targets, Identity>;
//! # type ServerConfiguration = ServerHandshakeConfiguration<
//! #     AwsLcBackend, PreferenceTable, ServerTickets, PassThroughLayers, Targets, Identity,
//! #     NoCertificateRequest, TlsClock, (), (), (),
//! # >;
//!
//! /// Runs beside the driver, in a task of its own or in the same one.
//! /// Returns whether the handshake completed.
//! async fn accept<S>(
//!     handshake: Handshake<S::Composition>,
//!     connection: ConnectionHandle<S>,
//!     window: HandshakeWindow,
//!     configuration: ServerConfiguration,
//! ) -> bool
//! where
//!     S: SharedConnection<Composition: HandshakeConnection>,
//! #   ConnectionFamily<S::Composition>: ServerConnection<AwsLcBackend, &'static str, Alert>,
//! {
//!     let mut io = HandshakeIo::new(handshake);
//!     // The connection was made with a window for the Initial level alone.
//!     io.set_handshake_window(window);
//!     let io = SharedHandshakeIo::new(io, connection);
//!     match kasen_handshake::server::handshake(io, configuration).await {
//!         Ok(()) => true,
//!         // Nothing was read or written. `source` gives `io` and the
//!         // configuration back: the host may correct what `source.source`
//!         // names and call the function again. Here it gives up.
//!         Err(RunHandshakeError::Configuration { source }) => {
//!             drop(source.io);
//!             false
//!         }
//!         // The connection closes. Its handles give the reason.
//!         Err(RunHandshakeError::Handshake { .. }) => false,
//!     }
//! }
//! ```
//!
//! # With the driver at hand
//!
//! A host that does not share the connection polls a
//! [`DirectHandshake`](connection_io::DirectHandshake) and lends it the driver.
//!
//! ```
//! use std::{
//!     future::{Future, poll_fn},
//!     pin::Pin,
//! };
//!
//! use sakuya_connection::{
//!     connection_driver::ConnectionDriver,
//!     v1::handshake::{HandshakeConnection, Started},
//! };
//! use sakuya_connection_handshake::connection_io::{
//!     ConnectionFamily, DirectHandshake, HandshakeConnectionErrorOf, HandshakeIo,
//!     operations::RunClient,
//! };
//! # use std::hash::RandomState;
//! # use kasen_handshake::client::{
//! #     engine::ClientTransport,
//! #     handshake::{ClientConnection, ClientHandshakeConfiguration, SharedClientAlertError},
//! #     identity::NoClientCertificate,
//! #     offering::PreferenceOffering,
//! # };
//! # use nitori_crypto_aws_lc::AwsLcBackend;
//! # use sakuya_test_support::tls::{ClientTickets, TlsClock, TlsSynchronization, Verifier};
//! # type Alert = SharedClientAlertError<Verifier>;
//! # type ClientConfiguration = ClientHandshakeConfiguration<
//! #     AwsLcBackend, PreferenceOffering<TlsSynchronization, RandomState>, ClientTickets,
//! #     Verifier, NoClientCertificate, TlsClock, (), (),
//! # >;
//!
//! /// Runs the connection and its handshake until the connection ended.
//! async fn connect<C>(
//!     started: Started<C>,
//!     configuration: ClientConfiguration,
//! ) -> <ConnectionDriver<C> as Future>::Output
//! where
//!     C: HandshakeConnection,
//! #   ConnectionDriver<C>: Future + Unpin,
//! #   ConnectionFamily<C>: ClientConnection<AwsLcBackend, Alert>
//! #       + ClientTransport<Error = HandshakeConnectionErrorOf<C>>,
//! {
//!     let Started { mut driver, handshake } = started;
//!     let operation = RunClient::new(configuration);
//!     let mut handshake = Some(DirectHandshake::new(HandshakeIo::new(handshake), operation));
//!     poll_fn(|cx| {
//!         // A client's function reads tickets until the connection closes. The
//!         // host may look at the result, which the close reason tells as well.
//!         if let Some(running) = &mut handshake
//!             && running.poll(&mut driver, cx).is_ready()
//!         {
//!             handshake = None;
//!         }
//!         // Polled last, it sends what the handshake has just written.
//!         Pin::new(&mut driver).poll(cx)
//!     })
//!     .await
//! }
//! ```
//!
//! # Afterwards
//!
//! Handshake completion makes the negotiated results available to the
//! application. A server can finish issuing tickets. A client must continue
//! processing incoming post-handshake messages for the life of the open
//! connection, including when it chooses not to store tickets.
//!
//! # With the steps of kasen's engines
//!
//! [`quic`], [`client`] and [`server`] run the engines of kasen, which advance
//! a handshake step by step, instead of its functions.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(test, recursion_limit = "1024")]
#![feature(impl_trait_in_assoc_type)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod client;
pub mod connection_io;
pub mod first_flight;
pub mod quic;
pub mod server;

/// The fixtures of `sakuya_connection`'s tests name it so.
#[cfg(test)]
use sakuya_test_support::common;

#[cfg(test)]
mod tests;
