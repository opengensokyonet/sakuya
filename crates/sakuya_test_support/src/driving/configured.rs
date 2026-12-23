//! What a test makes a connection with and what it runs the connection's
//! handshake with, kept together.

use std::ops::{Deref, DerefMut};

/// Makes what a test's server connections run their handshakes with.
pub trait ServerHandshakeConfig {
    /// The configuration of a handshake.
    type Start;

    /// The configuration of one connection.
    fn start(&self) -> Self::Start;
}

/// Makes what a test's client connections run their handshakes with.
pub trait ClientHandshakeConfig {
    /// The name of the server a connection is made to.
    type ServerName;
    /// The configuration of a handshake.
    type Start;

    /// The configuration of one connection to `server_name`.
    fn start(&self, server_name: &Self::ServerName) -> Self::Start;
}

/// The endpoint's configuration `C` of a connection with `H`, which makes
/// that of its handshake. The endpoint takes `C` alone.
///
/// It reads as a `C`, and is not `Clone` itself, so `clone` gives a `C`
/// for the endpoint while the test keeps `H` to run the handshake.
#[derive(Debug)]
pub struct Configured<C, H> {
    /// What the endpoint makes the connection with.
    pub config: C,
    handshake: H,
}

impl<C, H> Configured<C, H> {
    /// `config`, with handshakes from `handshake`.
    pub fn new(handshake: H, config: C) -> Self {
        Self { config, handshake }
    }

    /// What makes the configurations of the handshakes.
    pub fn handshake(&self) -> &H {
        &self.handshake
    }
}

impl<C, H> Deref for Configured<C, H> {
    type Target = C;

    fn deref(&self) -> &C {
        &self.config
    }
}

impl<C, H> DerefMut for Configured<C, H> {
    fn deref_mut(&mut self) -> &mut C {
        &mut self.config
    }
}
