//! The public transport operations an external handshake can use. It
//! owns the transcript, decoding state, signing and application policy.
//! Each operation below concerns one fact learned by QUIC.

use super::version::VersionExchangeError;
use crate::v1::{
    application_handles::connection::{ClientHandshakeFacts, ServerHandshakeFacts},
    crypto::{CryptoWindowError, CryptoWindowState, HandshakeWindow, InitialWindow, OneRttWindow},
};
use bytes::{Buf, BufMut, Bytes};
use core::task::{Context, Poll};
use kasen_handshake::{
    alert::CallsForAlert,
    client::checks::client_hello::EarlyDataOffered,
    crypto_stream::CryptoLevel,
    extension::{OpaqueData, alpn::ProtocolName},
    handshake::HandshakeError,
    resumption::ResumptionScope,
    schedule::{
        HandshakeTrafficSecrets, OneRttReceiveTrafficSecret, OneRttSendTrafficSecret,
        OneRttTrafficSecrets, ZeroRttReceiveTrafficSecret,
    },
    server::{handshake::Negotiated, targets::SelectedTarget},
};
use nitori_crypto::AeadAlgorithm;
use snafu::Snafu;

/// Why QUIC cannot accept an operation of a handshake.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum HandshakeOperationError<E> {
    /// A failure of the connection, including a peer transport parameter.
    #[snafu(display("the connection rejected handshake data"))]
    Protocol {
        /// The connection's own error.
        source: E,
    },
    /// The connection's version suite rejected the exchange.
    #[snafu(display("version negotiation failed"))]
    Version {
        /// The version-specific reason.
        source: VersionExchangeError<E>,
    },
    /// This operation would use a receive window that is not available.
    #[snafu(display("cannot install the CRYPTO receive window"))]
    Window {
        /// The window required by the operation.
        source: CryptoWindowError,
    },
    /// Keys or authenticated parameters were supplied out of order.
    #[snafu(display("the handshake operation does not apply at this stage"))]
    OutOfOrder,
}

/// Why an active handshake could not grow its datagram receive area.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ReceiveQueueGrowthError {
    /// The connection no longer has a handshake in progress.
    #[snafu(display("the handshake has ended"))]
    HandshakeEnded,
    /// The initial logical path has no datagram receiver.
    #[snafu(display("the initial path has no receive queue"))]
    NoReceiver,
    /// The requested size would exceed the queue's maximum.
    #[snafu(transparent)]
    Capacity {
        /// The rejected byte limit.
        source: sakuya_datagram_routing_v1::claim::queue::QueueByteCapacityError,
    },
}

/// A temporary view of the transport, available solely to the handshake.
pub trait Transport {
    /// The error of the connection's composition.
    type Error;
    /// The alert information the host keeps in its close reason.
    type Alert: CallsForAlert;

    /// Read in-order data at the current level.
    fn poll_read<B: BufMut + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut B,
    ) -> Poll<usize>;
    /// Advance to the next input level, checking unread input.
    fn move_input_to(&mut self, level: CryptoLevel) -> Result<(), Self::Error>;
    /// Send CRYPTO data and notify the packet sender.
    fn write<B: Buf + ?Sized>(&mut self, input: &mut B) -> Result<usize, Self::Error>;
    /// Move subsequent writes to this level.
    fn move_output_to(&mut self, level: CryptoLevel);
    /// The original version's resumption scope.
    fn resumption_scope(&mut self) -> ResumptionScope;
    /// Whether the host has supplied a receive window for this level.
    fn window_state(&mut self, level: CryptoLevel) -> CryptoWindowState;
    /// Check a Handshake grant without installing it or changing the reader.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoWindowError`] if Handshake was left, or the level is
    /// not open and the grant falls short of the declared requirement.
    fn check_handshake_window(&mut self, window: HandshakeWindow) -> Result<(), CryptoWindowError>;
    /// Check a client's 1-RTT grant even before Handshake is enabled.
    /// This neither installs a window nor changes the activation order.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoWindowError`] for a server, or for a grant below the
    /// declared requirement while the level is not open.
    fn check_one_rtt_window(&mut self, window: OneRttWindow) -> Result<(), CryptoWindowError>;
    /// Grow the initial path's datagram queue before handshake completion.
    /// New paths inherit the increased limit. Existing additional paths are
    /// unaffected. A smaller limit leaves all queues unchanged.
    ///
    /// # Errors
    ///
    /// Reports an ended handshake, missing receiver or excessive capacity.
    fn ensure_receive_queue_byte_capacity(
        &mut self,
        bytes: usize,
    ) -> Result<bool, ReceiveQueueGrowthError>;
    /// Raise the Handshake window without resetting input, or open the level
    /// with `window` if it is not open: whether the limit increased. A smaller
    /// window has no effect.
    ///
    /// Raise a window before the peer sends more than it holds, since that
    /// closes the connection. No Handshake or 1-RTT data comes before the
    /// keys of its level are installed, so until then it is not too late.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoWindowError`] if Handshake was left, or the level is
    /// not open and the window falls short of the declared requirement.
    fn ensure_handshake_window(
        &mut self,
        window: HandshakeWindow,
    ) -> Result<bool, CryptoWindowError>;
    /// Raise a client's 1-RTT window, or open the level, as
    /// [`Self::ensure_handshake_window`] does for Handshake. The client reads
    /// at this level until the connection ends, so its window can be raised
    /// until then.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoWindowError`] for a server, before Handshake is first
    /// opened, or for a window below the declared requirement while the level
    /// is not open.
    fn ensure_one_rtt_window(&mut self, window: OneRttWindow) -> Result<bool, CryptoWindowError>;
    /// Raise the Initial window without resetting input: whether the limit
    /// increased. A smaller window has no effect.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoWindowError::Left`] once Initial was left.
    fn ensure_initial_window(&mut self, window: InitialWindow) -> Result<bool, CryptoWindowError>;
    /// Report a failure of the handshake or the protocol immediately,
    /// preserving a previously written reason.
    fn fail(&mut self, error: HandshakeError<Self::Alert, Self::Error>);
}

/// QUIC interactions specific to a client. An implementation can advance
/// its TLS state in whatever steps produce these facts.
pub trait ClientTransport: Transport {
    /// The connection's exporter.
    type Exporter;

    /// Publish the client's parameters and return their wire representation.
    fn client_parameters(
        &mut self,
    ) -> Result<OpaqueData<Bytes>, HandshakeOperationError<Self::Error>>;
    /// Process the authenticated server parameters and return the negotiated
    /// resumption scope.
    fn server_parameters(
        &mut self,
        peer: &[u8],
    ) -> Result<ResumptionScope, HandshakeOperationError<Self::Error>>;
    /// Apply the early data offer (or the absence of one).
    fn early_data(
        &mut self,
        offered: Option<EarlyDataOffered>,
    ) -> Result<(), HandshakeOperationError<Self::Error>>;
    /// Stop 0-RTT output immediately upon rejection or a TLS retry.
    fn stop_early_data(&mut self) -> Result<(), HandshakeOperationError<Self::Error>>;
    /// Enable Handshake packet protection and its receive window together.
    /// Check the grant first with [`Transport::check_handshake_window`].
    fn enable_handshake(
        &mut self,
        window: HandshakeWindow,
        aead: AeadAlgorithm,
        secrets: &HandshakeTrafficSecrets,
    ) -> Result<(), HandshakeOperationError<Self::Error>>;
    /// Finish after authenticating the server and sending the client's
    /// Finished. The client continues reading post-handshake messages.
    /// Use [`Transport::check_one_rtt_window`] on this connection before
    /// passing the one-use secrets and exporter. This call consumes them
    /// even if the grant is rejected.
    fn complete_client(
        &mut self,
        window: OneRttWindow,
        secrets: OneRttTrafficSecrets,
        exporter: Self::Exporter,
        facts: ClientHandshakeFacts,
    ) -> Result<(), HandshakeOperationError<Self::Error>>;
}

/// Whether the server needs an application layer before completing the
/// handshake. Accepting 0-RTT always requires it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerEarlyLayer {
    /// Make an early layer available even without 0-RTT.
    Enable,
    /// Defer the layer when no early data was accepted.
    Defer,
}

/// QUIC interactions specific to a server.
pub trait ServerTransport: Transport {
    /// The selected service.
    type Target;
    /// The connection's exporter.
    type Exporter;
    /// Check the peer parameters and any remembered limits, select the
    /// version and publish the server's parameters.
    fn negotiate(
        &mut self,
        peer: &[u8],
        protocol: Option<&ProtocolName<Bytes>>,
        remembered: Option<&Bytes>,
    ) -> Result<Negotiated, HandshakeOperationError<Self::Error>>;
    /// Enable the server's Handshake keys, and 0-RTT reception if accepted.
    /// Use [`Transport::check_handshake_window`] on this connection before
    /// passing the selection and any early receive material. This call
    /// consumes them even if the grant is rejected.
    fn enable_handshake(
        &mut self,
        window: HandshakeWindow,
        aead: AeadAlgorithm,
        secrets: &HandshakeTrafficSecrets,
        selected: SelectedTarget<Self::Target>,
        zero_rtt: Option<ZeroRttReceiveTrafficSecret>,
        early: ServerEarlyLayer,
    ) -> Result<(), HandshakeOperationError<Self::Error>>;
    /// Allow 1-RTT sending after the server's Finished.
    fn enable_one_rtt_send(
        &mut self,
        send: OneRttSendTrafficSecret,
    ) -> Result<(), HandshakeOperationError<Self::Error>>;
    /// Authenticate the client and allow 1-RTT reception.
    fn complete_server(
        &mut self,
        receive: OneRttReceiveTrafficSecret,
        exporter: Self::Exporter,
        facts: ServerHandshakeFacts<Self::Target>,
    ) -> Result<(), HandshakeOperationError<Self::Error>>;
}
