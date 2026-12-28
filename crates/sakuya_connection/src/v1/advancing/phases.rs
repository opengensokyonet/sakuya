//! Named fields and ordered notifications used by a native handshake.

use nitori_driver::{
    need::{LentClock, RequestBox},
    request::NodeRequest,
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use crate::{
    error::ConnectionErrorsOf,
    kind,
    protocol::{InitialKeysOf, ProtocolList, VersionOf},
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf, Part, Side,
        application_handles::connection::{ConnectionHandleStateOf, ExporterOf},
        close::CloseReasonRecord,
        connection_ids::{
            FirstLocalConnectionId, InitialDestinationConnectionIds, PeerHandshakeConnectionId,
            PeerOf,
        },
        crypto::{CryptoReceiver, send::CryptoSender},
        events::ConnectionEventSink,
        keys::{HandshakeKeys, InitialKeySlot, OneRttKeysOf, PacketProtectionBackend},
        parameters::{LocalTransportParameters, PeerTransportParameters, ResumingParameters},
        recovery::timeout_driver::RecoveryPeerLimits,
        state_choices::{CryptoReceiveBufferOf, CryptoSendBufferOf, OwnZeroRttKeysOf, StateSide},
    },
};

use super::ConnectionExporter;

/// Local parameters and the connection IDs carried in them.
pub struct LocalParametersFields<'a> {
    pub first: &'a FirstLocalConnectionId,
    pub destination: &'a InitialDestinationConnectionIds,
    pub parameters: &'a mut LocalTransportParameters<Part>,
}

/// The connection IDs used to check the peer's transport parameters.
pub struct PeerIdFields<'a> {
    pub chosen: &'a PeerHandshakeConnectionId,
    pub initial: &'a InitialDestinationConnectionIds,
}

/// Peer parameters and the recovery limits derived from them.
pub struct PeerParametersFields<'a, P: ParametersOf<TransportParameterSpace> + LogicalPathKeys> {
    pub quic_bit: &'a mut crate::protocol::QuicBitState<P>,
    pub parameters: &'a mut PeerTransportParameters<TransportParameterSlots<P>>,
    pub limits: &'a mut RecoveryPeerLimits,
}

/// The event sink and clock for handshake events.
pub struct HandshakeEventFields<'a, T: Choices, P: 'static> {
    pub events: &'a mut ConnectionEventSink<EventsOf<T, P>>,
    pub clock: &'a LentClock<T::Clock>,
}

/// Initial keys and the fields used to re-derive them when the connection
/// switches QUIC versions.
pub struct InitialKeyFields<'a, T: Choices, P: ProtocolList + 'static>
where
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
{
    pub backend: &'a PacketProtectionBackend<T::Crypto>,
    pub keys: &'a mut InitialKeySlot<InitialKeysOf<T::Crypto, P>>,
    pub initial_dcid: &'a ConnectionId,
}

impl<'a, T: Choices, P: ProtocolList + 'static> InitialKeyFields<'a, T, P>
where
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
{
    /// Borrows the underlying Initial key store.
    #[doc(hidden)]
    pub fn keys(&self) -> &InitialKeysOf<T::Crypto, P> {
        &self.keys.0
    }

    /// Mutably borrows the underlying Initial key store.
    #[doc(hidden)]
    pub fn keys_mut(&mut self) -> &mut InitialKeysOf<T::Crypto, P> {
        &mut self.keys.0
    }

    /// Runs `f` with the Initial key store, crypto backend, and initial DCID.
    #[doc(hidden)]
    pub fn with_store_and_backend<R>(
        &mut self,
        f: impl FnOnce(&mut InitialKeysOf<T::Crypto, P>, &T::Crypto, &ConnectionId) -> R,
    ) -> R {
        f(&mut self.keys.0, &self.backend.0, self.initial_dcid)
    }
}

/// Handshake keys and the fields used to install and report them.
pub struct HandshakeKeyFields<'a, T: Choices, P: ProtocolList + 'static>
where
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
{
    pub backend: &'a PacketProtectionBackend<T::Crypto>,
    pub keys: &'a mut HandshakeKeys<T::Crypto, VersionOf<P>>,
    pub events: &'a mut ConnectionEventSink<EventsOf<T, P>>,
    pub clock: &'a LentClock<T::Clock>,
}

/// The choice-specific 0-RTT keys and the fields used to install and report them.
pub struct EarlyKeyFields<'a, T: Choices, P: ProtocolList + 'static>
where
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
{
    pub backend: &'a PacketProtectionBackend<T::Crypto>,
    pub keys: &'a mut OwnZeroRttKeysOf<T, P>,
    pub events: &'a mut ConnectionEventSink<EventsOf<T, P>>,
    pub clock: &'a LentClock<T::Clock>,
}

/// The 1-RTT keys and the fields used to install and report them.
pub struct ApplicationKeyFields<'a, T: Choices, P: ProtocolList + LogicalPathKeys + 'static>
where
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
{
    pub backend: &'a PacketProtectionBackend<T::Crypto>,
    pub keys: &'a mut OneRttKeysOf<T, P>,
    pub events: &'a mut ConnectionEventSink<EventsOf<T, P>>,
    pub clock: &'a LentClock<T::Clock>,
}

/// The client's 1-RTT keys and the early sending keys they replace.
pub struct ClientKeyFields<'a, T: Choices, P: ProtocolList + LogicalPathKeys + 'static>
where
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
{
    pub backend: &'a PacketProtectionBackend<T::Crypto>,
    pub keys: &'a mut OneRttKeysOf<T, P>,
    pub early: &'a mut OwnZeroRttKeysOf<T, P>,
}

/// Where a successful handshake stores the exporter and completion facts.
pub struct HandshakeCompletionFields<'a, T: Choices, P: ConnectionErrorsOf> {
    pub exporter: &'a mut ConnectionExporter<ExporterOf<T>>,
    pub handle: &'a mut ConnectionHandleStateOf<T, P>,
}

type Root<T, P> = kind::Connection<T, P>;

/// The root requests used to create or rebuild Established.
pub type HandshakeRequests<'a, T, P> = RequestBox<'a, NodeRequest<Root<T, P>, Root<T, P>>>;

pub(super) mod sealed {
    pub trait Sealed {}
}

/// The short phases of a native handshake, in one driver batch.
pub trait HandshakeInputs<T, P>: sealed::Sealed
where
    T: Choices,
    P: ProtocolList
        + LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
{
    fn with_initial_keys<R>(
        &mut self,
        f: impl FnOnce(&InitialKeySlot<InitialKeysOf<T::Crypto, P>>) -> R,
    ) -> R;
    /// Returns `None` after the handshake node has ended.
    fn with_initial_keys_mut<R>(
        &mut self,
        f: impl FnOnce(InitialKeyFields<'_, T, P>) -> R,
    ) -> Option<R>;
    fn with_crypto_input<R>(
        &mut self,
        f: impl FnOnce(&mut CryptoReceiver<CryptoReceiveBufferOf<T>>) -> R,
    ) -> R;
    fn with_crypto_output<R>(
        &mut self,
        f: impl FnOnce(&mut CryptoSender<CryptoSendBufferOf<T>>) -> R,
    ) -> R;
    fn notify_crypto_output(&mut self);
    /// Returns `None` after the handshake node has ended.
    fn with_local_parameters<R>(
        &mut self,
        f: impl FnOnce(LocalParametersFields<'_>) -> R,
    ) -> Option<R>;
    /// Returns `None` after the handshake node has ended.
    fn with_peer_ids<R>(&mut self, f: impl FnOnce(PeerIdFields<'_>) -> R) -> Option<R>;
    fn with_peer_parameters<R>(&mut self, f: impl FnOnce(PeerParametersFields<'_, P>) -> R) -> R;
    fn with_events<R>(&mut self, f: impl FnOnce(HandshakeEventFields<'_, T, P>) -> R) -> R;
    fn with_handshake_keys<R>(&mut self, f: impl FnOnce(HandshakeKeyFields<'_, T, P>) -> R) -> R;
    fn with_early_keys<R>(&mut self, f: impl FnOnce(EarlyKeyFields<'_, T, P>) -> R) -> R;
    fn with_application_keys<R>(
        &mut self,
        f: impl FnOnce(ApplicationKeyFields<'_, T, P>) -> R,
    ) -> R;
    fn with_client_keys<R>(&mut self, f: impl FnOnce(ClientKeyFields<'_, T, P>) -> R) -> R;
    fn with_handle<R>(&mut self, f: impl FnOnce(&mut ConnectionHandleStateOf<T, P>) -> R) -> R;
    fn with_completion<R>(&mut self, f: impl FnOnce(HandshakeCompletionFields<'_, T, P>) -> R)
    -> R;
    fn with_side_state<R>(&mut self, f: impl FnOnce(&mut <T::Side as Side>::Own) -> R) -> R;
    fn with_new_tokens<R>(
        &mut self,
        f: impl FnOnce(&mut <T::Side as StateSide>::NewTokens) -> R,
    ) -> R;
    fn with_requests<R>(&mut self, f: impl FnOnce(HandshakeRequests<'_, T, P>) -> R) -> R;
    fn with_close_record<R>(
        &mut self,
        f: impl FnOnce(&mut CloseReasonRecord<CloseCauseOf<T, P>>) -> R,
    ) -> R;
    /// Enlarge the initial datagram queue and remember the capacity for new paths.
    fn ensure_receive_queue_byte_capacity(
        &mut self,
        bytes: usize,
    ) -> Result<bool, crate::v1::handshake::transport::ReceiveQueueGrowthError>;
    fn active_peer(&mut self) -> Option<PeerOf<T>>;
    fn notify_peer_parameters(&mut self);
    fn notify_handshake_keys(&mut self);
    fn notify_early_keys(&mut self);
    fn notify_application_keys(&mut self);
    fn notify_early_keys_discarded(&mut self);
    fn notify_send_keys(&mut self);
    fn notify_early_rejected(&mut self);
    /// Record and publish confirmation once, then request the end of the
    /// handshake node. A repeated call has no effect.
    fn confirm_handshake(&mut self);
    fn notify_handshake_done(&mut self);
    fn notify_new_token(&mut self);
    /// Write `reason` as the first reason the connection closes for and,
    /// when it is the first, close the connection as for any reason of this
    /// endpoint: notify the reactions and begin the closing period. A
    /// record written already stays as it is.
    fn close(&mut self, reason: CloseReason<CloseCauseOf<T, P>>);
}

/// The joined parameters and whether any part published its values for the first time.
pub struct WrittenParameters<P: ParametersOf<TransportParameterSpace>> {
    pub slots: TransportParameterSlots<P>,
    pub published: bool,
}

/// The local parameter writers used in either side's handshake.
pub trait ParameterInputs<P: ParametersOf<TransportParameterSpace>> {
    fn write_parameters(&mut self) -> WrittenParameters<P>;
    fn notify_local_parameters(&mut self);
}

/// Parameter resumption used when the server accepts a session ticket.
pub trait ResumptionInputs {
    fn resume_parameters(&mut self, resuming: &mut ResumingParameters<'_>);
}
