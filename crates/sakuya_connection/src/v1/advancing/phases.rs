//! Named fields and ordered notifications used by a native handshake.

use nitori_driver::{
    need::{LentClock, RequestBox},
    request::NodeRequest,
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::{
    parameters::ParametersOf,
    transport_parameters::{TransportParameterSlots, TransportParameterSpace},
};

use crate::{
    clock::InstantOf,
    error::ConnectionErrorsOf,
    kind,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf, Part, Side,
        application_handles::connection::{ConnectionHandleStateOf, ExporterOf},
        close::CloseReasonRecord,
        confirmation::HandshakeConfirmation,
        connection_ids::{
            FirstLocalConnectionId, InitialDestinationConnectionIds, PeerHandshakeConnectionId,
            PeerOf,
        },
        crypto::{CryptoReceiver, send::CryptoSender},
        events::ConnectionEventSink,
        keys::{HandshakeKeys, OneRttKeys, PacketProtectionBackend},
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
pub struct PeerParametersFields<'a, P: ParametersOf<TransportParameterSpace>> {
    pub parameters: &'a mut PeerTransportParameters<TransportParameterSlots<P>>,
    pub limits: &'a mut RecoveryPeerLimits,
}

/// The event sink and clock for handshake events.
pub struct HandshakeEventFields<'a, T: Choices, P: 'static> {
    pub events: &'a mut ConnectionEventSink<EventsOf<T, P>>,
    pub clock: &'a LentClock<T::Clock>,
}

/// Handshake keys and the fields used to install and report them.
pub struct HandshakeKeyFields<'a, T: Choices, P: 'static> {
    pub backend: &'a PacketProtectionBackend<T::Crypto>,
    pub keys: &'a mut HandshakeKeys<T::Crypto>,
    pub events: &'a mut ConnectionEventSink<EventsOf<T, P>>,
    pub clock: &'a LentClock<T::Clock>,
}

/// The choice-specific 0-RTT keys and the fields used to install and report them.
pub struct EarlyKeyFields<'a, T: Choices, P: 'static> {
    pub backend: &'a PacketProtectionBackend<T::Crypto>,
    pub keys: &'a mut OwnZeroRttKeysOf<T>,
    pub events: &'a mut ConnectionEventSink<EventsOf<T, P>>,
    pub clock: &'a LentClock<T::Clock>,
}

/// The 1-RTT keys and the fields used to install and report them.
pub struct ApplicationKeyFields<'a, T: Choices, P: 'static> {
    pub backend: &'a PacketProtectionBackend<T::Crypto>,
    pub keys: &'a mut OneRttKeys<T::Crypto, InstantOf<T>>,
    pub events: &'a mut ConnectionEventSink<EventsOf<T, P>>,
    pub clock: &'a LentClock<T::Clock>,
}

/// The client's 1-RTT keys and the early sending keys they replace.
pub struct ClientKeyFields<'a, T: Choices> {
    pub backend: &'a PacketProtectionBackend<T::Crypto>,
    pub keys: &'a mut OneRttKeys<T::Crypto, InstantOf<T>>,
    pub early: &'a mut OwnZeroRttKeysOf<T>,
}

/// Where a successful handshake stores the exporter and completion facts.
pub struct HandshakeCompletionFields<'a, T: Choices, P: ConnectionErrorsOf> {
    pub exporter: &'a mut ConnectionExporter<ExporterOf<T>>,
    pub handle: &'a mut ConnectionHandleStateOf<T, P>,
}

type Root<T, P> = kind::Connection<T, P>;

/// The root requests used to create or rebuild Established.
pub type HandshakeRequests<'a, T, P> = RequestBox<'a, NodeRequest<Root<T, P>, Root<T, P>>>;

/// The short phases of a native handshake, in one driver batch.
pub trait HandshakeInputs<T, P>
where
    T: Choices,
    P: LogicalPathKeys
        + ConnectionErrorsOf
        + PartStarts<T, P>
        + ParametersOf<TransportParameterSpace>
        + 'static,
{
    fn with_crypto_input<R>(
        &mut self,
        f: impl FnOnce(&mut CryptoReceiver<CryptoReceiveBufferOf<T>>) -> R,
    ) -> R;
    fn with_crypto_output<R>(
        &mut self,
        f: impl FnOnce(&mut CryptoSender<CryptoSendBufferOf<T>>) -> R,
    ) -> R;
    fn notify_crypto_output(&mut self);
    fn with_local_parameters<R>(&mut self, f: impl FnOnce(LocalParametersFields<'_>) -> R) -> R;
    fn with_peer_ids<R>(&mut self, f: impl FnOnce(PeerIdFields<'_>) -> R) -> R;
    fn with_peer_parameters<R>(&mut self, f: impl FnOnce(PeerParametersFields<'_, P>) -> R) -> R;
    fn with_events<R>(&mut self, f: impl FnOnce(HandshakeEventFields<'_, T, P>) -> R) -> R;
    fn with_handshake_keys<R>(&mut self, f: impl FnOnce(HandshakeKeyFields<'_, T, P>) -> R) -> R;
    fn with_early_keys<R>(&mut self, f: impl FnOnce(EarlyKeyFields<'_, T, P>) -> R) -> R;
    fn with_application_keys<R>(
        &mut self,
        f: impl FnOnce(ApplicationKeyFields<'_, T, P>) -> R,
    ) -> R;
    fn with_client_keys<R>(&mut self, f: impl FnOnce(ClientKeyFields<'_, T>) -> R) -> R;
    fn with_handle<R>(&mut self, f: impl FnOnce(&mut ConnectionHandleStateOf<T, P>) -> R) -> R;
    fn with_completion<R>(&mut self, f: impl FnOnce(HandshakeCompletionFields<'_, T, P>) -> R)
    -> R;
    fn with_confirmation<R>(&mut self, f: impl FnOnce(&mut HandshakeConfirmation) -> R) -> R;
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
    fn active_peer(&mut self) -> Option<PeerOf<T>>;
    fn notify_peer_parameters(&mut self);
    fn notify_handshake_keys(&mut self);
    fn notify_early_keys(&mut self);
    fn notify_application_keys(&mut self);
    fn notify_early_keys_discarded(&mut self);
    fn notify_send_keys(&mut self);
    fn notify_early_rejected(&mut self);
    fn notify_confirmed(&mut self);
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
