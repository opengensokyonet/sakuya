//! A server whose connections record the Initial packets they drop, which
//! shows that a connection read a datagram it had no more use for.

use std::cell::Cell;

use sakuya_connection::connection_id::local::ConnectionIdGenerationError;
use sakuya_connection::v1::{
    common_choices::CommonHostChoices,
    events::{
        ConnectionClosed, ConnectionEvents, ConnectionState, EventInitiator, EventsStart,
        KeyChange, LostPacket, PacketEvents, PlainPacket, RecoveryMetrics,
    },
    receive::DropReason,
    state_choices::{StateHostChoices, StateMakerChoices},
};
use sakuya_wire::version::Version;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel, parameters::ParametersOf,
    transport_parameters::TransportParameterSlots, transport_parameters::TransportParameterSpace,
};

use super::super::{preferred_address::NoSharedEvents, *};

thread_local! {
    static DROPPED_INITIALS: Cell<usize> = const { Cell::new(0) };
}

/// How many Initial packets the server connections of this thread dropped.
pub(super) fn dropped_initials() -> usize {
    DROPPED_INITIALS.get()
}

pub(super) struct DropEvents;

impl<I> ConnectionEvents<I> for DropEvents {
    const ENABLED: bool = true;
    type Config = ();
    type Shared = NoSharedEvents;

    fn new((): &(), _: &EventsStart) -> Self {
        Self
    }
    fn enabled(&self) -> bool {
        true
    }
    fn shared(&self) -> NoSharedEvents {
        NoSharedEvents
    }
    fn connection_started(&mut self, _: I) {}
    fn packet_dropped(&mut self, _: I, level: Option<EncryptionLevel>, _: &DropReason) {
        if level == Some(EncryptionLevel::Initial) {
            DROPPED_INITIALS.set(DROPPED_INITIALS.get() + 1);
        }
    }
    fn packet_lost(&mut self, _: I, _: &LostPacket) {}
    fn recovery_metrics(&mut self, _: I, _: &RecoveryMetrics) {}
    fn connection_closed(&mut self, _: I, _: &ConnectionClosed) {}
    fn connection_state(&mut self, _: I, _: ConnectionState) {}
    fn key_updated(&mut self, _: I, _: KeyChange) {}
    fn key_discarded(&mut self, _: I, _: KeyChange) {}
    fn version_information(&mut self, _: I, _: &[Version], _: Version) {}
    fn alpn_information(&mut self, _: I, _: Option<&[u8]>) {}
    fn preferred_address_connect_failed(&mut self, _: I, _: SocketAddr, _: &dyn fmt::Display) {}
    fn preferred_address_issue_failed(&mut self, _: I, _: ConnectionIdGenerationError) {}
}

impl<I> PacketEvents<I, Parts> for DropEvents {
    fn packet_sent(&mut self, _: I, _: &PlainPacket<'_>) {}
    fn packet_received(&mut self, _: I, _: &PlainPacket<'_>) {}
    fn parameters_set(&mut self, _: I, _: EventInitiator, _: &TransportParameterSlots<Parts>)
    where
        Parts: ParametersOf<TransportParameterSpace>,
    {
    }
}

/// What the server's connections choose: as [`Mine`], with [`DropEvents`].
pub(super) struct Recording;
sakuya_test_support::handshake_types!(Recording, server ServerConfiguration, client ClientConfiguration);

impl<T: StateMakerChoices> CommonHostChoices<T> for Recording {
    type ApplicationError = AppClose;
    type Events<L> = DropEvents;
}
impl<T: StateMakerChoices> StateHostChoices<T> for Recording {}

type RecordingChoices = ServerConnectionChoices<Udp, Recording, AeadNewTokenIssuer<AwsLcBackend>>;
sakuya_connection::composition!(impl Send for Recording: RecordingChoices => sakuya_v1_test_server);
pub(super) type RecordingServer =
    AcceptingServer<Recording, Parts, AeadAddressTokens<AwsLcBackend>>;

pub(super) fn recording_server_config()
-> Configured<ServerConnectionConfig<RecordingChoices, Parts>, ServerStarts> {
    Configured::new(
        ServerStarts::new(false),
        ServerConnectionConfig::new(
            ServerCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 4096,
            },
            thresholds(),
            list![v1_config!(RecordingChoices)],
        )
        .unwrap(),
    )
}
