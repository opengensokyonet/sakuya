//! Build and lifecycle declarations for the v1 driver part.

#[nitori_driver::reexport_declarations(Build, Component)]
pub use crate::{
    kind::{LogicalPathAdmissions, PathEntryKey},
    role::{ActiveLinkPath, driver::LinkPathExpiry},
    shared::loans::LoanQueues,
    v1::{
        advancing::cancel_driver::HandshakeCancellation,
        application_handles::connection::established_driver::EstablishedLifecycle,
        confirmation::HandshakeNotice,
        connection_ids::{reset_token_driver::PathResetSignal, timer::ConnectionIdTimer},
        ecn::LinkPathEcnState,
        link::LinkClone,
        loss_detection::{driver::RecoveryLossDetection, timer::LossTimer},
        path_availability::driver::PathAvailabilityOf,
        preferred_address::driver::MigrationObservers,
        pto::driver::RecoveryThresholds,
        recovery::{
            LinkPathCongestionState, driver::ConnectionRecoveryFactory,
            pacing_driver::CongestionTimer, timeout_driver::RecoveryPeerLimits,
        },
        retention::RetentionDeadline,
        send_planning::link_path_driver::DriverLinkPathPlannerOf,
        spaces::{
            ack_driver::PathAckObligationsOf,
            driver::PacketNumbers,
            receive_journals_driver::{AckRangeLimit, PathReceiveJournals},
            send_journals_driver::PathSendJournalsOf,
        },
        streams::native_set::DriverStreamSetOf,
    },
};

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::advancing::exporter_driver)]
pub use crate::v1::advancing::ConnectionExporter;

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::application_handles::connection::driver)]
pub use crate::v1::application_handles::connection::ConnectionHandleStateOf;

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::close::driver)]
pub use crate::v1::close::CloseReasonRecord;

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::close_packet::driver)]
pub use crate::protocol::QuicBitState;
#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::close_packet::driver)]
pub use crate::v1::close_packet::{ClosePacket, ConnectionImmediateClosePolicy};

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::close_request::driver)]
pub use crate::v1::close_request::{ApplicationCloseRequest, DatagramAcceptance};

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::connection_ids::driver)]
pub use crate::v1::connection_ids::{
    ConnectionIdFactoryStateOf, FirstLocalConnectionId, InitialDestinationConnectionIds,
    InitialDestinationRegistration, LocalConnectionIdIssuer, LocalHandshakeConnectionId,
    PathDestinationConnectionIdsOf, PathLocalConnectionIdsOf, PeerHandshakeConnectionId,
};

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::amplification::driver)]
pub use crate::v1::amplification::PendingPrepayment;

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::connection_ids::reset_token_driver)]
pub use crate::v1::connection_ids::{ConnectionResetTokenRegistry, LinkPathResetTokenRegistrar};

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::crypto::send::driver)]
pub use crate::v1::crypto::send::CryptoSender;

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::driver_part)]
pub use crate::v1::{amplification::AntiAmplificationFactor, sending::LinkPathSendingLimits};

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::events::driver)]
pub use crate::v1::events::ConnectionEventSink;

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::first_flight::driver)]
pub use crate::v1::{
    amplification::AntiAmplification,
    crypto::CryptoReceiver,
    input::{LogicalPathInput, PathReceiveSettings},
    keys::InitialKeySlot,
    link::LinkFacts,
};

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::handshake_done::driver)]
pub use crate::v1::handshake_done::{ClientOnlyState, HandshakeDoneSource};

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::idle::driver)]
pub use crate::v1::idle::IdleTimeout;

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::keys::early_driver)]
pub use crate::v1::keys::{ZeroRttReceiving, ZeroRttSending};

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::keys::driver)]
pub use crate::v1::{
    aead_usage::AeadUsage,
    key_phase::KeyPhaseNumbers,
    keys::{HandshakeKeys, OneRttKeys, PacketProtectionBackend},
};

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::migration::driver)]
pub use crate::v1::migration::rules::LinkPathMigrationOf;

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::new_token::driver)]
pub use crate::v1::new_token::{NewTokenSource, NoNewTokens};

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::parameters::driver)]
pub use crate::v1::parameters::{
    LocalTransportParameters, PartResumedParametersPolicy, PeerTransportParameters,
};

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::path_send_state)]
pub use crate::v1::{
    connection_ids::LocalConnectionIdUsedByPeer, path_response::PendingPathResponse,
    pmtu_probe::PendingPmtuProbe,
};

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::path_validation::driver)]
pub use crate::v1::{migration::rules::ConnectionMigrationOf, path_validation::PathValidationOf};

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::pto::driver)]
pub use crate::v1::pto::ProbeTimeout;

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::recovery::feedback_driver)]
pub use crate::v1::send::PendingProbePings;

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::spaces::retirement_driver)]
pub use crate::v1::{
    space_retirement::PacketNumberSpaceRetirement, zero_rtt_rejection::ZeroRttRejection,
};

#[nitori_driver::reexport_declarations(Build, Component, from = crate::v1::streams::driver)]
pub use crate::v1::streams::StreamSetConfig;

#[nitori_driver::reexport_declarations(Build)]
pub use crate::v1::{recovery::driver::BuildRecovery, send_planning::driver::BuildSendStrategy};

#[nitori_driver::reexport_declarations(Component)]
pub use crate::v1::recovery::{
    driver::{RecoveryCongestion, RecoveryRtt},
    pmtu_driver::RecoveryPmtu,
};

#[nitori_driver::reexport_declarations(Component, from = crate::v1::send_planning::driver)]
pub use crate::v1::send_planning::{SendStrategyCore, SendStrategyPublisher};
