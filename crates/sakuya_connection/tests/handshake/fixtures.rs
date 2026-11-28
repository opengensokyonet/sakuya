use std::{
    cell::{Cell, RefCell},
    num::NonZeroUsize,
    rc::Rc,
    sync::Arc,
    task::Poll,
    time::Duration,
};

use bytes::Bytes;
use common::events::Recorded;
use common::{Outer, TestClock, TestLink, TestReceiver, advance_to, ms, now};
use fixtures::*;
use kasen_handshake::{clock::ManualClock, message::MessageLimits};
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
use sakuya_connection::prelude::*;
use sakuya_connection::v1::events::{CloseTrigger, ConnectionState, EventInitiator, KeyChange};
use sakuya_connection::v1::streams::{StreamReaderCredential, StreamWriterCredential};
use sakuya_connection::{
    clock::ConnectionChoices,
    driver::LendNode,
    layer::{LinkPathArgs, LogicalPathArgs},
    role::LinkPathRole,
    shared::{DrivenFromOutside, SharedConnectionDriver},
    v1::{
        self, CloseCauseOf, Side,
        advancing::HandshakeStart,
        amplification::{AddressValidation, AntiAmplificationFactor},
        application_handles::{
            connection::ConnectionHandle, established_layer::TryOpenStreamError,
        },
        close::LocalCloseCause,
        close_request::CloseRequestCell,
        connection_ids::FirstLocalConnectionId,
        crypto::CryptoReceiveCapacities,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        input::InitialPathReceiver,
        keys::DirectionKeys,
        link::LinkFacts,
        retry::ContinueOnRetry,
    },
};
use sakuya_link::{LinkId, MIN_DATAGRAM_SIZE};
use sakuya_packet_protection_ring::RingBackend;
use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};
use sakuya_recovery_v1::{
    loss::LossThresholds, packet_number_space::PacketNumberSpaceKind,
    receive_journals::MaxAckRanges,
};
use sakuya_stream_v1::{
    connection::{AbortCause, CloseReason, ImmediateClose, LayerEnd},
    receive::read::ReadError,
    send::{finish::CloseError, write::WriteError},
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{HList, HNil};
use sakuya_wire_v1::encryption_level::EncryptionLevel;
use sakuya_wire_v1::header::VERSION;
use sakuya_wire_v1::{
    role::Role,
    stream_count::StreamCount,
    transport_error::TransportErrorCode,
    transport_parameters::{
        TransportParameters,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamsBidi, MaxIdleTimeout,
        },
    },
};

choices!(
    ServerChoices,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    common::events::RecordingEvents
);
// the client's strategy plans as the ranked one does, and ends the intents
// a test marks when its link path's role next changes
choices!(
    ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    common::events::RecordingEvents,
    common::ending::IntentEndingSendStrategy<I>
);

/// The parts of the tests' connections: version 1, and the part that notes
/// what the tests look at.
type Parts = HList![v1::Part, watch::Part];
sakuya_connection::composition!(impl for ServerChoices: ServerChoices, Parts);
sakuya_connection::composition!(impl for ClientChoices: ClientChoices, Parts);

harness!(server: [HNil], client: [HNil]);

#[derive(nitori_driver::id::Numbered)]
pub struct HandshakeWatchNumber;

impl nitori_driver::id::Numbered for watch::Part {
    type Number = <HandshakeWatchNumber as nitori_driver::id::Numbered>::Number;
}
