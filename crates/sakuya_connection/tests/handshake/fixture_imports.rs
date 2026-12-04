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
#[allow(
    unused_imports,
    reason = "块 3 停用了用句柄的测试，块 5 迁到新 driver 后恢复；本文件被多个目标 include"
)]
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
#[allow(
    unused_imports,
    reason = "块 3 停用了用句柄的测试，块 5 迁到新 driver 后恢复；本文件被多个目标 include"
)]
use sakuya_connection::prelude::*;
#[allow(
    unused_imports,
    reason = "块 3 停用了用句柄的测试，块 5 迁到新 driver 后恢复；本文件被多个目标 include"
)]
use sakuya_connection::v1::events::{CloseTrigger, ConnectionState, EventInitiator, KeyChange};
#[allow(
    unused_imports,
    reason = "块 3 停用了用句柄的测试，块 5 迁到新 driver 后恢复；本文件被多个目标 include"
)]
use sakuya_connection::v1::streams::{StreamReaderCredential, StreamWriterCredential};
#[allow(
    unused_imports,
    reason = "块 3 停用了用句柄的测试，块 5 迁到新 driver 后恢复；本文件被多个目标 include"
)]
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
#[allow(
    unused_imports,
    reason = "块 3 停用了用句柄的测试，块 5 迁到新 driver 后恢复；本文件被多个目标 include"
)]
use sakuya_link::{LinkId, MIN_DATAGRAM_SIZE};
use sakuya_packet_protection_ring::RingBackend;
use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};
#[allow(
    unused_imports,
    reason = "块 3 停用了用句柄的测试，块 5 迁到新 driver 后恢复；本文件被多个目标 include"
)]
use sakuya_recovery_v1::{
    loss::LossThresholds, packet_number_space::PacketNumberSpaceKind,
    receive_journals::MaxAckRanges,
};
#[allow(
    unused_imports,
    reason = "块 3 停用了用句柄的测试，块 5 迁到新 driver 后恢复；本文件被多个目标 include"
)]
use sakuya_stream_v1::{
    connection::{AbortCause, CloseReason, ImmediateClose, LayerEnd},
    receive::read::ReadError,
    send::{finish::CloseError, write::WriteError},
};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::encryption_level::EncryptionLevel;
#[allow(
    unused_imports,
    reason = "块 3 停用了用句柄的测试，块 5 迁到新 driver 后恢复；本文件被多个目标 include"
)]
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
