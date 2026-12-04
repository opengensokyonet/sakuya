//! The tests of `handshake.rs` whose compositions have the DATAGRAM
//! extension, with version 1 first among the parts: a test target of its
//! own, so that each binary carries the debug information of one
//! composition.
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the tests' routing domains are on one thread; deliverers are given as `Arc`s"
)]
#![cfg_attr(
    any(),
    feature(impl_trait_in_assoc_type, type_alias_impl_trait, yield_expr)
)] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）

#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
#[path = "../../sakuya_connection/tests/common/mod.rs"]
mod common;
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
#[macro_use]
#[path = "../../sakuya_connection/tests/common/handshake.rs"]
mod fixtures;

#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
use std::{cell::RefCell, num::NonZeroUsize, rc::Rc, sync::Arc, task::Poll, time::Duration};

#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
use bytes::Bytes;
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
use common::{Outer, TestClock, TestLink, TestReceiver, advance_to, ms, now};
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
use fixtures::*;
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
use kasen_handshake::{clock::ManualClock, message::MessageLimits};
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
use sakuya_connection::prelude::*;
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
use sakuya_connection::{
    clock::ConnectionChoices,
    driver::LendNode,
    layer::{LinkPathArgs, LogicalPathArgs},
    role::LinkPathRole,
    shared::{DrivenFromOutside, SharedConnectionDriver},
    v1::{
        self, Side,
        advancing::HandshakeStart,
        amplification::{AddressValidation, AntiAmplificationFactor},
        application_handles::connection::ConnectionHandle,
        close_request::CloseRequestCell,
        connection_ids::FirstLocalConnectionId,
        crypto::CryptoReceiveCapacities,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        input::InitialPathReceiver,
        link::LinkFacts,
        retry::ContinueOnRetry,
    },
};
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
use sakuya_connection_datagram::{
    DatagramChoices,
    application::{Datagrams, DatagramsOwned, DroppedDatagrams},
};
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
use sakuya_link::LinkId;
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
use sakuya_packet_protection_ring::RingBackend;
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
use sakuya_var_int::VarInt;
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
use sakuya_wire::parts::{List, Sum, list};
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
use sakuya_wire_v1::{
    role::Role,
    stream_count::StreamCount,
    transport_parameters::{
        TransportParameters,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamsBidi, MaxIdleTimeout,
        },
    },
};

#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
choices!(
    ServerChoices,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    DatagramEventSink
);
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
// the client's strategy plans as the ranked one does, and ends the intents
// a test marks when its link path's role next changes
choices!(
    ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    DatagramEventSink,
    common::ending::IntentEndingSendStrategy<I>
);

/// The receiver of these connections' events, which keeps the events of
/// the datagrams too.
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
type DatagramEventSink =
    common::events::RecordingEvents<Sum![sakuya_connection_datagram::DatagramEvent]>;

#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
impl DatagramChoices for ServerChoices {}

#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
impl DatagramChoices for ClientChoices {}

/// A client and a server whose compositions have the DATAGRAM extension
/// (the tests in `handshake/datagram.rs`): the parts of these connections
/// are version 1, the extension and the watch.
#[cfg(any())] // 块 5 迁到新 driver：句柄只认 ConnectionDriver（块 3）
#[path = "handshake"]
mod datagram {
    use super::*;

    type Parts = List![v1::Part, sakuya_connection_datagram::Part, watch::Part];
    sakuya_connection::composition!(impl for crate::ServerChoices: crate::ServerChoices, Parts);
    sakuya_connection::composition!(impl for crate::ClientChoices: crate::ClientChoices, Parts);

    /// The facts of the parts of each side, around version 1's.
    macro_rules! datagram_harness {
        () => {
            harness!(
                server: [datagram_args(Role::Server), list![]],
                client: [datagram_args(Role::Client), list![]]
            );
        };
    }

    #[path = "datagram.rs"]
    mod cases;
}
