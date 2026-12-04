//! External expansion of the two v1 layouts using the ordinary connection dependency.
#![feature(impl_trait_in_assoc_type, yield_expr)]
#![recursion_limit = "1024"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the in-memory routing domains run on one thread"
)]

#[path = "../common/mod.rs"]
mod common;
#[macro_use]
#[allow(unused_macros, reason = "only the construction fixtures are needed")]
#[path = "../common/handshake.rs"]
mod fixtures;

use std::{num::NonZeroUsize, task::Poll};

use bytes::Bytes;
use common::{TestClock, TestLink, TestLinkId, TestReceiver, ms};
use fixtures::*;
use kasen_handshake::message::MessageLimits;
use nitori_driver::{driver::OperateError, nitori_hetero::list, structure::KeyAddress};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionDriver,
    kind::{Connection, LinkPath, LogicalPath, Recovery},
    share::SoleLogicalPath,
    v1::{
        self, Side,
        advancing::HandshakeStart,
        amplification::{AddressValidation, AntiAmplificationFactor},
        close::LocalCloseCause,
        close_request::CloseRequestCell,
        connection_ids::FirstLocalConnectionId,
        crypto::CryptoReceiveCapacities,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        input::InitialPathReceiver,
        link::LinkFacts,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
    },
};
use sakuya_packet_protection_ring::RingBackend;
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{
    stream_count::StreamCount,
    transport_parameters::{
        TransportParameters,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamsBidi, MaxIdleTimeout,
        },
    },
};

handshake_args!();
choices!(
    pub ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    common::events::RecordingEvents
);
choices!(
    pub ServerChoices,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    common::events::RecordingEvents
);
type Protocol = sakuya_wire::parts::List![v1::Part];

macro_rules! native_side {
    ($module:ident, $choices:ident, $side:ident [$($side_args:tt)+]) => {
        #[allow(
            clippy::type_complexity,
            clippy::too_many_arguments,
            reason = "the composition generates constructors and concrete loan types"
        )]
        mod $module {
            use nitori_driver::{
                capability::Capability,
                need::{EmptyPos, Members as _},
                nitori_hetero::list_pat,
            };
            use sakuya_connection::v1::driver_declarations::*;

            use super::{KeyAddress, Protocol, TestClock, TestLinkId};

            pub struct Q;
            type Choices = super::$choices;
            sakuya_connection::__v1_native_calls! {
                for [Q, Choices, Protocol, TestClock, TestLinkId];
                side $side [$($side_args)+];
                extra_parts [];

                scoped {}
            }
        }
    };
}

native_side!(
    client,
    ClientChoices,
    client [ClientOnlyState<super::common::TestTokenSink, super::ContinueOnRetry, ()>]
);
native_side!(
    server,
    ServerChoices,
    server [NewTokenSource<super::common::TestNewTokenIssuer>]
);

fn initial_recovery<T: v1::Choices<Link = TestLink>>(
    link: TestLinkId,
) -> KeyAddress<Connection<T, Protocol>, Recovery<T, Protocol>> {
    KeyAddress::below::<LogicalPath<T, Protocol>, _, _>(
        SoleLogicalPath,
        KeyAddress::below::<LinkPath<T, Protocol>, _, _>(
            link,
            KeyAddress::child::<Recovery<T, Protocol>, _>(()),
        ),
    )
}

#[test]
fn constructs_both_v1_drivers_before_polling() {
    let clock = tls_clock();
    let limits = MessageLimits::default();
    let client_link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client_args = args::<ClientChoices, Protocol>(
        HandshakeStart::new(client_engine(&clock, 1), limits),
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    );
    let close = client_args.common.close_request.clone();
    let (start, client_args) = client_args.into_driver_inputs();
    let mut client = ConnectionDriver::<client::Q>::new(
        TestClock,
        list![start],
        list![client_args, ()],
        SoleLogicalPath,
        TestLink(client_link.clone()),
    );
    assert_eq!(
        client.operate(&initial_recovery::<ClientChoices>(client_link), |_| ()),
        Ok(Some(()))
    );

    let server_link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let (start, args) = args::<ServerChoices, Protocol>(
        HandshakeStart::new(server_engine(&clock), limits),
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&SERVER_CID, 0x5e),
    )
    .into_driver_inputs();
    let mut server = ConnectionDriver::<server::Q>::new(
        TestClock,
        list![start],
        list![args, ()],
        SoleLogicalPath,
        TestLink(server_link.clone()),
    );
    assert_eq!(
        server.operate(&initial_recovery::<ServerChoices>(server_link), |_| ()),
        Ok(Some(()))
    );

    let root = KeyAddress::here();
    close.request(common::AppClose(42));
    // The request is applied at the start of the poll, before any call: the
    // client had no datagram accepted by its link, so it ends with nothing sent.
    assert_eq!(common::Outer::new().poll(&mut client), Poll::Ready(()));
    assert_eq!(client.operate(&root, |_| ()), Err(OperateError::Ended));
    assert!(matches!(
        client.remains().closed(),
        Some(CloseReason::Local(cause))
            if matches!(*cause, LocalCloseCause::Application(common::AppClose(42)))
    ));
    assert!(common::take_sent().is_empty());
}
