//! External expansion of the two v1 layouts using the ordinary connection dependency.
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

use std::{cell::RefCell, num::NonZeroUsize, rc::Rc};

use bytes::Bytes;
use common::{TestClock, TestLink, TestLinkId, TestReceiver, ms};
use fixtures::*;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{
    driver::OperateError,
    nitori_hetero::{List, list},
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionDriver,
    kind::{Connection, LinkPath, LogicalPath, Recovery},
    prelude::CloseConnection as _,
    share::SoleLogicalPath,
    v1::{
        self, Side,
        amplification::{AddressValidation, AntiAmplificationFactor},
        application_handles::{connection::ConnectionHandle, entry::ConnectionLoan},
        close::LocalCloseCause,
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
    v1::Client<ClientConfiguration, common::TestTokenSink, ContinueOnRetry>,
    common::events::RecordingEvents
);
choices!(
    pub ServerChoices,
    v1::Server<ServerConfiguration, common::TestNewTokenIssuer>,
    common::events::RecordingEvents
);
type Protocol = sakuya_wire::parts::List![v1::Part];

mod client {
    /// The client driver composition with the ordinary connection dependency.
    pub type Q = sakuya_v1_test_client::Composition<super::ClientChoices>;
}

mod server {
    /// The server driver composition with the ordinary connection dependency.
    pub type Q = sakuya_v1_test_server::Composition<super::ServerChoices>;
}

fn initial_recovery<T: v1::Choices<Link = TestLink>>(
    link: TestLinkId,
) -> KeyAddress<Connection<T, Protocol>, Recovery<T, Protocol>> {
    LogicalPath::<T, Protocol>::below(
        SoleLogicalPath,
        KeyAddress::below::<LinkPath<T, Protocol>, _, _>(
            link,
            KeyAddress::child::<Recovery<T, Protocol>, _>(()),
        ),
    )
}

#[test]
fn constructs_both_v1_drivers_before_polling() {
    let client_link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client_args = args::<ClientChoices, Protocol>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    );
    let (start, client_args) = client_args.into_driver_inputs();
    let sakuya_connection::v1::handshake::Started {
        connection: client,
        handshake: _client_handshake,
    } = sakuya_connection::connection_driver::Connection::<client::Q>::start(
        TestClock,
        list![start],
        list![client_args, (), ()],
        SoleLogicalPath,
        TestLink(client_link.clone()),
    );
    let shared = Rc::new(RefCell::new(client));
    let mut client = ConnectionDriver::new(Rc::clone(&shared)).unwrap();
    assert_eq!(
        client.lend::<_, List![], _>(&initial_recovery::<ClientChoices>(client_link), |_| ()),
        Ok(Some(()))
    );

    let server_link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let (start, args) = args::<ServerChoices, Protocol>(
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&SERVER_CID, 0x5e),
    )
    .into_driver_inputs();
    let sakuya_connection::v1::handshake::Started {
        connection: server,
        handshake: _server_handshake,
    } = sakuya_connection::connection_driver::Connection::<server::Q>::start(
        TestClock,
        list![start],
        list![args, ()],
        SoleLogicalPath,
        TestLink(server_link.clone()),
    );
    let mut server = ConnectionDriver::exclusive(server).unwrap();
    assert_eq!(
        server.lend::<_, List![], _>(&initial_recovery::<ServerChoices>(server_link), |_| ()),
        Ok(Some(()))
    );

    let root = KeyAddress::here();
    let handle = ConnectionHandle::new(shared).unwrap();
    handle.close(common::AppClose(42));
    // The close begins in the next poll, before any call: the client had no
    // datagram accepted by its link, so it ends with nothing sent.
    assert!(common::Outer::new().poll(&mut client).is_ready());
    assert_eq!(
        client.lend::<_, List![], _>(&root, |_| ()),
        Err(OperateError::Ended)
    );
    let closed = handle.lend_connection::<List![], (), _>(|loan| match loan {
        ConnectionLoan::Live(_) => None,
        ConnectionLoan::Ended(ended) => Some(ended.reason),
    });
    assert!(matches!(
        closed,
        Some(CloseReason::Local(cause))
            if matches!(*cause, LocalCloseCause::Application(common::AppClose(42)))
    ));
    assert!(common::take_sent().is_empty());
}
