//! Each host lists the same two extensions in its own order. Negotiate
//! both parameters and exchange datagrams over the routed link.
#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the in-memory routing domains run on one thread"
)]

#[path = "../common/mod.rs"]
mod common;
#[path = "../common/handshake_native.rs"]
mod fixtures;
include!("../common/choices.rs");

use bytes::Bytes;
use common::{TestClock, TestLink, TestLinkId, TestReceiver, ms};
use fixtures::{
    CLIENT_CID, CLIENT_DCID, ClientConfiguration, Routing, SERVER_CID, ServerConfiguration, args,
    arrived, cid, client_capacities, client_configuration, first_local, link, server_capacities,
    server_configuration, tls_clock,
};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::structure::KeyAddress;
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionComposition,
    kind,
    share::SoleLogicalPath,
    v1::{
        self, amplification::AddressValidation, first_flight::FirstFlight,
        handshake_done::ClientOnlyStart, new_token::ServerOnlyStart,
        parameters::UseConfiguredParameters, retry::ContinueOnRetry,
    },
};
use sakuya_connection_datagram as datagram;
use sakuya_connection_reset_stream_at as reset;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{List, list};
use sakuya_wire_reset_stream_at::ResetStreamAt;

type Events = common::events::RecordingEvents<sakuya_wire::parts::Sum![datagram::DatagramEvent]>;
choices!(
    pub ClientChoices,
    v1::Client<ClientConfiguration, common::TestTokenSink, ContinueOnRetry>,
    Events
);
choices!(
    pub ServerChoices,
    v1::Server<ServerConfiguration, common::TestNewTokenIssuer>,
    Events
);

sakuya_connection_defaults::extension_choices!(impl for ClientChoices {});
sakuya_connection_defaults::extension_choices!(impl for ServerChoices {});

type ClientParts = List![v1::Part, datagram::Part, reset::Part];
type ServerParts = List![v1::Part, reset::Part, datagram::Part];

fn reset_args() -> reset::ResetStreamAtConnectionArgs {
    reset::ResetStreamAtConnectionArgs {
        transport_parameters: list![Some(ResetStreamAt)],
        resumed_parameters_policy: UseConfiguredParameters,
    }
}

mod client {
    use super::*;

    type Choices = ClientChoices;
    pub(super) struct Client;
    sakuya_connection::composition!(
        impl for Client: client Choices, [v1::Part, datagram::Part, reset::Part]
    );
    pub(super) type Q = Client;

    pub(super) fn new_driver(
        args: v1::ConnectionArgs<Choices, ClientParts>,
        link: &TestLinkId,
    ) -> v1::handshake::Started<Q> {
        let mut started = <Client as ConnectionComposition>::connection(
            TestClock,
            list![
                args,
                datagram::DatagramConnectionArgs::recommended(),
                reset_args()
            ],
            SoleLogicalPath,
            TestLink(link.clone()),
        );
        let recovery = kind::LogicalPath::<Choices, ClientParts>::below(
            SoleLogicalPath,
            KeyAddress::below::<kind::LinkPath<Choices, ClientParts>, _, _>(
                link.clone(),
                KeyAddress::child::<kind::Recovery<Choices, ClientParts>, _>(()),
            ),
        );
        assert_eq!(
            started.connection.lend::<_, List![], _>(&recovery, |_| ()),
            Ok(Some(()))
        );
        started
    }
}

mod server {
    use super::*;

    pub(super) struct Server;
    sakuya_connection::composition!(
        impl for Server: server super::ServerChoices, [v1::Part, reset::Part, datagram::Part]
    );
    pub(super) type Q = Server;

    pub(super) fn new_driver(
        args: v1::ConnectionArgs<ServerChoices, ServerParts>,
        link: &TestLinkId,
    ) -> v1::handshake::Started<Q> {
        let mut started = <Server as ConnectionComposition>::connection(
            TestClock,
            list![
                args,
                reset_args(),
                datagram::DatagramConnectionArgs::recommended()
            ],
            SoleLogicalPath,
            TestLink(link.clone()),
        );
        let recovery = kind::LogicalPath::<ServerChoices, ServerParts>::below(
            SoleLogicalPath,
            KeyAddress::below::<kind::LinkPath<ServerChoices, ServerParts>, _, _>(
                link.clone(),
                KeyAddress::child::<kind::Recovery<ServerChoices, ServerParts>, _>(()),
            ),
        );
        assert_eq!(
            started.connection.lend::<_, List![], _>(&recovery, |_| ()),
            Ok(Some(()))
        );
        started
    }
}

fn client_args(
    receiver: TestReceiver,
    routing: &Routing,
) -> v1::ConnectionArgs<ClientChoices, ClientParts> {
    args(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        routing,
        first_local(&CLIENT_CID, 0xc1),
    )
}

fn server_args(
    first_flight: FirstFlight<ServerChoices>,
    receiver: TestReceiver,
    routing: &Routing,
) -> v1::ConnectionArgs<ServerChoices, ServerParts> {
    args(
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        first_flight,
        receiver,
        routing,
        first_local(&SERVER_CID, 0x5e),
    )
}

#[test]
fn extension_order_changes_positions_but_keeps_reliable_resets() {
    use sakuya_connection::{
        connection_driver::ConnectionComposition, part::PartPosition, protocol::StreamResetsOf,
    };
    use sakuya_wire::parts::In;

    fn assert_protocol<Q: ConnectionComposition, DatagramIndex, ResetIndex>()
    where
        Q::Protocol: PartPosition<datagram::Part, Index = DatagramIndex>
            + PartPosition<reset::Part, Index = ResetIndex>
            + StreamResetsOf<StreamResets = reset::ReliableStreamResets>,
    {
    }

    assert_protocol::<client::Q, In<1>, In<2>>();
    assert_protocol::<server::Q, In<2>, In<1>>();
}

#[test]
fn each_extension_uses_its_own_resumption_policy() {
    use kasen_handshake::extension::alpn::ProtocolName;
    use v1::parameters::{ResumedParametersDecision, ResumedParametersPolicy};

    #[derive(Clone)]
    struct Reject;
    impl<P> ResumedParametersPolicy<P> for Reject {
        fn decide(
            &mut self,
            _: &P,
            _: &P,
            _: Option<&ProtocolName<Bytes>>,
        ) -> ResumedParametersDecision {
            ResumedParametersDecision::Reject
        }
    }

    struct RejectDatagrams;
    sakuya_connection_defaults::extension_choices!(impl for RejectDatagrams {
        datagram { type ResumedParametersPolicy = Reject; }
    });
    struct RejectResets;
    sakuya_connection_defaults::extension_choices!(impl for RejectResets {
        reset_stream_at { type ResumedParametersPolicy = Reject; }
        datagram { type DatagramQueues = datagram::locked::LockedDatagramQueuesFamily; }
    });

    fn policies<H, D, R>()
    where
        H: datagram::DatagramChoices<ResumedParametersPolicy = D>
            + reset::ResetStreamAtChoices<ResumedParametersPolicy = R>,
    {
    }
    policies::<ClientChoices, UseConfiguredParameters, UseConfiguredParameters>();
    policies::<RejectDatagrams, Reject, UseConfiguredParameters>();
    policies::<RejectResets, UseConfiguredParameters, Reject>();
}

#[test]
fn constructs_both_drivers_before_polling() {
    use sakuya_connection::connection_driver::ConnectionDriver;
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client = client_args(receiver, &routing);
    let client = client::new_driver(client, &link());
    let _client = ConnectionDriver::exclusive(client.connection).unwrap();

    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let server = server_args(FirstFlight::Datagrams(Vec::new()), receiver, &routing);
    let server = server::new_driver(server, &link());
    let _server = ConnectionDriver::exclusive(server.connection).unwrap();
}

mod datagram_handles;
mod link;
mod resumption;
