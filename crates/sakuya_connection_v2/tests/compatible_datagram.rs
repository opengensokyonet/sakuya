//! DATAGRAM delivery after a compatible upgrade from QUIC v1 to v2.
#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "2048"]

mod common;

use sakuya_connection::prelude::*;
use std::{cell::RefCell, rc::Rc, task::Poll};

use bytes::Bytes;
use nitori_io::prelude::*;
use sakuya_connection::{connection_driver::ConnectionComposition, share::SoleLogicalPath};
use sakuya_connection_datagram::{DatagramConnectionArgs, application::Datagrams as _};
use sakuya_connection_v2::{
    CompatibleV1V2ClientArgs, CompatibleV1V2Part, CompatibleV1V2ServerArgs,
};
use sakuya_connection_version_negotiation::{FullyDeployedVersions, VnConnectionArgs};
use sakuya_packet_protection_v2::V1OrV2;
use sakuya_wire::parts::List;

use common::{
    CLIENT_DCID, DEADLINE_MILLIS, DatagramClientChoices, DatagramServerChoices, Endpoint, Routing,
    SERVER_CID, cid, client_base_args, client_configuration, handle_for, link, poll_now,
    reset_test_env, server_base_args, server_configuration, step_rc_pair, tls_clock,
};

struct CompatibleDatagramClient;
struct CompatibleDatagramServer;
type CompatibleDatagramProtocol = List![CompatibleV1V2Part, sakuya_connection_datagram::Part];

sakuya_connection::composition!(
    impl for CompatibleDatagramClient: client DatagramClientChoices,
    [CompatibleV1V2Part, sakuya_connection_datagram::Part]
);
sakuya_connection::composition!(
    impl for CompatibleDatagramServer: server DatagramServerChoices,
    [CompatibleV1V2Part, sakuya_connection_datagram::Part]
);

#[test]
fn compatible_v1_to_v2_works_with_datagram_extension() {
    reset_test_env();
    let clock = tls_clock();
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&common::CLIENT_CID)]);
    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);

    let c_base = client_base_args::<DatagramClientChoices, CompatibleDatagramProtocol, V1OrV2>(
        client_receiver,
        &client_routing,
    );
    let client_args =
        CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2]).unwrap();
    let client_driver = <CompatibleDatagramClient as ConnectionComposition>::connection(
        common::test_common::TestClock,
        nitori_hetero::list![
            VnConnectionArgs::client(c_base, client_args),
            DatagramConnectionArgs::recommended(),
        ],
        SoleLogicalPath,
        common::test_common::TestLink(client_link.clone()),
    );
    let mut client = Endpoint::new(
        client_driver,
        client_configuration(&clock),
        client_routing,
        client_link,
    );
    let first_flight = client.poll_outbound();
    assert!(!first_flight.is_empty());

    let s_base = server_base_args::<DatagramServerChoices, CompatibleDatagramProtocol, V1OrV2>(
        first_flight.clone(),
        server_receiver,
        &server_routing,
        &server_link,
        cid(&CLIENT_DCID),
        None,
    );
    let server_args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
    let server_driver = <CompatibleDatagramServer as ConnectionComposition>::connection(
        common::test_common::TestClock,
        nitori_hetero::list![
            VnConnectionArgs::server(
                s_base,
                V1OrV2::V1,
                server_args,
                FullyDeployedVersions::new(vec![
                    sakuya_wire_v2::VERSION,
                    sakuya_wire_v1::header::VERSION
                ])
                .unwrap()
            ),
            DatagramConnectionArgs::recommended(),
        ],
        SoleLogicalPath,
        common::test_common::TestLink(server_link.clone()),
    );
    let mut server = Endpoint::new(
        server_driver,
        server_configuration(&clock),
        server_routing,
        server_link,
    );

    let mut c2s = first_flight;
    let mut s2c = Vec::new();
    complete_pair_with!(
        &mut client,
        &mut server,
        &mut c2s,
        &mut s2c,
        DatagramClientChoices,
        DatagramServerChoices,
        CompatibleDatagramProtocol,
        CompatibleDatagramProtocol
    );

    let client = Rc::new(RefCell::new(client));
    let server = Rc::new(RefCell::new(server));
    let c_handle = handle_for(&client);
    let s_handle = handle_for(&server);

    let Poll::Ready(Ok(c_layer)) = poll_now(c_handle.established()) else {
        panic!("client established");
    };
    let Poll::Ready(Ok(s_layer)) = poll_now(s_handle.established()) else {
        panic!("server established");
    };

    let _ticket_c = c_layer
        .datagram_writer()
        .sync_send_unpin(Bytes::from_static(b"v2-dgram-c2s"), ())
        .unwrap();
    let _ticket_s = s_layer
        .datagram_writer()
        .sync_send_unpin(Bytes::from_static(b"v2-dgram-s2c"), ())
        .unwrap();

    let mut got_at_server = None;
    let mut got_at_client = None;
    for _ in 0..DEADLINE_MILLIS {
        step_rc_pair(&client, &server, &mut c2s, &mut s2c);
        if got_at_server.is_none()
            && let Poll::Ready(Ok(Some(d))) =
                poll_now(s_layer.datagram_reader().receive_item_unpin())
        {
            got_at_server = Some(d.value);
        }
        if got_at_client.is_none()
            && let Poll::Ready(Ok(Some(d))) =
                poll_now(c_layer.datagram_reader().receive_item_unpin())
        {
            got_at_client = Some(d.value);
        }
        if got_at_server.is_some() && got_at_client.is_some() {
            break;
        }
    }
    assert_eq!(got_at_server.as_deref(), Some(b"v2-dgram-c2s".as_slice()));
    assert_eq!(got_at_client.as_deref(), Some(b"v2-dgram-s2c".as_slice()));
}
