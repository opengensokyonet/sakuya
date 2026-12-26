//! Run a version negotiation suite on both ends of an in-memory link.

use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    share::{LogicalPathKeys, SoleLogicalPath},
    v1::{self, handshake::HandshakeConnection},
};
use sakuya_connection_version_negotiation::{self as vn, VersionSuite, VnConnectionArgs};
use sakuya_test_support::driving::TestHandshake;
use sakuya_wire::parts::List;

use crate::common::{
    CLIENT_CID, CLIENT_DCID, ClientChoices, ClientConfiguration, Endpoint, Routing, SERVER_CID,
    ServerChoices, ServerConfiguration, cid, client_base_args, client_configuration, link,
    reset_test_env, server_base_args, server_configuration, test_common, tls_clock,
};

type VnClientEndpoint<CH> = Endpoint<CH>;
type VnServerEndpoint<SH> = Endpoint<SH>;

type Handshake<CH, SH> = VnPair<VnClientEndpoint<CH>, VnServerEndpoint<SH>>;

pub(super) struct VnPair<C, S> {
    pub(super) client: C,
    pub(super) server: S,
    pub(super) first_flight: Vec<Bytes>,
}

pub(super) fn spawn_vn_pair<CH, SH, VS>(
    client_args: VS::ClientArgs,
    original_server: VS::Version,
    server_args: VS::ServerArgs,
    fully_deployed: vn::FullyDeployedVersions,
) -> Handshake<CH, SH>
where
    VS: VersionSuite,
    VS::Version: sakuya_packet_protection_v1::version::VersionProtection<AwsLcBackend>,
    List![vn::Part<VS>]: LogicalPathKeys<Key = SoleLogicalPath>,
    CH: HandshakeConnection<Choices = ClientChoices, Protocol = List![vn::Part<VS>]>,
    SH: HandshakeConnection<Choices = ServerChoices, Protocol = List![vn::Part<VS>]>,
    sakuya_test_support::driving::Direct<CH>: core::future::Future,
    ClientConfiguration: TestHandshake<CH>,
    ServerConfiguration: TestHandshake<SH>,
    v1::recovery::RecoveryConfigOf<ClientChoices, List![vn::Part<VS>]>: Default,
    v1::recovery::RecoveryConfigOf<ServerChoices, List![vn::Part<VS>]>: Default,
{
    spawn_vn_pair_with_flight::<CH, SH, VS>(
        client_args,
        original_server,
        server_args,
        fully_deployed,
        client_configuration,
        <[Bytes]>::to_vec,
    )
}

/// The server receives the selected datagrams at construction. The pair
/// keeps the complete first flight so the test can deliver the rest.
pub(super) fn spawn_vn_pair_with_flight<CH, SH, VS>(
    client_args: VS::ClientArgs,
    original_server: VS::Version,
    server_args: VS::ServerArgs,
    fully_deployed: vn::FullyDeployedVersions,
    make_client: impl FnOnce(&crate::common::TlsClock) -> ClientConfiguration,
    deliver: impl FnOnce(&[Bytes]) -> Vec<Bytes>,
) -> Handshake<CH, SH>
where
    VS: VersionSuite,
    VS::Version: sakuya_packet_protection_v1::version::VersionProtection<AwsLcBackend>,
    List![vn::Part<VS>]: LogicalPathKeys<Key = SoleLogicalPath>,
    CH: HandshakeConnection<Choices = ClientChoices, Protocol = List![vn::Part<VS>]>,
    SH: HandshakeConnection<Choices = ServerChoices, Protocol = List![vn::Part<VS>]>,
    sakuya_test_support::driving::Direct<CH>: core::future::Future,
    ClientConfiguration: TestHandshake<CH>,
    ServerConfiguration: TestHandshake<SH>,
    v1::recovery::RecoveryConfigOf<ClientChoices, List![vn::Part<VS>]>: Default,
    v1::recovery::RecoveryConfigOf<ServerChoices, List![vn::Part<VS>]>: Default,
{
    reset_test_env();
    let clock = tls_clock();
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);

    let c_base = client_base_args::<ClientChoices, List![vn::Part<VS>], VS::Version>(
        client_receiver,
        &client_routing,
    );
    let client_driver = CH::connection(
        test_common::TestClock,
        nitori_hetero::list![VnConnectionArgs::client(c_base, client_args)],
        SoleLogicalPath,
        test_common::TestLink(client_link.clone()),
    );
    let mut client = Endpoint::new(
        client_driver,
        make_client(&clock),
        client_routing,
        client_link,
    );
    let first_flight = client.poll_outbound();
    assert!(!first_flight.is_empty(), "client sent first flight");

    let s_base = server_base_args::<ServerChoices, List![vn::Part<VS>], VS::Version>(
        deliver(&first_flight),
        server_receiver,
        &server_routing,
        &server_link,
        cid(&CLIENT_DCID),
        None,
    );
    let server_driver = SH::connection(
        test_common::TestClock,
        nitori_hetero::list![VnConnectionArgs::server(
            s_base,
            original_server,
            server_args,
            fully_deployed,
        )],
        SoleLogicalPath,
        test_common::TestLink(server_link.clone()),
    );
    let server = Endpoint::new(
        server_driver,
        server_configuration(&clock),
        server_routing,
        server_link,
    );
    VnPair {
        client,
        server,
        first_flight,
    }
}

macro_rules! exchange_bidi_streams {
    ($client:expr, $server:expr, $c2s_log:expr, $s2c_log:expr, $cc:ty, $sc:ty, $cp:ty, $sp:ty) => {{
        use std::{cell::RefCell, num::NonZeroUsize, rc::Rc, task::Poll};

        use bytes::Bytes;
        use nitori_io::{ReadChunkHostExt as _, calls::WriteAllHostExt as _};
        use sakuya_connection::prelude::*;

        use $crate::common::{DEADLINE_MILLIS, handle_for, poll_now, step_rc_pair};

        let client = Rc::new(RefCell::new($client));
        let server = Rc::new(RefCell::new($server));

        let client_handle = handle_for(&client);
        let server_handle = handle_for(&server);

        let Poll::Ready(Ok(client_layer)) = poll_now(client_handle.established()) else {
            panic!("client handshake must be established");
        };
        let Poll::Ready(Ok(server_layer)) = poll_now(server_handle.established()) else {
            panic!("server handshake must be established");
        };

        let Poll::Ready(Ok((mut cw, mut cr))) = poll_now(client_layer.open_bi()) else {
            panic!("client open_bi");
        };
        assert!(matches!(
            poll_now(cw.write_all_unpin(Bytes::from_static(b"ping-from-client"), ())),
            Poll::Ready(Ok(()))
        ));
        cw.close().unwrap();

        let mut accepted = None;
        for _ in 0..DEADLINE_MILLIS {
            step_rc_pair(&client, &server, $c2s_log, $s2c_log);
            if let Poll::Ready(Ok(pair)) = poll_now(server_layer.accept_bi()) {
                accepted = Some(pair);
                break;
            }
        }
        let (mut sw, mut sr) = accepted.expect("server accepted client bi stream");

        let mut got_at_server = Vec::new();
        for _ in 0..DEADLINE_MILLIS {
            step_rc_pair(&client, &server, $c2s_log, $s2c_log);
            match poll_now(sr.read_chunk_unpin(NonZeroUsize::new(64).unwrap())) {
                Poll::Ready(Ok(Some(segment))) => {
                    got_at_server.extend_from_slice(segment.chunk.as_ref())
                }
                Poll::Ready(Ok(None)) => break,
                Poll::Pending => {}
                Poll::Ready(Err(err)) => panic!("server read failed: {err:?}"),
            }
        }
        assert_eq!(got_at_server, b"ping-from-client");

        assert!(matches!(
            poll_now(sw.write_all_unpin(Bytes::from_static(b"pong-from-server"), ())),
            Poll::Ready(Ok(()))
        ));
        sw.close().unwrap();

        let mut got_at_client = Vec::new();
        for _ in 0..DEADLINE_MILLIS {
            step_rc_pair(&client, &server, $c2s_log, $s2c_log);
            match poll_now(cr.read_chunk_unpin(NonZeroUsize::new(64).unwrap())) {
                Poll::Ready(Ok(Some(segment))) => {
                    got_at_client.extend_from_slice(segment.chunk.as_ref())
                }
                Poll::Ready(Ok(None)) => break,
                Poll::Pending => {}
                Poll::Ready(Err(err)) => panic!("client read failed: {err:?}"),
            }
        }
        assert_eq!(got_at_client, b"pong-from-server");
    }};
}

pub(super) use exchange_bidi_streams;
