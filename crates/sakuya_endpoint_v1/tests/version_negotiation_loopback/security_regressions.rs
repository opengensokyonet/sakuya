//! Regression tests for endpoint-level version isolation, passthrough
//! compatible-version routing, and `VersionNegotiationServerConfig` defaults.

use super::*;

use core::pin::pin;

use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_var_int::{VarIntField, VarIntWidth};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    header::{LongPacketHeader, codec::write_long_packet_header},
    packet_number::PacketNumberLength,
};
use tokio::net::UdpSocket;

pub(super) fn build_unencrypted_long_packet<V: sakuya_wire_v1::header::LongHeaderVersion>(
    version: V,
    is_initial: bool,
    dcid: ConnectionId,
    scid: ConnectionId,
    min_len: usize,
) -> Vec<u8> {
    let min_body = min_len.saturating_sub(32).max(20);
    let payload_len =
        VarIntField::new(VarInt::from_u32(min_body as u32), VarIntWidth::Two).unwrap();
    let header = if is_initial {
        LongPacketHeader::initial_for(
            version,
            dcid,
            scid,
            VarIntWidth::One,
            Bytes::new(),
            PacketNumberLength::One,
            payload_len,
        )
        .unwrap()
    } else {
        LongPacketHeader::zero_rtt_for(version, dcid, scid, PacketNumberLength::One, payload_len)
    };
    let mut wire = Vec::new();
    write_long_packet_header(&mut wire, header);
    wire.resize(wire.len() + min_body, 0x00);
    if wire.len() < min_len {
        wire.resize(min_len, 0x00);
    }
    wire
}

fn build_v2_handshake_packet(dcid: ConnectionId, scid: ConnectionId) -> Vec<u8> {
    let payload_len = VarIntField::new(VarInt::from_u32(24), VarIntWidth::One).unwrap();
    let header =
        LongPacketHeader::handshake_for(V2, dcid, scid, PacketNumberLength::One, payload_len);
    let mut wire = Vec::new();
    write_long_packet_header(&mut wire, header);
    wire.extend_from_slice(&[0xaa; 24]);
    wire
}

#[test]
fn an_attempt_registered_from_zero_rtt_ignores_cross_version_late_initial() {
    run(async {
        let mut s_cfg = server_plan!(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![VersionNegotiationServerConfig::new(
                base_v1_config!(None),
                CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap(),
            )],
            aead_tokens(),
            TestRetryPolicy::Never,
        );
        s_cfg.routing.offered_versions = vec![V2_VERSION, V1_VERSION];
        let server = spawn_server::<UdpV1V2, ServerCompat>(s_cfg, BindingDeclarations::default());
        let mut incoming = server.attempts;

        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let dcid = ConnectionId::new(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]).unwrap();
        let scid = ConnectionId::new(&[0xc1, 0xc1, 0xc1, 0xc1, 0x01, 0x02, 0x03, 0x04]).unwrap();

        // 1) Send a V1 0-RTT packet to register an attempt with `born_from_zero_rtt = true`.
        let v1_zero_rtt = build_unencrypted_long_packet(V1, false, dcid, scid, 64);
        peer.send_to(&v1_zero_rtt, server.address).await.unwrap();

        let input = within("0-rtt incoming", incoming.recv())
            .await
            .expect("server ended before incoming arrived");
        assert!(input.facts().born_from_zero_rtt);
        assert_eq!(input.facts().version, V1_VERSION);

        // 2) Send a V2 Initial with the same link, DCID, and SCID: before anything reads the
        //    attempt, the packet starts another one, and `initial_arrived` remains pending.
        let mut arrived = pin!(input.initial_arrived());
        let v2_initial = build_unencrypted_long_packet(V2, true, dcid, scid, MIN_DATAGRAM_SIZE);
        peer.send_to(&v2_initial, server.address).await.unwrap();
        let other = within("the V2 attempt", incoming.recv())
            .await
            .expect("the server still admits attempts");
        assert_eq!(other.facts().version, V2_VERSION);
        drop(other);
        assert!(
            tokio::time::timeout(Duration::from_millis(150), arrived.as_mut())
                .await
                .is_err(),
            "V1 0-RTT attempt must not claim a V2 Initial packet"
        );

        // 3) Sending a matching V1 Initial with the same link/SCID completes `initial_arrived`.
        let v1_initial = build_unencrypted_long_packet(V1, true, dcid, scid, MIN_DATAGRAM_SIZE);
        peer.send_to(&v1_initial, server.address).await.unwrap();
        let input = within("v1 initial arrives", arrived)
            .await
            .expect("matching V1 Initial completes initial_arrived");
        assert_eq!(input.facts().version, V1_VERSION);
        assert!(input.facts().born_from_zero_rtt);

        drop(input);
        drop(incoming);
        server.endpoint.close();
        within("server service", server.service).await.unwrap();
        within("server driver", server.driver).await.unwrap();
    });
}

#[test]
fn passthrough_registrar_routes_compatible_versions_for_local_cid() {
    run(async {
        let mut s_cfg = server_plan!(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![VersionNegotiationServerConfig::new(
                base_v1_config!(None),
                CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap(),
            )],
            aead_tokens(),
            TestRetryPolicy::Never,
        );
        s_cfg.routing.offered_versions = vec![V2_VERSION, V1_VERSION];
        let server = spawn_server::<UdpV1V2, ServerCompat>(s_cfg, BindingDeclarations::default());
        let mut incoming = server.attempts;

        let c_cfg = Configured::new(
            ClientStarts::new(),
            ClientConfig::new(
                client_conn_capacities(),
                thresholds(),
                list![VersionNegotiationClientConfig::new(
                    base_v1_config!(None),
                    CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V2, V1OrV2::V1])
                        .unwrap(),
                )],
                WatchedAddressTokens::new(),
                ContinueOnRetry,
            )
            .unwrap(),
        );
        let (client, client_handle, client_config, client_driver) =
            spawn_client::<UdpV1V2, ClientCompat>(c_cfg);

        let outgoing = within("connect client", client_handle.connect_link(server.address))
            .await
            .unwrap()
            .configure::<ClientCompat>(
                client_config.clone(),
                ServerTarget::from_host_name("example.com").unwrap(),
            );
        let (c_conn, c_task) =
            drive_connection!(outgoing.start().unwrap(), client_tls!(client_config));

        let input = within("incoming", incoming.recv())
            .await
            .expect("server ended before incoming arrived");
        let input = within("the first Initial", input.initial_arrived())
            .await
            .unwrap();
        assert_eq!(input.facts().version, V1_VERSION);
        let input = input.receive::<ServerCompat>(InitialReceiveSettings {
            keep_first_flight_layout: true,
            ..receive_settings()
        });
        let input = within(
            "read_client_hello",
            input.read_client_hello(MessageLimits::default()),
        )
        .await
        .unwrap();
        let mut handoff = input.into_passthrough_handoff().unwrap();

        // Register a backend LocalCid after V1 birth, then send a V2 Handshake packet to it.
        let local_cid = NonEmptyCid::try_from(&[0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4][..]).unwrap();
        handoff.receiver.registrar().register(local_cid);

        let v2_handshake =
            build_v2_handshake_packet(ConnectionId::from(local_cid), handoff.client_scid);
        let probe = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        probe.send_to(&v2_handshake, server.address).await.unwrap();

        let delivered = within("passthrough recv V2 handshake", handoff.receiver.recv()).await;
        assert_eq!(delivered.payload().as_ref(), v2_handshake.as_slice());

        c_conn.close(AppClose(77));
        within("client closed", c_conn.closed()).await;
        within("client task", c_task).await.unwrap();
        drop(handoff);
        drop(incoming);
        server.endpoint.close();
        client.close();
        within("server service", server.service).await.unwrap();
        within("server driver", server.driver).await.unwrap();
        within("client driver", client_driver).await.unwrap();
    });
}

#[test]
fn only_v2_server_config_new_defaults_to_empty_route_versions_and_does_not_register_v1() {
    run(async {
        let vn_cfg =
            VersionNegotiationServerConfig::<ServerChoicesV2, List![OnlyV2Part], OnlyV2>::new(
                base_v1_config!(None),
                OnlyV2ServerArgs,
            );
        assert!(
            vn_cfg.route_versions.is_empty(),
            "VersionNegotiationServerConfig::new must default to empty route_versions"
        );
        assert!(!vn_cfg.route_versions.contains(&V1_VERSION));

        // Without `.with_route_versions(...)`, OnlyV2 server still accepts V2 using `offered_versions`
        // and does not register V1.
        let mut s_cfg = server_plan!(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![vn_cfg],
            aead_tokens(),
            TestRetryPolicy::Never,
        );
        s_cfg.routing.offered_versions = vec![V2_VERSION];
        let server = spawn_server::<UdpV2, ServerOnlyV2>(s_cfg, BindingDeclarations::default());
        let mut incoming = server.attempts;

        let c_cfg = Configured::new(
            ClientStarts::new(),
            ClientConfig::new(
                client_conn_capacities(),
                thresholds(),
                list![VersionNegotiationClientConfig::new(
                    base_v1_config!(None),
                    v2_only_client_args(),
                )],
                WatchedAddressTokens::new(),
                ContinueOnRetry,
            )
            .unwrap(),
        );
        let (client, client_handle, client_config, client_driver) =
            spawn_client::<UdpV1V2, ClientCompat>(c_cfg);
        let outgoing = within("connect v2", client_handle.connect_link(server.address))
            .await
            .unwrap()
            .configure::<ClientCompat>(
                client_config.clone(),
                ServerTarget::from_host_name("example.com").unwrap(),
            );
        let (c_conn, c_task) =
            drive_connection!(outgoing.start().unwrap(), client_tls!(client_config));

        let input = within("incoming", incoming.recv())
            .await
            .expect("server ended before incoming arrived");
        let input = within("the first Initial", input.initial_arrived())
            .await
            .unwrap();
        assert_eq!(input.facts().version, V2_VERSION);
        let (s_conn, s_task) = drive_connection!(
            input
                .start::<ServerOnlyV2>(server.connection.clone())
                .unwrap(),
            server_tls!(server.connection)
        );

        exchange_bidi_streams!(&c_conn, &s_conn);

        c_conn.close(AppClose(88));
        within("client closed", c_conn.closed()).await;
        within("server closed", s_conn.closed()).await;
        within("client task", c_task).await.unwrap();
        within("server task", s_task).await.unwrap();
        drop(incoming);
        server.endpoint.close();
        client.close();
        within("server service", server.service).await.unwrap();
        within("server driver", server.driver).await.unwrap();
        within("client driver", client_driver).await.unwrap();
    });
}
