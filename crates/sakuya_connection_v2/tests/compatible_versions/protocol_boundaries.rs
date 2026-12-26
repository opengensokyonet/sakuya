use sakuya_connection::{connection_driver::ConnectionComposition, share::SoleLogicalPath};
use sakuya_connection_v2::{CompatibleV1V2, CompatibleV1V2ClientArgs, CompatibleV1V2ServerArgs};
use sakuya_connection_version_negotiation::{
    FullyDeployedVersions, VersionSuite, VnConnectionArgs,
};
use sakuya_packet_protection_v2::{V1OrV2, V1OrV2Recognizer, V2};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel, header::VERSION as V1_VERSION, role::Role,
};
use sakuya_wire_v2::VERSION as V2_VERSION;
use sakuya_wire_version_negotiation::VERSION_NEGOTIATION_ERROR;

use crate::common::{
    CLIENT_CID, CLIENT_DCID, ClientChoices, DEADLINE_MILLIS, Endpoint, RETRY_SCID, Routing,
    SERVER_CID, ServerChoices, WirePacketKind, assert_transport_close,
    build_dummy_handshake_packet, build_retry_packet, build_sealed_initial_packet,
    build_version_negotiation, cid, client_base_args, client_configuration, inspect_datagram, link,
    reset_test_env, server_base_args, server_configuration, step_pair, test_common, tls_clock,
};
use crate::vn_pair::{VnPair, spawn_vn_pair};
use crate::{
    CompatibleClientHost, CompatibleProtocol, CompatibleServerHost, close_reason_of,
    complete_pair_with,
};

#[test]
fn server_retains_dual_initial_keys_until_v2_handshake_then_discards_both() {
    let client_args =
        CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2]).unwrap();
    let server_args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
    let VnPair {
        mut client,
        mut server,
        first_flight,
    } = spawn_vn_pair::<CompatibleClientHost, CompatibleServerHost, CompatibleV1V2>(
        client_args,
        V1OrV2::V1,
        server_args,
        FullyDeployedVersions::new(vec![V2_VERSION, V1_VERSION]).unwrap(),
    );

    // Hold the server's V2 reply while triggering two client V1 Initial PTO retransmissions.
    let held_server_reply = server.poll_outbound();
    assert!(!held_server_reply.is_empty());

    let mut v1_retransmits = Vec::new();
    for _ in 0..300 {
        test_common::advance_to(test_common::now() + test_common::ms(25));
        for d in client.poll_outbound() {
            let headers = inspect_datagram(&d, V1OrV2Recognizer);
            assert!(
                headers
                    .iter()
                    .all(|h| h.kind == WirePacketKind::Initial && h.version == Some(V1_VERSION))
            );
            v1_retransmits.push(d);
        }
        if v1_retransmits.len() >= 2 {
            break;
        }
    }
    assert!(
        v1_retransmits.len() >= 2,
        "expected at least 2 V1 Initial PTO retransmissions"
    );

    // Before server receives any V2 Handshake packet, V1 Initial PN=1 must still open and process.
    server.deliver(v1_retransmits[0].clone());
    let _ = server.poll_outbound();
    assert!(
        test_common::events::recorded(Role::Server)
            .iter()
            .any(|ev| matches!(
                ev,
                test_common::events::Recorded::Received {
                    level: EncryptionLevel::Initial,
                    number: 1,
                    ..
                }
            )),
        "server did not open V1 Initial retransmission while in NegotiatedDual: {:?}",
        test_common::events::recorded(Role::Server)
    );

    // Now deliver the server's V2 reply and let the handshake complete (server receives V2 Handshake).
    let mut c2s = first_flight;
    let mut s2c = held_server_reply.clone();
    for d in held_server_reply {
        client.deliver(d);
    }
    complete_pair_with!(
        &mut client,
        &mut server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        CompatibleProtocol,
        CompatibleProtocol
    );

    let drops_before = test_common::events::recorded(Role::Server)
        .iter()
        .filter(|ev| {
            matches!(
                ev,
                test_common::events::Recorded::Dropped {
                    level: Some(EncryptionLevel::Initial),
                    reason,
                } if reason == "NoReceiveKeys"
            )
        })
        .count();

    // After receiving V2 Handshake, both V1 Initial and V2 Initial must be dropped with NoReceiveKeys.
    server.deliver(v1_retransmits[1].clone());
    let v2_initial_pn3 = build_sealed_initial_packet(
        V1OrV2::V2,
        cid(&CLIENT_DCID),
        cid(&CLIENT_CID),
        3,
        Role::Client,
    );
    server.deliver(v2_initial_pn3);
    let _ = server.poll_outbound();

    let drops_after = test_common::events::recorded(Role::Server)
        .iter()
        .filter(|ev| {
            matches!(
                ev,
                test_common::events::Recorded::Dropped {
                    level: Some(EncryptionLevel::Initial),
                    reason,
                } if reason == "NoReceiveKeys"
            )
        })
        .count();
    assert_eq!(
        drops_after - drops_before,
        2,
        "expected both V1 and V2 Initial packets to be dropped after V2 Handshake: {:?}",
        test_common::events::recorded(Role::Server)
    );
}

#[test]
fn retry_uses_original_version_keys_and_drops_wrong_version_tag() {
    // Compatible V1 -> V2 Retry: original=V1 Retry accepted while V2-tagged V1 Retry is dropped.
    reset_test_env();
    let clock = tls_clock();
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let (server_routing, server_receiver) = Routing::new(&[cid(&RETRY_SCID), cid(&SERVER_CID)]);

    let c_base = client_base_args::<ClientChoices, CompatibleProtocol, V1OrV2>(
        client_receiver,
        &client_routing,
    );
    let c_args = CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2]).unwrap();
    let client_driver = <CompatibleClientHost as ConnectionComposition>::connection(
        test_common::TestClock,
        nitori_hetero::list![VnConnectionArgs::client(c_base, c_args)],
        SoleLogicalPath,
        test_common::TestLink(client_link.clone()),
    );
    let mut client = Endpoint::new(
        client_driver,
        client_configuration(&clock),
        client_routing,
        client_link,
    );
    let _ = client.poll_outbound();

    let wrong_tag_retry = build_retry_packet(
        V1OrV2::V1,
        V2,
        cid(&CLIENT_CID),
        cid(&RETRY_SCID),
        cid(&CLIENT_DCID),
        b"wrong-ver-tag",
    );
    client.deliver(wrong_tag_retry);
    test_common::advance_to(test_common::now() + test_common::ms(1));
    assert!(client.poll_outbound().is_empty());

    let valid_v1_retry = build_retry_packet(
        V1OrV2::V1,
        V1OrV2::V1,
        cid(&CLIENT_CID),
        cid(&RETRY_SCID),
        cid(&CLIENT_DCID),
        b"v1-retry-tok",
    );
    client.deliver(valid_v1_retry);
    test_common::advance_to(test_common::now() + test_common::ms(1));
    let retried_flight = client.poll_outbound();
    assert!(!retried_flight.is_empty());

    let s_base = server_base_args::<ServerChoices, CompatibleProtocol, V1OrV2>(
        retried_flight.clone(),
        server_receiver,
        &server_routing,
        &server_link,
        cid(&RETRY_SCID),
        Some(cid(&CLIENT_DCID)),
    );
    let s_args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
    let server_driver = <CompatibleServerHost as ConnectionComposition>::connection(
        test_common::TestClock,
        nitori_hetero::list![VnConnectionArgs::server(
            s_base,
            V1OrV2::V1,
            s_args,
            FullyDeployedVersions::new(vec![V2_VERSION, V1_VERSION]).unwrap()
        )],
        SoleLogicalPath,
        test_common::TestLink(server_link.clone()),
    );
    let mut server = Endpoint::new(
        server_driver,
        server_configuration(&clock),
        server_routing,
        server_link,
    );
    let mut c2s = retried_flight;
    let mut s2c = Vec::new();
    complete_pair_with!(
        &mut client,
        &mut server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        CompatibleProtocol,
        CompatibleProtocol
    );
}

#[test]
fn wrong_version_handshake_packet_is_dropped_before_aead_and_handshake_finishes() {
    let client_args =
        CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2]).unwrap();
    let server_args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
    let VnPair {
        mut client,
        mut server,
        first_flight: mut c2s,
    } = spawn_vn_pair::<CompatibleClientHost, CompatibleServerHost, CompatibleV1V2>(
        client_args,
        V1OrV2::V1,
        server_args,
        FullyDeployedVersions::new(vec![V2_VERSION, V1_VERSION]).unwrap(),
    );

    // Server already installed V2 Handshake receive keys; inject a V1 Handshake packet to server.
    let v1_hs_to_server =
        build_dummy_handshake_packet(V1OrV2::V1, cid(&SERVER_CID), cid(&CLIENT_CID));
    server.deliver(v1_hs_to_server);
    let mut s2c = server.poll_outbound();
    assert!(
        test_common::events::recorded(Role::Server)
            .iter()
            .any(|ev| matches!(
                ev,
                test_common::events::Recorded::Dropped {
                    level: Some(EncryptionLevel::Handshake),
                    reason,
                } if reason == "NoReceiveKeys"
            )),
        "expected server to drop V1 Handshake with NoReceiveKeys: {:?}",
        test_common::events::recorded(Role::Server)
    );

    // Deliver server's V2 Initial + Handshake to client so client installs V2 Handshake keys.
    for d in s2c.clone() {
        client.deliver(d);
    }
    test_common::advance_to(test_common::now() + test_common::ms(1));
    let c_reply = client.poll_outbound();

    // Before delivering client's Finished to server (so client still holds Handshake keys),
    // inject a V1 Handshake packet to client.
    let v1_hs_to_client =
        build_dummy_handshake_packet(V1OrV2::V1, cid(&CLIENT_CID), cid(&SERVER_CID));
    client.deliver(v1_hs_to_client);
    let _ = client.poll_outbound();
    assert!(
        test_common::events::recorded(Role::Client)
            .iter()
            .any(|ev| matches!(
                ev,
                test_common::events::Recorded::Dropped {
                    level: Some(EncryptionLevel::Handshake),
                    reason,
                } if reason == "NoReceiveKeys"
            )),
        "expected client to drop V1 Handshake with NoReceiveKeys: {:?}",
        test_common::events::recorded(Role::Client)
    );

    // Deliver client reply and complete handshake normally.
    for d in c_reply {
        c2s.push(d.clone());
        server.deliver(d);
    }
    complete_pair_with!(
        &mut client,
        &mut server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        CompatibleProtocol,
        CompatibleProtocol
    );
}

#[test]
fn rfc9368_downgrade_check_pure_v1_exemption_and_second_vn_drop() {
    // 1) reacting to VN with [V2, V1], original=V1, acceptable=[V2, V1] vs downgrade server (chosen=V1, available=[V2, V1])
    let c_args = CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V2, V1OrV2::V1])
        .unwrap()
        .reacting_to_version_negotiation(vec![V2_VERSION, V1_VERSION])
        .unwrap();
    let s_args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V1]).unwrap();
    let VnPair {
        mut client,
        mut server,
        first_flight: mut c2s,
    } = spawn_vn_pair::<CompatibleClientHost, CompatibleServerHost, CompatibleV1V2>(
        c_args,
        V1OrV2::V1,
        s_args,
        FullyDeployedVersions::new(vec![V2_VERSION, V1_VERSION]).unwrap(),
    );
    let mut s2c = Vec::new();
    let mut closed = false;
    for _ in 0..DEADLINE_MILLIS {
        step_pair(&mut client, &mut server, &mut c2s, &mut s2c);
        if let Some(reason) = close_reason_of!(client, ClientChoices, CompatibleProtocol) {
            assert_transport_close(&reason, VERSION_NEGOTIATION_ERROR);
            closed = true;
            break;
        }
    }
    assert!(closed, "client did not close on VN downgrade");

    // 2) A pure v1 server omits version_information (RFC 9368 §8).
    let c_args = CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V2, V1OrV2::V1])
        .unwrap()
        .reacting_to_version_negotiation(vec![V2_VERSION, V1_VERSION])
        .unwrap();
    CompatibleV1V2::validate_client(&c_args, V1OrV2::V1, V1OrV2::V1, None).unwrap();

    // 3) Ignore a second Version Negotiation packet and complete the handshake.
    let s_args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
    let VnPair {
        mut client,
        mut server,
        first_flight: mut c2s,
    } = spawn_vn_pair::<CompatibleClientHost, CompatibleServerHost, CompatibleV1V2>(
        c_args,
        V1OrV2::V1,
        s_args,
        FullyDeployedVersions::new(vec![V2_VERSION, V1_VERSION]).unwrap(),
    );
    let vn_pkt = build_version_negotiation(cid(&CLIENT_CID), cid(&CLIENT_DCID), &[V2_VERSION]);
    client.deliver(vn_pkt);
    test_common::advance_to(test_common::now() + test_common::ms(1));
    let _ = client.poll_outbound();
    assert!(close_reason_of!(client, ClientChoices, CompatibleProtocol).is_none());

    let mut s2c = Vec::new();
    complete_pair_with!(
        &mut client,
        &mut server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        CompatibleProtocol,
        CompatibleProtocol
    );
}

/// A client that prefers QUIC v2 but, told by a forged Version Negotiation
/// packet that the server only has v1, connects with v1 alone finds the
/// downgrade as well.
#[test]
fn a_client_narrowed_to_v1_by_a_forged_vn_finds_the_downgrade() {
    let c_args = CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1])
        .unwrap()
        .reacting_to_version_negotiation(vec![V2_VERSION, V1_VERSION])
        .unwrap();
    let VnPair {
        mut client,
        mut server,
        first_flight: mut c2s,
    } = spawn_vn_pair::<CompatibleClientHost, CompatibleServerHost, CompatibleV1V2>(
        c_args,
        V1OrV2::V1,
        CompatibleV1V2ServerArgs::default(),
        FullyDeployedVersions::new(vec![V2_VERSION, V1_VERSION]).unwrap(),
    );
    let mut s2c = Vec::new();
    let mut reason = None;
    for _ in 0..DEADLINE_MILLIS {
        step_pair(&mut client, &mut server, &mut c2s, &mut s2c);
        reason = close_reason_of!(client, ClientChoices, CompatibleProtocol);
        if reason.is_some() {
            break;
        }
    }
    let reason = reason.expect("the client did not close");
    assert_transport_close(&reason, VERSION_NEGOTIATION_ERROR);
}
