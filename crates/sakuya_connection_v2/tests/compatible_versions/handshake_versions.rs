use sakuya_connection_v2::{CompatibleV1V2, CompatibleV1V2ClientArgs, CompatibleV1V2ServerArgs};
use sakuya_connection_version_negotiation::FullyDeployedVersions;
use sakuya_packet_protection_v2::{V1OrV2, V1OrV2Recognizer};
use sakuya_wire_v1::{
    header::{V1, VERSION as V1_VERSION},
    role::Role,
};
use sakuya_wire_v2::VERSION as V2_VERSION;

use crate::common::{
    self, ClientChoices, Endpoint, ServerChoices, WirePacketKind, inspect_datagram,
    server_initial_response, test_common::events,
};
use crate::vn_pair::{VnPair, exchange_bidi_streams, spawn_vn_pair, spawn_vn_pair_with_flight};
use crate::{CompatibleClientHost, CompatibleProtocol, CompatibleServerHost, complete_pair_with};

/// The default arguments start with v1: a server of v1 alone answers at once,
/// and one of both versions moves the connection to v2.
#[test]
fn default_client_connects_to_v1_servers_and_moves_to_v2_with_others() {
    for (server_versions, deployed, version) in [
        (vec![V1OrV2::V1], vec![V1_VERSION], V1_VERSION),
        (
            vec![V1OrV2::V2, V1OrV2::V1],
            vec![V2_VERSION, V1_VERSION],
            V2_VERSION,
        ),
    ] {
        let client_args = CompatibleV1V2ClientArgs::default();
        let original = client_args.original();
        let VnPair {
            mut client,
            mut server,
            first_flight: mut c2s,
        } = spawn_vn_pair::<CompatibleClientHost, CompatibleServerHost, CompatibleV1V2>(
            client_args,
            original,
            CompatibleV1V2ServerArgs::new(server_versions).unwrap(),
            FullyDeployedVersions::new(deployed).unwrap(),
        );
        assert!(
            inspect_datagram(&c2s[0], V1OrV2Recognizer)
                .iter()
                .all(|header| header.version == Some(V1_VERSION))
        );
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
        let handshakes: Vec<_> = s2c
            .iter()
            .flat_map(|datagram| inspect_datagram(datagram, V1OrV2Recognizer))
            .filter(|header| header.kind == WirePacketKind::Handshake)
            .collect();
        assert!(!handshakes.is_empty());
        assert!(
            handshakes
                .iter()
                .all(|header| header.version == Some(version))
        );
    }
}

#[test]
fn compatible_v1_to_v2_upgrades_without_extra_rtt_and_exchanges_streams() {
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

    let first_headers = inspect_datagram(&first_flight[0], V1OrV2Recognizer);
    assert!(
        first_headers
            .iter()
            .all(|h| h.kind == WirePacketKind::Initial && h.version == Some(V1_VERSION))
    );

    let mut c2s = first_flight;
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

    let s_headers: Vec<_> = s2c
        .iter()
        .flat_map(|d| inspect_datagram(d, V1OrV2Recognizer))
        .collect();
    assert!(
        s_headers
            .iter()
            .any(|h| h.kind == WirePacketKind::Initial && h.version == Some(V2_VERSION))
    );
    assert!(
        s_headers
            .iter()
            .any(|h| h.kind == WirePacketKind::Handshake && h.version == Some(V2_VERSION))
    );
    // The transport can acknowledge the first flight before the external
    // handshake has selected a version. Only ACK and padding can precede
    // the change, and the change is final (RFC 9369 section 4.1).
    let sent = events::sent_details(Role::Server);
    let mut initials = sent
        .iter()
        .filter(|(level, ..)| *level == sakuya_wire_v1::encryption_level::EncryptionLevel::Initial);
    let mut selected = false;
    let mut crypto = false;
    for h in &s_headers {
        if h.kind == WirePacketKind::Initial {
            let (_, _, _, payload) = initials.next().expect("recorded server Initial");
            let carries_crypto = initial_has_crypto(payload);
            if h.version == Some(V1_VERSION) {
                assert!(!selected, "server switched back to v1");
                assert!(!carries_crypto, "server sent CRYPTO before the switch");
                continue;
            }
            crypto |= carries_crypto;
        }
        if matches!(h.kind, WirePacketKind::Initial | WirePacketKind::Handshake) {
            assert_eq!(h.version, Some(V2_VERSION));
            selected = true;
        }
    }
    assert!(initials.next().is_none());
    assert!(crypto, "the selected version must carry the ServerHello");

    // After the client's first flight (index 0), client Initial/Handshake must be V2.
    let later_c_headers: Vec<_> = c2s[1..]
        .iter()
        .flat_map(|d| inspect_datagram(d, V1OrV2Recognizer))
        .collect();
    assert!(
        later_c_headers
            .iter()
            .any(|h| h.kind == WirePacketKind::Handshake && h.version == Some(V2_VERSION))
    );
    for h in &later_c_headers {
        if matches!(h.kind, WirePacketKind::Initial | WirePacketKind::Handshake) {
            assert_eq!(h.version, Some(V2_VERSION));
        }
    }

    exchange_bidi_streams!(
        client,
        server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        CompatibleProtocol,
        CompatibleProtocol
    );
}

// Match the server's recorded Initial payloads in wire order. Treat
// padding alone, parse failures and unrelated frames as test failures.
pub(super) fn initial_has_crypto(payload: &[u8]) -> bool {
    use core::marker::PhantomData;
    use sakuya_wire::parts::get;
    use sakuya_wire_v1::frame::{FrameRun, set::Frames};

    let mut crypto = false;
    let mut ack = false;
    for frame in Frames::new(payload, PhantomData::<CompatibleProtocol>) {
        match get::<FrameRun<&[u8]>, _, _>(&frame.unwrap()) {
            Some(FrameRun::Crypto(_)) => crypto = true,
            Some(FrameRun::Ack(_)) => ack = true,
            Some(FrameRun::Padding(_)) => {}
            _ => panic!("unexpected frame in server Initial"),
        }
    }
    assert!(crypto || ack);
    crypto
}

fn assert_received_initial(expected: u64) {
    use sakuya_wire_v1::encryption_level::EncryptionLevel;

    assert!(events::recorded(Role::Client).iter().any(|event| matches!(
        event,
        events::Recorded::Received {
            level: EncryptionLevel::Initial,
            number,
            whole: true,
        } if *number == expected
    )));
}

/// The active version alone cannot distinguish an undecided client from
/// one that has learned the server selected the original version.
pub(super) fn client_initial_versions(client: &mut Endpoint<CompatibleClientHost>) -> Vec<V1OrV2> {
    use nitori_crypto_aws_lc::AwsLcBackend;
    use nitori_driver::structure::KeyAddress;
    use sakuya_connection::{
        kind::Connection,
        protocol::InitialKeysOf,
        v1::keys::{InitialKeySlot, InitialKeyStore as _},
    };

    type Root = Connection<ClientChoices, CompatibleProtocol>;
    client
        .driver
        .operate(&KeyAddress::<Root, Root>::here(), |view| {
            let nitori_driver::nitori_hetero::list_pat![slot] = view
                .into_fields::<nitori_driver::nitori_hetero::List![
                    InitialKeySlot<InitialKeysOf<AwsLcBackend, CompatibleProtocol>>,
                ]>();
            assert_eq!(slot.active_version(), V1OrV2::V1);
            [V1OrV2::V1, V1OrV2::V2]
                .into_iter()
                .filter(|&version| slot.keys().receive_keys_for(version).is_some())
                .collect()
        })
        .unwrap()
        .expect("client root exists")
}

#[test]
fn the_first_v1_crypto_fragment_locks_v1_before_server_hello_is_complete() {
    use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
    use sakuya_wire_v1::frame::crypto::{CryptoFrame, codec::write_crypto_frame};

    let client_args =
        CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2]).unwrap();
    let server_args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V1]).unwrap();
    let VnPair { mut client, .. } =
        spawn_vn_pair::<CompatibleClientHost, CompatibleServerHost, CompatibleV1V2>(
            client_args,
            V1OrV2::V1,
            server_args,
            FullyDeployedVersions::new(vec![V1_VERSION]).unwrap(),
        );
    assert_eq!(
        client_initial_versions(&mut client),
        [V1OrV2::V1, V1OrV2::V2]
    );

    // Just the ServerHello message type. TLS still needs the length and
    // body, but the version is already known from the frame (RFC 9369 §4.1).
    let mut frames = Vec::new();
    let offset = VarIntField::shortest(VarInt::ZERO);
    let fragment = CryptoFrame::new(offset, VarIntWidth::One, &[0x02][..]).unwrap();
    write_crypto_frame(&mut frames, fragment);
    client.deliver(server_initial_response(V1, 0, &frames));
    let _ = client.poll_outbound();

    assert_received_initial(0);
    assert_eq!(client_initial_versions(&mut client), [V1OrV2::V1]);
}

#[test]
fn compatible_v1_to_v2_client_handles_server_v1_initial_ack_before_v2_initial() {
    use sakuya_wire_v1::encryption_level::EncryptionLevel;

    let client_args =
        CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2]).unwrap();
    let server_args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
    let VnPair {
        mut client,
        mut server,
        first_flight: mut c2s,
    } = spawn_vn_pair_with_flight::<CompatibleClientHost, CompatibleServerHost, CompatibleV1V2>(
        client_args,
        V1OrV2::V1,
        server_args,
        FullyDeployedVersions::new(vec![V2_VERSION, V1_VERSION]).unwrap(),
        common::client_configuration_with_large_hello,
        |flight| {
            assert!(flight.len() > 1, "the ClientHello spans datagrams");
            vec![flight[0].clone()]
        },
    );

    // The server can acknowledge the first fragment in V1 before it knows
    // which version to select from the client's parameters (RFC 9369 §4.1).
    let mut s2c = server.poll_outbound();
    let sent = events::sent_details(Role::Server);
    let [(EncryptionLevel::Initial, number, _, payload)] = sent.as_slice() else {
        panic!("expected one server Initial before the rest of ClientHello");
    };
    assert!(!initial_has_crypto(payload));
    assert!(
        s2c.iter()
            .flat_map(|d| inspect_datagram(d, V1OrV2Recognizer))
            .any(|h| { h.kind == WirePacketKind::Initial && h.version == Some(V1_VERSION) })
    );
    for datagram in &s2c {
        client.deliver(datagram.clone());
    }
    c2s.extend(client.poll_outbound());
    assert_received_initial(*number);
    assert_eq!(
        client_initial_versions(&mut client),
        [V1OrV2::V1, V1OrV2::V2]
    );

    // The client still addresses the rest of the first flight to the
    // original destination CID. Deliver each remaining datagram once.
    for datagram in &c2s[1..] {
        server.deliver(datagram.clone());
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
    assert!(
        s2c.iter()
            .flat_map(|d| inspect_datagram(d, V1OrV2Recognizer))
            .any(|h| { h.kind == WirePacketKind::Initial && h.version == Some(V2_VERSION) })
    );
    assert!(
        c2s.iter()
            .flat_map(|d| inspect_datagram(d, V1OrV2Recognizer))
            .any(|h| { h.kind == WirePacketKind::Handshake && h.version == Some(V2_VERSION) })
    );
    exchange_bidi_streams!(
        client,
        server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        CompatibleProtocol,
        CompatibleProtocol
    );
}

#[test]
fn compatible_v2_to_v1_downgrades_gracefully_and_exchanges_streams() {
    let client_args =
        CompatibleV1V2ClientArgs::new(V1OrV2::V2, vec![V1OrV2::V2, V1OrV2::V1]).unwrap();
    let server_args = CompatibleV1V2ServerArgs::new(vec![V1OrV2::V1]).unwrap();
    let VnPair {
        mut client,
        mut server,
        first_flight,
    } = spawn_vn_pair::<CompatibleClientHost, CompatibleServerHost, CompatibleV1V2>(
        client_args,
        V1OrV2::V2,
        server_args,
        FullyDeployedVersions::new(vec![V1_VERSION]).unwrap(),
    );

    let first_headers = inspect_datagram(&first_flight[0], V1OrV2Recognizer);
    assert!(
        first_headers
            .iter()
            .all(|h| h.kind == WirePacketKind::Initial && h.version == Some(V2_VERSION))
    );

    let mut c2s = first_flight;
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

    let s_headers: Vec<_> = s2c
        .iter()
        .flat_map(|d| inspect_datagram(d, V1OrV2Recognizer))
        .collect();
    assert!(
        s_headers
            .iter()
            .any(|h| h.kind == WirePacketKind::Initial && h.version == Some(V1_VERSION))
    );
    assert!(
        s_headers
            .iter()
            .any(|h| h.kind == WirePacketKind::Handshake && h.version == Some(V1_VERSION))
    );

    let later_c_headers: Vec<_> = c2s[1..]
        .iter()
        .flat_map(|d| inspect_datagram(d, V1OrV2Recognizer))
        .collect();
    assert!(
        later_c_headers
            .iter()
            .any(|h| h.kind == WirePacketKind::Handshake && h.version == Some(V1_VERSION))
    );

    exchange_bidi_streams!(
        client,
        server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        CompatibleProtocol,
        CompatibleProtocol
    );
}
