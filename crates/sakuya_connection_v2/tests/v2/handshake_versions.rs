use sakuya_connection_version_negotiation::FullyDeployedVersions;
use sakuya_packet_protection_v2::V2;
use sakuya_wire_v2::VERSION as V2_VERSION;

use crate::common::{ClientChoices, ServerChoices, WirePacketKind, inspect_datagram};
use crate::protocol_boundaries::FaultyV2;
use crate::vn_pair::{VnPair, exchange_bidi_streams, spawn_vn_pair};
use crate::{OnlyV2ClientHost, OnlyV2Protocol, OnlyV2ServerHost, complete_pair_with};

#[test]
fn pure_v2_handshake_uses_v2_wire_version_and_exchanges_streams() {
    let VnPair {
        mut client,
        mut server,
        first_flight,
    } = spawn_vn_pair::<OnlyV2ClientHost, OnlyV2ServerHost, FaultyV2>(
        None,
        V2,
        None,
        FullyDeployedVersions::new(vec![V2_VERSION]).unwrap(),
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
        OnlyV2Protocol,
        OnlyV2Protocol
    );

    let c_headers: Vec<_> = c2s.iter().flat_map(|d| inspect_datagram(d, V2)).collect();
    let s_headers: Vec<_> = s2c.iter().flat_map(|d| inspect_datagram(d, V2)).collect();

    assert!(c_headers.iter().any(|h| h.kind == WirePacketKind::Initial));
    assert!(
        c_headers
            .iter()
            .any(|h| h.kind == WirePacketKind::Handshake)
    );
    assert!(s_headers.iter().any(|h| h.kind == WirePacketKind::Initial));
    assert!(
        s_headers
            .iter()
            .any(|h| h.kind == WirePacketKind::Handshake)
    );

    for info in c_headers.iter().chain(s_headers.iter()) {
        if matches!(
            info.kind,
            WirePacketKind::Initial | WirePacketKind::Handshake
        ) {
            assert_eq!(info.version, Some(V2_VERSION));
        }
    }

    exchange_bidi_streams!(
        client,
        server,
        &mut c2s,
        &mut s2c,
        ClientChoices,
        ServerChoices,
        OnlyV2Protocol,
        OnlyV2Protocol
    );
}
