//! The stateless steps and a connection read a datagram apart from each
//! other: both must find the same Initial of the attempt first.

use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_wire_v1::{
    connection_id::ConnectionIdLength,
    header::V1,
    protected_packet::{IntoPacketsError, Packet, PacketCursor, ProtectedPacket},
};

use super::{
    super::attempt_packets::AttemptPackets,
    coalesced::{fixed_bit_cleared, handshake, initial_from},
    *,
};

/// The tokens of the Initial packets a connection takes from `datagram` and
/// can open, by the rules it reads a first flight with.
fn taken_by_a_connection(datagram: &[u8]) -> Vec<Vec<u8>> {
    let mut bytes = datagram.to_vec();
    let short_dcid_len = ConnectionIdLength::new(client_dcid().len()).unwrap();
    let mut cursor = PacketCursor::with_versions(short_dcid_len, V1);
    let mut source = None;
    let mut tokens = Vec::new();
    while let Some(packet) = cursor.next_packet(&mut bytes) {
        let packet = match packet {
            Ok(Packet::Protected(packet)) => packet,
            Ok(Packet::Retry(..) | Packet::VersionNegotiation(..))
            | Err(IntoPacketsError::DcidDiffersFromFirst | IntoPacketsError::FixedBitClear) => {
                continue;
            }
            Err(IntoPacketsError::UnreadableBoundary { .. }) => break,
        };
        let long = match &packet {
            ProtectedPacket::Initial(long, _)
            | ProtectedPacket::ZeroRtt(long, _)
            | ProtectedPacket::Handshake(long, _) => long,
            ProtectedPacket::OneRtt(..) => continue,
        };
        let same_source = *source.get_or_insert(*long.scid()) == *long.scid();
        if let ProtectedPacket::Initial(long, bytes) = &packet
            && same_source
            && datagram.len() >= MIN_DATAGRAM_SIZE
        {
            let TypeFields::Initial { token, bounds, .. } = long.fields() else {
                unreachable!("an Initial packet's fields are an Initial's")
            };
            // one too short to sample does not open
            if bytes.len() >= bounds.packet_number_offset() + 20 {
                tokens.push(bytes[token.clone()].to_vec());
            }
        }
    }
    tokens
}

fn read_by_the_endpoint(datagram: &[u8]) -> Option<Vec<u8>> {
    match AttemptPackets::read(datagram, &V1, Default::default()) {
        Some(AttemptPackets::Initial(initial)) => Some(initial.token.to_vec()),
        Some(AttemptPackets::ZeroRtt { .. } | AttemptPackets::SmallInitial { .. }) => None,
        None => panic!("the first packet names the attempt"),
    }
}

/// What can follow the first packet of a datagram, each `len` bytes long
/// but the one cut short and the one too short to sample.
fn following(len: usize) -> Vec<(&'static str, Vec<u8>)> {
    let other_source = [0xc2; 4];
    let with_first_byte = |byte: u8, mut packet: Vec<u8>| {
        packet[0] = byte;
        packet
    };
    let mut other_version = initial(client_dcid(), b"version", len);
    other_version[1..5].copy_from_slice(&[0x6b, 0x33, 0x43, 0xcf]);
    let mut cut_short = initial(client_dcid(), b"short", len);
    cut_short.pop();
    vec![
        ("Initial", initial(client_dcid(), b"second", len)),
        ("Initial without a token", initial(client_dcid(), b"", len)),
        ("0-RTT", zero_rtt(client_dcid(), len)),
        ("Handshake", handshake(client_dcid(), len)),
        (
            "Retry",
            with_first_byte(0xf0, handshake(client_dcid(), len)),
        ),
        (
            "Initial, Fixed Bit 0",
            fixed_bit_cleared(initial(client_dcid(), b"fixed", len)),
        ),
        (
            "0-RTT, Fixed Bit 0",
            fixed_bit_cleared(zero_rtt(client_dcid(), len)),
        ),
        (
            "Initial, other destination",
            initial(cid(&[9; 8]), b"destination", len),
        ),
        (
            "Initial, other source",
            initial_from(&other_source, client_dcid(), b"source", len),
        ),
        ("Initial, other version", other_version),
        ("Initial, cut short", cut_short),
        // 27 bytes of header, 18 from the packet number on
        (
            "Initial, too short to sample",
            initial(client_dcid(), b"tiny", 45),
        ),
        ("short header", with_first_byte(0x40, vec![0; len])),
        ("zeros", vec![0; len]),
    ]
}

#[test]
fn the_endpoint_and_a_connection_find_the_same_initial() {
    // The first length leaves room for Initial packets, also beside one too
    // short to sample; the second does not.
    for len in [600, 100] {
        let firsts = [
            ("Initial", initial(client_dcid(), b"first", len)),
            ("0-RTT", zero_rtt(client_dcid(), len)),
        ];
        let mut found = 0;
        for (first_name, first) in &firsts {
            for (second_name, second) in &following(len) {
                for (third_name, third) in &following(len) {
                    let datagram = [&first[..], second, third].concat();
                    let endpoint = read_by_the_endpoint(&datagram);
                    assert_eq!(
                        endpoint,
                        taken_by_a_connection(&datagram).into_iter().next(),
                        "{first_name}, then {second_name}, then {third_name}, {len} bytes each"
                    );
                    found += usize::from(endpoint.is_some());
                }
            }
        }
        // Every datagram begun by an Initial has one, and of the others
        // those with one that counts.
        if len >= MIN_DATAGRAM_SIZE / 3 {
            assert!(found > 13 * 13, "{found}");
        } else {
            assert_eq!(found, 0);
        }
    }
}
