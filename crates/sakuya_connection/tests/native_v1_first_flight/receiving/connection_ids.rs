use sakuya_connection::{
    connection_id::{
        DestinationConnectionIdStrategy, OfferedConnectionId, local::RetiredByPeerViolationError,
        violation::NewConnectionIdViolationError,
    },
    v1::connection_ids::ConnectionIdsOf,
};
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::{
    connection_id::{ConnectionId, NonEmptyCid, StatelessResetToken},
    frame::{
        FrameType,
        new_connection_id::{NewConnectionIdFrame, codec::write_new_connection_id_frame},
        path_response::{PathResponseFrame, codec::write_path_response_frame},
        retire_connection_id::{RetireConnectionIdFrame, codec::write_retire_connection_id_frame},
        set::FrameKind,
    },
    transport_parameters::integer::ActiveConnectionIdLimit,
};

use super::{
    application_packets::{client_one_rtt, install_one_rtt},
    initial_packets::{is_open, local_error, poll_after, server},
    *,
};

const PING: &[u8] = &[0x01];

fn new_connection_id(payload: &mut Vec<u8>, sequence: u8) {
    let id = NonEmptyCid::new(cid(&[0x10 + sequence; 8])).unwrap();
    let token = StatelessResetToken::new([sequence; 16]);
    let frame = NewConnectionIdFrame::new(
        VarIntField::shortest(VarInt::from_u32(u32::from(sequence))),
        VarIntField::shortest(VarInt::ZERO),
        id,
        token,
    )
    .unwrap();
    write_new_connection_id_frame(payload, frame);
}

fn offer(server: &mut Server, link: &TestLinkId) -> Vec<OfferedConnectionId> {
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    server
        .operate(&path, |view| {
            let ids = ViewField::<ConnectionIdsOf<ServerChoices>>::field(&view);
            <common::TestDestinationConnectionIds as DestinationConnectionIdStrategy<
                TestLinkId,
                Duration,
                common::TestResetTokenRegistrar,
            >>::offer(ids.destination(), link)
            .collect()
        })
        .unwrap()
        .unwrap()
}

#[test]
fn a_new_connection_id_frame_adds_a_connection_id_to_offer() {
    assert!(FrameType::NewConnectionId.is_probing());
    let (mut server, routing, link) = server();
    let outer = Outer::new();
    let keys = PacketKeys::new();
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        padded_initial(0, PING, &keys.client_initial),
        ms(5),
    );
    install_one_rtt(&mut server);
    assert_eq!(
        offer(&mut server, &link),
        [OfferedConnectionId {
            sequence: 0,
            id: cid(&CLIENT_CID)
        }]
    );
    let mut payload = Vec::new();
    new_connection_id(&mut payload, 1);
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        client_one_rtt(0, &payload),
        ms(7),
    );
    assert_eq!(
        received(),
        [(EncryptionLevel::Initial, 0), (EncryptionLevel::OneRtt, 0)]
    );
    assert_eq!(
        offer(&mut server, &link),
        [
            OfferedConnectionId {
                sequence: 0,
                id: cid(&CLIENT_CID)
            },
            OfferedConnectionId {
                sequence: 1,
                id: cid(&[0x11; 8])
            },
        ]
    );
}

#[test]
fn a_new_connection_id_frame_past_the_limit_is_a_connection_error() {
    advance_to(ms(0));
    let link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut args = server_args(FirstFlight::Datagrams(Vec::new()), receiver, &routing);
    *Lookup::<Option<ActiveConnectionIdLimit>, _>::get_mut(&mut args.common.transport_parameters) =
        Some(ActiveConnectionIdLimit::new(VarInt::from_u32(2)).unwrap());
    let mut server = build_server(args, &link);
    let outer = Outer::new();
    let keys = PacketKeys::new();
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        padded_initial(0, PING, &keys.client_initial),
        ms(5),
    );
    install_one_rtt(&mut server);
    let mut payload = Vec::new();
    new_connection_id(&mut payload, 1);
    new_connection_id(&mut payload, 2);
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        client_one_rtt(0, &payload),
        ms(7),
    );
    local_error(&mut server, |error| {
        matches!(
            error,
            ConnectionError::NewConnectionId {
                source: NewConnectionIdViolationError::ActiveLimitExceeded { .. }
            }
        )
    });
}

#[test]
fn a_new_connection_id_frame_to_a_zero_length_handshake_connection_id_is_a_connection_error() {
    let (mut server, routing, link) = server();
    let outer = Outer::new();
    let keys = PacketKeys::new();
    let first = initial(
        ConnectionId::EMPTY,
        0,
        PING,
        MIN_DATAGRAM_SIZE,
        &keys.client_initial,
    );
    poll_after(&mut server, &outer, &routing, &link, first, ms(5));
    assert_eq!(
        offer(&mut server, &link),
        [OfferedConnectionId {
            sequence: 0,
            id: ConnectionId::EMPTY
        }]
    );
    install_one_rtt(&mut server);
    let mut payload = Vec::new();
    new_connection_id(&mut payload, 1);
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        client_one_rtt(0, &payload),
        ms(7),
    );
    local_error(&mut server, |error| {
        matches!(
            error,
            ConnectionError::NewConnectionId {
                source: NewConnectionIdViolationError::ZeroLengthInUse { .. }
            }
        )
    });
}

#[test]
fn retiring_a_connection_id_never_issued_is_a_connection_error() {
    let (mut server, routing, link) = server();
    let outer = Outer::new();
    let keys = PacketKeys::new();
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        padded_initial(0, PING, &keys.client_initial),
        ms(5),
    );
    install_one_rtt(&mut server);
    let mut payload = Vec::new();
    let frame = RetireConnectionIdFrame::new(VarIntField::shortest(VarInt::from_u32(5)));
    write_retire_connection_id_frame(&mut payload, frame);
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        client_one_rtt(0, &payload),
        ms(7),
    );
    local_error(&mut server, |error| {
        matches!(
            error,
            ConnectionError::RetireConnectionId {
                source: RetiredByPeerViolationError::NotIssued { sequence: 5 }
            }
        )
    });
}

fn role(server: &mut Server, link: &TestLinkId) -> LinkPathRole<Duration> {
    let path = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::child::<LinkPath<ServerChoices, Parts>, _>(link.clone()),
    );
    server
        .operate(&path, |view| {
            *ViewField::<LinkPathRole<Duration>>::field(&view)
        })
        .unwrap()
        .unwrap()
}

#[test]
fn a_path_response_that_answers_no_challenge_is_ignored() {
    let (mut server, routing, link) = server();
    let outer = Outer::new();
    let keys = PacketKeys::new();
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        padded_initial(0, PING, &keys.client_initial),
        ms(5),
    );
    install_one_rtt(&mut server);
    let mut payload = Vec::new();
    write_path_response_frame(&mut payload, PathResponseFrame::new([9; 8]));
    common::take_sent();
    poll_after(
        &mut server,
        &outer,
        &routing,
        &link,
        client_one_rtt(0, &payload),
        ms(7),
    );
    assert_eq!(
        received(),
        [(EncryptionLevel::Initial, 0), (EncryptionLevel::OneRtt, 0)]
    );
    assert_eq!(role(&mut server, &link), LinkPathRole::Active);
    assert!(is_open(&mut server));
    assert!(common::take_sent().is_empty());
}
