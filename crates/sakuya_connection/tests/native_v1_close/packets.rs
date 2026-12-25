use std::time::Duration;

use bytes::Bytes;
use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::HashAlgorithm;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, structure::KeyAddress};
use nitori_hetero::{List, list_pat};
use sakuya_connection::{
    prelude::*,
    share::SoleLogicalPath,
    v1::{
        amplification::AddressValidation::{NotValidated, Validated},
        close::LocalCloseCause,
        close_packet::{ClosePacket, SealedClosePacket},
        dispatch::FrameNotPermittedError,
        error::ConnectionError,
        input::driver::PathInput,
        keys::{DirectionKeys, HandshakeKeys, InitialKeySlot, InitialKeys, LevelKeys, OneRttKeys},
    },
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_test_support::connection_driver::{ServerChoices, receive::check_idle_at_close};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    encryption_level::EncryptionLevel,
    header::{TypeFields, VERSION},
    packet_number::PacketNumber,
    protected_packet::{Packet, ProtectedPacket, into_packets},
    role::Role,
};

use crate::{
    common::{self, AppClose, Outer, advance_to, events, ms},
    fixtures::{
        Client, ObservedLinkPathRole, Parts, Server, ServerEntry, ServerPath, ServerRoot, link_path,
    },
    handshake::{CLIENT_CID, CLIENT_DCID, SERVER_CID, cid, link, poll_now},
};

mod key_retirement;

const PING: &[u8] = &[0x01];
const TRANSPORT_NO_ERROR: &[u8] = &[0x1c, 0x00, 0x00, 0x00];
const APPLICATION_ERROR_IN_INITIAL: &[u8] = &[0x1c, 0x0c, 0x00, 0x00];
const OTHER_CID: [u8; 8] = [0x11; 8];

fn initial_keys(sender: Role) -> DirectionKeys<AwsLcBackend> {
    let secrets = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
    let secret = match sender {
        Role::Client => &secrets.client,
        Role::Server => &secrets.server,
    };
    DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, secret)
}

fn client_initial(number: u32, content: &[u8]) -> Bytes {
    initial_packet(Role::Client, &CLIENT_CID, &[], 0, number, content)
}

fn initial_packet(
    sender: Role,
    scid: &[u8; 8],
    token: &[u8],
    reserved_bits: u8,
    number: u32,
    content: &[u8],
) -> Bytes {
    let dcid = match sender {
        Role::Client => &CLIENT_DCID,
        Role::Server => &CLIENT_CID,
    };
    let mut packet = vec![0xc3 | reserved_bits]; // Initial and four packet-number bytes
    packet.extend_from_slice(&VERSION.to_be_bytes());
    packet.push(u8::try_from(dcid.len()).unwrap());
    packet.extend_from_slice(dcid);
    packet.push(u8::try_from(scid.len()).unwrap());
    packet.extend_from_slice(scid);
    packet.push(u8::try_from(token.len()).unwrap());
    packet.extend_from_slice(token);
    let length = u16::try_from(MIN_DATAGRAM_SIZE - packet.len() - size_of::<u16>()).unwrap();
    packet.extend_from_slice(&(0x4000 | length).to_be_bytes());
    protect(
        packet,
        number,
        content,
        MIN_DATAGRAM_SIZE,
        &initial_keys(sender),
    )
}

fn protect(
    mut packet: Vec<u8>,
    number: u32,
    content: &[u8],
    size: usize,
    keys: &DirectionKeys<AwsLcBackend>,
) -> Bytes {
    let number_at = packet.len();
    packet.extend_from_slice(&number.to_be_bytes());
    let payload_at = packet.len();
    packet.extend_from_slice(content);
    packet.resize(size.max(packet.len() + 16), 0);
    keys.packet()
        .seal(
            PacketNumber::new(u64::from(number)).unwrap(),
            &mut packet,
            payload_at,
        )
        .unwrap();
    keys.header().apply(&mut packet, number_at).unwrap();
    Bytes::from(packet)
}

#[derive(Debug)]
struct Opened {
    dcid: ConnectionId,
    number: PacketNumber,
    payload: Vec<u8>,
}

fn open(
    dcid: ConnectionId,
    packet: Bytes,
    number_at: usize,
    keys: &DirectionKeys<AwsLcBackend>,
) -> Opened {
    let mut wire = packet.to_vec();
    let truncated = keys.header().remove(&mut wire, number_at).unwrap();
    let number = truncated.decode(None);
    let payload = keys
        .packet()
        .open(number, &mut wire, number_at + truncated.encoded_len().get())
        .unwrap()
        .to_vec();
    Opened {
        dcid,
        number,
        payload,
    }
}

fn open_initial(packet: Packet<Bytes>) -> Opened {
    open_initial_from(packet, Role::Server)
}

fn open_initial_from(packet: Packet<Bytes>, sender: Role) -> Opened {
    let Packet::Protected(ProtectedPacket::Initial(header, bytes)) = packet else {
        panic!("expected an Initial, got {packet:?}");
    };
    let TypeFields::Initial { protected, .. } = header.fields() else {
        unreachable!("the packet is an Initial");
    };
    open(
        *header.dcid(),
        bytes,
        protected.start,
        &initial_keys(sender),
    )
}

fn assert_initial_close(datagram: &Bytes, number: u64) {
    let mut packets = into_packets(datagram.clone(), cid(&CLIENT_CID).length());
    let initial = open_initial(packets.next().unwrap().unwrap());
    assert!(packets.next().is_none(), "the close is the only packet");
    assert_eq!(initial.dcid, cid(&CLIENT_CID));
    assert_eq!(initial.number.get(), number);
    assert_eq!(initial.payload, APPLICATION_ERROR_IN_INITIAL);
}

#[test]
fn a_server_connection_starts_with_live_initial_keys_and_an_active_link_path() {
    let server = Server::new(NotValidated, &[]);
    assert_eq!(initial_directions(&server), (true, true));
    assert_eq!(
        server.role(&server.link),
        Some(ObservedLinkPathRole::Active)
    );
    assert!(server.has_recovery(&server.link));
    let entry = KeyAddress::<ServerRoot, ServerRoot>::child::<ServerEntry, _>(server.link.clone());
    let credit = server.connection.borrow_mut().operate(&entry, |view| {
        let list_pat![facts, amplification] = view.into_fields::<List![
            sakuya_connection::v1::link::LinkFacts,
            sakuya_connection::v1::amplification::AntiAmplification,
        ]>();
        assert_eq!(facts.validation, NotValidated);
        amplification.credit(facts.validation)
    });
    assert_eq!(credit, Ok(Some(Some(0))));
}

#[test]
fn a_close_asked_for_before_the_first_flight_is_received_is_taken_in_first() {
    let mut server = Server::new(NotValidated, &[client_initial(0, PING)]);
    server.handle.close(AppClose(9));
    assert!(poll_now(server.handle.closed()).is_ready());
    assert!(server.poll().is_pending());

    let sent = common::take_sent();
    let [(_, close)] = sent.as_slice() else {
        panic!("expected the close datagram alone, got {sent:?}");
    };
    assert_initial_close(close, 0);
    assert_eq!(
        sealed(&server, &server.link).unwrap().datagrams_received(),
        0
    );
    assert!(matches!(
        poll_now(server.handle.closed()),
        core::task::Poll::Ready(CloseReason::Local(cause))
            if matches!(*cause, LocalCloseCause::Application(AppClose(9)))
    ));
    assert_eq!(common::take_adjusted_levels(), [EncryptionLevel::Initial]);
}

#[test]
fn a_server_closing_in_the_handshake_sends_its_close_in_initial_and_handshake_packets() {
    let mut server = Server::new(Validated, &[]);
    advance_to(ms(5));
    server
        .routing
        .deliver(client_initial(0, PING), &server.link);
    assert!(server.poll().is_pending());
    assert_eq!(common::take_sent().len(), 1, "the Initial ACK");

    // The test peer uses the fixed Initial secrets at the Handshake level too.
    advance_to(ms(6));
    server
        .connection
        .borrow_mut()
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |mut view| {
            let keys = ViewField::<HandshakeKeys<AwsLcBackend>>::field_mut(&mut view);
            let _ = keys.install(LevelKeys {
                send: initial_keys(Role::Server),
                receive: initial_keys(Role::Client),
            });
        })
        .unwrap()
        .unwrap();
    advance_to(ms(10));
    server.handle.close(AppClose(7));
    assert!(server.poll().is_pending());

    let sent = common::take_sent();
    let [(at, datagram)] = sent.as_slice() else {
        panic!("expected one close datagram, got {sent:?}");
    };
    assert_eq!(*at, ms(10));
    let mut packets = into_packets(datagram.clone(), cid(&CLIENT_CID).length());
    let initial = open_initial(packets.next().unwrap().unwrap());
    assert_eq!(initial.dcid, cid(&CLIENT_CID));
    assert_eq!(initial.number.get(), 1);
    assert_eq!(initial.payload, APPLICATION_ERROR_IN_INITIAL);
    let Some(Ok(Packet::Protected(ProtectedPacket::Handshake(header, bytes)))) = packets.next()
    else {
        panic!("the Initial is followed by a Handshake close");
    };
    let TypeFields::Handshake { protected, .. } = header.fields() else {
        unreachable!("the packet is a Handshake");
    };
    assert_eq!(*header.scid(), cid(&SERVER_CID));
    let handshake = open(
        *header.dcid(),
        bytes,
        protected.start,
        &initial_keys(Role::Server),
    );
    assert_eq!(handshake.dcid, cid(&CLIENT_CID));
    assert_eq!(handshake.number, PacketNumber::ZERO);
    assert_eq!(handshake.payload, APPLICATION_ERROR_IN_INITIAL);
    assert!(packets.next().is_none());
    assert_eq!(
        common::take_adjusted_levels(),
        [EncryptionLevel::Initial, EncryptionLevel::Handshake]
    );
    assert_eq!(initial_directions(&server), (false, true));
    let handshake_directions = server
        .connection
        .borrow_mut()
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            let keys = ViewField::<HandshakeKeys<AwsLcBackend>>::into_field(view);
            (keys.send().is_some(), keys.receive().is_some())
        })
        .unwrap()
        .unwrap();
    assert_eq!(handshake_directions, (false, true));
}

#[test]
fn a_server_closing_before_it_knows_the_client_s_connection_id_seals_once_it_does() {
    let mut server = Server::new(NotValidated, &[]);
    assert!(server.poll().is_pending());
    advance_to(ms(5));
    server.handle.close(AppClose(7));
    assert!(server.poll().is_pending());
    assert!(common::take_sent().is_empty());
    assert!(common::take_adjusted_levels().is_empty());
    assert_eq!(initial_directions(&server), (true, true));

    advance_to(ms(20));
    server
        .routing
        .deliver(client_initial(0, PING), &server.link);
    assert!(server.poll().is_pending());
    let sent = common::take_sent();
    let [(at, close)] = sent.as_slice() else {
        panic!("expected the close datagram alone, got {sent:?}");
    };
    assert_eq!(*at, ms(20));
    assert_initial_close(close, 0);
    assert_eq!(
        sealed(&server, &server.link).unwrap().datagrams_received(),
        0
    );
    assert_eq!(initial_directions(&server), (false, true));

    // The first Initial supplied the peer ID after closing started.
    // A different source cannot turn that close into draining.
    advance_to(ms(21));
    server.routing.deliver(
        initial_packet(Role::Client, &[0xbb; 8], &[], 0, 1, TRANSPORT_NO_ERROR),
        &server.link,
    );
    assert!(server.poll().is_pending());
    assert!(matches!(
        server.role(&server.link),
        Some(ObservedLinkPathRole::Closing(_))
    ));
    assert!(events::recorded(Role::Server).iter().any(|event| matches!(
        event, events::Recorded::Dropped { level: Some(EncryptionLevel::Initial), reason }
            if reason == "OtherSourceConnectionId"
    )));
}

#[test]
fn a_connection_close_from_the_peer_drains_the_link_paths() {
    let mut server = Server::new(NotValidated, &[]);
    advance_to(ms(5));
    server
        .routing
        .deliver(client_initial(0, TRANSPORT_NO_ERROR), &server.link);
    assert!(server.poll().is_pending());
    assert!(matches!(
        server.role(&server.link),
        Some(ObservedLinkPathRole::Draining(_))
    ));
    assert!(matches!(
        poll_now(server.handle.closed()),
        core::task::Poll::Ready(CloseReason::Peer(_))
    ));
    assert_eq!(initial_directions(&server), (false, false));
    assert!(common::take_sent().is_empty());

    advance_to(ms(7));
    server
        .routing
        .deliver(client_initial(1, PING), &server.link);
    assert!(server.poll().is_pending());
    assert!(
        !events::recorded(Role::Server).iter().any(|event| matches!(
            event,
            events::Recorded::Received {
                level: EncryptionLevel::Initial,
                number: 1,
                whole: true
            }
        )),
        "a draining path did not process the packet"
    );
    assert!(common::take_sent().is_empty());
}

#[test]
fn a_draining_link_path_seals_nothing() {
    let mut server = Server::new(Validated, &[]);
    advance_to(ms(5));
    server
        .routing
        .deliver(client_initial(0, PING), &server.link);
    assert!(server.poll().is_pending());
    assert_eq!(common::take_sent().len(), 1, "the ACK");

    advance_to(ms(7));
    server
        .routing
        .deliver(client_initial(1, TRANSPORT_NO_ERROR), &server.link);
    assert!(server.poll().is_pending());
    assert!(common::take_sent().is_empty());
    assert!(common::take_adjusted_levels().is_empty());
    assert_eq!(initial_directions(&server), (false, false));
    assert_eq!(sealed(&server, &server.link), None);
}

#[test]
fn a_draining_link_path_drops_the_send_its_link_holds() {
    let mut server = Server::new(Validated, &[]);
    common::plan_sends([common::SendOutcome::Hold(usize::MAX)]);
    advance_to(ms(5));
    server
        .routing
        .deliver(client_initial(0, PING), &server.link);
    assert!(server.poll().is_pending());
    assert_eq!(common::take_batch_sizes(), [1], "the ACK, held by the link");

    advance_to(ms(7));
    server
        .routing
        .deliver(client_initial(1, TRANSPORT_NO_ERROR), &server.link);
    assert!(server.poll().is_pending());
    assert!(matches!(
        server.role(&server.link),
        Some(ObservedLinkPathRole::Draining(_))
    ));
    common::release_held_send();
    advance_to(ms(8));
    assert!(server.poll().is_pending());
    let sent = common::take_sent();
    assert!(
        sent.is_empty(),
        "the draining path sent its previously held datagram: {sent:?}"
    );
    assert!(common::take_batch_sizes().is_empty());
}

#[test]
fn a_closing_link_path_answers_the_first_second_fourth_and_eighth_datagram() {
    let mut server = Server::new(Validated, &[]);
    advance_to(ms(5));
    server
        .routing
        .deliver(client_initial(0, PING), &server.link);
    assert!(server.poll().is_pending());
    assert_eq!(common::take_sent().len(), 1, "the ACK");

    advance_to(ms(10));
    server.handle.close(AppClose(7));
    assert!(server.poll().is_pending());
    let sent = common::take_sent();
    let [(_, close)] = sent.as_slice() else {
        panic!("expected a close datagram, got {sent:?}");
    };
    assert_initial_close(close, 1);

    let mut answered = Vec::new();
    for number in 1..=9 {
        let at = ms(10 + u64::from(number));
        advance_to(at);
        server
            .routing
            .deliver(client_initial(number, PING), &server.link);
        assert!(server.poll().is_pending());
        assert_eq!(
            sealed(&server, &server.link).unwrap().datagrams_received(),
            u64::from(number)
        );
        let sent = common::take_sent();
        if !sent.is_empty() {
            assert_eq!(sent, [(at, close.clone())]);
            answered.push(number);
        }
    }
    assert_eq!(answered, [1, 2, 4, 8]);
}

#[test]
fn a_client_whose_link_accepted_no_datagram_ends_at_once_with_nothing_sent() {
    let mut client = Client::new();
    let outer = Outer::new();
    common::plan_sends([common::SendOutcome::Hold(usize::MAX)]);
    assert!(outer.poll(&mut client.driver).is_pending());
    assert_eq!(
        common::take_batch_sizes(),
        [1],
        "the link holds the first flight"
    );
    assert!(common::take_sent().is_empty());
    client.handle.close(AppClose(9));
    assert!(outer.poll(&mut client.driver).is_ready());
    common::release_held_send();
    assert!(common::take_sent().is_empty());
    assert!(matches!(
        poll_now(client.handle.closed()),
        core::task::Poll::Ready(CloseReason::Local(cause))
            if matches!(*cause, LocalCloseCause::Application(AppClose(9)))
    ));
}

#[test]
fn a_client_whose_link_accepted_a_datagram_closes_and_sends_its_close_packet() {
    let mut client = Client::new();
    let outer = Outer::new();
    assert!(outer.poll(&mut client.driver).is_pending());
    assert_eq!(
        common::take_sent().len(),
        1,
        "the link accepted the first flight"
    );

    advance_to(ms(5));
    client.routing.deliver(
        initial_packet(Role::Server, &SERVER_CID, &[], 0, 0, PING),
        &client.link,
    );
    assert!(outer.poll(&mut client.driver).is_pending());
    assert_eq!(common::take_sent().len(), 1, "the link accepted the ACK");

    advance_to(ms(6));
    client.handle.close(AppClose(9));
    assert!(outer.poll(&mut client.driver).is_pending());
    let sent = common::take_sent();
    let [(at, close)] = sent.as_slice() else {
        panic!("expected one close datagram, got {sent:?}");
    };
    assert_eq!(*at, ms(6));
    let mut packets = into_packets(close.clone(), cid(&SERVER_CID).length());
    let packet = open_initial_from(packets.next().unwrap().unwrap(), Role::Client);
    assert!(packets.next().is_none());
    assert_eq!(packet.dcid, cid(&SERVER_CID));
    assert_eq!(&packet.payload[..4], APPLICATION_ERROR_IN_INITIAL);
    assert!(packet.payload[4..].iter().all(|byte| *byte == 0));
}

#[test]
fn the_anti_amplification_limit_holds_back_a_resend_of_the_close_packet() {
    let mut server = Server::new(NotValidated, &[]);
    common::set_close_phrase(Some(Bytes::from(vec![b'a'; 2_000])));
    advance_to(ms(5));
    server
        .routing
        .deliver(client_initial(0, &[0x1e]), &server.link); // HANDSHAKE_DONE
    assert!(server.poll().is_pending());

    let sent = common::take_sent();
    let [(_, close)] = sent.as_slice() else {
        panic!("expected one close datagram, got {sent:?}");
    };
    assert!((MIN_DATAGRAM_SIZE - 7..=MIN_DATAGRAM_SIZE).contains(&close.len()));
    let mut answered = Vec::new();
    for number in 1..=8 {
        let at = ms(5 + u64::from(number));
        advance_to(at);
        let wire = if number == 5 {
            client_initial(number, PING)
        } else {
            // A short datagram routes to the connection but supplies little credit.
            let mut packet = vec![0x40];
            packet.extend_from_slice(&SERVER_CID);
            packet.resize(32, 0);
            Bytes::from(packet)
        };
        server.routing.deliver(wire, &server.link);
        assert!(server.poll().is_pending());
        let sent = common::take_sent();
        if !sent.is_empty() {
            assert_eq!(sent, [(at, close.clone())]);
            answered.push(number);
        }
    }
    assert_eq!(answered, [1, 8]);
}

/// A short header that arrives once the server closed before the handshake
/// completed is not held for the 1-RTT keys, which will not come: the
/// receiving of its packet answers it with the close packet.
#[test]
fn a_short_header_after_a_close_before_the_handshake_is_not_held() {
    let mut server = Server::new(NotValidated, &[]);
    advance_to(ms(5));
    server
        .routing
        .deliver(client_initial(0, &[0x1e]), &server.link); // HANDSHAKE_DONE
    assert!(server.poll().is_pending());
    let sent = common::take_sent();
    let [(_, close)] = sent.as_slice() else {
        panic!("expected one close datagram, got {sent:?}");
    };
    let close = close.clone();

    let at = ms(6);
    advance_to(at);
    let mut packet = vec![0x40];
    packet.extend_from_slice(&SERVER_CID);
    packet.resize(MIN_DATAGRAM_SIZE, 0);
    server.routing.deliver(Bytes::from(packet), &server.link);
    assert!(server.poll().is_pending());

    let path = ServerPath::at(SoleLogicalPath);
    assert_eq!(
        server.connection.borrow_mut().operate(&path, |view| {
            ViewField::<PathInput<ServerChoices>>::field(&view).held_len()
        }),
        Ok(Some(0))
    );
    assert_eq!(common::take_sent(), [(at, close)]);
}

fn recorded_initial(role: Role, number: u64) -> bool {
    events::recorded(role).contains(&events::Recorded::Received {
        level: EncryptionLevel::Initial,
        number,
        whole: true,
    })
}

fn assert_local_error(server: &Server, check: impl FnOnce(&ConnectionError) -> bool) {
    let reason = poll_now(server.handle.closed());
    let core::task::Poll::Ready(CloseReason::Local(cause)) = reason else {
        panic!("expected a local close, got {reason:?}");
    };
    let LocalCloseCause::Connection(error) = &*cause else {
        panic!("expected a protocol error, got {cause:?}");
    };
    let error = sakuya_wire::parts::get::<_, sakuya_wire::parts::In<0>, _>(&error.0)
        .expect("v1 produced the error");
    assert!(check(error), "{error:?}");
}

#[test]
fn a_frame_the_packet_type_cannot_carry_ends_the_connection() {
    let mut server = Server::new(NotValidated, &[]);
    advance_to(ms(5));
    server
        .routing
        .deliver(client_initial(0, &[0x1e]), &server.link);
    // An illegal frame prevents the packet from restarting the idle timer.
    check_idle_at_close(None, || assert!(server.poll().is_pending()));

    assert_local_error(&server, |error| {
        matches!(
            error,
            ConnectionError::FrameNotPermitted {
                frame_type,
                source: FrameNotPermittedError::NotAtLevel {
                    level: EncryptionLevel::Initial
                }
            } if frame_type.get() == 0x1e
        )
    });
    let open = sakuya_connection::kind::Open::<ServerChoices, Parts>::at();
    assert_eq!(
        server.connection.borrow_mut().operate(&open, |_| ()),
        Ok(None)
    );
    // The server sends a close without an ACK, with the type of the frame.
    let sent = common::take_sent();
    let [(_, close)] = sent.as_slice() else {
        panic!("expected one close datagram, got {sent:?}");
    };
    let mut packets = into_packets(close.clone(), cid(&CLIENT_CID).length());
    let initial = open_initial(packets.next().unwrap().unwrap());
    assert!(packets.next().is_none());
    assert_eq!(initial.number, PacketNumber::ZERO);
    assert_eq!(&initial.payload[..3], &[0x1c, 0x0a, 0x1e]);
}

#[test]
fn reserved_bits_set_end_the_connection() {
    let mut server = Server::new(NotValidated, &[]);
    advance_to(ms(5));
    server.routing.deliver(
        initial_packet(Role::Client, &CLIENT_CID, &[], 0x0c, 0, PING),
        &server.link,
    );
    assert!(server.poll().is_pending());

    assert_local_error(&server, |error| {
        matches!(
            error,
            ConnectionError::ReservedBitsSet {
                level: EncryptionLevel::Initial
            }
        )
    });
    assert!(!recorded_initial(Role::Server, 0));
}

#[test]
fn a_client_drops_an_initial_packet_with_a_token() {
    let mut client = Client::new();
    let outer = Outer::new();
    assert!(outer.poll(&mut client.driver).is_pending());
    advance_to(ms(5));
    client.routing.deliver(
        initial_packet(Role::Server, &SERVER_CID, b"token", 0, 0, PING),
        &client.link,
    );
    assert!(outer.poll(&mut client.driver).is_pending());
    assert!(!recorded_initial(Role::Client, 0));
    assert!(events::recorded(Role::Client).iter().any(|event| matches!(
        event, events::Recorded::Dropped { level: Some(EncryptionLevel::Initial), reason }
            if reason == "TokenFromServer"
    )));

    advance_to(ms(6));
    client.routing.deliver(
        initial_packet(Role::Server, &SERVER_CID, &[], 0, 0, PING),
        &client.link,
    );
    assert!(outer.poll(&mut client.driver).is_pending());
    assert!(recorded_initial(Role::Client, 0));
}

#[test]
fn a_server_drops_a_long_header_from_another_attempts_source_connection_id() {
    let mut server = Server::new(Validated, &[]);
    advance_to(ms(5));
    server.routing.deliver(
        initial_packet(Role::Client, &[0xaa; 8], &[], 0, 0, PING),
        &server.link,
    );
    assert!(server.poll().is_pending());
    assert!(recorded_initial(Role::Server, 0));

    advance_to(ms(6));
    server.routing.deliver(
        initial_packet(Role::Client, &[0xbb; 8], &[], 0, 1, PING),
        &server.link,
    );
    assert!(server.poll().is_pending());
    assert!(!recorded_initial(Role::Server, 1));
    assert!(events::recorded(Role::Server).iter().any(|event| matches!(
        event, events::Recorded::Dropped { level: Some(EncryptionLevel::Initial), reason }
            if reason == "OtherSourceConnectionId"
    )));
}

fn initial_directions(server: &Server) -> (bool, bool) {
    server
        .connection
        .borrow_mut()
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            let keys =
                ViewField::<InitialKeySlot<InitialKeys<AwsLcBackend>>>::into_field(view).keys();
            (keys.send().is_some(), keys.receive().is_some())
        })
        .unwrap()
        .expect("the server is still live")
}

fn sealed(server: &Server, link: &common::TestLinkId) -> Option<SealedClosePacket> {
    server
        .connection
        .borrow_mut()
        .operate(&link_path(link), |view| {
            ViewField::<ClosePacket>::into_field(view).sealed().cloned()
        })
        .unwrap()
        .expect("the closing link path is still live")
}

fn traffic_secret(byte: u8) -> TrafficSecret {
    TrafficSecret::new(HashAlgorithm::Sha256, &[byte; 32]).unwrap()
}

fn one_rtt_keys(server: &Server) -> (DirectionKeys<AwsLcBackend>, DirectionKeys<AwsLcBackend>) {
    let send = traffic_secret(0x5e);
    let receive = traffic_secret(0xc1);
    let send_wire = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &send);
    let receive_wire = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &receive);
    server
        .connection
        .borrow_mut()
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |mut view| {
            let keys = ViewField::<OneRttKeys<AwsLcBackend, Duration>>::field_mut(&mut view);
            let _ = keys.install(AwsLcBackend, INITIAL_AEAD, send, receive);
        })
        .unwrap()
        .expect("the server is still live");
    (send_wire, receive_wire)
}

fn client_one_rtt(number: u32, payload: &[u8], keys: &DirectionKeys<AwsLcBackend>) -> Bytes {
    client_one_rtt_to(&SERVER_CID, number, payload, keys)
}

fn client_one_rtt_to(
    destination: &[u8; 8],
    number: u32,
    payload: &[u8],
    keys: &DirectionKeys<AwsLcBackend>,
) -> Bytes {
    let mut header = vec![0x43]; // short header and four packet-number bytes
    header.extend_from_slice(destination);
    protect(header, number, payload, MIN_DATAGRAM_SIZE, keys)
}

#[test]
fn every_closing_link_path_seals_its_own_close_packet_before_the_keys_lose_their_sending_half() {
    let mut server = Server::new(Validated, &[]);
    advance_to(ms(4));
    server
        .routing
        .deliver(client_initial(0, PING), &server.link);
    assert!(server.poll().is_pending());
    assert_eq!(common::take_sent().len(), 1, "the Initial ACK");

    let (send_keys, receive_keys) = one_rtt_keys(&server);
    let mut new_id = vec![0x18, 1, 0, 8]; // NEW_CONNECTION_ID, sequence 1, retire none
    new_id.extend_from_slice(&OTHER_CID);
    new_id.extend_from_slice(&[0x11; 16]);
    advance_to(ms(7));
    server
        .routing
        .deliver(client_one_rtt(0, &new_id, &receive_keys), &server.link);
    assert!(server.poll().is_pending());

    let second = link();
    advance_to(ms(8));
    server.add_settling_link(&second, ms(1_000));
    assert_eq!(
        server.role(&second),
        Some(ObservedLinkPathRole::Settling(ms(1_000)))
    );
    advance_to(ms(9));
    // to another connection ID of the server's: the server uses another too
    server.routing.deliver(
        client_one_rtt_to(&CLIENT_DCID, 1, &[0x00], &receive_keys),
        &second,
    );
    assert!(server.poll().is_pending());
    common::take_sent();

    advance_to(ms(10));
    server.handle.close(AppClose(7));
    assert!(server.poll().is_pending());
    let first_close = sealed(&server, &server.link)
        .expect("the original path sealed")
        .datagram()
        .clone();
    let second_close = sealed(&server, &second)
        .expect("the other path sealed")
        .datagram()
        .clone();
    let sent = common::take_sent();
    assert_eq!(sent.len(), 2);
    assert!(sent.contains(&(ms(10), first_close.clone())));
    assert!(sent.contains(&(ms(10), second_close.clone())));

    let mut initial_numbers = Vec::new();
    let mut one_rtt_numbers = Vec::new();
    let mut dcids = Vec::new();
    for close in [first_close, second_close] {
        let mut packets = into_packets(close, cid(&CLIENT_CID).length());
        let initial = open_initial(packets.next().unwrap().unwrap());
        assert_eq!(initial.payload, APPLICATION_ERROR_IN_INITIAL);
        let Some(Ok(Packet::Protected(ProtectedPacket::OneRtt(header, bytes)))) = packets.next()
        else {
            panic!("each Initial is followed by a 1-RTT close");
        };
        assert!(packets.next().is_none());
        let dcid = *header.dcid();
        let one_rtt = open(dcid, bytes, 1 + dcid.len(), &send_keys);
        assert_eq!(one_rtt.payload, [0x1d, 0x07, 0x00]);
        assert_eq!(initial.dcid, one_rtt.dcid);
        initial_numbers.push(initial.number.get());
        one_rtt_numbers.push(one_rtt.number.get());
        dcids.push(initial.dcid.as_bytes().to_vec());
    }
    initial_numbers.sort_unstable();
    one_rtt_numbers.sort_unstable();
    dcids.sort_unstable();
    assert_eq!(initial_numbers, [1, 2]);
    assert_eq!(one_rtt_numbers[1], one_rtt_numbers[0] + 1);
    assert_eq!(dcids, [OTHER_CID.to_vec(), CLIENT_CID.to_vec()]);
    assert_eq!(initial_directions(&server), (false, true));
    let one_rtt_directions = server
        .connection
        .borrow_mut()
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            let list_pat![keys] = view.into_fields::<List![OneRttKeys<AwsLcBackend, Duration>]>();
            (keys.send().is_some(), keys.receive().is_some())
        })
        .unwrap()
        .unwrap();
    assert_eq!(one_rtt_directions, (false, true));
    assert_eq!(events::recorded(Role::Server).iter().filter(|event| matches!(
        event, events::Recorded::KeyDiscarded(key) if key.level == EncryptionLevel::Initial && key.sender == Role::Server
    )).count(), 1);
}

#[test]
fn close_packet_sent_events_wait_for_acceptance_and_skip_rejected_copies() {
    // 1. Held close packet: sealed in the node, but no packet_sent until link acceptance.
    {
        let mut server = Server::new(Validated, &[]);
        advance_to(ms(4));
        server
            .routing
            .deliver(client_initial(0, PING), &server.link);
        assert!(server.poll().is_pending());
        common::take_sent();
        let before = events::sent_details(Role::Server).len();

        advance_to(ms(10));
        common::plan_sends([common::SendOutcome::Hold(usize::MAX)]);
        server.handle.close(AppClose(7));
        assert!(server.poll().is_pending());
        assert!(sealed(&server, &server.link).is_some());
        assert_eq!(
            events::sent_details(Role::Server).len(),
            before,
            "sealing the close packet alone must not emit packet_sent"
        );

        advance_to(ms(25));
        common::set_accepted_after(ms(4));
        common::release_held_send();
        assert!(server.poll().is_pending());
        let after = events::sent_details(Role::Server);
        assert_eq!(after.len(), before + 1);
        assert_eq!(after[before].0, EncryptionLevel::Initial);
        assert_eq!(after[before].2, format!("{:?}", ms(29)));
    }

    // 2. GiveUp on close packet: rejected copy emits no packet_sent.
    {
        let mut server = Server::new(Validated, &[]);
        advance_to(ms(4));
        server
            .routing
            .deliver(client_initial(0, PING), &server.link);
        assert!(server.poll().is_pending());
        common::take_sent();
        let before = events::sent_details(Role::Server).len();

        advance_to(ms(10));
        common::plan_sends([
            common::SendOutcome::GiveUp,
            common::SendOutcome::Hold(usize::MAX),
        ]);
        server.handle.close(AppClose(7));
        assert!(server.poll().is_pending());
        assert_eq!(common::take_given_up().len(), 1);
        assert_eq!(
            events::sent_details(Role::Server).len(),
            before,
            "given-up close copy must not emit packet_sent"
        );
    }
}
