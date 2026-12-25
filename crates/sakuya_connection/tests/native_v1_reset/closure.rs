use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, structure::KeyAddress};
use sakuya_connection::{
    prelude::*,
    v1::{
        close::LocalCloseCause,
        events::CloseTrigger,
        keys::{HandshakeKeys, InitialKeySlot, InitialKeys, OneRttKeys},
        stateless_reset::StatelessResetSignal,
    },
};
use sakuya_datagram_routing_v1::route::reset::StatelessResetTokens as _;
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind,
    pto::probe_timeout,
    rtt::{INITIAL_RTT, RttEstimate},
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire_v1::{
    connection_id::{NonEmptyCid, StatelessResetToken},
    encryption_level::EncryptionLevel,
    frame::{
        Frame,
        connection_close::CloseErrorCode,
        new_connection_id::{NewConnectionIdFrame, codec::write_new_connection_id_frame},
        path_challenge::{PathChallengeFrame, codec::write_path_challenge_frame},
    },
    role::Role,
};

use crate::{
    common::{self, AppClose, TestLinkId, advance_to, events::Recorded, ms},
    fixtures::{ObservedLinkPathRole, Server, ServerRoot},
    handshake::{CLIENT_CID, SERVER_CID, cid, link},
    peer,
};

const REPLACEMENT: [u8; 8] = [0x11; 8];
const TOKEN: [u8; 16] = [0x81; 16];

fn new_connection_id(retire_prior_to: VarInt) -> Vec<u8> {
    let frame = NewConnectionIdFrame::new(
        VarIntField::shortest(VarInt::from(1_u8)),
        VarIntField::shortest(retire_prior_to),
        NonEmptyCid::new(cid(&REPLACEMENT)).unwrap(),
        StatelessResetToken::new(TOKEN),
    )
    .unwrap();
    let mut payload = Vec::new();
    write_new_connection_id_frame(&mut payload, frame);
    payload
}

fn with_reset_token() -> Server {
    let mut server = peer::server();
    peer::install_one_rtt(&server);
    advance_to(ms(7));
    peer::receive(&mut server, 0, 0, &new_connection_id(VarInt::from(1_u8)));
    peer::take_one_rtt(0);
    server
}

fn reset(server: &Server) {
    reset_to(server, &[0x5c; 8]);
}

/// A stateless reset whose unpredictable bytes begin as a short header to
/// `destination` would.
fn reset_to(server: &Server, destination: &[u8; 8]) {
    let mut reset = vec![0x5c; 25];
    reset[1..=destination.len()].copy_from_slice(destination);
    reset.extend_from_slice(&TOKEN);
    let before = server.outer.wakes();
    server.routing.deliver(Bytes::from(reset), &server.link);
    assert_eq!(
        server.outer.wakes(),
        before + 1,
        "the reset woke the parked receiving call"
    );
}

fn closed_events() -> Vec<Recorded> {
    common::events::recorded(Role::Server)
        .into_iter()
        .filter(|event| matches!(event, Recorded::Closed { .. }))
        .collect()
}

#[test]
fn a_stateless_reset_wakes_the_receiving_call_which_drains_the_link_paths() {
    let mut server = with_reset_token();
    let other = link();
    server.add_settling_link(&other, ms(25));
    assert!(server.has_recovery(&server.link));
    assert_eq!(
        server.role(&other),
        Some(ObservedLinkPathRole::Settling(ms(25)))
    );
    advance_to(ms(10));
    assert!(server.poll().is_pending());
    reset(&server);
    advance_to(ms(11));
    assert!(server.poll().is_pending());
    let end = ms(11)
        + probe_timeout(
            &RttEstimate::initial(INITIAL_RTT),
            ms(1),
            PacketNumberSpaceKind::ApplicationData,
            ms(25),
            0,
        ) * 3;
    for link in [&server.link, &other] {
        assert_eq!(server.role(link), Some(ObservedLinkPathRole::Draining(end)));
        assert!(!server.has_recovery(link));
    }
    assert!(matches!(peer::reason(&server), CloseReason::StatelessReset));
    assert!(matches!(
        closed_events().as_slice(),
        [Recorded::Closed {
            trigger: CloseTrigger::StatelessReset,
            ..
        }]
    ));
    assert!(common::take_sent().is_empty());
    advance_to(end);
    assert!(server.poll().is_ready());
}

#[test]
fn a_closing_connection_drains_on_a_stateless_reset_keeping_its_reason_and_end() {
    let mut server = with_reset_token();
    advance_to(ms(9));
    server.handle.close(AppClose(7));
    assert!(server.poll().is_pending());
    // Closing retires the Initial and Handshake spaces. The retired space's
    // deferred `AckPendingChanged` wakes the link path planners after the
    // sending call parked in the same step, which takes the outer waker's
    // once-per-poll notification. Poll once more so that the flag is clear
    // and the reset wakes the receiving call anew.
    assert!(server.poll().is_pending());
    let Some(ObservedLinkPathRole::Closing(end)) = server.role(&server.link) else {
        panic!("the application close started closing");
    };
    let original = closed_events();
    assert_eq!(original.len(), 1);
    advance_to(ms(10));
    reset(&server);
    advance_to(ms(11));
    assert!(server.poll().is_pending());
    assert_eq!(
        server.role(&server.link),
        Some(ObservedLinkPathRole::Draining(end))
    );
    assert!(matches!(peer::reason(&server), CloseReason::Local(cause)
        if matches!(*cause, LocalCloseCause::Application(AppClose(7)))));
    assert_eq!(closed_events(), original);
}

/// Routing brings the datagram to the connection by its connection ID; its
/// packet does not open.
#[test]
fn a_stateless_reset_that_names_a_local_connection_id_drains_the_link_paths() {
    let mut server = with_reset_token();
    advance_to(ms(10));
    assert!(server.poll().is_pending());
    reset_to(&server, &SERVER_CID);
    advance_to(ms(11));
    assert!(server.poll().is_pending());
    assert!(matches!(
        server.role(&server.link),
        Some(ObservedLinkPathRole::Draining(_))
    ));
    assert!(matches!(peer::reason(&server), CloseReason::StatelessReset));
}

#[test]
fn a_closing_connection_drains_on_a_stateless_reset_that_names_a_local_connection_id() {
    let mut server = with_reset_token();
    advance_to(ms(9));
    server.handle.close(AppClose(7));
    assert!(server.poll().is_pending());
    assert!(server.poll().is_pending());
    let Some(ObservedLinkPathRole::Closing(end)) = server.role(&server.link) else {
        panic!("the application close started closing");
    };
    advance_to(ms(10));
    reset_to(&server, &SERVER_CID);
    advance_to(ms(11));
    assert!(server.poll().is_pending());
    assert_eq!(
        server.role(&server.link),
        Some(ObservedLinkPathRole::Draining(end))
    );
}

/// Deliver `datagram` over `over` once its last 16 bytes are a token of another
/// connection with the same peer: whether that connection was reset.
fn resets_another(server: &mut Server, over: &TestLinkId, datagram: Bytes) -> bool {
    let signal = Arc::new(StatelessResetSignal::new());
    let tail = datagram.last_chunk::<16>().unwrap();
    let _registration = server.routing.reset_tokens.register(
        over.peer,
        StatelessResetToken::new(*tail),
        Arc::clone(&signal),
    );
    server.routing.deliver(datagram, over);
    assert!(server.poll().is_pending());
    signal.received()
}

/// A datagram with a packet that opens is no stateless reset, whatever it ends
/// in. One that does not open resets the connection its token is of.
#[test]
fn only_a_datagram_that_does_not_open_resets_the_connection_of_its_token() {
    let mut server = with_reset_token();
    let known = server.link.clone();
    let ping = |number| peer::client_one_rtt(0, number, peer::PING);
    let damaged = |number| {
        let mut datagram = ping(number).to_vec();
        datagram[12] ^= 1;
        Bytes::from(datagram)
    };
    assert!(!resets_another(&mut server, &known, ping(1)));
    assert!(resets_another(&mut server, &known, damaged(2)));
    // A packet that opened waits for the link path of a new address.
    assert!(!resets_another(&mut server, &link(), ping(3)));
    assert!(peer::live(&server), "this connection was not reset");

    server.handle.close(AppClose(7));
    assert!(server.poll().is_pending());
    assert!(server.poll().is_pending());
    assert!(!resets_another(&mut server, &known, ping(4)));
    assert!(resets_another(&mut server, &known, damaged(5)));
    assert!(matches!(
        server.role(&known),
        Some(ObservedLinkPathRole::Closing(_))
    ));
}

/// Before the 1-RTT receive keys, no short header opens: a datagram is checked
/// as it is held for them, and again once they do not open it.
#[test]
fn a_datagram_held_for_the_keys_is_checked_for_a_stateless_reset() {
    let mut server = peer::server();
    let known = server.link.clone();
    assert!(resets_another(
        &mut server,
        &known,
        peer::client_one_rtt(0, 0, peer::PING)
    ));

    let mut damaged = peer::client_one_rtt(0, 1, peer::PING).to_vec();
    damaged[12] ^= 1;
    let tail = *damaged.last_chunk::<16>().unwrap();
    server.routing.deliver(Bytes::from(damaged), &server.link);
    assert!(server.poll().is_pending());
    let signal = Arc::new(StatelessResetSignal::new());
    let _registration = server.routing.reset_tokens.register(
        server.link.peer,
        StatelessResetToken::new(tail),
        Arc::clone(&signal),
    );
    peer::install_one_rtt(&server);
    peer::receive(&mut server, 0, 2, peer::PING);
    assert!(signal.received());
}

#[test]
fn a_stateless_reset_after_the_link_paths_drained_changes_nothing() {
    let mut server = with_reset_token();
    advance_to(ms(9));
    peer::receive(&mut server, 0, 1, &[0x1c, 0x00, 0x00, 0x00]); // transport close, NO_ERROR
    let Some(ObservedLinkPathRole::Draining(end)) = server.role(&server.link) else {
        panic!("the peer's close started draining");
    };
    let original = closed_events();
    assert_eq!(original.len(), 1);
    advance_to(ms(10));
    assert!(server.poll().is_pending());
    reset(&server);
    advance_to(ms(11));
    assert!(server.poll().is_pending());
    assert_eq!(
        server.role(&server.link),
        Some(ObservedLinkPathRole::Draining(end))
    );
    assert!(matches!(peer::reason(&server), CloseReason::Peer(_)));
    assert_eq!(closed_events(), original);
    assert!(common::take_sent().is_empty());
}

#[test]
fn retire_prior_to_sends_the_retirement_with_a_connection_id_still_offered() {
    let mut server = peer::server();
    peer::install_one_rtt(&server);
    advance_to(ms(7));
    peer::receive(&mut server, 0, 0, &new_connection_id(VarInt::from(1_u8)));
    let retiring = peer::take_one_rtt(0)
        .into_iter()
        .flat_map(|packet| {
            packet.frames.into_iter().filter_map(move |frame| {
                let Frame::RetireConnectionId(retire) = frame else {
                    return None;
                };
                Some((packet.dcid, retire.sequence_number().get().get()))
            })
        })
        .collect::<Vec<_>>();
    assert_eq!(retiring, [(cid(&REPLACEMENT), 0)]);
}

#[test]
fn a_server_closing_once_confirmed_sends_its_close_in_a_one_rtt_packet_alone() {
    let mut server = peer::server();
    peer::install_handshake(&server);
    peer::install_one_rtt(&server);
    server
        .connection
        .borrow_mut()
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |mut view| {
            view.requests.push(nitori_driver::request::NodeRequest::new(
                KeyAddress::here(),
                sakuya_connection::kind::ConnectionRequest::test_end_handshake(),
            ));
            let _ = ViewField::<HandshakeKeys<AwsLcBackend>>::field_mut(&mut view).discard();
        })
        .unwrap()
        .unwrap();
    let mut probe = Vec::new();
    write_path_challenge_frame(&mut probe, PathChallengeFrame::new([7; 8]));
    advance_to(ms(8));
    peer::receive(&mut server, 0, 0, &probe);
    let before = peer::take_one_rtt(0);
    let [prior] = before.as_slice() else {
        panic!("the server first sent one 1-RTT packet");
    };
    common::set_close_phrase(Some(Bytes::from("é".repeat(1000))));
    advance_to(ms(10));
    server.handle.close(AppClose(7));
    assert!(server.poll().is_pending());
    assert_eq!(common::take_adjusted_levels(), [EncryptionLevel::OneRtt]);
    let sent = peer::take_one_rtt(0);
    let [close] = sent.as_slice() else {
        panic!("expected one 1-RTT close packet");
    };
    assert_eq!(close.dcid, cid(&CLIENT_CID));
    assert_eq!(close.at, ms(10));
    assert_eq!(close.number, prior.number.checked_add(1).unwrap());
    let size = close.size;
    let [Frame::ConnectionClose(close)] = close.frames.as_slice() else {
        panic!("the packet contains only CONNECTION_CLOSE");
    };
    assert!(
        matches!(close.error_code(), CloseErrorCode::Application { code } if VarInt::from(code.get()) == VarInt::from(7_u8))
    );
    let phrase = core::str::from_utf8(close.reason_phrase())
        .expect("the reason is cut at a character boundary");
    assert!(phrase.chars().all(|c| c == 'é'));
    assert!((MIN_DATAGRAM_SIZE - 1..=MIN_DATAGRAM_SIZE).contains(&size));
    server
        .connection
        .borrow_mut()
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            let initial =
                ViewField::<InitialKeySlot<InitialKeys<AwsLcBackend>>>::field(&view).keys();
            let handshake = ViewField::<HandshakeKeys<AwsLcBackend>>::field(&view);
            let one_rtt = ViewField::<OneRttKeys<AwsLcBackend, Duration>>::field(&view);
            assert!(initial.send().is_none() && initial.receive().is_some());
            assert!(handshake.send().is_none() && handshake.receive().is_none());
            assert!(one_rtt.send().is_none() && one_rtt.receive().is_some());
        })
        .unwrap()
        .unwrap();
}
