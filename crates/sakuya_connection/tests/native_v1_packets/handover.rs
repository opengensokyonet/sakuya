//! Native datagram handover, loss of unsent frames, and acceptance times.

#[path = "handover/amplification_pto.rs"]
mod amplification_pto;
#[path = "handover/lost_acks.rs"]
mod lost_acks;
#[path = "handover/owner.rs"]
mod owner;
#[path = "handover/refused.rs"]
mod refused;

use kasen_handshake::crypto_stream::CryptoLevel;
use sakuya_connection::{
    kind::LinkEntry,
    v1::{
        amplification::{AntiAmplification, AntiAmplificationFactor},
        keys::OneRttKeys,
        link::LinkFacts,
        recovery::LinkPathCongestionState,
        sending::LinkPathSendingLimits,
    },
};
use sakuya_link::{ArrivalFacts, EcnCodepoint, ReceivedDatagram};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind::ApplicationData,
    send_journals::{SendJournals, SentPacketState},
};
use sakuya_var_int::{VarInt, codec::read_var_int};
use sakuya_wire_v1::frame::{Frame, FrameTypeValue, ack::AckFrame, codec::read_fields};

use super::*;

const CRYPTO: &[u8] = b"the initial flight";
const ACK: &[u8] = &[0x02, 0x00, 0x00, 0x00, 0x00];
type Entry = LinkEntry<ServerChoices, Parts>;

fn one_rtt_keys(sender: Role) -> (TrafficSecret, DirectionKeys<AwsLcBackend>) {
    let byte = match sender {
        Role::Client => 0xc1,
        Role::Server => 0x5e,
    };
    let secret = TrafficSecret::new(HashAlgorithm::Sha256, &[byte; 32]).unwrap();
    let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secret);
    (secret, keys)
}

fn install_one_rtt(server: &mut Server) {
    let sending = KeyAddress::<Root, Root>::child::<
        sakuya_connection::kind::BeforeDraining<ServerChoices, Parts>,
        _,
    >(());
    server
        .driver
        .operate(&sending, |mut view| {
            let keys = ViewField::<OneRttKeys<AwsLcBackend, Duration>>::field_mut(&mut view);
            let _ = keys.install(
                AwsLcBackend,
                INITIAL_AEAD,
                one_rtt_keys(Role::Server).0,
                one_rtt_keys(Role::Client).0,
            );
            let strategy =
                ViewField::<SendStrategyCore<SendStrategyOf<ServerChoices, Parts>>>::field_mut(
                    &mut view,
                );
            let _ = strategy
                .strategy_mut()
                .send_keys_available(EncryptionLevel::OneRtt);
        })
        .unwrap()
        .unwrap();
}

fn short(number: u32, payload: &[u8]) -> Bytes {
    let keys = one_rtt_keys(Role::Client).1;
    let mut wire = vec![0x43]; // short header, four packet-number bytes
    wire.extend_from_slice(&SERVER_CID);
    let number_at = wire.len();
    wire.extend_from_slice(&number.to_be_bytes());
    let payload_at = wire.len();
    wire.extend_from_slice(payload);
    wire.resize(wire.len() + 16, 0);
    keys.packet()
        .seal(
            PacketNumber::new(u64::from(number)).unwrap(),
            &mut wire,
            payload_at,
        )
        .unwrap();
    keys.header().apply(&mut wire, number_at).unwrap();
    Bytes::from(wire)
}

fn open_short(datagram: &Bytes, expected: u64) -> Bytes {
    assert_eq!(datagram[0] & 0x80, 0);
    assert_eq!(&datagram[1..9], &CLIENT_CID);
    let keys = one_rtt_keys(Role::Server).1;
    let mut wire = datagram.to_vec();
    let number_at = 1 + CLIENT_CID.len();
    let truncated = keys.header().remove(&mut wire, number_at).unwrap();
    let number = truncated.decode(None);
    assert_eq!(number.get(), expected);
    let payload = keys
        .packet()
        .open(number, &mut wire, number_at + truncated.encoded_len().get())
        .unwrap();
    Bytes::copy_from_slice(payload)
}

fn read_ack(payload: &[u8]) -> AckFrame {
    let mut bytes = payload;
    let kind = FrameTypeValue::of(read_var_int(&mut bytes).unwrap()).unwrap();
    let Frame::Ack(frame) = read_fields(&mut bytes, kind).unwrap() else {
        panic!("the packet starts with an ACK");
    };
    frame
}

fn open_ping(datagram: &Bytes, number: u64) {
    assert_eq!(datagram.len(), MIN_DATAGRAM_SIZE);
    let payload = server_initial_payload(datagram, PacketNumber::new(number).unwrap());
    assert_eq!(payload[0], 0x01);
    assert!(payload[1..].iter().all(|&byte| byte == 0));
}

fn probe_server(batch_limit: usize, validated: bool) -> Server {
    probe_server_with_first_payload(batch_limit, validated, &[0])
}

fn probe_server_with_first_payload(batch_limit: usize, validated: bool, payload: &[u8]) -> Server {
    let mut server = Server::new(CRYPTO, initial(0, payload), ms(6));
    let sending = KeyAddress::<Root, Root>::child::<
        sakuya_connection::kind::BeforeDraining<ServerChoices, Parts>,
        _,
    >(());
    server
        .driver
        .operate(&sending, |mut view| {
            let limits = ViewField::<LinkPathSendingLimits>::field_mut(&mut view);
            limits.max_datagrams_per_send = batch_limit.try_into().unwrap();
        })
        .unwrap()
        .unwrap();
    if !validated {
        let link = KeyAddress::<Root, Root>::child::<Entry, _>(server.link.clone());
        server
            .driver
            .operate(&link, |view| {
                let list_pat![facts, credit] =
                    view.into_fields::<List![LinkFacts, AntiAmplification]>();
                facts.validation = AddressValidation::NotValidated;
                *credit = AntiAmplification::new(AntiAmplificationFactor::new(2).unwrap());
            })
            .unwrap()
            .unwrap();
    }
    server.poll();
    let sent = common::take_sent();
    assert_eq!(sent.len(), 1, "the Initial carrying CRYPTO");
    assert_eq!(common::take_batch_sizes(), [1]);

    // Leave the accepted packet outstanding with no retransmittable CRYPTO.
    // This gives PTO the same probe-only condition as an outstanding PING.
    server
        .driver
        .operate(
            &sakuya_connection::kind::Open::<ServerChoices, Parts>::at(),
            |mut view| {
                let sender =
                    ViewField::<CryptoSender<v1::CryptoSendBufferOf<ServerChoices>>>::field_mut(
                        &mut view,
                    );
                sender.acknowledged(CryptoLevel::Initial, VarInt::ZERO, CRYPTO.len());
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(server.recovery(), (MIN_DATAGRAM_SIZE, Some(ms(1005)), 0));
    server
}

fn receive_ack_eliciting_pair(server: &mut Server) {
    install_one_rtt(server);
    server.receive(short(0, PING), ms(1004));
    assert!(
        common::take_sent().is_empty(),
        "a single PING waits for the ACK delay"
    );
    advance_to(ms(1005));
    server.routing.deliver(short(1, PING), &server.link);
}

#[test]
fn the_link_accepts_a_prefix_and_the_rest_is_handed_over_again_with_its_send_time() {
    let mut server = probe_server(16, true);
    receive_ack_eliciting_pair(&mut server);
    common::plan_sends([
        common::SendOutcome::Accept(1),
        common::SendOutcome::Hold(usize::MAX),
    ]);
    server.poll();

    assert_eq!(common::take_batch_sizes(), [3, 2]);
    let sent = common::take_sent();
    let [(_, ack)] = sent.as_slice() else {
        panic!("only the prefix was accepted");
    };
    assert_eq!(
        read_ack(&open_short(ack, 0)).largest_acknowledged().get(),
        PacketNumber::new(1).unwrap()
    );

    advance_to(ms(1100));
    common::release_held_send();
    server.poll();
    let sent = common::take_sent();
    assert_eq!(sent.len(), 2, "{sent:?}");
    for (ordinal, (at, datagram)) in sent.iter().enumerate() {
        assert_eq!(*at, ms(1100));
        open_ping(datagram, 1 + u64::try_from(ordinal).unwrap());
    }
    assert_eq!(
        server.recovery(),
        (3 * MIN_DATAGRAM_SIZE, Some(ms(3098)), 1)
    );
    advance_to(ms(3097));
    server.poll();
    assert!(common::take_sent().is_empty());
    advance_to(ms(3098));
    server.poll();
    assert_eq!(server.recovery().2, 2);
}

#[test]
fn a_batch_holds_at_most_its_limit_of_datagrams() {
    let mut server = probe_server(1, true);
    receive_ack_eliciting_pair(&mut server);
    server.poll();

    assert_eq!(common::take_batch_sizes(), [1, 1, 1]);
    let sent = common::take_sent();
    let [(_, ack), (_, first), (_, second)] = sent.as_slice() else {
        panic!("the ACK and two probes");
    };
    let _ = read_ack(&open_short(ack, 0));
    open_ping(first, 1);
    open_ping(second, 2);
}

#[test]
fn a_send_the_link_holds_wakes_the_connection_when_it_is_released() {
    let mut server = probe_server(16, true);
    receive_ack_eliciting_pair(&mut server);
    common::plan_sends([common::SendOutcome::Hold(usize::MAX)]);
    server.poll();
    assert_eq!(common::take_batch_sizes(), [3]);
    assert!(common::take_sent().is_empty());

    let wakes = server.outer.wakes();
    server.poll();
    assert_eq!(server.outer.wakes(), wakes);
    common::release_held_send();
    assert_eq!(server.outer.wakes(), wakes + 1);
    server.poll();
    assert_eq!(common::take_sent().len(), 3);
}

fn held_probes() -> Server {
    let mut server = probe_server(16, true);
    common::plan_sends([common::SendOutcome::Hold(usize::MAX)]);
    advance_to(ms(1005));
    server.poll();
    assert_eq!(common::take_batch_sizes(), [2]);
    assert!(common::take_sent().is_empty());
    assert_eq!(server.recovery().0, 3 * MIN_DATAGRAM_SIZE);
    server
}

#[test]
fn probes_acknowledged_before_acceptance_leave_no_flight_or_timeout() {
    let mut server = held_probes();
    server.receive(initial(1, &[0x02, 2, 0, 0, 2]), ms(1100));
    assert_eq!(server.recovery().0, 2 * MIN_DATAGRAM_SIZE);
    common::release_held_send();
    server.poll();
    assert_eq!(common::take_sent().len(), 2);
    assert_eq!(events::sent_details(Role::Server).len(), 3);
    assert_eq!(server.recovery(), (0, None, 0));

    advance_to(ms(2099));
    server.poll();
    assert!(common::take_sent().is_empty());
}

#[test]
fn an_early_ack_of_the_probes_alone_ends_the_backoff_and_shows_the_loss() {
    let mut server = held_probes();
    server.receive(initial(1, &[0x02, 2, 0, 0, 1]), ms(1100));
    common::release_held_send();
    server.poll();
    assert_eq!(common::take_sent().len(), 2);
    // the first packet, sent more than 9/8 of 333 ms ago, is lost at once
    assert!(events::recorded(Role::Server).iter().any(|event| matches!(
        event,
        events::Recorded::Lost {
            space: Initial,
            number: 0,
            ..
        }
    )));
    assert_eq!(server.recovery(), (0, None, 0));
}

/// How many datagrams may go past the window, once `more` bytes are in
/// flight.
fn probe_permits(server: &mut Server, more: usize) -> u8 {
    let recovery = Path::below(
        SoleLogicalPath,
        KeyAddress::below::<LinkNode, _, _>(
            server.link.clone(),
            KeyAddress::child::<RecoveryNode, _>(()),
        ),
    );
    server
        .driver
        .operate(&recovery, |mut view| {
            let state = ViewField::<LinkPathCongestionState<Duration>>::field_mut(&mut view);
            state.add_in_flight(more);
            state.probe_permits()
        })
        .unwrap()
        .unwrap()
}

#[test]
fn an_early_ack_leaves_the_permits_of_a_later_timeout() {
    let mut server = held_probes();
    server.receive(initial(1, &[0x02, 2, 0, 0, 1]), ms(1100));
    // twice 999 ms after the timeout at 1005 ms
    advance_to(ms(3004));
    server.poll();
    assert!(probe_permits(&mut server, 100 * MIN_DATAGRAM_SIZE) > 0);
    common::release_held_send();
    server.poll();
    assert_eq!(common::take_sent().len(), 4);
}

#[test]
fn an_early_ack_takes_back_the_permits_of_an_earlier_timeout() {
    let mut server = held_probes();
    server.receive(initial(1, &[0x02, 2, 0, 0, 1]), ms(1100));
    common::release_held_send();
    server.poll();
    // the one for the loss of the first packet
    assert_eq!(probe_permits(&mut server, 0), 1);
}

#[test]
fn a_gap_in_an_early_ack_leaves_only_the_missing_probe_outstanding() {
    let mut server = held_probes();
    // Acknowledge 2 and 0, skipping 1 in the same batch as 2.
    server.receive(initial(1, &[0x02, 2, 0, 1, 0, 0, 0]), ms(1100));
    common::release_held_send();
    server.poll();
    assert_eq!(common::take_sent().len(), 2);
    // the loss timer runs for it instead of the probe timeout
    assert_eq!(server.recovery(), (MIN_DATAGRAM_SIZE, None, 0));
    server.receive(initial(2, &[0x02, 1, 0, 0, 0]), ms(1110));
    assert_eq!(server.recovery(), (0, None, 0));
}

#[test]
fn a_probe_acknowledged_after_it_was_accepted_leaves_nothing_in_flight() {
    let mut server = probe_server(16, true);
    advance_to(ms(1005));
    server.poll();
    let sent = common::take_sent();
    let [(_, first), (_, second)] = sent.as_slice() else {
        panic!("the two probes");
    };
    open_ping(first, 1);
    open_ping(second, 2);
    assert_eq!(server.recovery().0, 3 * MIN_DATAGRAM_SIZE);
    assert_eq!(server.recovery().2, 1);

    server.receive(initial(1, &[0x02, 2, 0, 0, 2]), ms(1100));
    assert_eq!(server.recovery(), (0, None, 0));
}

#[test]
fn a_datagram_the_link_gives_up_is_handed_back_as_lost_and_the_rest_is_sent() {
    let mut server = probe_server(16, true);
    receive_ack_eliciting_pair(&mut server);
    common::plan_sends([common::SendOutcome::GiveUp, common::SendOutcome::GiveUp]);
    server.poll();

    assert_eq!(common::take_batch_sizes(), [3, 3, 2]);
    let given_up = common::take_given_up();
    let [ack, ping] = given_up.as_slice() else {
        panic!("the ACK and first probe, {given_up:?}");
    };
    let _ = read_ack(&open_short(ack, 0));
    open_ping(ping, 1);
    let sent = common::take_sent();
    let [(_, sent_ping), (_, sent_ack)] = sent.as_slice() else {
        panic!("the second probe and the retried ACK, {sent:?}");
    };
    open_ping(sent_ping, 2);
    let _ = read_ack(&open_short(sent_ack, 1));
    assert_eq!(server.recovery().0, 2 * MIN_DATAGRAM_SIZE);

    let path = Path::at(SoleLogicalPath);
    let records = server
        .driver
        .operate(&path, |mut view| {
            let journals =
                ViewField::<PathSendJournalsOf<ServerChoices, Parts>>::field_mut(&mut view)
                    .journals_mut();
            [Initial, ApplicationData].map(|space| {
                journals
                    .get_mut(space)
                    .unwrap()
                    .take_acknowledged(&(PacketNumber::ZERO..=PacketNumber::new(2).unwrap()))
                    .map(|record| record.state)
                    .collect::<Vec<_>>()
            })
        })
        .unwrap()
        .unwrap();
    assert!(matches!(
        records[0].as_slice(),
        [SentPacketState::Sent(start), SentPacketState::Lost { sent_at: None, .. }, SentPacketState::Sent(probe)]
            if *start == ms(6) && *probe == ms(1005)
    ));
    assert!(matches!(
        records[1].as_slice(),
        [SentPacketState::Lost { sent_at: None, .. }, SentPacketState::Sent(ack)]
            if *ack == ms(1005)
    ));
}

#[test]
fn a_datagram_given_up_owes_its_ack_again_and_keeps_its_record() {
    let mut server = probe_server(16, true);
    receive_ack_eliciting_pair(&mut server);
    common::plan_sends([common::SendOutcome::GiveUp, common::SendOutcome::Accept(1)]);
    server.poll();

    let given_up = common::take_given_up();
    let [ack] = given_up.as_slice() else {
        panic!("only the first ACK was given up");
    };
    let original_ack = open_short(ack, 0);
    let sent = common::take_sent();
    let [(_, first), (_, second), (_, replacement)] = sent.as_slice() else {
        panic!("two probes and the retried ACK, {sent:?}");
    };
    open_ping(first, 1);
    open_ping(second, 2);
    assert_eq!(open_short(replacement, 1), original_ack);

    let path = Path::at(SoleLogicalPath);
    let records: Vec<_> = server
        .driver
        .operate(&path, |mut view| {
            let journal =
                ViewField::<PathSendJournalsOf<ServerChoices, Parts>>::field_mut(&mut view);
            journal
                .journals_mut()
                .get_mut(ApplicationData)
                .unwrap()
                .take_acknowledged(&(PacketNumber::ZERO..=PacketNumber::new(1).unwrap()))
                .map(|record| (record.number.get(), record.state))
                .collect()
        })
        .unwrap()
        .unwrap();
    assert!(
        matches!(records.as_slice(),
            [(0, SentPacketState::Lost { sent_at: None, .. }), (1, SentPacketState::Sent(at))]
                if *at == ms(1005)
        ),
        "{records:?}"
    );
}

#[test]
fn an_ack_frame_the_link_gives_up_is_planned_again_after_the_pause() {
    let mut server = Server::new(&[], initial(0, PING), ms(5));
    common::plan_sends([common::SendOutcome::GiveUp]);
    server.poll();
    assert!(common::take_sent().is_empty());
    advance_to(ms(30));
    server.poll();

    let dropped = common::take_given_up();
    let [datagram] = dropped.as_slice() else {
        panic!("one refused ACK");
    };
    assert_eq!(
        server_initial_payload(datagram, PacketNumber::ZERO).as_ref(),
        ACK
    );

    let sent = common::take_sent();
    let [(at, accepted)] = sent.as_slice() else {
        panic!("one accepted ACK");
    };
    assert_eq!(*at, ms(30));
    let payload = server_initial_payload(accepted, PacketNumber::new(1).unwrap());
    assert_eq!(
        read_ack(&payload).largest_acknowledged().get(),
        PacketNumber::ZERO
    );
}

#[test]
fn the_ack_delay_of_a_handshake_packet_counts_the_wait_for_its_keys() {
    let mut server = Server::new(&[], initial(0, PING), ms(5));
    server.poll();
    assert_eq!(common::take_sent().len(), 1);
    server.receive(handshake_ping(), ms(6));
    assert!(common::take_sent().is_empty());

    advance_to(ms(8));
    server.install_handshake_keys();
    server.poll();
    let sent = common::take_sent();
    let [(at, datagram)] = sent.as_slice() else {
        panic!("exactly one Handshake ACK, {sent:?}");
    };
    assert_eq!(*at, ms(8));
    let mut packets = into_packets(BytesMut::from(datagram.as_ref()), cid(&CLIENT_CID).length());
    let Some(Ok(Packet::Protected(ProtectedPacket::Handshake(header, mut wire)))) = packets.next()
    else {
        panic!("the datagram begins with a Handshake packet");
    };
    let TypeFields::Handshake { protected, .. } = header.fields() else {
        unreachable!()
    };
    let secret = TrafficSecret::new(HashAlgorithm::Sha256, &[0x5e; 32]).unwrap();
    let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secret);
    let truncated = keys.header().remove(&mut wire, protected.start).unwrap();
    let number = truncated.decode(None);
    let payload = keys
        .packet()
        .open(
            number,
            &mut wire,
            protected.start + truncated.encoded_len().get(),
        )
        .unwrap();
    let ack = read_ack(payload);
    assert_eq!(ack.largest_acknowledged().get().get(), 0);
    assert_eq!(ack.ack_delay().get(), VarInt::from_u32(2000 >> 3));
}

#[test]
fn a_delayed_one_rtt_ack_reports_its_delay_and_the_ecn_counts() {
    let mut server = Server::new(&[], initial(0, PING), ms(5));
    server.poll();
    assert_eq!(common::take_sent().len(), 1);
    install_one_rtt(&mut server);
    advance_to(ms(10));
    server.routing.router.route(ReceivedDatagram::new(
        short(0, PING).as_ref(),
        ArrivalFacts::new(
            TestLink(server.link.clone()),
            ms(10),
            Some(EcnCodepoint::Ect0),
        ),
    ));
    server.poll();
    advance_to(ms(33));
    server.poll();
    assert!(common::take_sent().is_empty());
    advance_to(ms(34));
    server.poll();

    let sent = common::take_sent();
    let [(at, datagram)] = sent.as_slice() else {
        panic!("one delayed ACK, {sent:?}");
    };
    assert_eq!(*at, ms(34));
    let frame = read_ack(&open_short(datagram, 0));
    assert_eq!(frame.largest_acknowledged().get().get(), 0);
    assert_eq!(frame.ack_delay().get(), VarInt::from_u32(24_000 >> 3));
    let counts = frame.ecn_counts().unwrap();
    assert_eq!(
        (counts.ect0.get(), counts.ect1.get(), counts.ce.get()),
        (VarInt::from_u32(1), VarInt::ZERO, VarInt::ZERO)
    );
}

#[test]
fn retiring_initial_releases_both_probes_while_the_link_holds_them() {
    let mut server = probe_server(16, true);
    common::plan_sends([common::SendOutcome::Hold(usize::MAX)]);
    advance_to(ms(1005));
    server.poll();
    assert_eq!(common::take_batch_sizes(), [2]);
    assert_eq!(server.recovery().0, 3 * MIN_DATAGRAM_SIZE);

    advance_to(ms(1049));
    server.install_handshake_keys();
    server.receive(handshake_ping(), ms(1050));
    assert_eq!(server.initial_space(), (false, false));
    assert_eq!(server.recovery().0, 0);

    advance_to(ms(1060));
    common::release_held_send();
    server.poll();
    assert_eq!(server.recovery().0, 0);
}

#[test]
fn a_datagram_of_a_level_whose_keys_went_is_not_handed_over() {
    let mut server = probe_server(16, true);
    receive_ack_eliciting_pair(&mut server);
    common::plan_sends([common::SendOutcome::Hold(1)]);
    server.poll();
    assert_eq!(common::take_batch_sizes(), [3]);
    assert!(common::take_sent().is_empty());
    let in_flight = server.recovery().0;

    advance_to(ms(1049));
    server.install_handshake_keys();
    server.receive(handshake_ping(), ms(1050));
    assert_eq!(server.initial_space(), (false, false));

    advance_to(ms(1060));
    common::release_held_send();
    server.poll();
    let sent = common::take_sent();
    let [(_, ack), rest @ ..] = sent.as_slice() else {
        panic!("the prefix is accepted");
    };
    let _ = read_ack(&open_short(ack, 0));
    assert!(
        rest.iter().all(|(_, datagram)| datagram[0] & 0xf0 != 0xc0),
        "{sent:?}"
    );
    assert!(common::take_given_up().is_empty());
    assert_eq!(in_flight - server.recovery().0, 3 * MIN_DATAGRAM_SIZE);
}

#[test]
fn a_probe_goes_past_a_full_congestion_window_on_a_permit() {
    const TEN_PACKETS: &[u8] = &[0x42; 11_400];
    let mut server = Server::new(TEN_PACKETS, initial(0, &[0]), ms(6));
    server.poll();
    let sent = common::take_sent();
    assert_eq!(sent.len(), 10);
    assert_eq!(server.recovery().0, 10 * MIN_DATAGRAM_SIZE);
    server
        .driver
        .operate(
            &sakuya_connection::kind::Open::<ServerChoices, Parts>::at(),
            |mut view| {
                let sender =
                    ViewField::<CryptoSender<v1::CryptoSendBufferOf<ServerChoices>>>::field_mut(
                        &mut view,
                    );
                sender.acknowledged(CryptoLevel::Initial, VarInt::ZERO, TEN_PACKETS.len());
            },
        )
        .unwrap()
        .unwrap();

    advance_to(ms(1004));
    server.poll();
    assert!(common::take_sent().is_empty());
    advance_to(ms(1005));
    server.poll();
    let sent = common::take_sent();
    let [(_, first), (_, second)] = sent.as_slice() else {
        panic!("two probes beyond the full window, {sent:?}");
    };
    open_ping(first, 10);
    open_ping(second, 11);
    assert_eq!(server.recovery().0, 12 * MIN_DATAGRAM_SIZE);
}

#[test]
fn a_probe_timeout_sends_a_ping_padded_to_1200_bytes_as_the_credit_allows() {
    let mut server = probe_server(16, false);
    advance_to(ms(1004));
    server.poll();
    assert!(common::take_sent().is_empty());
    advance_to(ms(1005));
    server.poll();
    let sent = common::take_sent();
    let [(_, probe)] = sent.as_slice() else {
        panic!("credit allows one probe, {sent:?}");
    };
    open_ping(probe, 1);

    for at in (1010..6000).step_by(10) {
        advance_to(ms(at));
        server.poll();
    }
    assert!(common::take_sent().is_empty());
    let wakes = server.outer.wakes();
    for _ in 0..3 {
        server.poll();
    }
    assert_eq!(server.outer.wakes(), wakes);
    advance_to(ms(6000));
    server.routing.deliver(initial(1, PING), &server.link);
    advance_to(ms(6001));
    server.poll();
    let sent = common::take_sent();
    let [(_, ack), (_, probe)] = sent.as_slice() else {
        panic!("the next arrival allows the ACK and the held probe, {sent:?}");
    };
    assert_eq!(ack.len(), MIN_DATAGRAM_SIZE);
    let payload = server_initial_payload(ack, PacketNumber::new(2).unwrap());
    let frame = read_ack(&payload);
    assert_eq!(frame.largest_acknowledged().get().get(), 1);
    assert_eq!(frame.ack_delay().get(), VarInt::from_u32(1000 >> 3));
    assert_eq!(
        frame
            .packet_ranges()
            .map(|range| (range.start().get(), range.end().get()))
            .collect::<Vec<_>>(),
        [(0, 1)]
    );
    open_ping(probe, 3);
}

#[test]
fn a_link_path_that_ends_while_the_link_holds_its_batch_hands_back_its_packets() {
    let (mut server, spare) = end_link_with_held_batch(false);
    // An active replacement can collect both returned ACKs with no new
    // inbound packet. Its destination ID was offered before the old path ended.
    assert_returned_acks(&mut server, &spare);
}

#[test]
fn a_link_ending_without_a_crypto_sender_returns_acks_and_id_retirements() {
    use sakuya_connection::v1::driver_declarations::PathAckObligationsOf;
    use sakuya_recovery_v1::ack_obligation::{AckDue, AckObligation};

    let (mut server, _) = end_link_with_held_batch(true);
    server
        .driver
        .operate(&Path::at(SoleLogicalPath), |view| {
            let acks = ViewField::<PathAckObligationsOf<ServerChoices>>::into_field(view);
            for space in [Initial, ApplicationData] {
                assert_eq!(acks.spaces_mut().get(space).unwrap().due(), AckDue::Now);
            }
        })
        .unwrap()
        .unwrap();
}

fn end_link_with_held_batch(end_open: bool) -> (Server, [u8; 8]) {
    use nitori_driver::request::NodeRequest;
    use sakuya_connection::{
        connection_id::DestinationConnectionIdStrategy, kind::LogicalPathRequest,
        v1::connection_ids::PathDestinationConnectionIdsOf,
    };

    let mut server = probe_server_with_first_payload(16, true, PING);
    install_one_rtt(&mut server);
    let spare = [0x44; 8];
    let mut advertised = vec![0x18, 1, 0, 8];
    advertised.extend_from_slice(&spare);
    advertised.extend_from_slice(&[0x55; 16]);
    server.receive(short(0, &advertised), ms(1004));
    assert!(common::take_sent().is_empty());
    advance_to(ms(1005));
    server.routing.deliver(short(1, PING), &server.link);
    common::plan_sends([common::SendOutcome::Hold(usize::MAX)]);
    server.poll();
    assert_eq!(common::take_batch_sizes(), [3]);
    assert!(common::take_sent().is_empty());

    let path = Path::at(SoleLogicalPath);
    let side = sakuya_connection::kind::SendSide::<ServerChoices, Parts>::at(SoleLogicalPath);
    let retirements = |server: &mut Server| {
        server
            .driver
            .operate(&side, |view| {
                let ids = ViewField::<PathDestinationConnectionIdsOf<ServerChoices>>::field(&view);
                <common::TestDestinationConnectionIds as DestinationConnectionIdStrategy<
                    TestLinkId,
                    Duration,
                    common::TestResetTokenRegistrar,
                >>::waiting_retirements(ids.destination())
                .map(|retirement| retirement.sequence())
                .collect::<Vec<_>>()
            })
            .unwrap()
            .unwrap()
    };
    assert!(retirements(&mut server).is_empty());
    if end_open {
        let root = KeyAddress::<Root, Root>::here();
        server
            .driver
            .operate(&root, |view| {
                view.requests.push(NodeRequest::new(
                    root.clone(),
                    sakuya_connection::kind::ConnectionRequest::test_end_open(),
                ));
            })
            .unwrap()
            .unwrap();
        let open = sakuya_connection::kind::Open::<ServerChoices, Parts>::at();
        assert_eq!(server.driver.operate(&open, |_| ()), Ok(None));
    }
    server
        .driver
        .operate(&path, |view| {
            view.requests.push(NodeRequest::new(
                path.clone(),
                LogicalPathRequest::EndLinkPath(server.link.clone()),
            ));
        })
        .unwrap()
        .unwrap();

    assert_eq!(retirements(&mut server), [0]);

    let live = Path::below(
        SoleLogicalPath,
        KeyAddress::child::<LinkNode, _>(server.link.clone()),
    );
    assert_eq!(server.driver.operate(&live, |_| ()), Ok(None));
    common::release_held_send();
    server.poll();
    assert!(common::take_sent().is_empty());
    assert!(common::take_batch_sizes().is_empty());

    server
        .driver
        .operate(&path, |mut view| {
            let journals =
                ViewField::<PathSendJournalsOf<ServerChoices, Parts>>::field_mut(&mut view);
            for space in [Initial, ApplicationData] {
                let records = journals.journals_mut().get_mut(space).unwrap();
                assert!(
                    records
                        .take_acknowledged(&(PacketNumber::ZERO..=PacketNumber::new(2).unwrap()))
                        .next()
                        .is_none()
                );
            }
        })
        .unwrap()
        .unwrap();

    (server, spare)
}

fn assert_returned_acks(server: &mut Server, destination: &[u8; 8]) {
    use nitori_driver::request::NodeRequest;
    use sakuya_connection::{
        kind::{ConnectionRequest, LinkPathRequest, LinkPathStart, RecoveryStart},
        role::LinkPathInitialRole,
    };

    common::take_sent_markings();
    let replacement = link();
    let root = KeyAddress::<Root, Root>::here();
    let path = Path::below(
        SoleLogicalPath,
        KeyAddress::child::<LinkNode, _>(replacement.clone()),
    );
    server
        .driver
        .operate(&root, |view| {
            view.requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLinkPath {
                    path: SoleLogicalPath,
                    link: replacement.clone(),
                    start: LinkPathStart {
                        link: TestLink(replacement.clone()),
                        role: LinkPathInitialRole::Active,
                        peer_switched_local_id: true,
                        amplification_prepayment: 0,
                        validation: None,
                        peer_address_may_change: false,
                    },
                },
            ));
        })
        .unwrap()
        .unwrap();
    server
        .driver
        .operate(&path, |view| {
            view.requests.push(NodeRequest::new(
                path.clone(),
                LinkPathRequest::AddRecovery(RecoveryStart::default()),
            ));
        })
        .unwrap()
        .unwrap();
    server
        .driver
        .operate(
            &KeyAddress::<Root, Root>::child::<Entry, _>(replacement.clone()),
            |mut view| {
                ViewField::<LinkFacts>::field_mut(&mut view).validation =
                    AddressValidation::Validated;
            },
        )
        .unwrap()
        .unwrap();

    server.poll();
    let sent = common::take_sent();
    let markings = common::take_sent_markings();
    assert_eq!(markings.len(), sent.len());
    for (link, _) in markings {
        assert_eq!(link, replacement);
    }

    let destination = cid(destination);
    let initial = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
    let initial = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &initial.server);
    let application = one_rtt_keys(Role::Server).1;
    let mut acknowledged = Vec::new();
    let mut retired = Vec::new();
    for (_, datagram) in sent {
        for packet in into_packets(BytesMut::from(datagram.as_ref()), destination.length()) {
            let (space, keys, offset, mut packet) = match packet.unwrap() {
                Packet::Protected(ProtectedPacket::Initial(header, packet)) => {
                    assert_eq!(*header.dcid(), destination);
                    let TypeFields::Initial { protected, .. } = header.fields() else {
                        unreachable!("an Initial packet's type fields");
                    };
                    (Initial, &initial, protected.start, packet)
                }
                Packet::Protected(ProtectedPacket::OneRtt(header, packet)) => {
                    assert_eq!(*header.dcid(), destination);
                    (ApplicationData, &application, 1 + destination.len(), packet)
                }
                _ => panic!("the replacement carries Initial and 1-RTT packets"),
            };
            let number = keys.header().remove(&mut packet, offset).unwrap();
            let mut payload: &[u8] = keys
                .packet()
                .open(
                    number.decode(None),
                    &mut packet,
                    offset + number.encoded_len().get(),
                )
                .unwrap();
            while !payload.is_empty() {
                let kind = FrameTypeValue::of(read_var_int(&mut payload).unwrap()).unwrap();
                match read_fields(&mut payload, kind).unwrap() {
                    Frame::Ack(ack) => {
                        acknowledged.push((space, ack.largest_acknowledged().get().get()));
                    }
                    Frame::RetireConnectionId(frame) => {
                        retired.push(frame.sequence_number().get().get());
                    }
                    _ => {}
                }
            }
        }
    }
    assert_eq!(acknowledged.len(), 2, "{acknowledged:?}");
    assert!(acknowledged.contains(&(Initial, 0)));
    assert!(acknowledged.contains(&(ApplicationData, 1)));
    assert_eq!(retired, [0]);
}

#[test]
fn packet_sent_events_wait_for_accepted_prefix_and_use_acceptance_time() {
    let mut server = probe_server(16, true);
    let initial_sent = events::sent_details(Role::Server).len();
    assert_eq!(initial_sent, 1);

    receive_ack_eliciting_pair(&mut server);
    common::plan_sends([
        common::SendOutcome::Accept(1),
        common::SendOutcome::Hold(usize::MAX),
    ]);
    // Set link acceptance time distinct from sealing time (ms(1005)).
    common::set_accepted_after(ms(7));
    server.poll();

    let after_prefix = events::sent_details(Role::Server);
    // Only the accepted 1-RTT ACK prefix was emitted; the two held Initial probes were not.
    assert_eq!(after_prefix.len(), 2, "{after_prefix:?}");
    assert_eq!(after_prefix[1].0, EncryptionLevel::OneRtt);
    assert_eq!(after_prefix[1].1, 0);
    assert_eq!(after_prefix[1].2, format!("{:?}", ms(1012)));

    // Release the held tail at a later instant and verify its packet_sent uses that acceptance.at.
    advance_to(ms(1100));
    common::set_accepted_after(ms(3));
    common::release_held_send();
    server.poll();

    let after_tail = events::sent_details(Role::Server);
    assert_eq!(after_tail.len(), 4, "{after_tail:?}");
    assert_eq!(
        (after_tail[2].0, after_tail[2].1, after_tail[2].2.as_str()),
        (
            EncryptionLevel::Initial,
            1,
            format!("{:?}", ms(1103)).as_str()
        )
    );
    assert_eq!(
        (after_tail[3].0, after_tail[3].1, after_tail[3].2.as_str()),
        (
            EncryptionLevel::Initial,
            2,
            format!("{:?}", ms(1103)).as_str()
        )
    );
}

#[test]
fn given_up_cancelled_and_pruned_datagrams_emit_no_packet_sent_events() {
    // 1. GiveUp: the rejected first datagram emits no packet_sent, only the retried/accepted ones do.
    {
        let mut server = probe_server(16, true);
        receive_ack_eliciting_pair(&mut server);
        let before = events::sent_details(Role::Server).len();
        common::plan_sends([common::SendOutcome::GiveUp]);
        server.poll();
        let sent_events: Vec<_> = events::sent_details(Role::Server)
            .into_iter()
            .skip(before)
            .map(|(level, number, _, _)| (level, number))
            .collect();
        // Original 1-RTT packet 0 was given up and must not emit packet_sent;
        // Initial 1, 2 and replacement 1-RTT packet 1 were accepted and do emit.
        assert!(
            !sent_events.contains(&(EncryptionLevel::OneRtt, 0)),
            "{sent_events:?}"
        );
        assert_eq!(
            sent_events,
            [
                (EncryptionLevel::Initial, 1),
                (EncryptionLevel::Initial, 2),
                (EncryptionLevel::OneRtt, 1),
            ]
        );
    }

    // 2. Cancelled while held: ending the link while the batch is held emits no packet_sent.
    {
        let mut server = probe_server(16, true);
        receive_ack_eliciting_pair(&mut server);
        let before = events::sent_details(Role::Server).len();
        common::plan_sends([common::SendOutcome::Hold(usize::MAX)]);
        server.poll();
        assert_eq!(events::sent_details(Role::Server).len(), before);

        common::end_link(&server.link);
        assert!(server.outer.poll(&mut server.driver).is_ready());
        assert_eq!(
            events::sent_details(Role::Server).len(),
            before,
            "cancelled held datagrams must not emit packet_sent"
        );
    }

    // 3. Pruned before handover (discard_before_handover): discard Initial keys while the
    // batch (1-RTT ACK + 2 Initial probes) is held for a 1-datagram acceptance; once released,
    // only the accepted 1-RTT ACK emits packet_sent and the pruned Initial datagrams emit nothing.
    {
        let mut server = probe_server(16, true);
        receive_ack_eliciting_pair(&mut server);
        let before = events::sent_details(Role::Server).len();
        common::plan_sends([common::SendOutcome::Hold(1)]);
        server.poll();
        assert_eq!(events::sent_details(Role::Server).len(), before);

        // Discard Initial keys while Initial probes 1 and 2 are waiting behind the 1-datagram prefix.
        server
            .driver
            .operate(&KeyAddress::<Root, Root>::here(), |mut view| {
                let _ = ViewField::<v1::keys::InitialKeySlot<v1::keys::InitialKeys<AwsLcBackend>>>::field_mut(&mut view)
                    .keys_mut()
                    .discard();
            })
            .unwrap()
            .unwrap();
        common::release_held_send();
        server.poll();
        assert_eq!(
            events::sent_details(Role::Server).len(),
            before + 1,
            "pruned Initial datagrams must not emit packet_sent"
        );
    }
}
