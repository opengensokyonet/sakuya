//! A server whose peer address is not yet validated does not arm a PTO once
//! the remaining anti-amplification credit cannot fit any probe datagram
//! (RFC 9002 §6.2.2.1).

use super::*;

fn padded_client_initial(number: u32, payload: &[u8], datagram_len: usize) -> Bytes {
    let secrets = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
    let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client);
    protected_long(
        0xc3,
        &CLIENT_DCID,
        &CLIENT_CID,
        &keys,
        number,
        payload,
        datagram_len,
    )
}

fn remaining_credit(server: &mut Server) -> Option<u64> {
    let link = KeyAddress::<Root, Root>::child::<Entry, _>(server.link.clone());
    server
        .driver
        .operate(&link, |view| {
            let list_pat![facts, credit] =
                view.into_fields::<List![LinkFacts, AntiAmplification]>();
            credit.credit(facts.validation)
        })
        .unwrap()
        .unwrap()
}

#[test]
fn probe_timeout_is_not_armed_when_credit_cannot_fit_an_initial_probe() {
    // A 1250-byte client Initial grants 3 * 1250 = 3750 bytes of credit:
    // enough for the first 1200-byte Initial plus two 1200-byte PTO probes,
    // leaving 150 bytes (non-zero, but below MIN_DATAGRAM_SIZE).
    let mut server = Server::new(CRYPTO, padded_client_initial(0, &[0], 1250), ms(6));
    let sending = KeyAddress::<Root, Root>::child::<
        sakuya_connection::kind::BeforeDraining<ServerChoices, Parts>,
        _,
    >(());
    server
        .driver
        .operate(&sending, |mut view| {
            let limits = ViewField::<LinkPathSendingLimits>::field_mut(&mut view);
            limits.max_datagrams_per_send = 16.try_into().unwrap();
        })
        .unwrap()
        .unwrap();
    let link = KeyAddress::<Root, Root>::child::<Entry, _>(server.link.clone());
    server
        .driver
        .operate(&link, |view| {
            let list_pat![facts, credit] =
                view.into_fields::<List![LinkFacts, AntiAmplification]>();
            facts.validation = AddressValidation::NotValidated;
            *credit = AntiAmplification::new(AntiAmplificationFactor::MAX);
        })
        .unwrap()
        .unwrap();
    server.poll();
    assert_eq!(common::take_sent().len(), 1);
    assert_eq!(remaining_credit(&mut server), Some(2550));

    // Leave packet 0 outstanding so PTO probes only in the Initial space.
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

    // First PTO fires and sends two 1200-byte Initial probes, leaving 150 bytes.
    advance_to(ms(1005));
    server.poll();
    let probes = common::take_sent();
    assert_eq!(probes.len(), 2, "credit allows two Initial probes");
    open_ping(&probes[0].1, 1);
    open_ping(&probes[1].1, 2);
    assert_eq!(remaining_credit(&mut server), Some(150));

    // 150 bytes cannot fit a 1200-byte Initial probe: PTO must not be armed,
    // and passing time must not fire empty PTO expiries or raise backoff.
    assert_eq!(server.recovery().1, None);
    assert_eq!(server.recovery().2, 1);
    for at in [3500, 8000, 20_000] {
        advance_to(ms(at));
        server.poll();
        assert!(common::take_sent().is_empty());
        assert_eq!(server.recovery().1, None);
        assert_eq!(server.recovery().2, 1);
    }

    // Another client datagram restores credit above 1200 bytes; because the
    // previous PTO deadline has already elapsed, PTO fires immediately.
    server.receive(initial(1, &[0]), ms(20_001));
    let resumed = common::take_sent();
    assert_eq!(
        resumed.len(),
        2,
        "restored credit allows two Initial probes"
    );
    assert_eq!(resumed[0].1.len(), MIN_DATAGRAM_SIZE);
    let first_payload = server_initial_payload(&resumed[0].1, PacketNumber::new(3).unwrap());
    assert_eq!(
        first_payload[0], 0x01,
        "first resumed probe starts with PING"
    );
    open_ping(&resumed[1].1, 4);
    assert_eq!(server.recovery().2, 2);
}

#[test]
fn probe_timeout_is_not_armed_when_credit_cannot_fit_a_handshake_probe() {
    // Client sends a 1200-byte PADDING Initial; factor 1 gives 1200 bytes of credit.
    let mut server = Server::new(&[], padded_client_initial(0, &[0], 1200), ms(6));
    let link = KeyAddress::<Root, Root>::child::<Entry, _>(server.link.clone());
    server
        .driver
        .operate(&link, |view| {
            let list_pat![facts, credit] =
                view.into_fields::<List![LinkFacts, AntiAmplification]>();
            facts.validation = AddressValidation::NotValidated;
            *credit = AntiAmplification::new(AntiAmplificationFactor::new(1).unwrap());
        })
        .unwrap()
        .unwrap();
    server.install_handshake_keys();
    server
        .driver
        .operate(
            &sakuya_connection::kind::Open::<ServerChoices, Parts>::at(),
            |mut view| {
                let sender =
                    ViewField::<CryptoSender<v1::CryptoSendBufferOf<ServerChoices>>>::field_mut(
                        &mut view,
                    );
                sender.move_output_to(CryptoLevel::Handshake);
                let _ = sender.write(Bytes::from(vec![0xab; 1135])).unwrap();
            },
        )
        .unwrap()
        .unwrap();

    server.poll();
    let sent = common::take_sent();
    assert_eq!(sent.len(), 1, "one Handshake datagram sent");
    let credit = remaining_credit(&mut server).expect("address is not validated");
    assert!(
        credit > 0 && credit < 30,
        "expected small non-zero remaining credit below a Handshake probe, got {credit}"
    );

    // Remaining credit is non-zero but cannot fit even a minimal Handshake PING
    // packet: PTO must stay disarmed and backoff must remain 0.
    assert_eq!(server.recovery().1, None);
    assert_eq!(server.recovery().2, 0);
    for at in [2000, 6000] {
        advance_to(ms(at));
        server.poll();
        assert!(common::take_sent().is_empty());
        assert_eq!(server.recovery().1, None);
        assert_eq!(server.recovery().2, 0);
    }

    // Another 1200-byte client Initial grants credit for Handshake probes,
    // firing the overdue PTO immediately.
    server.receive(initial(1, &[0]), ms(6001));
    let resumed = common::take_sent();
    assert!(!resumed.is_empty(), "restored credit sends Handshake probe");
    assert_eq!(server.recovery().2, 1);
}

#[test]
fn probe_timeout_is_not_armed_when_credit_fits_handshake_but_not_initial() {
    // Client sends a 1350-byte Initial with factor 1 -> 1350 bytes of credit.
    // The server sends one 1200-byte datagram coalescing Initial and Handshake
    // CRYPTO, leaving 150 bytes: enough for a standalone Handshake probe, but
    // not for the Initial probe packed ahead of it.
    let mut server = Server::new(CRYPTO, padded_client_initial(0, &[0], 1350), ms(6));
    let link = KeyAddress::<Root, Root>::child::<Entry, _>(server.link.clone());
    server
        .driver
        .operate(&link, |view| {
            let list_pat![facts, credit] =
                view.into_fields::<List![LinkFacts, AntiAmplification]>();
            facts.validation = AddressValidation::NotValidated;
            *credit = AntiAmplification::new(AntiAmplificationFactor::new(1).unwrap());
        })
        .unwrap()
        .unwrap();
    server.install_handshake_keys();
    server
        .driver
        .operate(
            &sakuya_connection::kind::Open::<ServerChoices, Parts>::at(),
            |mut view| {
                let sender =
                    ViewField::<CryptoSender<v1::CryptoSendBufferOf<ServerChoices>>>::field_mut(
                        &mut view,
                    );
                sender.move_output_to(CryptoLevel::Handshake);
                let _ = sender.write(Bytes::from(vec![0xab; 100])).unwrap();
            },
        )
        .unwrap()
        .unwrap();

    server.poll();
    let sent = common::take_sent();
    assert_eq!(
        sent.len(),
        1,
        "one coalesced Initial + Handshake datagram sent"
    );
    assert_eq!(remaining_credit(&mut server), Some(150));

    // Both Initial and Handshake are in flight, and 150 bytes cannot fit the
    // Initial probe that precedes Handshake in packing: PTO must stay disarmed
    // and passing time must not raise backoff with empty expiries.
    assert_eq!(server.recovery().1, None);
    assert_eq!(server.recovery().2, 0);
    for at in [2000, 6000, 15_000] {
        advance_to(ms(at));
        server.poll();
        assert!(common::take_sent().is_empty());
        assert_eq!(server.recovery().1, None);
        assert_eq!(server.recovery().2, 0);
    }

    // Another 1200-byte client Initial lifts credit to 1350 bytes (>= 1200),
    // firing the overdue PTO immediately and sending a probe datagram.
    server.receive(initial(1, &[0]), ms(15_001));
    let resumed = common::take_sent();
    assert!(!resumed.is_empty(), "restored credit sends probe");
    assert_eq!(server.recovery().2, 1);
}
