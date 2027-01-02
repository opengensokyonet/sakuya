use std::time::Duration;

use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, structure::KeyAddress};
use sakuya_connection::v1::{
    aead_usage::{AeadLimitReachedError, AeadUsage},
    close::LocalCloseCause,
    error::ConnectionError,
    events::{EventInitiator, KeyChange},
    key_phase::KeyPhaseNumbers,
    keys::OneRttKeys,
};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind,
    pto::probe_timeout,
    rtt::{INITIAL_RTT, RttEstimate},
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::{In, get};
use sakuya_wire_v1::{encryption_level::EncryptionLevel, packet_number::PacketNumber, role::Role};

use super::peer::{self, PING};
use crate::{
    common::{self, advance_to, ms},
    fixtures::{ObservedLinkPathRole, Server, ServerRoot},
};

type Keys = OneRttKeys<AwsLcBackend, Duration>;

fn state(
    server: &Server,
) -> (
    u64,
    u64,
    bool,
    Option<Duration>,
    u64,
    u64,
    Option<PacketNumber>,
) {
    server
        .connection
        .borrow_mut()
        .operate(&peer::path(), |view| {
            let keys = ViewField::<Keys>::field(&view.parent);
            let numbers = ViewField::<KeyPhaseNumbers>::field(&view);
            let incoming = keys.receive().expect("live receiving keys");
            (
                incoming.current().generation(),
                incoming.next().generation(),
                incoming.previous().is_some(),
                incoming.previous_deadline(),
                keys.send().unwrap().generation().generation(),
                ViewField::<AeadUsage>::field(&view.parent).failed_authentication(),
                numbers.lowest_received(incoming.current().generation()),
            )
        })
        .unwrap()
        .unwrap()
}

fn previous_deadline(promotion: Duration) -> Duration {
    promotion
        + probe_timeout(
            &RttEstimate::initial(INITIAL_RTT),
            ms(1),
            PacketNumberSpaceKind::ApplicationData,
            ms(25),
            0,
        ) * 3
}

pub(super) fn update(
    sender: Role,
    generation: u64,
    trigger: EventInitiator,
) -> common::events::Recorded {
    common::events::Recorded::KeyUpdated(KeyChange {
        level: EncryptionLevel::OneRtt,
        sender,
        key_phase: Some(generation),
        trigger: Some(trigger),
    })
}

pub(super) fn updates() -> Vec<common::events::Recorded> {
    peer::events().into_iter().filter(|event| {
        matches!(event, common::events::Recorded::KeyUpdated(key) if key.level == EncryptionLevel::OneRtt && key.key_phase.is_some())
    }).collect()
}

#[test]
fn a_flipped_key_phase_promotes_the_next_generation_and_the_send_keys_follow() {
    let mut server = peer::server();
    peer::install_one_rtt(&server);
    advance_to(ms(6));
    peer::receive(&mut server, 0, 0, PING);
    advance_to(ms(7));
    peer::receive(&mut server, 1, 2, PING);
    let expected = (
        1,
        2,
        true,
        Some(previous_deadline(ms(7))),
        1,
        0,
        PacketNumber::new(2).ok(),
    );
    assert_eq!(state(&server), expected);
    advance_to(ms(9));
    peer::receive(&mut server, 0, 1, PING);
    assert_eq!(state(&server), expected);
    assert!(peer::events().iter().any(|e| matches!(
        e,
        common::events::Recorded::Received {
            level: EncryptionLevel::OneRtt,
            number: 1,
            whole: true
        }
    )));
    advance_to(ms(11));
    peer::receive(&mut server, 0, 3, PING);
    let mut after = expected;
    after.5 = 1;
    assert_eq!(state(&server), after);
    assert_eq!(
        updates(),
        [
            update(Role::Client, 1, EventInitiator::Remote),
            update(Role::Server, 1, EventInitiator::Remote)
        ]
    );
}

#[test]
fn the_previous_generation_goes_three_probe_timeouts_after_the_promotion() {
    let mut server = peer::server();
    peer::install_one_rtt(&server);
    advance_to(ms(6));
    peer::receive(&mut server, 1, 5, PING);
    let deadline = previous_deadline(ms(6));
    assert_eq!(state(&server).3, Some(deadline));
    advance_to(deadline - ms(1));
    assert!(server.poll().is_pending());
    assert!(state(&server).2);
    advance_to(deadline + ms(1));
    assert!(server.poll().is_pending());
    assert_eq!(
        state(&server),
        (1, 2, false, None, 1, 0, PacketNumber::new(5).ok())
    );
    peer::receive(&mut server, 0, 1, PING);
    assert_eq!(
        state(&server),
        (1, 2, false, None, 1, 1, PacketNumber::new(5).ok())
    );

    let discarded = peer::events().into_iter().filter(|event| {
        matches!(event, common::events::Recorded::KeyDiscarded(key) if key.level == EncryptionLevel::OneRtt)
    }).collect::<Vec<_>>();
    assert_eq!(
        discarded,
        [common::events::Recorded::KeyDiscarded(KeyChange {
            level: EncryptionLevel::OneRtt,
            sender: Role::Client,
            key_phase: Some(0),
            trigger: None,
        })]
    );
}

#[test]
fn a_second_update_of_the_peer_before_its_first_was_acknowledged_closes_the_connection() {
    let mut server = peer::server();
    peer::install_one_rtt(&server);
    advance_to(ms(6));
    peer::receive(&mut server, 1, 0, PING);
    advance_to(ms(7));
    peer::receive(&mut server, 2, 1, PING);
    let CloseReason::Local(cause) = peer::reason(&server) else {
        panic!("expected local close")
    };
    let LocalCloseCause::Connection(error) = &*cause else {
        panic!("expected connection error")
    };
    assert!(matches!(
        get::<_, In<0>, _>(&error.0),
        Some(ConnectionError::KeyUpdate { source })
            if source.trigger() == PacketNumber::ZERO && source.number().get() == 1
    ));
}

#[test]
fn the_peer_updates_again_once_its_update_was_acknowledged() {
    let mut server = peer::server();
    peer::install_one_rtt(&server);
    advance_to(ms(6));
    peer::receive(&mut server, 1, 0, PING);
    advance_to(ms(31)); // The Application Data ACK delay is 25 ms.
    assert!(server.poll().is_pending());
    assert!(
        server
            .connection
            .borrow_mut()
            .operate(&peer::path(), |view| {
                ViewField::<KeyPhaseNumbers>::into_field(view).trigger(1)
                    == Some((PacketNumber::ZERO, true))
            })
            .unwrap()
            .unwrap()
    );
    advance_to(ms(32));
    peer::receive(&mut server, 2, 1, PING);
    assert_eq!(
        state(&server),
        (
            2,
            3,
            true,
            Some(previous_deadline(ms(32))),
            2,
            0,
            PacketNumber::new(1).ok()
        )
    );
}

#[test]
fn initial_and_handshake_packets_that_fail_authentication_count() {
    let mut server = peer::server();
    peer::install_handshake(&server);
    let failed = |server: &Server| {
        server
            .connection
            .borrow_mut()
            .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
                assert!(ViewField::<Keys>::field(&view).receive().is_none());
                ViewField::<AeadUsage>::field(&view).failed_authentication()
            })
            .unwrap()
            .unwrap()
    };
    assert_eq!(failed(&server), 0);
    for (wire, expected) in [
        (peer::client_initial(1, PING), 1),
        (peer::client_handshake(0, PING), 2),
    ] {
        let mut corrupted = wire.to_vec();
        *corrupted.last_mut().unwrap() ^= 1;
        server.routing.deliver(Bytes::from(corrupted), &server.link);
        assert!(server.poll().is_pending());
        assert_eq!(failed(&server), expected);
    }
}

/// CONNECTION_CLOSE with the transport error NO_ERROR.
const TRANSPORT_NO_ERROR: &[u8] = &[0x1c, 0x00, 0x00, 0x00];

/// Have `packet`, whose last byte is changed, cross the integrity limit, with
/// `rest` behind it in its datagram. The server is then closing.
fn cross_the_integrity_limit(server: &mut Server, packet: &Bytes, rest: &[u8]) {
    server
        .connection
        .borrow_mut()
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            // the limit of AES-GCM, which protects the packets of these tests
            *ViewField::<AeadUsage>::into_field(view) = AeadUsage::having_failed(1 << 52);
        })
        .unwrap()
        .unwrap();
    let mut forged = packet.to_vec();
    *forged.last_mut().unwrap() ^= 1;
    forged.extend_from_slice(rest);
    server.routing.deliver(Bytes::from(forged), &server.link);
    assert!(server.poll().is_pending());
    let CloseReason::Local(cause) = peer::reason(server) else {
        panic!("expected local close")
    };
    let LocalCloseCause::Connection(error) = &*cause else {
        panic!("expected connection error")
    };
    assert!(matches!(
        get::<_, In<0>, _>(&error.0),
        Some(ConnectionError::AeadLimitReached {
            source: AeadLimitReachedError::IntegrityLimitExceeded { .. }
        })
    ));
    assert!(matches!(
        server.role(&server.link),
        Some(ObservedLinkPathRole::Closing(_))
    ));
    assert_eq!(common::take_sent().len(), 1);
}

/// Beyond the integrity limit no packet is processed any more (RFC 9001 §6.6),
/// so a CONNECTION_CLOSE of the peer does not end the closing period early.
#[test]
fn beyond_the_integrity_limit_the_closing_connection_opens_no_more_packets() {
    for level in [EncryptionLevel::Initial, EncryptionLevel::OneRtt] {
        let mut server = peer::server();
        let seal = |number, content: &[u8]| {
            if level == EncryptionLevel::OneRtt {
                peer::client_one_rtt(0, number, content)
            } else {
                peer::client_initial(number, content)
            }
        };
        if level == EncryptionLevel::OneRtt {
            peer::install_one_rtt(&server);
        }
        advance_to(ms(5));
        cross_the_integrity_limit(&mut server, &seal(1, PING), &[]);
        let closing = server.role(&server.link);

        advance_to(ms(6));
        server
            .routing
            .deliver(seal(2, TRANSPORT_NO_ERROR), &server.link);
        assert!(server.poll().is_pending());
        assert_eq!(server.role(&server.link), closing, "{level:?}");
        // the datagram counts all the same, and the close packet answers it
        assert_eq!(common::take_sent().len(), 1, "{level:?}");
        assert!(peer::events().contains(&common::events::Recorded::Dropped {
            level: Some(level),
            reason: "NoReceiveKeys".into(),
        }));
        common::take_sent_markings();
    }
}

/// The packets behind the one that crosses the limit, in the same datagram,
/// are not processed either.
#[test]
fn the_rest_of_the_datagram_that_crosses_the_integrity_limit_is_not_opened() {
    let mut server = peer::server();
    advance_to(ms(5));
    cross_the_integrity_limit(
        &mut server,
        &peer::client_initial(1, PING),
        &peer::client_initial(2, TRANSPORT_NO_ERROR),
    );
    assert!(!peer::events().iter().any(|event| matches!(
        event,
        common::events::Recorded::Received {
            level: EncryptionLevel::Initial,
            number: 2,
            ..
        }
    )));
    common::take_sent_markings();
}
