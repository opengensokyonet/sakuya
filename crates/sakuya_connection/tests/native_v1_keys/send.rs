use std::{num::NonZeroU64, time::Duration};

use bytes::Bytes;
use kasen_handshake::crypto_stream::CryptoLevel;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, structure::KeyAddress};
use sakuya_connection::{
    feedback::InjectSummary,
    v1::{
        self,
        ack::AckError,
        aead_usage::{AeadLimitReachedError, AeadUsage, KeyUpdateThreshold},
        close::LocalCloseCause,
        crypto::send::CryptoSender,
        driver_declarations::PathSendJournalsOf,
        error::ConnectionError,
        events::EventInitiator,
        feedback::ProbePingSummary,
        key_phase::KeyPhaseNumbers,
        keys::OneRttKeys,
        zero_rtt_rejection::ZeroRttRejection,
    },
};
use sakuya_link::{EcnMarking, MIN_DATAGRAM_SIZE};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind,
    send_journals::{PacketSendAttempt as _, SendJournals as _},
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_test_support::connection_driver::ServerChoices;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire::parts::{In, get};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{
        Frame,
        ack::{AckFrame, EcnCounts, codec::write_ack_frame},
        path_challenge::{PathChallengeFrame, codec::write_path_challenge_frame},
    },
    packet_number::PacketNumber,
    role::Role,
};

use super::{
    peer::{self, PING},
    receive::{update, updates},
};
use crate::{
    common::{self, advance_to, ms},
    fixtures::{Parts, Server, ServerRoot},
    handshake::link,
};

type Keys = OneRttKeys<AwsLcBackend, Duration>;

fn usage(server: &Server, threshold: Option<NonZeroU64>, sealed: u64, confirmed: bool) {
    server
        .connection
        .borrow_mut()
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |mut view| {
            let usage = ViewField::<AeadUsage>::field_mut(&mut view);
            *usage = AeadUsage::with_threshold(KeyUpdateThreshold {
                after_packets: threshold,
            });
            for _ in 0..sealed {
                usage.sealed();
            }
            if confirmed {
                view.requests.push(nitori_driver::request::NodeRequest::new(
                    KeyAddress::here(),
                    sakuya_connection::kind::ConnectionRequest::test_end_handshake(),
                ));
            }
        })
        .unwrap()
        .unwrap();
}

fn send_state(server: &Server) -> (u64, Option<Duration>, Option<PacketNumber>) {
    server
        .connection
        .borrow_mut()
        .operate(&peer::path(), |view| {
            let keys = ViewField::<Keys>::field(&view.parent);
            let Keys::Live(keys) = keys else {
                panic!("both directions are installed")
            };
            let send = keys.send().generation().generation();
            (
                send,
                keys.send_confirmed_at(),
                ViewField::<KeyPhaseNumbers>::field(&view).lowest_sent(send),
            )
        })
        .unwrap()
        .unwrap()
}

fn probe(number: u32, server: &mut Server, generation: u64) -> PacketNumber {
    let mut challenge = Vec::new();
    write_path_challenge_frame(&mut challenge, PathChallengeFrame::new([7; 8]));
    peer::receive(server, 0, number, &challenge);
    let sent = peer::take_one_rtt(generation);
    let response = sent
        .iter()
        .find(|packet| {
            packet
                .frames
                .iter()
                .any(|frame| matches!(frame, Frame::PathResponse(_)))
        })
        .expect("the active link answered the challenge");
    assert_eq!(
        response.dcid,
        crate::handshake::cid(&crate::handshake::CLIENT_CID)
    );
    assert!(response.size <= MIN_DATAGRAM_SIZE);
    response.number
}

fn acknowledge(
    server: &mut Server,
    number: u32,
    first: PacketNumber,
    last: PacketNumber,
    ecn: bool,
) {
    let zero = VarIntField::shortest(VarInt::ZERO);
    let ack = AckFrame::from_packet_ranges(
        [first..=last],
        zero,
        ecn.then_some(EcnCounts {
            ect0: zero,
            ect1: zero,
            ce: zero,
        }),
    )
    .unwrap();
    let mut payload = Vec::new();
    write_ack_frame(&mut payload, ack);
    peer::receive(server, 0, number, &payload);
}

fn check_error(server: &Server, check: impl FnOnce(&ConnectionError) -> bool) {
    let CloseReason::Local(cause) = peer::reason(server) else {
        panic!("expected local close")
    };
    let LocalCloseCause::Connection(error) = &*cause else {
        panic!("expected connection error")
    };
    let error = get::<_, In<0>, _>(&error.0).unwrap();
    assert!(check(error), "{error:?}");
}

#[test]
fn an_ack_of_a_packet_of_the_sending_generation_confirms_it() {
    let mut server = peer::server();
    peer::install_one_rtt(&server);
    advance_to(ms(6));
    let old = probe(0, &mut server, 0);
    // Model the previously sent packet below the first 1-RTT packet of
    // this sending generation, retaining the actual send journal.
    server
        .connection
        .borrow_mut()
        .operate(&peer::path(), |view| {
            *ViewField::<KeyPhaseNumbers>::into_field(view) = KeyPhaseNumbers::new();
        })
        .unwrap()
        .unwrap();
    advance_to(ms(12));
    let first = probe(1, &mut server, 0);
    advance_to(ms(17));
    let next = probe(2, &mut server, 0);
    assert_eq!(send_state(&server), (0, None, Some(first)));

    advance_to(ms(50));
    acknowledge(&mut server, 3, old, old, false);
    assert_eq!(send_state(&server), (0, None, Some(first)));
    advance_to(ms(60));
    acknowledge(&mut server, 4, first, first, false);
    assert_eq!(send_state(&server), (0, Some(ms(60)), Some(first)));
    advance_to(ms(70));
    acknowledge(&mut server, 5, next, next, false);
    assert_eq!(send_state(&server), (0, Some(ms(60)), Some(first)));
}

#[test]
fn an_ack_under_older_keys_of_a_packet_with_newer_ones_closes_the_connection() {
    let mut server = peer::server();
    peer::install_one_rtt(&server);
    advance_to(ms(6));
    let old = probe(0, &mut server, 0);
    usage(&server, NonZeroU64::new(1), 1, true);
    advance_to(ms(8));
    let new = probe(1, &mut server, 1);
    assert_eq!(send_state(&server), (1, None, Some(new)));
    advance_to(ms(20));
    acknowledge(&mut server, 2, old, old, false);
    assert!(peer::live(&server));
    advance_to(ms(21));
    acknowledge(&mut server, 3, new, new, false);
    check_error(&server, |error| {
        matches!(error,
            ConnectionError::Ack { source: AckError::AckWithOldKeys { source } }
            if source.largest() == new && source.lowest_newer() == new
        )
    });
}

#[test]
fn an_ack_of_a_rejected_0rtt_packet_closes_the_connection() {
    let mut server = peer::server();
    peer::install_one_rtt(&server);
    advance_to(ms(6));
    let early = probe(0, &mut server, 0);
    advance_to(ms(8));
    let late = probe(1, &mut server, 0);
    server
        .connection
        .borrow_mut()
        .operate(&peer::path(), |view| {
            *ViewField::<ZeroRttRejection>::into_field(view) =
                ZeroRttRejection::Rejected { first_after: late };
        })
        .unwrap()
        .unwrap();
    advance_to(ms(20));
    acknowledge(&mut server, 2, late, late, false);
    assert!(peer::live(&server));
    advance_to(ms(21));
    acknowledge(&mut server, 3, early, late, true);
    check_error(&server, |error| {
        matches!(error,
            ConnectionError::Ack { source: AckError::RejectedZeroRttPacketAcknowledged { acknowledged, ecn_counts: true }}
            if *acknowledged == early
        )
    });
}

fn check_key_update(threshold: Option<NonZeroU64>, sealed: u64, expected_generation: u64) {
    let mut server = peer::server();
    peer::install_one_rtt(&server);
    advance_to(ms(6));
    let first = probe(0, &mut server, 0);
    usage(&server, threshold, sealed, true);
    assert_eq!(send_state(&server), (0, None, Some(first)));

    advance_to(ms(10));
    peer::receive(&mut server, 0, 1, PING);
    assert!(peer::take_one_rtt(0).is_empty());
    advance_to(ms(35));
    assert!(server.poll().is_pending());
    let sent = peer::take_one_rtt(expected_generation);
    let acked = sent
        .iter()
        .find(|packet| {
            packet.at == ms(35) && packet.frames.iter().any(|frame| matches!(frame, Frame::Ack(ack)
            if ack.packet_ranges().any(|range| range.contains(&PacketNumber::new(1).unwrap()))
        ))
        })
        .expect("the delayed ACK was sent");
    let lowest = if expected_generation == 0 {
        first
    } else {
        acked.number
    };
    assert_eq!(
        send_state(&server),
        (expected_generation, None, Some(lowest))
    );
    let expected =
        (expected_generation == 1).then(|| update(Role::Server, 1, EventInitiator::Local));
    assert_eq!(updates(), expected.into_iter().collect::<Vec<_>>());
}

#[test]
fn the_sending_call_initiates_a_key_update_at_three_quarters_of_the_confidentiality_limit() {
    check_key_update(None, 3 << 21, 1);
}

#[test]
fn the_sending_call_initiates_a_key_update_once_the_threshold_of_packets_was_sealed() {
    check_key_update(NonZeroU64::new(100), 100, 1);
}

#[test]
fn the_sending_call_initiates_no_key_update_below_the_threshold_of_packets() {
    check_key_update(NonZeroU64::new(100), 50, 0);
}

#[test]
fn the_sending_call_closes_with_aead_limit_reached_when_only_the_closing_packet_is_left() {
    let mut server = peer::server();
    peer::install_one_rtt(&server);
    // Each closing link path seals a close packet of its own: 1024 are kept.
    usage(&server, None, (1 << 23) - (1 << 10), false);
    assert_eq!(send_state(&server).0, 0);
    advance_to(ms(10));
    peer::receive(&mut server, 0, 0, PING);
    advance_to(ms(35));
    assert!(server.poll().is_pending());
    check_error(&server, |error| {
        matches!(
            error,
            ConnectionError::AeadLimitReached {
                source: AeadLimitReachedError::ConfidentialityLimitReached
            }
        )
    });
    assert!(
        common::take_sent()
            .iter()
            .all(|(_, datagram)| datagram[0] & 0x80 != 0),
        "the unconfirmed connection emits no 1-RTT packet"
    );
    assert!(updates().is_empty());
    common::take_sent_markings();
}

/// Each link path seals a close packet of its own, so more than one packet is
/// kept for closing.
#[test]
fn the_close_packets_of_all_link_paths_stay_within_the_confidentiality_limit() {
    let mut server = peer::server();
    peer::install_one_rtt(&server);
    // NEW_CONNECTION_ID, sequence 1, retire none: the second link path needs a
    // connection ID of its own for its close packet.
    let mut new_id = vec![0x18, 1, 0, 8];
    new_id.extend_from_slice(&[0xd4; 8]);
    new_id.extend_from_slice(&[0x11; 16]);
    advance_to(ms(7));
    peer::receive(&mut server, 0, 0, &new_id);
    advance_to(ms(8));
    server.add_settling_link(&link(), ms(1000));
    let before = (1 << 23) - (1 << 10);
    usage(&server, None, before, false);
    advance_to(ms(10));
    peer::receive(&mut server, 0, 1, PING);
    advance_to(ms(35));
    assert!(server.poll().is_pending());
    check_error(&server, |error| {
        matches!(error, ConnectionError::AeadLimitReached { .. })
    });
    let sealed = server
        .connection
        .borrow_mut()
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            ViewField::<AeadUsage>::field(&view).sealed_with_current()
        })
        .unwrap()
        .unwrap();
    assert_eq!(sealed, before + 2, "one close packet for each link path");
    common::take_sent();
    common::take_sent_markings();
}

/// Use the packet numbers of `space` below `next`, as if the peer had
/// acknowledged all those packets.
fn use_packet_numbers(server: &Server, space: PacketNumberSpaceKind, next: u64) {
    server
        .connection
        .borrow_mut()
        .operate(&peer::path(), |view| {
            let journal = ViewField::<PathSendJournalsOf<ServerChoices, Parts>>::into_field(view)
                .journals_mut()
                .get_mut(space)
                .expect("the space is live");
            while journal.next_packet_number().get() < next {
                let mut attempt = journal.start_attempt(server.link.clone());
                let number = attempt.packet_number();
                attempt.record_frame(InjectSummary::inject_summary(ProbePingSummary), true, true);
                let sealed = attempt
                    .seal(MIN_DATAGRAM_SIZE, false, EcnMarking::NotEct)
                    .unwrap();
                journal.sent(sealed, ms(4));
                drop(journal.take_acknowledged(&(number..=number)));
            }
        })
        .unwrap()
        .unwrap();
}

/// The keys for Initial and Handshake packets are never updated: a peer that
/// does not go on with the handshake, and has this side acknowledge packets,
/// brings them to their limit.
#[test]
fn the_sending_call_closes_before_initial_or_handshake_keys_reach_their_limit() {
    for space in [
        PacketNumberSpaceKind::Initial,
        PacketNumberSpaceKind::Handshake,
    ] {
        let mut server = peer::server();
        peer::install_handshake(&server);
        use_packet_numbers(&server, space, (1 << 23) - (1 << 10) - 2);
        advance_to(ms(10));
        server
            .routing
            .deliver(peer::client_initial(1, PING), &server.link);
        assert!(server.poll().is_pending());
        // the ACK leaves the next number below those kept for closing
        assert!(peer::live(&server), "{space:?}");
        use_packet_numbers(&server, space, (1 << 23) - (1 << 10));
        advance_to(ms(20));
        server
            .routing
            .deliver(peer::client_initial(2, PING), &server.link);
        assert!(server.poll().is_pending());
        check_error(&server, |error| {
            matches!(
                error,
                ConnectionError::AeadLimitReached {
                    source: AeadLimitReachedError::ConfidentialityLimitReached
                }
            )
        });
        common::take_sent();
        common::take_sent_markings();
    }
}

/// The keys are checked before each packet, not once for a batch: a batch may
/// hold more packets than are kept for closing.
#[test]
fn a_batch_ends_before_the_packets_kept_for_closing() {
    let kept_from = (1 << 23) - (1 << 10);
    for (space, crypto, level) in [
        (
            PacketNumberSpaceKind::Initial,
            CryptoLevel::Initial,
            EncryptionLevel::Initial,
        ),
        (
            PacketNumberSpaceKind::Handshake,
            CryptoLevel::Handshake,
            EncryptionLevel::Handshake,
        ),
    ] {
        let mut server = peer::server();
        peer::install_handshake(&server);
        peer::offer_level(&server, level);
        use_packet_numbers(&server, space, kept_from - 2);
        server
            .connection
            .borrow_mut()
            .operate(
                &sakuya_connection::kind::Open::<ServerChoices, Parts>::at(),
                |view| {
                    let sender = ViewField::<
                        CryptoSender<v1::CryptoSendBufferOf<ServerChoices>>,
                    >::into_field(view);
                    sender.move_output_to(crypto);
                    let _ = sender
                        .write(Bytes::from(vec![0; 5 * MIN_DATAGRAM_SIZE]))
                        .unwrap();
                },
            )
            .unwrap()
            .unwrap();
        advance_to(ms(10));
        server
            .routing
            .deliver(peer::client_initial(1, PING), &server.link);
        assert!(server.poll().is_pending());
        check_error(&server, |error| {
            matches!(
                error,
                ConnectionError::AeadLimitReached {
                    source: AeadLimitReachedError::ConfidentialityLimitReached
                }
            )
        });
        let sent: Vec<u64> = peer::events()
            .into_iter()
            .filter_map(|event| match event {
                common::events::Recorded::Sent {
                    level: sent,
                    number,
                    ..
                } if sent == level && number >= kept_from - 2 => Some(number),
                _ => None,
            })
            .collect();
        // the last one closes the connection
        assert_eq!(sent, [kept_from - 2, kept_from - 1, kept_from], "{level:?}");
        common::take_sent();
        common::take_sent_markings();
    }
}

/// A packet that the limit keeps out follows no other: the Initial packet
/// before it is the last of its datagram, and pads it (RFC 9000 §14.1).
#[test]
fn an_initial_packet_pads_its_datagram_when_the_handshake_keys_are_at_their_limit() {
    let kept_from = (1 << 23) - (1 << 10);
    let mut server = peer::server();
    peer::install_handshake(&server);
    peer::offer_level(&server, EncryptionLevel::Handshake);
    // one number for the first flight, and one for the first of two probes
    use_packet_numbers(&server, PacketNumberSpaceKind::Handshake, kept_from - 2);
    server
        .connection
        .borrow_mut()
        .operate(
            &sakuya_connection::kind::Open::<ServerChoices, Parts>::at(),
            |view| {
                let sender =
                    ViewField::<CryptoSender<v1::CryptoSendBufferOf<ServerChoices>>>::into_field(
                        view,
                    );
                for level in [CryptoLevel::Initial, CryptoLevel::Handshake] {
                    sender.move_output_to(level);
                    let _ = sender.write(Bytes::from_static(&[0; 100])).unwrap();
                }
            },
        )
        .unwrap()
        .unwrap();
    advance_to(ms(10));
    server
        .routing
        .deliver(peer::client_initial(1, PING), &server.link);
    assert!(server.poll().is_pending());
    assert_eq!(common::take_sent().len(), 1, "both levels in one datagram");
    assert!(peer::live(&server));

    let mut sent = Vec::new();
    for at in (20..2000).step_by(10) {
        advance_to(ms(at));
        assert!(server.poll().is_pending());
        sent = common::take_sent();
        if !sent.is_empty() {
            break;
        }
    }
    check_error(&server, |error| {
        matches!(
            error,
            ConnectionError::AeadLimitReached {
                source: AeadLimitReachedError::ConfidentialityLimitReached
            }
        )
    });
    let sizes: Vec<usize> = sent.iter().map(|(_, datagram)| datagram.len()).collect();
    let [first, second, _close] = sizes[..] else {
        panic!("two probes and the close packets: {sizes:?}");
    };
    assert_eq!([first, second], [MIN_DATAGRAM_SIZE; 2]);
    common::take_sent_markings();
}

/// The numbers of the Application Data space count the packets of the 0-RTT
/// keys only: the 1-RTT keys have a count of their own.
#[test]
fn application_data_packet_numbers_do_not_limit_the_one_rtt_keys() {
    let mut server = peer::server();
    peer::install_one_rtt(&server);
    use_packet_numbers(
        &server,
        PacketNumberSpaceKind::ApplicationData,
        (1 << 23) - (1 << 10),
    );
    advance_to(ms(10));
    peer::receive(&mut server, 0, 0, PING);
    advance_to(ms(35));
    assert!(server.poll().is_pending());
    assert!(peer::live(&server));
    assert!(!peer::take_one_rtt(0).is_empty());
}
