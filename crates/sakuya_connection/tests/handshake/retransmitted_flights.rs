use bytes::Bytes;
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::prelude::*;
use sakuya_connection::v1::keys::DirectionKeys;
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_wire_v1::{encryption_level::EncryptionLevel, role::Role};

use super::{
    common::{self, events::Recorded, ms, now},
    fixtures::{CLIENT_DCID, cid, ready, starts_with_initial},
    loopback::{Options, Run, handshake},
};

/// The Token field of the Initial packet `datagram` starts with.
fn initial_token(datagram: &[u8]) -> &[u8] {
    let mut at = 5;
    at += 1 + usize::from(datagram[at]);
    at += 1 + usize::from(datagram[at]);
    let (len, width) = match datagram[at] >> 6 {
        0 => (usize::from(datagram[at]), 1),
        1 => (
            usize::from(u16::from_be_bytes([datagram[at] & 0x3f, datagram[at + 1]])),
            2,
        ),
        _ => unreachable!("the tests' tokens are shorter than 16384 bytes"),
    };
    &datagram[at + width..at + width + len]
}

/// The payload of the first packet of `datagram`, an Initial packet of
/// the client, opened with the keys of its Initial secret (RFC 9001 §5.2).
fn client_initial_payload(datagram: &[u8]) -> Vec<u8> {
    assert!(starts_with_initial(datagram), "an Initial packet");
    let token = initial_token(datagram);
    // the token's length takes one byte for the tests' tokens here
    let at = 5 + 1 + 8 + 1 + 8 + 1 + token.len();
    assert!(token.len() < 64);
    let length = usize::from(u16::from_be_bytes([datagram[at] & 0x3f, datagram[at + 1]]));
    assert_eq!(datagram[at] >> 6, 1, "a two-byte Length field");
    let pn_offset = at + 2;
    let mut packet = datagram[..pn_offset + length].to_vec();
    let secrets = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
    let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client);
    let truncated = keys
        .header()
        .remove(&mut packet, pn_offset)
        .expect("sampled");
    let header_len = pn_offset + truncated.encoded_len().get();
    let number = truncated.decode(None);
    keys.packet()
        .open(number, &mut packet, header_len)
        .expect("opened")
        .to_vec()
}

#[test]
fn a_client_whose_first_initial_datagram_is_lost_sends_its_hello_again_and_the_handshake_completes()
{
    // the link loses the client's first datagram; the server's connection
    // is made when the first one that arrives does, after the client's
    // probe timeout expired and handed the ClientHello, still in flight,
    // back to be sent again

    let run = handshake(
        Options {
            client_loss: &[0],
            ..Options::default()
        },
        Run::confirmed,
    );

    // the client's events: the first Initial packet, never acknowledged
    // while later ones are, was declared lost on an acknowledgment
    let events = common::events::recorded(Role::Client);
    assert!(
        events.iter().any(|event| matches!(
            event,
            Recorded::Lost {
                space: PacketNumberSpaceKind::Initial,
                number: 0,
                ..
            }
        )),
        "{events:#?}"
    );
    // nothing could happen before the probe timeout, which expires at
    // 999 ms with the initial round trip time
    assert!(now() >= ms(999), "confirmed at {:?}", now());
    assert!(run.completed_both());
    ready(run.client_handle.handshake_completed()).expect("the client's handshake completed");
    ready(run.server_handle().unwrap().handshake_completed())
        .expect("the server's handshake completed");
    // the first datagram was lost, and the ClientHello went again in the
    // probe datagrams after it
    let initials: Vec<_> = run
        .client_sent
        .iter()
        .filter(|datagram| starts_with_initial(datagram))
        .collect();
    assert!(initials.len() >= 2, "{} Initial datagrams", initials.len());
    for datagram in initials {
        assert!(datagram.len() >= MIN_DATAGRAM_SIZE);
    }
    assert!(!run.server_ended && !run.client_ended());
}

#[test]
fn both_probe_datagrams_of_a_client_carry_its_hello_and_the_second_completes_the_handshake() {
    // the link loses the first flight and the first probe datagram: only
    // the second probe datagram of the first probe timeout arrives

    let run = handshake(
        Options {
            client_loss: &[0, 1],
            ..Options::default()
        },
        Run::confirmed,
    );

    assert!(run.completed_both());
    // the first probe timeout expires at 999 ms; the second would be
    // 1998 ms later: the ClientHello arrived with the first one's probes
    assert!(
        now() >= ms(999) && now() < ms(2997),
        "confirmed at {:?}",
        now()
    );
    // the first flight, then the two probe datagrams: each leads its
    // Initial packet with the ClientHello's CRYPTO frame, from offset 0
    let payloads: Vec<_> = run.client_sent[..3]
        .iter()
        .map(|datagram| client_initial_payload(datagram))
        .collect();
    for (at, payload) in payloads.iter().enumerate() {
        assert_eq!(payload[..2], [0x06, 0x00], "datagram {at}: {payload:?}");
    }
    assert_eq!(
        payloads[1], payloads[2],
        "both probes carry the same CRYPTO frame and PING"
    );
    assert!(!run.server_ended && !run.client_ended());
}

#[test]
fn every_initial_packet_of_a_client_carries_the_token_it_started_with() {
    let token = Bytes::from(vec![0x70; 100]);

    let run = handshake(
        Options {
            initial_token: token.clone(),
            ..Options::default()
        },
        |run| run.client_confirmed(),
    );
    ready(run.client_handle.handshake_completed()).expect("the client's handshake completed");
    let initials: Vec<_> = run
        .client_sent
        .iter()
        .filter(|datagram| starts_with_initial(datagram))
        .collect();
    assert!(
        initials.len() >= 2,
        "the client sent its ClientHello and an acknowledgment"
    );
    for datagram in initials {
        assert_eq!(initial_token(datagram), &token[..]);
        assert!(datagram.len() >= MIN_DATAGRAM_SIZE);
    }
}

#[test]
fn a_server_that_receives_its_clients_hello_again_sends_its_own_again_at_once() {
    // the client's first flight arrives 100 ms late, and the link loses
    // the server's first two datagrams, its ServerHello with them: the
    // client's probe timeout expires first, and its probes carry the
    // ClientHello the server read already

    let run = handshake(
        Options {
            server_loss: 2,
            server_delay: ms(100),
            ..Options::default()
        },
        Run::confirmed,
    );

    let sent: Vec<_> = run
        .server_sent
        .iter()
        .map(|(at, datagram, lost)| (at.as_millis(), datagram.len(), *lost))
        .collect();
    assert!(run.completed_both(), "{sent:?}");
    // the first two went at 100 ms, the server's probe timeout expires
    // about 1 s after; the duplicate ClientHello had it send its Initial
    // CRYPTO data at once, in a datagram expanded to 1200 bytes, where an
    // acknowledgment alone is not (RFC 9002 §6.2.3)
    let (at, datagram, lost) = &run.server_sent[2];
    assert!(
        !lost && *at < ms(1050) && datagram.len() >= 1200,
        "{sent:?}"
    );
    assert!(!run.server_ended && !run.client_ended());
}

#[test]
fn a_servers_second_probe_carries_its_initial_and_handshake_crypto_data_again() {
    // the server's address checks are passed, so that it sends both
    // probes at once; the link loses its first flight and its first
    // probe, and the client's own probes, which would have the server
    // answer at once (RFC 9002 §6.2.3)

    let run = handshake(
        Options {
            server_validation: sakuya_connection::v1::amplification::AddressValidation::Validated,
            server_loss: 3,
            client_loss: &[1, 2],
            ..Options::default()
        },
        Run::confirmed,
    );

    let sent: Vec<_> = run
        .server_sent
        .iter()
        .map(|(at, datagram, lost)| (at.as_millis(), datagram.len(), *lost))
        .collect();
    assert!(run.completed_both(), "{sent:?}");
    // the first flight went at once, the two probes about 1 s later
    let (probe_at, _, lost) = run.server_sent[2];
    assert!(lost && probe_at >= ms(900), "{sent:?}");
    let (second_at, _, lost) = run.server_sent[3];
    assert!(!lost && second_at == probe_at, "{sent:?}");
    // the second probe alone, its Initial packet and its Handshake
    // packet, had the client send its Finished: both carried the server's
    // CRYPTO data, which the first probe carried as well
    let received: Vec<_> = common::events::recorded(Role::Client)
        .into_iter()
        .take_while(|event| {
            !matches!(
                event,
                common::events::Recorded::Sent {
                    level: EncryptionLevel::Handshake,
                    ..
                }
            )
        })
        .filter_map(|event| match event {
            common::events::Recorded::Received { level, .. } => Some(level),
            _ => None,
        })
        .collect();
    assert_eq!(
        received,
        [EncryptionLevel::Initial, EncryptionLevel::Handshake],
        "the client's Finished went after the second probe's two packets: {sent:?}"
    );
    assert!(!run.server_ended && !run.client_ended());
}

fn preread_clear_suffix(
    run: &Run,
    state: &mut sakuya_connection::v1::first_flight::FirstFlightReadState<super::ServerChoices>,
    receiver: &mut common::TestReceiver,
    routing: &super::fixtures::Routing,
) -> Bytes {
    use super::{
        Parts, ServerChoices,
        fixtures::arrived,
        packets::{PacketKeys, clear_initial, crypto, padded_initial},
    };
    use core::{marker::PhantomData, pin::pin, task::Poll};
    use sakuya_connection_handshake::first_flight::read_first_flight;
    use sakuya_wire_v1::frame::{FrameRun, set::Frames};

    // Let the client send its probes so ACKs for 0 and 1 both name
    // packets it has sent. Deliver only the split CRYPTO data below.
    assert!(run.client_sent.len() >= 2);
    let payload = client_initial_payload(&run.client_sent[0]);
    let frame = Frames::new(&payload[..], PhantomData::<Parts>)
        .next()
        .unwrap()
        .unwrap();
    let Some(FrameRun::Crypto(frame)) = sakuya_wire::parts::get::<FrameRun<&[u8]>, _, _>(&frame)
    else {
        panic!("the first frame carries the ClientHello")
    };
    let hello = frame.data();
    let keys = &PacketKeys::new().client_initial;
    let prefix = padded_initial(0, &crypto(0, &hello[..4]), keys);
    let suffix = crypto(4, &hello[4..]);
    let outer = common::Outer::new();
    let mut reading = pin!(read_first_flight::<ServerChoices, Parts, _, _>(
        state,
        [arrived(prefix, &run.server_link)],
        receiver,
        Default::default(),
    ));
    assert!(outer.poll(&mut reading).is_pending());
    routing.deliver(clear_initial(9, &suffix, keys), &run.server_link);
    let result = outer.poll(&mut reading);
    assert!(matches!(result, Poll::Ready(Ok(()))), "{result:?}");
    padded_initial(1, &suffix, keys)
}

#[test]
fn strict_kasen_handshake_recovers_a_consumed_prefix_after_a_clear_suffix() {
    let run = handshake(
        Options {
            preread: super::loopback::Preread::ClearSuffix(preread_clear_suffix),
            server_delay: ms(1000),
            ..Options::default()
        },
        Run::confirmed,
    );
    assert!(run.completed_both());
    ready(run.server_handle().unwrap().handshake_completed()).unwrap();
    ready(run.client_handle.handshake_completed()).unwrap();
}
