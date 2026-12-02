//! Fill and send a protected Initial through the native link-path call.

use std::{
    num::{NonZeroU64, NonZeroUsize},
    task::{Context, Waker},
    time::Duration,
};

use super::{ClientChoices as SendClient, ClientDriver as SendChoices, protected_initial};
use sakuya_test_support::connection_driver::{
    ClientLogicalPathView, ClientRecoveryView, ClientRootView, ClosePacketLoan, ClosePacketReaction,
};

use super::common::{self, Outer, TestClock, TestLink, TestReceiver, advance_to, ms};
use super::fixtures::*;
use bytes::{Bytes, BytesMut};
use kasen_handshake::{engine::CryptoLevel, message::MessageLimits, schedule::TrafficSecret};
use nitori_crypto::HashAlgorithm;
use nitori_driver::{
    driver::{Driver, ReactionLoan},
    need::EmptyPos,
    structure::KeyAddress,
};
use nitori_hetero::list;
use sakuya_connection::{
    kind::{Connection, ConnectionPriority, LinkPath, LogicalPath, Recovery, start_initial_path},
    share::SoleLogicalPath,
    v1::{
        self, Side,
        advancing::{
            HandshakeStart,
            phases::{HandshakeInputs, HandshakePlans},
        },
        aead_usage::{AeadUsage, KeyUpdateThreshold},
        amplification::{AddressValidation, AntiAmplificationFactor},
        close::LocalCloseCause,
        close_request::CloseRequestCell,
        connection_ids::FirstLocalConnectionId,
        crypto::CryptoReceiveCapacities,
        error::ConnectionError,
        feedback::{AckSummary, CryptoSummary},
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        input::InitialPathReceiver,
        keys::{DirectionKeys, InitialKeys, LevelKeys},
        link::LinkFacts,
        operations::count_closing_arrival,
        receive::{PacketOutcome, process_driver::receive_packet},
        retry::ContinueOnRetry,
    },
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_packet_protection_ring::RingBackend;
use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};
use sakuya_recovery_v1::{
    loss::LossThresholds,
    packet_number_space::PacketNumberSpaceKind,
    receive_journals::MaxAckRanges,
    send_journals::{SendJournals, SentPacketState},
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{In, Sum1, get};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    header::TypeFields,
    packet_number::PacketNumber,
    protected_packet::{Packet, ProtectedPacket, into_packets},
    role::Role,
    stream_count::StreamCount,
    transport_parameters::{
        TransportParameters,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamsBidi, MaxIdleTimeout,
        },
    },
};

handshake_args!();

type Parts = sakuya_wire::parts::List![v1::Part];
type Root = Connection<SendClient, Parts>;
type Path = LogicalPath<SendClient, Parts>;
type LinkNode = LinkPath<SendClient, Parts>;
type HandshakePhases = <SendChoices as HandshakePlans<SendClient, Parts>>::Plan;

fn client_sender() -> (Driver<SendChoices>, common::TestLinkId) {
    common::reset_links();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&CLIENT_CID)]);
    let (start, mut args) = args::<SendClient, Parts>(
        HandshakeStart::new(client_engine(&tls_clock(), 1), MessageLimits::default()),
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    args.max_datagrams_per_send = NonZeroUsize::MIN;
    let mut driver = Driver::<SendChoices>::new(
        TestClock,
        list![start],
        list![args, (), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    // The tests supply their own CRYPTO output and keys.
    driver
        .operate(
            &root,
            |ClientRootView {
                 handshake_cancellation,
                 ..
             }| { handshake_cancellation.cancel() },
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        driver.operate(
            &root,
            |ClientRootView {
                 link_path_sending_limits,
                 ..
             }| { link_path_sending_limits.max_datagrams_per_send }
        ),
        Ok(Some(NonZeroUsize::MIN)),
    );
    let link = link();
    driver
        .operate_named()
        .start_initial_path(&root, |needs| {
            start_initial_path::<SendClient, Parts, EmptyPos>(
                needs,
                SoleLogicalPath,
                TestLink(link.clone()),
            )
        })
        .unwrap()
        .unwrap();
    (driver, link)
}

fn open_client_initial(datagram: &Bytes, destination: &ConnectionId) -> Bytes {
    let mut packets = into_packets(BytesMut::from(datagram.as_ref()), destination.length());
    let Some(Ok(Packet::Protected(ProtectedPacket::Initial(header, mut bytes)))) = packets.next()
    else {
        panic!("the link received a protected Initial");
    };
    assert!(packets.next().is_none());
    assert_eq!(header.dcid(), destination);
    let TypeFields::Initial { protected, .. } = header.fields() else {
        panic!("the header is Initial");
    };
    assert_eq!(protected.end, MIN_DATAGRAM_SIZE);
    let pn_offset = protected.start;
    let secrets = InitialSecrets::derive(&RingBackend, &cid(&CLIENT_DCID));
    let keys = DirectionKeys::derive(&RingBackend, INITIAL_AEAD, &secrets.client);
    let truncated = keys.header.remove(&mut bytes, pn_offset).unwrap();
    let payload = keys
        .packet
        .open(
            PacketNumber::ZERO,
            &mut bytes,
            pn_offset + truncated.encoded_len().get(),
        )
        .unwrap();
    Bytes::copy_from_slice(payload)
}

#[test]
fn the_native_send_call_protects_initial_crypto_and_records_link_acceptance() {
    const CRYPTO: &[u8] = b"initial crypto";
    let now = ms(0);
    let (mut driver, link) = client_sender();
    let root = KeyAddress::<Root, Root>::here();
    let recovery = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::below::<LinkNode, _, _>(
            link.clone(),
            KeyAddress::<LinkNode, LinkNode>::child::<Recovery<SendClient, Parts>, _>(()),
        ),
    );
    assert_eq!(
        driver.operate(&recovery, |ClientRecoveryView { .. }| ()),
        Ok(Some(())),
    );
    driver
        .operate(
            &root,
            |ClientRootView {
                 crypto_sender: sender,
                 ..
             }| {
                let _ = sender.write(Bytes::from_static(CRYPTO)).unwrap();
            },
        )
        .unwrap()
        .unwrap();

    assert!(Outer::new().poll(&mut driver).is_pending());
    let sent = common::take_sent();
    let [(at, datagram)] = sent.as_slice() else {
        panic!("expected one datagram, got {}", sent.len());
    };
    assert_eq!(*at, now);
    assert_eq!(datagram.len(), MIN_DATAGRAM_SIZE);

    let payload = open_client_initial(datagram, &cid(&CLIENT_DCID));
    assert_eq!(
        &payload[..3],
        &[0x06, 0, u8::try_from(CRYPTO.len()).unwrap()]
    );
    assert_eq!(&payload[3..3 + CRYPTO.len()], CRYPTO);
    assert!(payload[3 + CRYPTO.len()..].iter().all(|&byte| byte == 0));

    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    driver
        .operate(
            &path,
            |ClientLogicalPathView {
                 send_journals: journals,
                 ..
             }| {
                let initial = journals
                    .journals_mut()
                    .get_mut(PacketNumberSpaceKind::Initial)
                    .unwrap();
                let records: Vec<_> = initial
                    .take_acknowledged(&(PacketNumber::ZERO..=PacketNumber::ZERO))
                    .collect();
                let [record] = records.as_slice() else {
                    panic!("the first Initial is in the sent journal");
                };
                assert!(!record.content_handed_back);
                assert_eq!(record.number, PacketNumber::ZERO);
                assert_eq!(record.link_path, link);
                assert!(matches!(record.state, SentPacketState::Sent(at) if at == now));
            },
        )
        .unwrap()
        .unwrap();

    // This second write comes after the send call exhausted its plan and parked.
    driver
        .run_scoped::<Root, HandshakePhases, _>(&root, |mut phases| {
            phases.with_crypto_output(|sender| {
                let _ = sender.write(Bytes::from_static(CRYPTO)).unwrap();
            });
            phases.notify_crypto_output();
        })
        .unwrap()
        .unwrap();
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(common::take_sent().len(), 1);

    driver
        .operate(
            &root,
            |ClientRootView {
                 keys,
                 aead_usage: usage,
                 ..
             }| {
                let send = TrafficSecret::new(HashAlgorithm::Sha256, &[0xc1; 32]).unwrap();
                let receive = TrafficSecret::new(HashAlgorithm::Sha256, &[0x5e; 32]).unwrap();
                let _ = keys.install(RingBackend, INITIAL_AEAD, send, receive);
                *usage = AeadUsage::with_threshold(KeyUpdateThreshold {
                    after_packets: Some(NonZeroU64::MIN),
                });
                usage.sealed();
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        driver.operate(&root, |ClientRootView { keys, .. }| {
            keys.send().unwrap().generation().generation()
        }),
        Ok(Some(0)),
    );
    driver
        .operate_named()
        .confirm_handshake(&root, |mut phases| {
            phases
                .mark(|confirmation| assert!(confirmation.confirm().is_some()))
                .unwrap();
            phases
                .notify(|mut firing| firing.fire(()))
                .flatten()
                .unwrap();
        })
        .unwrap()
        .unwrap();
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(
        driver.operate(
            &root,
            |ClientRootView {
                 keys, aead_usage, ..
             }| {
                (
                    keys.send().unwrap().generation().generation(),
                    aead_usage.sealed_with_current(),
                )
            }
        ),
        Ok(Some((1, 0))),
    );
    assert_eq!(
        driver.operate(
            &path,
            |ClientLogicalPathView {
                 key_phase_numbers, ..
             }| { key_phase_numbers.lowest_sent(1) }
        ),
        Ok(Some(Some(PacketNumber::ZERO))),
    );

    let close = driver
        .operate(&root, |ClientRootView { close_request, .. }| {
            close_request.clone()
        })
        .unwrap()
        .unwrap();
    close.request(common::AppClose(42));
    let mut close_poll = Context::from_waker(Waker::noop());
    driver
        .operate_named()
        .apply_application_close(&root, |mut phases| {
            phases.poll_application_close(&mut close_poll);
        })
        .unwrap()
        .unwrap();
    assert!(Outer::new().poll(&mut driver).is_pending());
    let first_close = common::take_sent();
    assert_eq!(first_close.len(), 1);

    driver
        .operate_named()
        .note_closing_datagram_in_path(&path, |mut paths| {
            paths.for_each_mut(|key, mut member| {
                let arrival = member.arrival();
                if key == &link && count_closing_arrival(arrival.role, arrival.close_packet) {
                    let loan = ClosePacketLoan::from_fields(member.notify().planner);
                    ReactionLoan::<ClosePacketReaction>::from_fields(loan).fire(());
                }
            });
        })
        .unwrap()
        .unwrap();
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(common::take_sent(), first_close);
}

#[test]
fn the_native_send_call_writes_the_planned_ack_and_crypto_in_one_initial() {
    const CRYPTO: &[u8] = b"next initial crypto";
    let (mut driver, link) = client_sender();
    let root = KeyAddress::<Root, Root>::here();
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let packet = protected_initial::initial_packet(&TestLink(link), Role::Server, false);
    let received = driver
        .operate_named()
        .receive_packet(&path, |mut phases| {
            receive_packet::<SendClient, Parts, In<0>, In<0>>(&mut phases, packet, |_| true)
        })
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(
        received,
        PacketOutcome::Processed {
            highest_numbered: true,
            ..
        }
    ));
    driver
        .operate(
            &root,
            |ClientRootView {
                 crypto_sender: sender,
                 ..
             }| {
                let _ = sender.write(Bytes::from_static(CRYPTO)).unwrap();
            },
        )
        .unwrap()
        .unwrap();

    assert!(Outer::new().poll(&mut driver).is_pending());
    let sent = common::take_sent();
    let [(_, datagram)] = sent.as_slice() else {
        panic!("the planner should coalesce the ACK and CRYPTO intents");
    };
    let payload = open_client_initial(datagram, &cid(&SERVER_CID));
    // ACK of packet zero, with no delay, extra ranges, or ECN.
    assert_eq!(&payload[..5], &[0x02, 0, 0, 0, 0]);
    assert_eq!(
        &payload[5..8],
        &[0x06, 0, u8::try_from(CRYPTO.len()).unwrap()]
    );
    assert_eq!(&payload[8..8 + CRYPTO.len()], CRYPTO);
    assert!(payload[8 + CRYPTO.len()..].iter().all(|&byte| byte == 0));

    driver
        .operate(
            &path,
            |ClientLogicalPathView {
                 send_journals: journals,
                 ..
             }| {
                let mut records = journals
                    .journals_mut()
                    .get_mut(PacketNumberSpaceKind::Initial)
                    .unwrap()
                    .take_acknowledged(&(PacketNumber::ZERO..=PacketNumber::ZERO));
                let record = records.next().expect("the Initial is in the sent journal");
                let [Sum1::V0(ack), Sum1::V0(crypto), ..] = record.summaries.as_slice() else {
                    panic!("the packet journal starts with v1 frame summaries");
                };
                assert_eq!(
                    get::<AckSummary<Duration>, _, _>(ack).map(|summary| summary.largest),
                    Some(PacketNumber::ZERO),
                );
                assert_eq!(
                    get::<CryptoSummary, _, _>(crypto),
                    Some(&CryptoSummary {
                        level: CryptoLevel::Initial,
                        offset: VarInt::ZERO,
                        len: CRYPTO.len()
                    }),
                );
            },
        )
        .unwrap()
        .unwrap();
}

#[test]
fn sending_the_first_handshake_packet_retires_initial_state() {
    let (mut driver, _) = client_sender();
    let root = KeyAddress::<Root, Root>::here();
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let send = TrafficSecret::new(HashAlgorithm::Sha256, &[0xc1; 32]).unwrap();
    let receive = TrafficSecret::new(HashAlgorithm::Sha256, &[0x5e; 32]).unwrap();
    let keys = LevelKeys {
        send: DirectionKeys::derive(&RingBackend, INITIAL_AEAD, &send),
        receive: DirectionKeys::derive(&RingBackend, INITIAL_AEAD, &receive),
    };
    driver
        .run_scoped::<Root, HandshakePhases, _>(&root, |mut phases| {
            phases.with_crypto_output(|sender| {
                let _ = sender.write(Bytes::from_static(b"initial")).unwrap();
                sender.move_output_to(CryptoLevel::Handshake);
                let _ = sender.write(Bytes::from_static(b"handshake")).unwrap();
                assert!(sender.has_unsent(CryptoLevel::Initial));
                assert!(sender.has_unsent(CryptoLevel::Handshake));
            });
            phases.with_handshake_keys(|fields| {
                let _ = fields.keys.install(keys);
            });
            phases.notify_send_keys();
        })
        .unwrap()
        .unwrap();

    let inspect = |driver: &mut Driver<SendChoices>| {
        driver
            .operate(
                &root,
                |ClientRootView {
                     initial_keys: initial,
                     handshake_keys: handshake,
                     crypto_sender: sender,
                     ..
                 }| {
                    (
                        matches!(initial, InitialKeys::Discarded),
                        handshake.send().is_some(),
                        sender.is_discarded(CryptoLevel::Initial),
                        sender.is_discarded(CryptoLevel::Handshake),
                    )
                },
            )
            .unwrap()
            .unwrap()
    };
    let spaces = |driver: &mut Driver<SendChoices>| {
        driver
            .operate(
                &path,
                |ClientLogicalPathView {
                     packet_numbers: numbers,
                     ..
                 }| {
                    [
                        PacketNumberSpaceKind::Initial,
                        PacketNumberSpaceKind::Handshake,
                    ]
                    .map(|space| numbers.0.get(space).is_some())
                },
            )
            .unwrap()
            .unwrap()
    };
    assert_eq!(inspect(&mut driver), (false, true, false, false));
    assert_eq!(spaces(&mut driver), [true, true]);

    assert!(Outer::new().poll(&mut driver).is_pending());
    let sent = common::take_sent();
    assert!(sent.iter().any(|(_, datagram)| {
        into_packets(datagram.clone(), cid(&CLIENT_DCID).length()).any(|packet| {
            matches!(
                packet,
                Ok(Packet::Protected(ProtectedPacket::Handshake(..)))
            )
        })
    }));
    assert_eq!(inspect(&mut driver), (true, true, true, false));
    assert_eq!(spaces(&mut driver), [false, true]);
}

#[test]
fn a_ceiling_change_closes_a_connection_without_a_viable_path() {
    let (mut driver, link) = client_sender();
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    assert!(common::take_sent().is_empty());

    common::set_link_ceiling(&link, MIN_DATAGRAM_SIZE - 1);
    common::report_link_ceiling_changed(&link);
    assert!(outer.poll(&mut driver).is_pending());

    let root = KeyAddress::<Root, Root>::here();
    assert_eq!(
        driver.operate(
            &root,
            |ClientRootView {
                 close_reason: record,
                 ..
             }| {
                let Some(CloseReason::Local(cause)) = record.reason() else {
                    return false;
                };
                let LocalCloseCause::Connection(error) = &**cause else {
                    return false;
                };
                matches!(
                    get::<_, In<0>, _>(&error.0),
                    Some(ConnectionError::NoViablePath)
                )
            }
        ),
        Ok(Some(true)),
    );
    let sent = common::take_sent();
    assert_eq!(sent.len(), 1, "only the close is attempted");
    assert_eq!(sent[0].1.len(), MIN_DATAGRAM_SIZE);
}
