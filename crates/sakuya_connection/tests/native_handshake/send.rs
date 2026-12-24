//! Fill and send a protected Initial through the native link-path call.

use std::{
    num::{NonZeroU64, NonZeroUsize},
    time::Duration,
};

use super::{ClientChoices as SendClient, ClientDriver as SendChoices, protected_initial};
use sakuya_test_support::connection_driver::{
    ApplyApplicationClose, ClosingPathPlan, ReceiveBatch, UpdateHandshakeOutput,
};

use super::common::{self, Outer, TestClock, TestLink, TestReceiver, advance_to, ms};
use super::fixtures::*;
use bytes::{Bytes, BytesMut};
use kasen_handshake::{crypto_stream::CryptoLevel, schedule::TrafficSecret};
use nitori_crypto::HashAlgorithm;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{
    driver::{Driver, ViewField},
    need::EmptyPos,
    structure::KeyAddress,
};
use nitori_hetero::{List, list, list_pat};
use sakuya_connection::{
    kind::{Connection, ConnectionPriority, LinkPath, LogicalPath, Recovery, start_initial_path},
    share::SoleLogicalPath,
    v1::{
        self, Side,
        advancing::cancel_driver::HandshakeCancellation,
        aead_usage::{AeadUsage, KeyUpdateThreshold},
        amplification::{AddressValidation, AntiAmplificationFactor},
        close::{CloseReasonRecord, LocalCloseCause, roles_driver::CloseDisposition},
        connection_ids::FirstLocalConnectionId,
        crypto::{CryptoReceiveCapacities, send::CryptoSender},
        driver_declarations::PathSendJournalsOf,
        error::ConnectionError,
        feedback::{AckSummary, CryptoSummary},
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        input::InitialPathReceiver,
        key_phase::KeyPhaseNumbers,
        keys::{DirectionKeys, HandshakeKeys, InitialKeys, LevelKeys, OneRttKeys},
        link::LinkFacts,
        operations::count_closing_arrival,
        receive::{PacketOutcome, process_driver::receive_packet},
        retry::ContinueOnRetry,
        sending::LinkPathSendingLimits,
        spaces::PacketNumbers,
    },
};
use sakuya_link::MIN_DATAGRAM_SIZE;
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

fn client_sender() -> (Driver<SendChoices>, common::TestLinkId) {
    common::reset_links();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&CLIENT_CID)]);
    let (start, mut args) = args::<SendClient, Parts>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    args.max_datagrams_per_send = NonZeroUsize::MIN;
    let sakuya_connection::kind::BeforeInitialPath {
        mut driver,
        initial,
    } = sakuya_connection::kind::driver_before_initial_path::<SendChoices, _, _>(
        TestClock,
        list![start],
        list![args, (), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    // The tests supply their own CRYPTO output and keys.
    let open = sakuya_connection::kind::Open::<SendClient, Parts>::at();
    driver
        .operate(&open, |mut view| {
            let handshake_cancellation = ViewField::<HandshakeCancellation>::field_mut(&mut view);
            handshake_cancellation.cancel()
        })
        .unwrap()
        .unwrap();
    let sending = KeyAddress::<Root, Root>::child::<
        sakuya_connection::kind::BeforeDraining<SendClient, Parts>,
        _,
    >(());
    assert_eq!(
        driver.operate(&sending, |view| {
            let link_path_sending_limits = ViewField::<LinkPathSendingLimits>::field(&view);
            link_path_sending_limits.max_datagrams_per_send
        }),
        Ok(Some(NonZeroUsize::MIN)),
    );
    let link = link();
    driver
        .run_scoped::<Root, sakuya_test_support::connection_driver::EnqueueInitialPath, _>(
            &root,
            |needs| {
                start_initial_path::<SendClient, Parts, EmptyPos>(
                    needs,
                    initial,
                    SoleLogicalPath,
                    TestLink(link.clone()),
                )
            },
        )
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
    let secrets = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
    let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client);
    let truncated = keys.header().remove(&mut bytes, pn_offset).unwrap();
    let payload = keys
        .packet()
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
    let recovery = Path::below(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::below::<LinkNode, _, _>(
            link.clone(),
            KeyAddress::<LinkNode, LinkNode>::child::<Recovery<SendClient, Parts>, _>(()),
        ),
    );
    assert_eq!(driver.operate(&recovery, |_| ()), Ok(Some(())));
    driver
        .operate(
            &sakuya_connection::kind::Open::<SendClient, Parts>::at(),
            |mut view| {
                let sender =
                    ViewField::<CryptoSender<v1::CryptoSendBufferOf<SendClient>>>::field_mut(
                        &mut view,
                    );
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

    let path = Path::at(SoleLogicalPath);
    driver
        .operate(&path, |mut view| {
            let journals = ViewField::<PathSendJournalsOf<SendClient, Parts>>::field_mut(&mut view);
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
        })
        .unwrap()
        .unwrap();

    // This second write comes after the send call exhausted its plan and parked.
    driver
        .run_scoped::<Root, UpdateHandshakeOutput, _>(&root, |mut phases| {
            let (_, next) = phases.reborrow().next(|senders| {
                let sender = senders.expect("the connection is open");
                let _ = sender.write(Bytes::from_static(CRYPTO)).unwrap();
            });
            next.next(|mut firing| firing.fire(()));
        })
        .unwrap()
        .unwrap();
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(common::take_sent().len(), 1);

    driver
        .operate(&root, |view| {
            let list_pat![keys, usage] =
                view.into_fields::<List![OneRttKeys<AwsLcBackend, Duration>, AeadUsage]>();
            let send = TrafficSecret::new(HashAlgorithm::Sha256, &[0xc1; 32]).unwrap();
            let receive = TrafficSecret::new(HashAlgorithm::Sha256, &[0x5e; 32]).unwrap();
            let _ = keys.install(AwsLcBackend, INITIAL_AEAD, send, receive);
            *usage = AeadUsage::with_threshold(KeyUpdateThreshold {
                after_packets: Some(NonZeroU64::MIN),
            });
            usage.sealed();
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        driver.operate(&root, |view| {
            let keys = ViewField::<OneRttKeys<AwsLcBackend, Duration>>::field(&view);
            keys.send().unwrap().generation().generation()
        }),
        Ok(Some(0)),
    );
    driver
        .run_scoped::<Root, sakuya_test_support::connection_driver::ConfirmHandshake, _>(
            &root,
            |loan| {
                let (state, steps) = loan.next(|state| state);
                assert_eq!(
                    state,
                    sakuya_connection::v1::confirmation::HandshakeConfirmation::NotConfirmed
                );
                let (_, steps) = steps.next(|mut fire| fire.fire(()));
                steps.next(|requests| {
                    requests.push(nitori_driver::request::NodeRequest::new(
                        KeyAddress::here(),
                        sakuya_connection::kind::ConnectionRequest::test_end_handshake(),
                    ))
                });
            },
        )
        .unwrap()
        .unwrap();
    assert!(Outer::new().poll(&mut driver).is_pending());
    // Confirmation lets the sender issue a spare connection ID (RFC 9000 §5.1.1).
    // That packet is the first seal with the newly updated 1-RTT keys.
    assert_eq!(
        driver.operate(&root, |view| {
            let list_pat![keys, aead_usage] =
                view.into_fields::<List![OneRttKeys<AwsLcBackend, Duration>, AeadUsage]>();
            (
                keys.send().unwrap().generation().generation(),
                aead_usage.sealed_with_current(),
            )
        }),
        Ok(Some((1, 1))),
    );
    assert_eq!(
        driver.operate(&path, |view| {
            let key_phase_numbers = ViewField::<KeyPhaseNumbers>::field(&view);
            key_phase_numbers.lowest_sent(1)
        }),
        Ok(Some(Some(PacketNumber::ZERO))),
    );
    let sent = common::take_sent();
    let [(_, datagram)] = sent.as_slice() else {
        panic!("confirmation sends a single datagram: {sent:?}");
    };
    assert_eq!(datagram[0] & 0x80, 0, "the CID is sent in a 1-RTT packet");
    driver
        .operate(&root, |view| {
            use sakuya_connection::v1::keys::OneRttProtection;
            use sakuya_var_int::codec::read_var_int;
            use sakuya_wire_v1::frame::{Frame, FrameTypeValue, codec::read_fields};

            let keys = ViewField::<OneRttKeys<AwsLcBackend, Duration>>::field(&view);
            let keys = keys.send().unwrap();
            let mut wire = datagram.to_vec();
            let pn_offset = 1 + CLIENT_DCID.len();
            let number = keys.header().remove(&mut wire, pn_offset).unwrap();
            let header_len = pn_offset + number.encoded_len().get();
            let mut payload: &[u8] = keys
                .packet()
                .open(&SoleLogicalPath, number.decode(None), &mut wire, header_len)
                .unwrap();
            while !payload.is_empty() {
                let kind = FrameTypeValue::of(read_var_int(&mut payload).unwrap()).unwrap();
                if matches!(
                    read_fields(&mut payload, kind).unwrap(),
                    Frame::NewConnectionId(_)
                ) {
                    return;
                }
            }
            panic!("the packet sealed after confirmation carries NEW_CONNECTION_ID");
        })
        .unwrap()
        .unwrap();

    driver
        .run_scoped::<Root, ApplyApplicationClose, _>(&root, |mut closing| {
            let reason =
                v1::close_request::application_reason::<SendClient, Parts>(common::AppClose(42));
            assert!(closing.write_reason(reason), "the first reason");
            v1::close_request::begin_closing_in_driver::<SendClient, Parts>(closing);
        })
        .unwrap()
        .unwrap();
    assert!(Outer::new().poll(&mut driver).is_pending());
    let first_close = common::take_sent();
    assert_eq!(first_close.len(), 1);

    driver
        .run_scoped::<Path, ClosingPathPlan, _>(&path, |steps| {
            let (closing, next) = steps.next(|list_pat![open, sending, sides]| {
                open.is_none() && sending.is_some() && sides.is_some()
            });
            next.next(|mut paths| {
                paths.for_each_mut(|key, member| {
                    if key == &link {
                        let (changed, member) =
                            member.next(|packet| count_closing_arrival(closing, packet));
                        if changed {
                            member.next(|mut firing| firing.fire(()));
                        }
                    }
                });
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
    let path = Path::at(SoleLogicalPath);
    let packet = protected_initial::initial_packet(&TestLink(link), Role::Server, false);
    let received = driver
        .run_scoped::<Path, ReceiveBatch, _>(&path, |mut phases| {
            receive_packet::<SendClient, Parts, In<0>, In<0>, _>(&mut phases, packet, |_| true)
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
            &sakuya_connection::kind::Open::<SendClient, Parts>::at(),
            |mut view| {
                let sender =
                    ViewField::<CryptoSender<v1::CryptoSendBufferOf<SendClient>>>::field_mut(
                        &mut view,
                    );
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
        .operate(&path, |mut view| {
            let journals = ViewField::<PathSendJournalsOf<SendClient, Parts>>::field_mut(&mut view);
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
        })
        .unwrap()
        .unwrap();
}

#[test]
fn sending_the_first_handshake_packet_retires_initial_state() {
    let (mut driver, _) = client_sender();
    let root = KeyAddress::<Root, Root>::here();
    let path = Path::at(SoleLogicalPath);
    let send = TrafficSecret::new(HashAlgorithm::Sha256, &[0xc1; 32]).unwrap();
    let receive = TrafficSecret::new(HashAlgorithm::Sha256, &[0x5e; 32]).unwrap();
    let keys = LevelKeys {
        send: DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &send),
        receive: DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &receive),
    };
    driver
        .run_scoped::<Root, UpdateHandshakeOutput, _>(&root, |mut phases| {
            let (_, next) = phases.reborrow().next(|senders| {
                let sender = senders.expect("the connection is open");
                let _ = sender.write(Bytes::from_static(b"initial")).unwrap();
                sender.move_output_to(CryptoLevel::Handshake);
                let _ = sender.write(Bytes::from_static(b"handshake")).unwrap();
                assert!(sender.has_unsent(CryptoLevel::Initial));
                assert!(sender.has_unsent(CryptoLevel::Handshake));
            });
            let (_, notify) = next.skip().next(|handshake| {
                let _ = handshake.install(keys);
            });
            notify.next(|mut firing| firing.fire(()));
        })
        .unwrap()
        .unwrap();

    let inspect = |driver: &mut Driver<SendChoices>| {
        driver
            .operate(
                &sakuya_connection::kind::Open::<SendClient, Parts>::at(),
                |view| {
                    let nitori_hetero::list_pat![initial, handshake, sender] = view
                        .into_fields::<nitori_hetero::List![
                            v1::keys::InitialKeySlot<InitialKeys<AwsLcBackend>>,
                            HandshakeKeys<AwsLcBackend>,
                            CryptoSender<v1::CryptoSendBufferOf<SendClient>>
                        ]>();
                    (
                        matches!(initial.keys(), InitialKeys::Discarded),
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
            .operate(&path, |view| {
                let numbers = ViewField::<PacketNumbers>::field(&view);
                [
                    PacketNumberSpaceKind::Initial,
                    PacketNumberSpaceKind::Handshake,
                ]
                .map(|space| numbers.0.get(space).is_some())
            })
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
        driver.operate(&root, |view| {
            let record =
                ViewField::<CloseReasonRecord<v1::CloseCauseOf<SendClient, Parts>>>::field(&view);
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
        }),
        Ok(Some(true)),
    );
    let sent = common::take_sent();
    assert_eq!(sent.len(), 1, "only the close is attempted");
    assert_eq!(sent[0].1.len(), MIN_DATAGRAM_SIZE);
}

#[test]
fn the_sender_records_aead_limit_reached_when_it_cannot_update_its_key() {
    use v1::aead_usage::AeadLimitReachedError;

    let (mut driver, link) = client_sender();
    let root = KeyAddress::<Root, Root>::here();
    driver
        .operate(
            &sakuya_connection::kind::Open::<SendClient, Parts>::at(),
            |view| {
                let sender =
                    ViewField::<CryptoSender<v1::CryptoSendBufferOf<SendClient>>>::into_field(view);
                let _ = sender.write(Bytes::from_static(b"initial crypto")).unwrap();
            },
        )
        .unwrap()
        .unwrap();
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(common::take_sent().len(), 1);

    driver
        .operate(&root, |view| {
            let list_pat![keys, usage] = view.into_fields::<List![
                OneRttKeys<AwsLcBackend, Duration>, AeadUsage,
            ]>();
            let send = TrafficSecret::new(HashAlgorithm::Sha256, &[0xc1; 32]).unwrap();
            let receive = TrafficSecret::new(HashAlgorithm::Sha256, &[0x5e; 32]).unwrap();
            let _ = keys.install(AwsLcBackend, INITIAL_AEAD, send, receive);
            // The AES-GCM limit leaves only the packets kept for closing.
            for _ in 0..((1 << 23) - (1 << 10)) {
                usage.sealed();
            }
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        driver.lend::<Root, sakuya_connection::v1::driver_declarations::Cap<
            sakuya_connection::v1::confirmation::HandshakeConfirmation,
        >, _>(&KeyAddress::here(), |state| state),
        Ok(Some(
            sakuya_connection::v1::confirmation::HandshakeConfirmation::NotConfirmed
        ))
    );
    common::report_link_ceiling_changed(&link);
    assert!(outer.poll(&mut driver).is_pending());

    assert_eq!(
        driver.operate(&root, |view| {
            let record =
                ViewField::<CloseReasonRecord<v1::CloseCauseOf<SendClient, Parts>>>::field(&view);
            let Some(CloseReason::Local(cause)) = record.reason() else {
                return false;
            };
            let LocalCloseCause::Connection(error) = &**cause else {
                return false;
            };
            matches!(
                get::<_, In<0>, _>(&error.0),
                Some(ConnectionError::AeadLimitReached {
                    source: AeadLimitReachedError::ConfidentialityLimitReached,
                })
            )
        }),
        Ok(Some(true)),
    );
    let at = Path::below(SoleLogicalPath, KeyAddress::child::<LinkNode, _>(link));
    assert_eq!(
        driver.operate(&at, |view| {
            ViewField::<sakuya_connection::role::driver::LinkPathExpiry<Duration>>::field(&view)
                .is_closing()
        }),
        Ok(Some(true)),
    );
}
