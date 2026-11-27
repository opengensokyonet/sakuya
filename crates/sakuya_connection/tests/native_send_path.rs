//! Fill and send a protected Initial through the native link-path call.

#![cfg(feature = "test-util")]
#![recursion_limit = "1024"]
#![feature(impl_trait_in_assoc_type, yield_expr)]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the test uses an in-memory routing domain on one thread"
)]

mod common;
#[macro_use]
#[allow(
    unused_macros,
    reason = "only a subset of the shared handshake fixtures is needed"
)]
#[path = "common/handshake.rs"]
mod fixtures;
#[path = "common/protected_initial.rs"]
mod protected_initial;

use frunk_core::{coproduct::CoproductSelector, indices::Here};
use nitori_driver::{call::CallKind, structure::Share};
use sakuya_connection::{part::ConnectionPart, send_strategy::InHead, start::PartStart};

use std::{
    num::{NonZeroU64, NonZeroUsize},
    task::{Context, Waker},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use common::{Outer, TestClock, TestLink, TestReceiver, advance_to, ms};
use fixtures::*;
use frunk_core::hlist;
use kasen_handshake::{engine::CryptoLevel, message::MessageLimits, schedule::TrafficSecret};
use nitori_crypto::HashAlgorithm;
use nitori_driver::{
    driver::Driver,
    id::Numbered,
    need::{Cap, EmptyPos, Mut, Plus, Ref},
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::ConnectionChoices,
    kind::{
        Connection, ConnectionPriority, LinkPath, LinkPathStart, LogicalPath, Recovery,
        StartInitialPath, start_initial_path,
    },
    part::DriverPartsOf,
    share::SoleLogicalPath,
    v1::{
        self, CloseCauseOf, Side,
        advancing::HandshakeStart,
        aead_usage::{AeadUsage, KeyUpdateThreshold},
        amplification::{AddressValidation, AntiAmplificationFactor},
        close::{CloseReasonRecord, LocalCloseCause},
        close_request::{ApplicationCloseNeeds, CloseRequestCell, poll_application_close},
        component_events::{CryptoOutputChanged, HandshakeConfirmed},
        confirmation::HandshakeConfirmation,
        connection_ids::FirstLocalConnectionId,
        crypto::{CryptoReceiveCapacities, send::CryptoSender},
        error::ConnectionError,
        feedback::{AckSummary, CryptoSummary},
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        input::InitialPathReceiver,
        input::driver::{NoteClosingDatagram, note_closing_datagram},
        key_phase::KeyPhaseNumbers,
        keys::{DirectionKeys, HandshakeKeys, InitialKeys, LevelKeys, OneRttKeys},
        link::LinkFacts,
        receive::{
            PacketOutcome,
            process_driver::{ReceivePacketNeeds, receive_packet},
        },
        recovery::{LossStateOf, SentStateOf},
        retry::ContinueOnRetry,
        send_planning::SendKeysChanged,
        sending::{
            LinkPathSendingLimits,
            send_path::{SendPath, SendPathNeeds},
        },
        spaces::{PacketNumbers, PathSendJournals, SendJournalsOf},
        state_choices::CryptoSendBufferOf,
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
use sakuya_wire::parts::{HList, HNil};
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

#[derive(Numbered)]
pub struct SendWatchNumber;
impl Numbered for watch::Part {
    type Number = <SendWatchNumber as Numbered>::Number;
}

choices!(
    SendClient,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    common::events::RecordingEvents
);

type Parts = HList![v1::Part, watch::Part];
type Root = Connection<SendClient, Parts>;
type Path = LogicalPath<SendClient, Parts>;
type LinkNode = LinkPath<SendClient, Parts>;
type Sender = CryptoSender<CryptoSendBufferOf<SendClient>>;
type Journals = PathSendJournals<SendJournalsOf<SendClient, Parts>>;
type DriverParts = DriverPartsOf<SendClient, Parts, SendChoices>;

struct SendChoices;
nitori_driver::composition!(impl for SendChoices: Root, DriverParts, TestClock, ConnectionPriority);

impl PartStart<SendClient, Parts> for watch::Part {}
impl<L> ConnectionPart<SendClient, Parts, L> for watch::Part {
    type Args = ();
    type Shares = HList![Share<LinkNode, HNil, HList![SendInitial]>];
}

struct SendInitial;

impl CallKind<SendChoices, LinkNode> for SendInitial {
    type Needs = SendPathNeeds<SendClient, Parts, SendChoices>;
    type Op = SendPath<
        SendClient,
        Parts,
        SentStateOf<SendClient, Parts>,
        LossStateOf<SendClient, Parts>,
        InHead<Here>,
        Here,
    >;

    fn start(_: &mut LinkPathStart<TestLink, Duration>) -> Self::Op {
        SendPath::new()
    }
}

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
        hlist![start, ()],
        hlist![args, (), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    assert_eq!(
        driver.operate::<Root, Ref<LinkPathSendingLimits>, _, _, _>(&root, |limits| {
            limits.max_datagrams_per_send
        }),
        Ok(Some(NonZeroUsize::MIN)),
    );
    let link = link();
    driver
        .operate::<Root, StartInitialPath<SendClient, Parts>, _, _, _>(&root, |needs| {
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
        driver.operate::<Recovery<SendClient, Parts>, HNil, _, _, _>(&recovery, |_| ()),
        Ok(Some(())),
    );
    driver
        .operate::<Root, Mut<Sender>, _, _, _>(&root, |sender| {
            let _ = sender.write(Bytes::from_static(CRYPTO)).unwrap();
        })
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
        .operate::<Path, Mut<Journals>, _, _, _>(&path, |journals| {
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
    type NotifyOutput = Plus<HList![Mut<Sender>, Cap<CryptoOutputChanged>]>;
    driver
        .operate::<Root, NotifyOutput, _, _, _>(&root, |mut needs| {
            let _ = needs
                .take::<Mut<Sender>, _>()
                .write(Bytes::from_static(CRYPTO))
                .unwrap();
            needs.take::<Cap<CryptoOutputChanged>, _>().fire(());
        })
        .unwrap()
        .unwrap();
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(common::take_sent().len(), 1);

    type Keys = OneRttKeys<RingBackend, Duration>;
    type Configure = HList![Mut<Keys>, Mut<AeadUsage>];
    driver
        .operate::<Root, Configure, _, _, _>(&root, |frunk_core::hlist_pat![keys, usage]| {
            let send = TrafficSecret::new(HashAlgorithm::Sha256, &[0xc1; 32]).unwrap();
            let receive = TrafficSecret::new(HashAlgorithm::Sha256, &[0x5e; 32]).unwrap();
            let _ = keys.install(RingBackend, INITIAL_AEAD, send, receive);
            *usage = AeadUsage::with_threshold(KeyUpdateThreshold {
                after_packets: Some(NonZeroU64::MIN),
            });
            usage.sealed();
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        driver.operate::<Root, Ref<Keys>, _, _, _>(&root, |keys| {
            keys.send().unwrap().generation().generation()
        }),
        Ok(Some(0)),
    );
    type Confirm = Plus<HList![Mut<HandshakeConfirmation>, Cap<HandshakeConfirmed>]>;
    driver
        .operate::<Root, Confirm, _, _, _>(&root, |mut needs| {
            assert!(
                needs
                    .take::<Mut<HandshakeConfirmation>, _>()
                    .confirm()
                    .is_some()
            );
            needs.take::<Cap<HandshakeConfirmed>, _>().fire(());
        })
        .unwrap()
        .unwrap();
    assert!(Outer::new().poll(&mut driver).is_pending());
    type InspectKeys = HList![Ref<Keys>, Ref<AeadUsage>];
    assert_eq!(
        driver.operate::<Root, InspectKeys, _, _, _>(
            &root,
            |frunk_core::hlist_pat![keys, usage]| {
                (
                    keys.send().unwrap().generation().generation(),
                    usage.sealed_with_current(),
                )
            }
        ),
        Ok(Some((1, 0))),
    );
    assert_eq!(
        driver
            .operate::<Path, Ref<KeyPhaseNumbers>, _, _, _>(&path, |phases| phases.lowest_sent(1)),
        Ok(Some(Some(PacketNumber::ZERO))),
    );

    let close = driver
        .operate::<Root, Ref<CloseRequestCell<common::AppClose>>, _, _, _>(&root, |cell| {
            cell.clone()
        })
        .unwrap()
        .unwrap();
    close.request(common::AppClose(42));
    let mut close_poll = Context::from_waker(Waker::noop());
    driver
        .operate::<Root, ApplicationCloseNeeds<SendClient, Parts>, _, _, _>(&root, |needs| {
            poll_application_close::<SendClient, Parts, _>(needs, &mut close_poll);
        })
        .unwrap()
        .unwrap();
    assert!(Outer::new().poll(&mut driver).is_pending());
    let first_close = common::take_sent();
    assert_eq!(first_close.len(), 1);

    driver
        .operate::<Path, NoteClosingDatagram<SendClient>, _, _, _>(&path, |needs| {
            note_closing_datagram::<SendClient, _>(needs, &link);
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
        .operate::<Path, ReceivePacketNeeds<SendClient, Parts, SendChoices>, _, _, _>(
            &path,
            |needs| {
                receive_packet::<SendClient, Parts, SendChoices, _, Here, Here, _>(
                    needs,
                    packet,
                    |_| true,
                )
            },
        )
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
        .operate::<Root, Mut<Sender>, _, _, _>(&root, |sender| {
            let _ = sender.write(Bytes::from_static(CRYPTO)).unwrap();
        })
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
        .operate::<Path, Mut<Journals>, _, _, _>(&path, |journals| {
            let mut records = journals
                .journals_mut()
                .get_mut(PacketNumberSpaceKind::Initial)
                .unwrap()
                .take_acknowledged(&(PacketNumber::ZERO..=PacketNumber::ZERO));
            let record = records.next().expect("the Initial is in the sent journal");
            let [
                sakuya_wire::parts::Coproduct::Inl(ack),
                sakuya_wire::parts::Coproduct::Inl(crypto),
                ..,
            ] = record.summaries.as_slice()
            else {
                panic!("the packet journal starts with v1 frame summaries");
            };
            assert_eq!(
                ack.get::<AckSummary<Duration>, _>()
                    .map(|summary| summary.largest),
                Some(PacketNumber::ZERO),
            );
            assert_eq!(
                crypto.get::<CryptoSummary, _>(),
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
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    type Install = Mut<HandshakeKeys<RingBackend>>;
    type Configure = Plus<HList![Mut<Sender>, Install, Cap<SendKeysChanged>]>;
    type Observe = HList![
        Ref<InitialKeys<RingBackend>>,
        Ref<HandshakeKeys<RingBackend>>,
        Ref<Sender>,
    ];

    let send = TrafficSecret::new(HashAlgorithm::Sha256, &[0xc1; 32]).unwrap();
    let receive = TrafficSecret::new(HashAlgorithm::Sha256, &[0x5e; 32]).unwrap();
    let keys = LevelKeys {
        send: DirectionKeys::derive(&RingBackend, INITIAL_AEAD, &send),
        receive: DirectionKeys::derive(&RingBackend, INITIAL_AEAD, &receive),
    };
    driver
        .operate::<Root, Configure, _, _, _>(&root, |mut needs| {
            {
                let sender = needs.take::<Mut<Sender>, _>();
                let _ = sender.write(Bytes::from_static(b"initial")).unwrap();
                sender.move_output_to(CryptoLevel::Handshake);
                let _ = sender.write(Bytes::from_static(b"handshake")).unwrap();
                assert!(sender.has_unsent(CryptoLevel::Initial));
                assert!(sender.has_unsent(CryptoLevel::Handshake));
            }
            let _ = needs.take::<Install, _>().install(keys);
            needs.take::<Cap<SendKeysChanged>, _>().fire(());
        })
        .unwrap()
        .unwrap();

    let inspect = |driver: &mut Driver<SendChoices>| {
        driver
            .operate::<Root, Observe, _, _, _>(
                &root,
                |frunk_core::hlist_pat![initial, handshake, sender]| {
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
            .operate::<Path, Ref<PacketNumbers>, _, _, _>(&path, |numbers| {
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

    type Reason = CloseReasonRecord<CloseCauseOf<SendClient, Parts>>;
    let root = KeyAddress::<Root, Root>::here();
    assert_eq!(
        driver.operate::<Root, Ref<Reason>, _, _, _>(&root, |record| {
            let Some(CloseReason::Local(cause)) = record.reason() else {
                return false;
            };
            let LocalCloseCause::Connection(error) = &**cause else {
                return false;
            };
            matches!(
                CoproductSelector::<_, Here>::get(&error.0),
                Some(ConnectionError::NoViablePath)
            )
        }),
        Ok(Some(true)),
    );
    let sent = common::take_sent();
    assert_eq!(sent.len(), 1, "only the close is attempted");
    assert_eq!(sent[0].1.len(), MIN_DATAGRAM_SIZE);
}
