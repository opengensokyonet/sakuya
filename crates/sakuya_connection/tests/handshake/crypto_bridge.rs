//! Move handshake bytes between native drivers without packet protection.

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use std::{cell::RefCell, collections::VecDeque, rc::Rc};

use bytes::Bytes;
use kasen_handshake::crypto_stream::CryptoLevel;
use nitori_driver::{driver::Driver, structure::KeyAddress};
use sakuya_connection::{
    kind::{Connection, ConnectionPriority},
    v1::{
        crypto::{
            CryptoReceiveBuffer, CryptoReceiver,
            send::{CryptoSendBuffer, CryptoSender, OffsetMapCryptoSendBuffer},
        },
        state_choices::CryptoReceiveBufferOf,
    },
};
use sakuya_var_int::VarInt;

use sakuya_test_support::connection_driver::{ServerChoices, ServerDriver as ServerBridge};

use super::*;

choices!(
    pub CapturedClient,
    v1::Client<ClientConfiguration, common::TestTokenSink, ContinueOnRetry>,
    common::events::RecordingEvents,
    sakuya_connection::send_strategy::ranked::RankedSendStrategy<I>,
    v1::streams::owned::OwnedStreamSetFamily,
    ObservedCryptoSendBuffer
);

type ProtocolParts = sakuya_wire::parts::List![v1::Part];
type ClientRoot = Connection<CapturedClient, ProtocolParts>;
type ClientBridge = sakuya_v1_test_client::Composition<CapturedClient>;

struct CapturedFrame {
    level: CryptoLevel,
    offset: VarInt,
    bytes: Bytes,
}

type Frames = Rc<RefCell<Vec<CapturedFrame>>>;

struct BuildCapture {
    frames: Frames,
    levels: VecDeque<CryptoLevel>,
}

thread_local! {
    static BUILD_CAPTURE: RefCell<Option<BuildCapture>> = const { RefCell::new(None) };
}

struct CaptureScope;

impl Drop for CaptureScope {
    fn drop(&mut self) {
        BUILD_CAPTURE.with_borrow_mut(|capture| *capture = None);
    }
}

/// Captures appends without moving the original sender's bytes into flight.
pub(super) struct CryptoCapture(Frames);

impl CryptoCapture {
    /// Construct one sender or driver using `ObservedCryptoSendBuffer`.
    pub(super) fn during_build<T>(build: impl FnOnce() -> T) -> (T, Self) {
        let frames = Frames::default();
        BUILD_CAPTURE.with_borrow_mut(|capture| {
            assert!(capture.is_none(), "a capture is already active");
            // CryptoSender::new constructs exactly one buffer per level
            // in this order.
            *capture = Some(BuildCapture {
                frames: Rc::clone(&frames),
                levels: [
                    CryptoLevel::Initial,
                    CryptoLevel::Handshake,
                    CryptoLevel::OneRtt,
                ]
                .into(),
            });
        });
        let _scope = CaptureScope;
        let sender = build();
        BUILD_CAPTURE.with_borrow(|capture| {
            assert!(
                capture.as_ref().unwrap().levels.is_empty(),
                "the fixture must construct a complete CRYPTO sender"
            );
        });
        (sender, Self(frames))
    }

    /// Deliver only the newly captured ranges to one receiver.
    pub(super) fn deliver<B: CryptoReceiveBuffer>(&self, peer: &mut CryptoReceiver<B>) -> usize {
        let frames = self.0.take();
        let count = frames.len();
        for frame in frames {
            peer.receive_frame(frame.level, frame.offset, &frame.bytes)
                .expect("the peer can receive this CRYPTO frame");
        }
        count
    }
}

/// A regular send buffer that also records the handshake's appended bytes.
pub struct ObservedCryptoSendBuffer {
    inner: OffsetMapCryptoSendBuffer,
    level: CryptoLevel,
    frames: Frames,
}

impl Default for ObservedCryptoSendBuffer {
    fn default() -> Self {
        BUILD_CAPTURE.with_borrow_mut(|capture| {
            let capture = capture.as_mut().expect("build through CryptoCapture");
            Self {
                inner: OffsetMapCryptoSendBuffer::new(),
                level: capture.levels.pop_front().expect("one buffer per level"),
                frames: Rc::clone(&capture.frames),
            }
        })
    }
}

impl CryptoSendBuffer for ObservedCryptoSendBuffer {
    fn append(&mut self, data: Bytes) {
        self.frames.borrow_mut().push(CapturedFrame {
            level: self.level,
            offset: self.inner.written_end(),
            bytes: data.clone(),
        });
        self.inner.append(data);
    }

    fn written_end(&self) -> VarInt {
        self.inner.written_end()
    }

    fn first_unsent(&self) -> Option<VarInt> {
        self.inner.first_unsent()
    }

    fn take_unsent(&mut self, maximum: usize) -> Option<(VarInt, Bytes)> {
        self.inner.take_unsent(maximum)
    }

    fn acknowledged(&mut self, offset: VarInt, len: usize) {
        self.inner.acknowledged(offset, len);
    }

    fn lost(&mut self, offset: VarInt, len: usize) {
        self.inner.lost(offset, len);
    }
}

fn captured_client() -> (
    sakuya_connection::kind::BeforeInitialPath<ClientBridge, CapturedClient, ProtocolParts>,
    CryptoCapture,
) {
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    let (start, client_args) = args::<CapturedClient, ProtocolParts>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    CryptoCapture::during_build(|| {
        sakuya_connection::kind::driver_before_initial_path::<ClientBridge, _, _>(
            TestClock,
            nitori_hetero::list![start],
            nitori_hetero::list![client_args, (), ()],
            ConnectionPriority::Normal,
        )
    })
}

#[test]
fn crypto_capture_preserves_levels_and_offsets_across_driver_deliveries() {
    let (
        sakuya_connection::kind::BeforeInitialPath {
            driver: mut client, ..
        },
        capture,
    ) = captured_client();
    let (start, server_args) = server_driver_args!(ProtocolParts).into_driver_inputs();
    let mut server = sakuya_connection::kind::driver_with_phases::<ServerBridge, _, _>(
        TestClock,
        nitori_hetero::list![start],
        nitori_hetero::list![server_args, false, ()],
        ConnectionPriority::Normal,
    );

    let write = |client: &mut Driver<ClientBridge>, level, bytes| {
        client
            .operate(
                &sakuya_connection::kind::Open::<CapturedClient, ProtocolParts>::at(),
                |view| {
                    let sender = ViewField::<
                        decl::CryptoSender<decl::CryptoSendBufferOf<CapturedClient>>,
                    >::into_field(view);

                    sender.move_output_to(level);
                    assert!(sender.write(Bytes::from_static(bytes)).is_ok());
                },
            )
            .unwrap()
            .expect("the client is open");
    };
    let deliver = |server: &mut Driver<ServerBridge>| {
        server
            .operate(
                &sakuya_connection::kind::Open::<ServerChoices, ProtocolParts>::at(),
                |view| {
                    let receiver = ViewField::<
                        decl::CryptoReceiver<decl::CryptoReceiveBufferOf<ServerChoices>>,
                    >::into_field(view);
                    capture.deliver(receiver)
                },
            )
            .unwrap()
            .expect("the server open node exists")
    };

    write(&mut client, CryptoLevel::Initial, b"ab");
    assert_eq!(deliver(&mut server), 1);
    write(&mut client, CryptoLevel::Initial, b"cd");
    write(&mut client, CryptoLevel::Handshake, b"ef");
    assert_eq!(deliver(&mut server), 2);
    assert_eq!(deliver(&mut server), 0);

    let first_unsent = client
        .operate(
            &sakuya_connection::kind::Open::<CapturedClient, ProtocolParts>::at(),
            |view| {
                let sender = ViewField::<
                    decl::CryptoSender<decl::CryptoSendBufferOf<CapturedClient>>,
                >::into_field(view);
                sender.first_unsent(CryptoLevel::Initial)
            },
        )
        .unwrap();
    assert_eq!(first_unsent, Some(Some(VarInt::ZERO)));

    server
        .operate(
            &sakuya_connection::kind::Open::<ServerChoices, ProtocolParts>::at(),
            |view| {
                let peer = ViewField::<
                    decl::CryptoReceiver<decl::CryptoReceiveBufferOf<ServerChoices>>,
                >::into_field(view);

                for (level, expected) in [
                    (CryptoLevel::Initial, &b"abcd"[..]),
                    (CryptoLevel::Handshake, &b"ef"[..]),
                ] {
                    if peer.reading() != level {
                        peer.move_input_to(level).unwrap();
                    }
                    let mut bytes = Vec::new();
                    assert_eq!(peer.read_into(&mut bytes), expected.len());
                    assert_eq!(bytes, expected);
                }
            },
        )
        .unwrap()
        .expect("the server open node exists");
}

#[cfg(feature = "test-util")]
mod authenticated_initial {
    use bytes::BytesMut;
    use nitori_driver::{need::EmptyPos, request::NodeRequest};
    use sakuya_connection::{
        dispatch::DispatchFacts,
        kind::{LinkPathStart, LogicalPath},
        part::DriverPart,
        share::SoleLogicalPath,
        v1::{
            events::DropReason,
            input::{
                HeldInput,
                driver::{NextInput, hold_packet, poll_path_input},
            },
            keys::LevelKeys,
            receive::{
                Opening, PacketOutcome, ReceivedPacket,
                packet_driver::{note_peer_connection_id, open_packet},
                process_driver::receive_packet,
            },
        },
    };
    use sakuya_link::{ArrivalFacts, Link};
    use sakuya_var_int::{VarIntField, VarIntWidth};
    use sakuya_wire_v1::{
        connection_id::ConnectionIdLength,
        frame::crypto::{CryptoFrame, codec::write_crypto_frame},
        header::TypeFields,
        packet_number::PacketNumber,
        protected_packet::{Packet, ProtectedPacket, into_packets},
    };

    use super::*;

    #[path = "../../common/protected_initial.rs"]
    mod protected_initial;
    use protected_initial::initial_packet;

    fn peer_handshake_id(driver: &mut Driver<ClientBridge>) -> decl::PeerHandshakeConnectionId {
        driver
            .operate(&KeyAddress::<ClientRoot, ClientRoot>::here(), |view| {
                *ViewField::<decl::PeerHandshakeConnectionId>::field(&view)
            })
            .unwrap()
            .expect("the connection is live")
    }

    fn initial_with_crypto(
        link: &TestLink,
        offset: VarInt,
        data: &[u8],
        corrupt_tag: bool,
    ) -> ReceivedPacket<BytesMut, TestLink> {
        let (packet, arrival) = initial_packet(link, Role::Server, false).into_parts();
        let ProtectedPacket::Initial(header, mut bytes) = packet else {
            panic!("the fixture made an Initial packet");
        };
        let TypeFields::Initial { bounds, .. } = header.fields() else {
            panic!("the fixture made an Initial header");
        };
        let number_at = bounds.packet_number_offset();
        let secrets = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
        let keys = DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.server);
        let truncated = keys.header().remove(&mut bytes, number_at).unwrap();
        let number = truncated.decode(None);
        let payload_at = number_at + truncated.encoded_len().get();
        let payload = keys.packet().open(number, &mut bytes, payload_at).unwrap();

        // Keep the PING and put the CRYPTO frame in the following padding.
        let frame = CryptoFrame::new(
            VarIntField::shortest(offset),
            VarIntWidth::shortest(VarInt::try_from(data.len()).unwrap()),
            data,
        )
        .unwrap();
        write_crypto_frame(&mut &mut payload[1..], frame);

        keys.packet().seal(number, &mut bytes, payload_at).unwrap();
        keys.header().apply(&mut bytes, number_at).unwrap();
        if corrupt_tag {
            *bytes.last_mut().unwrap() ^= 1;
        }
        ReceivedPacket::new(ProtectedPacket::Initial(header, bytes), arrival)
    }

    #[test]
    fn installing_handshake_keys_wakes_the_path_with_a_held_packet() {
        type Path = LogicalPath<CapturedClient, ProtocolParts>;
        let (built, _capture) = captured_client();
        let sakuya_connection::kind::BeforeInitialPath {
            mut driver,
            initial,
        } = built;
        let root = KeyAddress::<ClientRoot, ClientRoot>::here();
        let path = Path::at(SoleLogicalPath);
        driver
            .operate(&root, |view| {
                view.requests.push(NodeRequest::new(
                    root.clone(),
                    initial.path.request(SoleLogicalPath),
                ));
            })
            .unwrap()
            .unwrap();

        let secrets = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
        let keys = LevelKeys {
            send: DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client),
            receive: DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.server),
        };
        const TAG_LEN: usize = 16;
        let number = 7_u32;
        let mut bytes = vec![0xe3]; // v1 Handshake, four-byte packet number
        bytes.extend_from_slice(&VERSION.to_be_bytes());
        for id in [&CLIENT_CID, &SERVER_CID] {
            bytes.push(id.len().try_into().unwrap());
            bytes.extend_from_slice(id);
        }
        bytes.push(u8::try_from(size_of::<u32>() + 1 + TAG_LEN).unwrap());
        let number_at = bytes.len();
        bytes.extend_from_slice(&number.to_be_bytes());
        let payload_at = bytes.len();
        bytes.push(0x01); // PING
        bytes.resize(bytes.len() + TAG_LEN, 0);
        let number = PacketNumber::new(u64::from(number)).unwrap();
        keys.receive
            .packet()
            .seal(number, &mut bytes, payload_at)
            .unwrap();
        keys.receive.header().apply(&mut bytes, number_at).unwrap();
        let Some(Ok(Packet::Protected(packet))) = into_packets(
            BytesMut::from(bytes.as_slice()),
            ConnectionIdLength::new(CLIENT_CID.len()).unwrap(),
        )
        .next() else {
            panic!("the fixture made a protected Handshake packet");
        };
        driver
            .operate(&path, |view| {
                let input =
                    ViewField::<decl::LogicalPathInput<TestLink, TestReceiver>>::into_field(view);

                let arrival = ArrivalFacts::new(TestLink(link()), ms(0), None);
                hold_packet(input, ReceivedPacket::new(packet, arrival).copied());
            })
            .unwrap()
            .unwrap();

        let outer = Outer::new();
        let poll = |driver: &mut Driver<ClientBridge>| {
            outer.poll(&mut std::future::poll_fn(|cx| {
                driver
                    .operate(&path, |view| {
                        let nitori_hetero::list_pat![input, initial, handshake, one_rtt, early, events] =
                            view.into_fields::<nitori_hetero::List![
                                decl::LogicalPathInput<TestLink, TestReceiver>,
                                decl::InitialKeySlot<sakuya_connection::v1::keys::InitialKeys<AwsLcBackend>>,
                                decl::HandshakeKeys<AwsLcBackend>,
                                decl::OneRttKeys<AwsLcBackend, Duration>,
                                v1::keys::ZeroRttSending<AwsLcBackend>,
                                decl::ConnectionEventSink<decl::EventsOf<CapturedClient, ProtocolParts>>,
                            ]>();
                        poll_path_input::<CapturedClient, ProtocolParts, EmptyPos>(
                            nitori_hetero::list![
                                input, &*initial, &*handshake, &*one_rtt, &*early, events,
                            ],
                            cx,
                        )
                    })
                    .unwrap()
                    .unwrap()
            }))
        };
        assert!(poll(&mut driver).is_pending());
        let wakes_before = outer.wakes();
        driver
            .operate_named()
            .install_handshake_keys(&root, |phases| {
                let (_, installed) = phases.next(|handshake| {
                    let _ = handshake.install(keys);
                });
                installed.next(|mut firing| firing.fire(()));
            })
            .unwrap()
            .unwrap();
        assert_eq!(outer.wakes(), wakes_before + 1);

        let Poll::Ready(NextInput::Held(HeldInput::Packet(packet))) = poll(&mut driver) else {
            panic!("the waiting path did not return its held Handshake packet");
        };
        let peer = peer_handshake_id(&mut driver);
        let opened = driver
            .operate(&path, |view| {
                let nitori_hetero::list_pat![
                    initial, handshake, one_rtt, early, received, phases, usage,
                ] = view.into_fields::<nitori_hetero::List![
                    decl::InitialKeySlot<sakuya_connection::v1::keys::InitialKeys<AwsLcBackend>>,
                    decl::HandshakeKeys<AwsLcBackend>,
                    decl::OneRttKeys<AwsLcBackend, Duration>,
                    v1::keys::ZeroRttSending<AwsLcBackend>,
                    decl::PathReceiveJournals<Duration>,
                    decl::KeyPhaseNumbers,
                    decl::AeadUsage,
                ]>();
                open_packet::<CapturedClient, _, EmptyPos>(
                    nitori_hetero::list![
                        &*initial,
                        &*handshake,
                        &*one_rtt,
                        &*early,
                        &*received,
                        &*phases,
                        &peer,
                        usage,
                    ],
                    packet,
                    Some(sakuya_connection::send_strategy::LinkPathRoleKind::Active),
                )
            })
            .unwrap()
            .unwrap()
            .unwrap();
        let Opening::Opened(opened) = opened else {
            panic!("the held packet did not open with the installed keys");
        };
        assert_eq!(opened.number(), number);
    }

    #[test]
    fn the_native_driver_opens_dispatches_and_records_an_initial_once() {
        type Path = LogicalPath<CapturedClient, ProtocolParts>;
        let crypto = b"initial CRYPTO";
        common::events::reset();
        let (built, _capture) = captured_client();
        let sakuya_connection::kind::BeforeInitialPath {
            mut driver,
            initial,
        } = built;
        let root = KeyAddress::<ClientRoot, ClientRoot>::here();
        let path = Path::at(SoleLogicalPath);
        let link = TestLink(link());
        driver
            .operate(&root, |view| {
                view.requests.push(NodeRequest::new(
                    root.clone(),
                    initial.path.request(SoleLogicalPath),
                ));
                view.requests.push(NodeRequest::new(
                    root.clone(),
                    initial.link.request(
                        SoleLogicalPath,
                        link.id().clone(),
                        LinkPathStart {
                            link: link.clone(),
                            role: sakuya_connection::role::LinkPathInitialRole::Active,
                            peer_switched_local_id: false,
                            amplification_prepayment: 0,
                            validation: None,
                            peer_address_may_change: false,
                        },
                    ),
                ));
            })
            .unwrap()
            .unwrap();

        let receive = |driver: &mut Driver<ClientBridge>, packet, permits| {
            driver
                .run_scoped::<Path, sakuya_v1_test_client::ReceiveBatch, _>(&path, |mut needs| {
                    receive_packet::<CapturedClient, ProtocolParts, _, _, _>(
                        &mut needs,
                        packet,
                        |opened| {
                            assert_eq!(opened.level(), EncryptionLevel::Initial);
                            assert_eq!(opened.destination(), cid(&CLIENT_CID));
                            permits
                        },
                    )
                })
                .unwrap()
                .expect("the logical path exists")
                .expect("the protected packet caused no connection error")
        };
        let read_crypto = |driver: &mut Driver<ClientBridge>| {
            driver
                .operate(&root, |view| {
                    let close = ViewField::<
                        decl::CloseReasonRecord<decl::CloseCauseOf<CapturedClient, ProtocolParts>>,
                    >::into_field(view);
                    assert!(!close.is_written());
                })
                .unwrap()
                .expect("the root exists");
            driver
                .operate(
                    &sakuya_connection::kind::Open::<CapturedClient, ProtocolParts>::at(),
                    |view| {
                        let receiver = ViewField::<
                            decl::CryptoReceiver<decl::CryptoReceiveBufferOf<CapturedClient>>,
                        >::into_field(view);
                        assert_eq!(receiver.reading(), CryptoLevel::Initial);
                        let mut bytes = Vec::new();
                        receiver.read_into(&mut bytes);
                        bytes
                    },
                )
                .unwrap()
                .expect("the open node exists")
        };
        let received = || {
            common::events::recorded(Role::Client)
                .into_iter()
                .filter(|event| matches!(event, common::events::Recorded::Received { .. }))
                .collect::<Vec<_>>()
        };
        let initial = || initial_with_crypto(&link, VarInt::ZERO, crypto, false);

        assert!(matches!(
            receive(
                &mut driver,
                initial_with_crypto(&link, VarInt::ZERO, crypto, true),
                true,
            ),
            PacketOutcome::Dropped(DropReason::PayloadNotOpened { .. })
        ));
        assert_eq!(peer_handshake_id(&mut driver).get(), None);
        assert!(read_crypto(&mut driver).is_empty());

        let idle_deadline = |driver: &mut Driver<ClientBridge>| {
            driver
                .operate(
                    &sakuya_connection::kind::Open::<CapturedClient, ProtocolParts>::at(),
                    |view| {
                        let idle_timeout_waker =
                            ViewField::<decl::IdleTimeout<Duration>>::waker(&view);
                        let timers =
                        ViewField::<decl::TimerTable<TestClock, ConnectionPriority>>::into_field(
                            view,
                        );

                        timers.get(&idle_timeout_waker)
                    },
                )
                .unwrap()
                .expect("the connection is open")
        };
        assert_eq!(idle_deadline(&mut driver), None);

        assert!(matches!(
            receive(&mut driver, initial(), false),
            PacketOutcome::Dropped(DropReason::OldLocalAddress)
        ));
        assert_eq!(peer_handshake_id(&mut driver).get(), Some(cid(&SERVER_CID)));
        assert_eq!(idle_deadline(&mut driver), None);
        assert!(read_crypto(&mut driver).is_empty());
        assert!(received().is_empty());

        assert!(matches!(
            receive(&mut driver, initial(), true),
            PacketOutcome::Processed {
                highest_numbered: true,
                non_probing: true
            }
        ));
        assert_eq!(read_crypto(&mut driver).as_slice(), crypto);
        assert_eq!(
            received(),
            [common::events::Recorded::Received {
                level: EncryptionLevel::Initial,
                number: 0,
                whole: true,
            }]
        );
        assert_eq!(idle_deadline(&mut driver), Some(ms(30_000)));

        assert!(matches!(
            receive(
                &mut driver,
                initial_with_crypto(
                    &link,
                    VarInt::try_from(crypto.len()).unwrap(),
                    b"unadmitted",
                    false,
                ),
                true,
            ),
            PacketOutcome::Dropped(DropReason::Duplicate {
                number: PacketNumber::ZERO
            })
        ));
        assert!(read_crypto(&mut driver).is_empty());
    }

    #[path = "both_sides.rs"]
    mod both_sides;
    #[path = "owned_input.rs"]
    mod owned_input;
}
