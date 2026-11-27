//! Move handshake bytes between native drivers without packet protection.

use std::{cell::RefCell, collections::VecDeque, rc::Rc};

use bytes::Bytes;
use frunk_core::{hlist, hlist_pat};
use kasen_handshake::engine::CryptoLevel;
use nitori_driver::{
    driver::Driver,
    need::{Mut, Ref},
    structure::KeyAddress,
};
use sakuya_connection::{
    kind::{Connection, ConnectionPriority},
    part::DriverPartsOf,
    v1::{
        crypto::{
            CryptoReceiveBuffer, CryptoReceiver,
            send::{CryptoSendBuffer, CryptoSender, OffsetMapCryptoSendBuffer},
        },
        state_choices::CryptoReceiveBufferOf,
    },
};
use sakuya_var_int::VarInt;

use super::*;

choices!(
    CapturedClient,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    common::events::RecordingEvents,
    sakuya_connection::send_strategy::ranked::RankedSendStrategy<I>,
    v1::streams::owned::OwnedStreamSetFamily,
    ObservedCryptoSendBuffer
);

type ProtocolParts = HList![v1::Part];
type ClientRoot = Connection<CapturedClient, ProtocolParts>;
type ServerRoot = Connection<ServerChoices, ProtocolParts>;
type ClientParts = DriverPartsOf<CapturedClient, ProtocolParts, ClientBridge>;
type ServerParts = DriverPartsOf<ServerChoices, ProtocolParts, ServerBridge>;

struct ClientBridge;
struct ServerBridge;
#[cfg(not(feature = "test-util"))]
nitori_driver::composition!(impl for ClientBridge: ClientRoot, ClientParts, TestClock, ConnectionPriority);
#[cfg(feature = "test-util")]
nitori_driver::composition!(
    impl for ClientBridge: ClientRoot, ClientParts, TestClock, ConnectionPriority,
    authenticated_initial::ReceiveContributions
);
nitori_driver::composition!(impl for ServerBridge: ServerRoot, ServerParts, TestClock, ConnectionPriority);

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
            peer.receive_frame(frame.level, frame.offset, frame.bytes)
                .expect("the peer can receive this CRYPTO frame");
        }
        count
    }
}

/// A regular send buffer that also records the engine's appended bytes.
pub(super) struct ObservedCryptoSendBuffer {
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

fn captured_client() -> (Driver<ClientBridge>, CryptoCapture) {
    let clock = tls_clock();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID)]);
    let (start, client_args) = args::<CapturedClient, ProtocolParts>(
        HandshakeStart::new(client_engine(&clock, 1), MessageLimits::default()),
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    CryptoCapture::during_build(|| {
        Driver::<ClientBridge>::new(
            TestClock,
            hlist![start],
            hlist![client_args, ()],
            ConnectionPriority::Normal,
        )
    })
}

#[test]
fn crypto_capture_preserves_levels_and_offsets_across_driver_deliveries() {
    type Sender = CryptoSender<ObservedCryptoSendBuffer>;
    type Receiver = CryptoReceiver<CryptoReceiveBufferOf<ServerChoices>>;

    let (mut client, capture) = captured_client();
    let (start, server_args) = server_driver_args!(ProtocolParts).into_driver_inputs();
    let mut server = Driver::<ServerBridge>::new(
        TestClock,
        hlist![start],
        hlist![server_args, ()],
        ConnectionPriority::Normal,
    );

    let write = |client: &mut Driver<ClientBridge>, level, bytes| {
        client
            .operate::<ClientRoot, HList![Mut<Sender>], _, _, _>(
                &KeyAddress::here(),
                |hlist_pat![sender]| {
                    sender.move_output_to(level);
                    assert!(sender.write(Bytes::from_static(bytes)).is_ok());
                },
            )
            .unwrap()
            .expect("the client root exists");
    };
    let deliver = |server: &mut Driver<ServerBridge>| {
        server
            .operate::<ServerRoot, HList![Mut<Receiver>], _, _, _>(
                &KeyAddress::here(),
                |hlist_pat![receiver]| capture.deliver(receiver),
            )
            .unwrap()
            .expect("the server root exists")
    };

    write(&mut client, CryptoLevel::Initial, b"ab");
    assert_eq!(deliver(&mut server), 1);
    write(&mut client, CryptoLevel::Initial, b"cd");
    write(&mut client, CryptoLevel::Handshake, b"ef");
    assert_eq!(deliver(&mut server), 2);
    assert_eq!(deliver(&mut server), 0);

    let first_unsent = client
        .operate::<ClientRoot, HList![Ref<Sender>], _, _, _>(
            &KeyAddress::here(),
            |hlist_pat![sender]| sender.first_unsent(CryptoLevel::Initial),
        )
        .unwrap();
    assert_eq!(first_unsent, Some(Some(VarInt::ZERO)));

    server
        .operate::<ServerRoot, HList![Mut<Receiver>], _, _, _>(
            &KeyAddress::here(),
            |hlist_pat![peer]| {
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
        .expect("the server root exists");
}

#[cfg(feature = "test-util")]
mod authenticated_initial {
    use bytes::BytesMut;
    use nitori_driver::{
        capability::{Contribute, DispatchRun, PartContribution},
        need::{EmptyPos, Pos, Requests, View, WakerOf},
        request::NodeRequest,
    };
    use nitori_driver_timer::TimerTable;
    use sakuya_connection::{
        dispatch::{DispatchFacts, FrameReceivers},
        error::ConnectionErrorOf,
        kind::{ConnectionRequest, LogicalPath},
        part::DriverPart,
        share::{LinkPathIdentifierOf, SoleLogicalPath},
        v1::{
            connection_ids::PeerHandshakeConnectionId,
            events::DropReason,
            idle::IdleTimeout,
            receive::{
                Opening, PacketOutcome, ReceivedPacket,
                dispatch_driver::{DispatchFramesNeeds, dispatch_frames},
                packet_driver::{
                    NotePeerConnectionId, OpenPacketNeeds, note_peer_connection_id, open_packet,
                },
                record_driver::{AdmitPacketNeeds, RecordPacketNeeds, admit_packet, record_packet},
            },
        },
    };
    use sakuya_link::ArrivalFacts;
    use sakuya_wire_v1::{
        connection_id::ConnectionIdLength,
        frame::{FrameRun, FrameType},
        packet_number::PacketNumber,
        protected_packet::{Packet, into_packets},
    };

    use super::*;

    type ObservedPacket =
        DispatchFacts<Duration, LinkPathIdentifierOf<CapturedClient, ProtocolParts>>;

    thread_local! {
        static RECEIVED_FRAMES: RefCell<Vec<FrameType>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) struct ObserveFrames;

    impl Contribute<FrameReceivers> for ObserveFrames {
        type Needs = HNil;
        type Piece<'t> = Self;

        fn assemble<'t, I: Pos>(_: View<'t, HNil, I>) -> Self::Piece<'t> {
            Self
        }
    }

    impl
        DispatchRun<
            FrameReceivers,
            FrameRun<Bytes>,
            (&ObservedPacket, bool),
            Result<(), ConnectionErrorOf<ProtocolParts>>,
        > for ObserveFrames
    {
        fn dispatch_run(
            &mut self,
            run: FrameRun<Bytes>,
            (packet, closing): (&ObservedPacket, bool),
        ) -> Result<(), ConnectionErrorOf<ProtocolParts>> {
            assert_eq!(packet.level(), EncryptionLevel::Initial);
            assert_eq!(*packet.destination(), cid(&CLIENT_CID));
            assert!(!closing);
            RECEIVED_FRAMES.with_borrow_mut(|frames| frames.push(run.frame_type()));
            Ok(())
        }
    }

    pub(super) type ReceiveContributions = HList![
        PartContribution<
            DriverPart<v1::Part, CapturedClient, ProtocolParts>,
            FrameReceivers,
            ObserveFrames,
        >
    ];

    /// Generate an Initial containing a PING and padding. The connection
    /// IDs and packet protection are independent of the CRYPTO relay.
    fn initial_packet(
        link: &TestLink,
        sender: Role,
        corrupt_tag: bool,
    ) -> ReceivedPacket<BytesMut, TestLink> {
        const PACKET_NUMBER_LEN: usize = 4;
        const TAG_LEN: usize = 16;
        let secrets = InitialSecrets::derive(&RingBackend, &cid(&CLIENT_DCID));
        let (dcid, scid, secret) = match sender {
            Role::Client => (&CLIENT_DCID, &CLIENT_CID, &secrets.client),
            Role::Server => (&CLIENT_CID, &SERVER_CID, &secrets.server),
        };
        let keys = DirectionKeys::derive(&RingBackend, INITIAL_AEAD, secret);
        let mut packet = vec![0xc3];
        packet.extend_from_slice(&VERSION.to_be_bytes());
        packet.push(dcid.len().try_into().unwrap());
        packet.extend_from_slice(dcid);
        packet.push(scid.len().try_into().unwrap());
        packet.extend_from_slice(scid);
        packet.push(0); // no token
        let length = u16::try_from(MIN_DATAGRAM_SIZE - packet.len() - size_of::<u16>()).unwrap();
        packet.extend_from_slice(&(0x4000 | length).to_be_bytes());
        let packet_number_at = packet.len();
        packet.extend_from_slice(&[0; PACKET_NUMBER_LEN]);
        packet.push(0x01); // PING
        packet.resize(MIN_DATAGRAM_SIZE, 0);
        keys.packet
            .seal(
                PacketNumber::ZERO,
                &mut packet,
                packet_number_at + PACKET_NUMBER_LEN,
            )
            .unwrap();
        keys.header.apply(&mut packet, packet_number_at).unwrap();
        if corrupt_tag {
            *packet.last_mut().expect("a tag") ^= 1;
        }

        let short_dcid_len = ConnectionIdLength::new(dcid.len()).unwrap();
        let Some(Ok(Packet::Protected(protected))) =
            into_packets(BytesMut::from(packet.as_slice()), short_dcid_len).next()
        else {
            panic!("the fixture made a protected Initial");
        };
        assert!(usize::from(length) > PACKET_NUMBER_LEN + TAG_LEN);
        ReceivedPacket::new(protected, ArrivalFacts::new(link.clone(), ms(0), None))
    }

    #[test]
    fn the_native_driver_opens_dispatches_and_records_an_initial_once() {
        type Path = LogicalPath<CapturedClient, ProtocolParts>;
        let (mut driver, _capture) = captured_client();
        let root = KeyAddress::<ClientRoot, ClientRoot>::here();
        let path = KeyAddress::<ClientRoot, ClientRoot>::child::<Path, _>(SoleLogicalPath);
        driver
            .operate::<ClientRoot, HList![Requests<NodeRequest<ClientRoot, ClientRoot>>], _, _, _>(
                &root,
                |hlist_pat![requests]| {
                    requests.push(NodeRequest::new(
                        root.clone(),
                        ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                    ));
                },
            )
            .unwrap()
            .unwrap();

        let link = TestLink(link());
        let open = |driver: &mut Driver<ClientBridge>, corrupt_tag| {
            driver
                .operate::<Path, OpenPacketNeeds<CapturedClient>, _, _, _>(&path, |needs| {
                    open_packet::<CapturedClient, _, EmptyPos>(
                        needs,
                        initial_packet(&link, Role::Server, corrupt_tag),
                        Some(LinkPathRole::Active),
                    )
                })
                .unwrap()
                .expect("the logical path exists")
                .expect("the integrity limit has not been reached")
        };
        let peer_id = |driver: &mut Driver<ClientBridge>| {
            driver
                .operate::<ClientRoot, HList![Ref<PeerHandshakeConnectionId>], _, _, _>(
                    &root,
                    |hlist_pat![peer]| peer.get(),
                )
                .unwrap()
                .expect("the root exists")
        };

        assert!(matches!(
            open(&mut driver, true),
            Opening::Done(PacketOutcome::Dropped(DropReason::PayloadNotOpened { .. }))
        ));
        assert_eq!(peer_id(&mut driver), None);
        let Opening::Opened(opened) = open(&mut driver, false) else {
            panic!("the server's valid Initial did not open");
        };
        driver
            .operate::<Path, NotePeerConnectionId<CapturedClient>, _, _, _>(&path, |needs| {
                note_peer_connection_id::<CapturedClient, _>(needs, &opened);
            })
            .unwrap()
            .expect("the logical path exists");
        assert_eq!(peer_id(&mut driver), Some(cid(&SERVER_CID)));

        type IdleTimer = IdleTimeout<Duration>;
        type Timers = TimerTable<TestClock, ConnectionPriority>;
        let idle_deadline = |driver: &mut Driver<ClientBridge>| {
            driver
                .operate::<ClientRoot, HList![Ref<Timers>, WakerOf<IdleTimer>], _, _, _>(
                    &root,
                    |hlist_pat![timers, idle]| timers.get(&idle),
                )
                .unwrap()
                .expect("the root exists")
        };
        assert_eq!(idle_deadline(&mut driver), None);

        let admission = driver
            .operate::<Path, AdmitPacketNeeds<CapturedClient>, _, _, _>(&path, |journals| {
                admit_packet(journals, &opened)
            })
            .unwrap()
            .expect("the logical path exists")
            .expect("the packet number is new");

        RECEIVED_FRAMES.with_borrow_mut(Vec::clear);
        type Dispatch = DispatchFramesNeeds<CapturedClient, ProtocolParts, ClientBridge>;
        let facts = driver
            .operate::<Path, Dispatch, _, _, _>(&path, |needs| {
                dispatch_frames::<CapturedClient, ProtocolParts, ClientBridge, _, _, _>(
                    needs,
                    &opened,
                    &SoleLogicalPath,
                    false,
                )
            })
            .unwrap()
            .expect("the logical path exists")
            .expect("the frames were permitted")
            .expect("the path is not closing");
        RECEIVED_FRAMES.with_borrow(|frames| {
            assert_eq!(frames.as_slice(), &[FrameType::Ping, FrameType::Padding]);
        });
        assert!(!facts.is_empty());
        assert!(facts.is_ack_eliciting());
        assert!(facts.is_non_probing());

        let highest = driver
            .operate::<Path, RecordPacketNeeds<CapturedClient, ProtocolParts>, _, _, _>(
                &path,
                |needs| {
                    record_packet::<CapturedClient, ProtocolParts, _>(
                        needs, &opened, admission, &facts,
                    )
                },
            )
            .unwrap();
        assert_eq!(highest, Some(true));
        assert_eq!(idle_deadline(&mut driver), Some(ms(30_000)));

        let Opening::Opened(repeated) = open(&mut driver, false) else {
            panic!("the repeated packet still opens");
        };
        let repeated = driver
            .operate::<Path, AdmitPacketNeeds<CapturedClient>, _, _, _>(&path, |journals| {
                admit_packet(journals, &repeated)
            })
            .unwrap();
        assert!(matches!(
            repeated,
            Some(Err(DropReason::Duplicate {
                number: PacketNumber::ZERO
            }))
        ));
    }

    mod both_sides {
        use frunk_core::indices::{Here, There};
        use nitori_driver::structure::Share;
        use sakuya_connection::{
            kind::Established,
            part::ConnectionPart,
            start::PartStart,
            v1::{
                advancing::{
                    ConnectionExporter, client_driver::RunClientHandshake,
                    server_driver::RunServerHandshake,
                },
                application_handles::connection::{ConnectionHandleStateOf, ExporterOf},
                close::CloseReasonRecord,
                confirmation::HandshakeConfirmation,
                handshake_done::HandshakeDoneSource,
                keys::{HandshakeKeys, OneRttKeys},
                parameters::NoParameters,
            },
        };

        use super::*;

        choices!(
            CapturedServer,
            v1::Server<ServerEngine, common::TestNewTokenIssuer>,
            common::events::RecordingEvents,
            sakuya_connection::send_strategy::ranked::RankedSendStrategy<I>,
            v1::streams::owned::OwnedStreamSetFamily,
            ObservedCryptoSendBuffer
        );

        type P = HList![v1::Part, watch::Part];
        type Client = Connection<CapturedClient, P>;
        type Server = Connection<CapturedServer, P>;
        type ClientPath = LogicalPath<CapturedClient, P>;
        type ServerPath = LogicalPath<CapturedServer, P>;
        type ClientLayer = Established<CapturedClient, P>;
        type ServerLayer = Established<CapturedServer, P>;

        type Next2<I> = There<There<I>>;
        type Next4<I> = Next2<Next2<I>>;
        type Next8<I> = Next4<Next4<I>>;
        type MaxUdp = Next2<There<Here>>;
        type MaxAck = Next8<Next2<There<Here>>>;
        type Slot14 = Next8<Next4<Next2<Here>>>;
        type InitialSource = There<Slot14>;
        type RetrySource = There<InitialSource>;
        type Check = HList![
            ((
                Slot14,
                Next4<Here>,
                Next4<There<Here>>,
                Next4<Next2<Here>>,
                Next4<Next2<There<Here>>>,
                Next8<Here>,
                Next8<There<Here>>,
            ),),
            NoParameters
        ];
        type ClientCall = RunClientHandshake<
            CapturedClient,
            P,
            Here,
            InitialSource,
            Here,
            RetrySource,
            MaxUdp,
            MaxAck,
            Check,
        >;
        type ServerCall = RunServerHandshake<
            CapturedServer,
            P,
            Here,
            InitialSource,
            common::TestNewTokenIssuer,
            MaxUdp,
            MaxAck,
        >;

        impl PartStart<CapturedClient, P> for watch::Part {}
        impl PartStart<CapturedServer, P> for watch::Part {}
        impl<L> ConnectionPart<CapturedClient, P, L> for watch::Part {
            type Args = ();
            type Shares = HList![Share<Client, HNil, HList![ClientCall]>];
        }
        impl<L> ConnectionPart<CapturedServer, P, L> for watch::Part {
            type Args = ();
            type Shares = HList![Share<Server, HNil, HList![ServerCall]>];
        }

        struct ClientRun;
        struct ServerRun;
        type ClientParts = DriverPartsOf<CapturedClient, P, ClientRun>;
        type ServerParts = DriverPartsOf<CapturedServer, P, ServerRun>;
        nitori_driver::composition!(impl for ClientRun: Client, ClientParts, TestClock, ConnectionPriority);
        nitori_driver::composition!(impl for ServerRun: Server, ServerParts, TestClock, ConnectionPriority);

        macro_rules! learn_initial {
            ($driver:expr, $root:ty, $path:ty, $choices:ty, $link:expr, $sender:expr) => {{
                let root = KeyAddress::<$root, $root>::here();
                let path = KeyAddress::<$root, $root>::child::<$path, _>(SoleLogicalPath);
                $driver
                    .operate::<$root, HList![Requests<NodeRequest<$root, $root>>], _, _, _>(
                        &root,
                        |hlist_pat![requests]| {
                            requests.push(NodeRequest::new(
                                root.clone(),
                                ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                            ))
                        },
                    )
                    .unwrap()
                    .unwrap();
                let result = $driver
                    .operate::<$path, OpenPacketNeeds<$choices>, _, _, _>(&path, |needs| {
                        open_packet::<$choices, _, EmptyPos>(
                            needs,
                            initial_packet($link, $sender, false),
                            Some(LinkPathRole::Active),
                        )
                    })
                    .unwrap()
                    .unwrap()
                    .unwrap();
                let Opening::Opened(opened) = result else {
                    panic!("the peer's Initial did not open");
                };
                $driver
                    .operate::<$path, NotePeerConnectionId<$choices>, _, _, _>(&path, |needs| {
                        note_peer_connection_id::<$choices, _>(needs, &opened)
                    })
                    .unwrap()
                    .unwrap();
            }};
        }

        macro_rules! transfer {
            ($capture:expr, $driver:expr, $root:ty, $choices:ty) => {{
                type Receiver = CryptoReceiver<CryptoReceiveBufferOf<$choices>>;
                $driver
                    .operate::<$root, Mut<Receiver>, _, _, _>(&KeyAddress::here(), |receiver| {
                        $capture.deliver(receiver)
                    })
                    .unwrap()
                    .expect("the peer root exists")
            }};
        }

        macro_rules! completed {
            ($driver:expr, $root:ty, $choices:ty) => {
                $driver
                    .operate::<$root, HList![
                        Ref<OneRttKeys<RingBackend, Duration>>,
                        Ref<ConnectionExporter<ExporterOf<$choices>>>,
                        Ref<ConnectionHandleStateOf<$choices, P>>,
                        Ref<CloseReasonRecord<CloseCauseOf<$choices, P>>>,
                    ], _, _, _>(
                        &KeyAddress::here(),
                        |hlist_pat![keys, exporter, handle, closed]| {
                            assert!(
                                !closed.is_written(),
                                "handshake closed: {:?}",
                                closed.reason()
                            );
                            matches!(keys, OneRttKeys::Live(_))
                                && exporter.exporter().is_some()
                                && handle.latest_layer().is_some()
                        },
                    )
                    .unwrap()
                    .unwrap()
            };
        }

        #[test]
        fn native_client_and_server_complete_their_handshake_through_the_crypto_bridge() {
            common::reset_links();
            advance_to(ms(0));
            let clock = tls_clock();
            let (client_routing, client_receiver) =
                Routing::new(&[cid(&CLIENT_DCID), cid(&CLIENT_CID)]);
            let (client_start, client_args) = args::<CapturedClient, P>(
                HandshakeStart::new(client_engine(&clock, 1), MessageLimits::default()),
                ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
                AddressValidation::Validated,
                client_capacities(),
                FirstFlight::Datagrams(Vec::new()),
                client_receiver,
                &client_routing,
                first_local(&CLIENT_CID, 0xc1),
            )
            .into_driver_inputs();
            let (mut client, client_capture) = CryptoCapture::during_build(|| {
                Driver::<ClientRun>::new(
                    TestClock,
                    hlist![client_start, ()],
                    hlist![client_args, (), ()],
                    ConnectionPriority::Normal,
                )
            });
            let (server_routing, server_receiver) =
                Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
            let (server_start, server_args) = args::<CapturedServer, P>(
                HandshakeStart::new(server_engine(&clock), MessageLimits::default()),
                v1::new_token::ServerOnlyStart::new(common::TestNewTokenIssuer),
                AddressValidation::NotValidated,
                server_capacities(),
                FirstFlight::Datagrams(Vec::new()),
                server_receiver,
                &server_routing,
                first_local(&SERVER_CID, 0x5e),
            )
            .into_driver_inputs();
            let (mut server, server_capture) = CryptoCapture::during_build(|| {
                Driver::<ServerRun>::new(
                    TestClock,
                    hlist![server_start, ()],
                    hlist![server_args, (), ()],
                    ConnectionPriority::Normal,
                )
            });

            let link = TestLink(link());
            learn_initial!(
                server,
                Server,
                ServerPath,
                CapturedServer,
                &link,
                Role::Client
            );
            let client_outer = Outer::new();
            let server_outer = Outer::new();
            assert!(client_outer.poll(&mut client).is_pending());
            assert!(transfer!(client_capture, server, Server, CapturedServer) > 0);
            assert!(server_outer.poll(&mut server).is_pending());
            learn_initial!(
                client,
                Client,
                ClientPath,
                CapturedClient,
                &link,
                Role::Server
            );
            assert!(transfer!(server_capture, client, Client, CapturedClient) > 0);

            assert!(client_outer.poll(&mut client).is_pending());
            assert!(transfer!(client_capture, server, Server, CapturedServer) > 0);
            assert!(server_outer.poll(&mut server).is_pending());
            transfer!(server_capture, client, Client, CapturedClient);
            assert!(client_outer.poll(&mut client).is_pending());

            assert!(completed!(client, Client, CapturedClient));
            assert!(completed!(server, Server, CapturedServer));
            let client_layer = KeyAddress::<Client, Client>::child::<ClientLayer, _>(());
            let server_layer = KeyAddress::<Server, Server>::child::<ServerLayer, _>(());
            assert_eq!(
                client.operate::<ClientLayer, HNil, _, _, _>(&client_layer, |_| ()),
                Ok(Some(()))
            );
            assert_eq!(
                server.operate::<ServerLayer, HNil, _, _, _>(&server_layer, |_| ()),
                Ok(Some(()))
            );

            server
                .operate::<Server, HList![
                    Ref<HandshakeConfirmation>,
                    Ref<HandshakeDoneSource>,
                    Ref<HandshakeKeys<RingBackend>>,
                    Ref<CryptoSender<ObservedCryptoSendBuffer>>,
                ], _, _, _>(
                    &KeyAddress::here(),
                    |hlist_pat![confirmed, done, keys, sender]| {
                        assert_eq!(*confirmed, HandshakeConfirmation::Confirmed);
                        assert!(done.is_waiting());
                        assert!(matches!(keys, HandshakeKeys::Discarded));
                        assert!(sender.is_discarded(CryptoLevel::Handshake));
                    },
                )
                .unwrap()
                .unwrap();
        }
    }
}
