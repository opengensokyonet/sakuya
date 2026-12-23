//! Build and update the reliable stream set through the driver's tree.

use core::{marker::PhantomData, num::NonZeroUsize};
use std::task::Poll;

use bytes::Bytes;
use kasen_handshake::{message::MessageLimits, role};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{
    driver::{Driver, ViewField},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_io::ReadChunkHostExt as _;
use sakuya_connection::{
    clock::ConnectionChoices,
    dispatch::{DispatchFacts, ReceivedProtection},
    error::ConnectionErrorOf,
    kind::{Connection, ConnectionPriority, ConnectionRequest},
    share::SoleLogicalPath,
    v1::{
        self, CloseCauseOf,
        advancing::phases::{ParameterInputs, ResumptionInputs},
        amplification::AddressValidation,
        application_handles::{
            established_layer::TryOpenStreamError, stream::StreamWriter,
            stream_layer::ApplicationStreams,
        },
        close::CloseReasonRecord,
        first_flight::{FirstFlight, FirstFlightReadState},
        new_token::ServerOnlyStart,
        parameters::{LocalTransportParameters, PeerTransportParameters, ResumingParameters},
        send::SendTypes,
        send_planning::PublisherOf,
        streams::{
            StreamSet, StreamsOf,
            locked::LockedStreamSetFamily,
            native_set::{StreamSetPositions, peer_reset_support::PeerResetSupport as _},
        },
    },
};
use sakuya_connection_handshake::first_flight::read_first_flight;
use sakuya_connection_reset_stream_at::{
    self as reset_stream_at, ReliableStreamResets, ResetAtError, ResetStreamAt as _,
    ResetStreamAtChoices,
};
use sakuya_recovery_v1::receive_journals::MaxAckRanges;
use sakuya_stream_v1::receive::read::ReadError;
use sakuya_test_support::lent_layer::LentLayer;
use sakuya_var_int::{VarInt, VarIntField};
use sakuya_wire::parts::{List, list, uninject};
use sakuya_wire_reset_stream_at::{
    ResetStreamAt, ResetStreamAtFrame, codec::write_reset_stream_at_frame,
};
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    encryption_level::EncryptionLevel,
    frame::{
        set::Frames,
        stream::{StreamFrame, codec::write_stream_frame},
    },
    role::Role,
    stream_count::StreamCount,
    stream_id::StreamId,
    transport_parameters::{
        TransportParameterSlots, TransportParameters, codec::write_transport_parameters,
        integer::InitialMaxStreamsBidi,
    },
};

use crate::fixtures::{
    CLIENT_DCID, Routing, SERVER_CID, ServerConfiguration, args, arrived, cid,
    client_configuration, first_local, link, poll_now, server_capacities, server_configuration,
    tls_clock,
};
use crate::{client, common, extension_args::extension_args};
use common::{Outer, TestClock, TestLink, TestReceiver, advance_to, ms};

#[macro_use]
#[path = "native_set/native_composition.rs"]
mod native_composition;
#[path = "native_set/build.rs"]
mod build;
#[path = "native_set/refresh.rs"]
mod refresh;

choices!(
    pub ServerChoices,
    v1::Server<ServerConfiguration, common::TestNewTokenIssuer>,
    common::events::RecordingEvents,
    sakuya_connection::send_strategy::ranked::RankedSendStrategy<I>,
    LockedStreamSetFamily
);

impl ResetStreamAtChoices for ServerChoices {}

struct HandshakeServer;
sakuya_connection::composition!(
    impl for HandshakeServer: server ServerChoices, [v1::Part, reset_stream_at::Part]
);

macro_rules! native_stream_set {
    ($name:ident, [$first:ty, $second:ty], $start_var:ident,
        [$($start:expr),*], [$($args:expr),*], $v1:ident, $extension:ident) => {
        #[allow(
            clippy::type_complexity,
            clippy::too_many_arguments,
            reason = "composition! generates the constructors and concrete loan types"
        )]
        mod $name {
            use super::*;

            type Parts = List![$first, $second];
            type Root = Connection<ServerChoices, Parts>;
            type Layer = kind::Established<ServerChoices, Parts>;
            type Path = kind::LogicalPath<ServerChoices, Parts>;
            type Peer = PeerTransportParameters<TransportParameterSlots<Parts>>;
            type Lent<'a> = LentLayer<
                'a,
                StreamsOf<ServerChoices, Parts>,
                PublisherOf<ServerChoices, Parts>,
                CloseCauseOf<ServerChoices, Parts>,
            >;
            type Intent = <Parts as StreamSetPositions>::Intent;
            type Streams = StreamsOf<ServerChoices, Parts>;
            type Writer = StreamWriter<
                <Streams as ApplicationStreams<Lent<'static>, Intent, role::Server>>::SendStream,
            >;
            type Reader =
                <Streams as ApplicationStreams<Lent<'static>, Intent, role::Server>>::ReceiveStream;

            pub struct DriverChoices;
            native_reset_composition!(ServerChoices, Parts, $name);

            fn server_arguments(
                preread: Option<&common::TestLinkId>,
            ) -> v1::ConnectionArgs<ServerChoices, Parts> {
                let client_dcid = cid(&CLIENT_DCID);
                let (routing, mut receiver) = Routing::new(&[client_dcid, cid(&SERVER_CID)]);
                let limits = MessageLimits::default();
                let first_flight = if let Some(server_link) = preread {
                    common::reset_links();
                    advance_to(ms(0));
                    let (client_routing, client_receiver) = Routing::new(&[client_dcid]);
                    let started = client::start(
                        true,
                        TestLink(link()),
                        client_receiver,
                        &client_routing,
                    );
                    let mut client = sakuya_test_support::driving::Direct::new(started, client_configuration(&tls_clock(), 1));
                    assert!(Outer::new().poll(&mut client).is_pending());
                    let sent = common::take_sent();
                    assert!(!sent.is_empty(), "the client sends its first flight");
                    let mut read = FirstFlightReadState::<ServerChoices>::new(
                        &AwsLcBackend,
                        &client_dcid,
                        &server_capacities(),
                        MaxAckRanges::DEFAULT,
                        16,
                        64 << 10,
                    );
                    let datagrams = sent
                        .into_iter()
                        .map(|(_, payload)| arrived(payload, server_link));
                    assert!(matches!(
                        poll_now(read_first_flight::<ServerChoices, Parts, _, _>(
                            &mut read,
                            datagrams,
                            &mut receiver,
                            limits,
                        )),
                        Poll::Ready(Ok(()))
                    ));
                    FirstFlight::Read(read)
                } else {
                    FirstFlight::Datagrams(Vec::new())
                };
                args(
                    ServerOnlyStart::new(common::TestNewTokenIssuer),
                    AddressValidation::NotValidated,
                    server_capacities(),
                    first_flight,
                    receiver,
                    &routing,
                    first_local(&SERVER_CID, 0x5e),
                )
            }

            fn driver(announce_reset: bool) -> Driver<DriverChoices> {
                driver_with_args(announce_reset, server_arguments(None)).driver
            }

            fn driver_with_args(
                announce_reset: bool,
                args: v1::ConnectionArgs<ServerChoices, Parts>,
            ) -> sakuya_connection::kind::BeforeInitialPath<DriverChoices, ServerChoices, Parts> {
                let ($start_var, $v1) = args.into_driver_inputs();
                let $extension = extension_args(announce_reset);
                sakuya_connection::kind::driver_before_initial_path::<DriverChoices, _, _>(TestClock, list![$($start),*], list![$($args),*, ()], ConnectionPriority::Normal)
            }

            struct Fixture {
                driver: Driver<DriverChoices>,
            }

            impl Fixture {
                fn new() -> Self {
                    Self { driver: driver(false) }
                }

                fn establish(&mut self) {
                    let root = KeyAddress::<Root, Root>::here();
                    self.driver
                        .operate(&root, |RootView { requests, .. }| {
                            requests.push(NodeRequest::new(root.clone(), ConnectionRequest::test_add_established()));
                        })
                        .unwrap()
                        .unwrap();
                }

                fn parameters(supports: bool, count: u64) -> TransportParameterSlots<Parts> {
                    let mut parameters = TransportParameters::<Vec<u8>, Parts>::new();
                    if supports {
                        parameters.set(ResetStreamAt);
                    }
                    parameters.set(InitialMaxStreamsBidi::new(StreamCount::new(count).unwrap()));
                    parameters.known
                }

                fn change_peer(&mut self, change: impl FnOnce(&mut Peer) -> bool) {
                    self.driver
                        .run_scoped::<_, ChangePeerParameters, _>(
                            &kind::Open::<ServerChoices, Parts>::at(),
                            |sequence| {
                                let (changed, notify) = sequence.next(change);
                                if changed {
                                    notify.next(|mut firing| firing.fire(()));
                                }
                            },
                        )
                        .unwrap()
                        .unwrap();
                }

                fn remember(&mut self, supports: bool, count: u64) {
                    self.change_peer(|peer| {
                        let _ = peer.remember(Self::parameters(supports, count));
                        true
                    });
                }

                fn receive(&mut self, supports: bool, count: u64, known: bool) {
                    self.change_peer(|peer| {
                        let notify = peer.receive(Self::parameters(supports, count)).is_some();
                        assert_eq!(notify, known);
                        notify
                    });
                }

                fn settle_received(&mut self) {
                    self.change_peer(|peer| {
                        assert!(peer.settle_received().is_some());
                        true
                    });
                }

                fn with_streams<R>(
                    &mut self,
                    op: impl FnOnce(
                        &mut StreamsOf<ServerChoices, Parts>,
                        &mut PublisherOf<ServerChoices, Parts>,
                    ) -> R,
                ) -> R {
                    let layer = Layer::at();
                    self.driver
                        .operate(
                            &layer,
                            |view| {
                                let list_pat![stream_set, publisher] = view.into_fields::<List![
                                    DriverStreamSetOf<Choices, Protocol>,
                                    SendStrategyPublisher<PublisherOf<Choices, Protocol>>,
                                ]>();
                                op(stream_set.streams_mut(), publisher.publisher_mut())
                            },
                        )
                        .unwrap()
                        .unwrap()
                }

                /// Accept the peer's stream 0, which has arrived.
                fn accept_bidi(&mut self) -> (Writer, Reader) {
                    self.with_streams(|streams, publisher| {
                        let Poll::Ready(Ok(stream)) = poll_now(
                            Lent::over(streams, publisher).accept_bi::<Intent, role::Server>(),
                        ) else {
                            panic!("the peer opened a stream");
                        };
                        assert_eq!(stream.0.stream_id(), StreamId::from(VarInt::ZERO));
                        stream
                    })
                }

                fn accept_peer_bidi(&mut self) -> (Writer, Reader) {
                    self.with_streams(|streams, publisher| {
                        let id = StreamId::from(VarInt::from_u32(0));
                        let frame = StreamFrame::new(
                            sakuya_var_int::VarIntField::shortest(id), None, &b"x"[..], false,
                        ).unwrap().into_without_length();
                        StreamSet::<
                            CloseCauseOf<ServerChoices, Parts>,
                            SendTypes<ServerChoices, Parts>,
                            ReliableStreamResets,
                        >::on_stream_frame(
                            streams, publisher, EncryptionLevel::OneRtt, frame.into(),
                        )
                        .unwrap();
                    });
                    self.accept_bidi()
                }

                fn peer_supports_reset_stream_at(&mut self) -> bool {
                    self.with_streams(|streams, _| streams.peer_reset_support().is_some())
                }

                fn open_bidi(
                    &mut self,
                ) -> Result<(Writer, Reader), TryOpenStreamError<CloseCauseOf<ServerChoices, Parts>>> {
                    self.with_streams(|streams, publisher| {
                        Lent::over(streams, publisher).try_open_bi::<Intent, role::Server>()
                    })
                }
            }

            fn reset_at(
                writer: &mut Writer,
            ) -> Result<(), ResetAtError<CloseCauseOf<ServerChoices, Parts>>> {
                writer.reset_at(ApplicationErrorCode::new(VarInt::from_u32(7)), VarInt::ZERO)
            }

            #[test]
            fn the_formal_handshake_writes_the_reset_stream_at_parameter() {
                use sakuya_connection::connection_driver::ConnectionComposition;
                let server_link = link();
                let $v1 = server_arguments(Some(&server_link));
                let $extension = extension_args(true);
                let started = HandshakeServer::connection(
                    TestClock, list![$($args),*], SoleLogicalPath, TestLink(server_link),
                );
                let mut driver = sakuya_test_support::driving::Direct::new(started, server_configuration(&tls_clock()));
                let open = sakuya_connection::kind::Open::<ServerChoices, Parts>::at();
                driver.operate(&open, |view| {
                    assert!(ViewField::<
                        LocalTransportParameters<sakuya_connection_reset_stream_at::Part>,
                    >::into_field(view).sent().is_none());
                }).unwrap().unwrap();
                assert!(Outer::new().poll(&mut driver).is_pending());
                driver.operate(&open, |view| {
                    let nitori_driver::nitori_hetero::list_pat![local, closed] = view.into_fields::<List![
                        LocalTransportParameters<sakuya_connection_reset_stream_at::Part>,
                        CloseReasonRecord<CloseCauseOf<ServerChoices, Parts>>,
                    ]>();
                    assert!(!closed.is_written(), "server closed: {:?}", closed.reason());
                    assert_eq!(local.sent(), Some(&list![Some(ResetStreamAt)]));
                }).unwrap().unwrap();
            }

            #[test]
            fn zero_rtt_requires_both_parts_to_keep_their_remembered_parameters() {
                for (announce_reset, remembered_streams, accepted) in
                    [(true, 4, true), (true, 5, false), (false, 4, false)]
                {
                    let mut driver = driver(announce_reset);
                    let mut remembered = TransportParameters::<Bytes, Parts>::new();
                    remembered.known = Fixture::parameters(true, remembered_streams);
                    let mut encoded = Vec::new();
                    write_transport_parameters(&mut encoded, remembered, Role::Server).unwrap();
                    let encoded = Bytes::from(encoded);
                    let mut resuming = ResumingParameters::new(&encoded, None);
                    driver
                        .run_scoped::<_, HandshakeAccessPlan, _>(&sakuya_connection::kind::Open::<ServerChoices, Parts>::at(), |mut batch| {
                            batch.resume_parameters(&mut resuming);
                        })
                        .unwrap()
                        .unwrap();
                    assert_eq!(resuming.accepted(), accepted);
                }
            }

            #[test]
            fn reset_stream_at_is_received_only_after_the_local_parameter_is_sent() {
                let root = KeyAddress::<Root, Root>::here();
                let path = Path::at(SoleLogicalPath);
                let sakuya_connection::kind::BeforeInitialPath { driver, initial } =
                    driver_with_args(true, server_arguments(None));
                let mut fixture = Fixture { driver };
                fixture.driver
                    .operate(
                        &root, |RootView { requests, .. }| requests.push(NodeRequest::new(
                            root.clone(), initial.path.request(SoleLogicalPath),
                        )),
                    )
                    .unwrap()
                    .unwrap();

                let facts = DispatchFacts::new(
                    ReceivedProtection::OneRtt { key_generation: 0 },
                    cid(&SERVER_CID), ms(0), link(),
                );
                let dispatch = |fixture: &mut Fixture,
                                bytes: &[u8],
                                closing|
                 -> Result<(), ConnectionErrorOf<Parts>> {
                    Frames::new(bytes, PhantomData::<Parts>).try_for_each(|frame| {
                        fixture.driver
                            .run_scoped::<Path, DispatchResetFrames, _>(&path, |mut loan| {
                                loan.dispatch(frame.unwrap(), (&facts, closing))
                            })
                            .unwrap()
                            .unwrap()
                    })
                };
                let stream = StreamId::from(VarInt::ZERO);
                let code = ApplicationErrorCode::new(VarInt::from_u32(7));
                let reliable_size = VarInt::from_u32(2);
                let final_size = VarInt::from_u32(4);
                let reset = ResetStreamAtFrame::new(
                    VarIntField::shortest(stream),
                    VarIntField::shortest(code),
                    VarIntField::shortest(final_size),
                    VarIntField::shortest(reliable_size),
                )
                .unwrap();
                let mut bytes = Vec::new();
                write_reset_stream_at_frame(&mut bytes, reset);
                let reset = Bytes::from(bytes);
                let error = dispatch(&mut fixture, &reset, false).unwrap_err();
                assert!(matches!(
                    uninject::<reset_stream_at::ResetStreamAtConnectionErrorOf<Parts>, _, _>(error.0),
                    Ok(reset_stream_at::ConnectionError::NotAnnounced)
                ));

                let written = fixture.driver
                    .run_scoped::<_, HandshakeAccessPlan, _>(&sakuya_connection::kind::Open::<ServerChoices, Parts>::at(), |mut batch| {
                        batch.write_parameters()
                    })
                    .unwrap()
                    .unwrap();
                assert!(written.published);
                let mut parameters = TransportParameters::<Vec<u8>, Parts>::new();
                parameters.known = written.slots;
                assert_eq!(parameters.get::<ResetStreamAt, _>(), Some(&ResetStreamAt));
                assert_eq!(
                    parameters.get::<InitialMaxStreamsBidi, _>(),
                    Some(&InitialMaxStreamsBidi::new(StreamCount::new(4).unwrap())),
                );
                fixture.driver
                    .operate(&sakuya_connection::kind::Open::<ServerChoices, Parts>::at(), |view| {
                        let local = ViewField::<
                            LocalTransportParameters<sakuya_connection_reset_stream_at::Part>,
                        >::into_field(view);
                        assert_eq!(local.sent(), Some(&list![Some(ResetStreamAt)]));
                    })
                    .unwrap()
                    .unwrap();
                let error = dispatch(&mut fixture, &reset, false).unwrap_err();
                assert!(matches!(
                    uninject::<reset_stream_at::ResetStreamAtConnectionErrorOf<Parts>, _, _>(error.0),
                    Ok(reset_stream_at::ConnectionError::NoEstablishedLayer)
                ));
                dispatch(&mut fixture, &reset, true).unwrap();

                fixture.establish();
                let prefix = b"ok";
                let data = StreamFrame::new(
                    VarIntField::shortest(stream), None, &prefix[..], false,
                )
                .unwrap()
                .into_without_length()
                .into();
                let mut bytes = reset.to_vec();
                write_stream_frame(&mut bytes, data);
                dispatch(&mut fixture, &bytes, false).unwrap();

                let (_writer, mut reader) = fixture.accept_bidi();
                let maximum = NonZeroUsize::new(64).unwrap();
                let Poll::Ready(Ok(Some(read))) = poll_now(reader.read_chunk_unpin(maximum)) else {
                    panic!("the data below the reliable size is read");
                };
                assert_eq!(&read.chunk[..], prefix);
                let Poll::Ready(Err(ReadError::Reset { reset, .. })) =
                    poll_now(reader.read_chunk_unpin(maximum))
                else {
                    panic!("the stream did not report its reliable reset");
                };
                assert_eq!(reset.code(), code);
                assert_eq!(reset.reliable_size(), reliable_size);
                assert_eq!(reset.final_size(), final_size);
            }

            build_cases!();
            refresh_cases!();
        }
    };
}

use build::build_cases;
use refresh::refresh_cases;

native_stream_set_order!();
