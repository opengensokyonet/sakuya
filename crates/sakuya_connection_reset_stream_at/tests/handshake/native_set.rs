//! Build and update the reliable stream set through the driver's tree.

use core::{marker::PhantomData, task::Context};
use std::task::Poll;

use bytes::Bytes;
use kasen_handshake::message::MessageLimits;
use nitori_driver::{
    driver::{Driver, ViewField},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    clock::ConnectionChoices,
    dispatch::{DispatchFacts, ReceivedProtection},
    error::ConnectionErrorOf,
    kind::{Connection, ConnectionPriority, ConnectionRequest},
    share::SoleLogicalPath,
    v1::{
        self, CloseCauseOf, SendParametersOf,
        advancing::{
            HandshakeStart,
            phases::{ParameterInputs, ResumptionInputs},
        },
        amplification::AddressValidation,
        application_handles::established_layer::TryOpenStreamError,
        close::CloseReasonRecord,
        first_flight::{FirstFlight, FirstFlightReadState, read_first_flight},
        new_token::ServerOnlyStart,
        parameters::{LocalTransportParameters, PeerTransportParameters, ResumingParameters},
        send::SendTypes,
        send_planning::PublisherOf,
        streams::{
            StreamReaderCredential, StreamSet, StreamWriterCredential, StreamsOf,
            locked::LockedStreamSetFamily,
        },
    },
};
use sakuya_connection_reset_stream_at::{
    self as reset_stream_at, ReliableStreamResets, ResetAtError, ResetStreamAtChoices,
    ResetStreamAtRequest,
};
use sakuya_packet_protection_ring::RingBackend;
use sakuya_recovery_v1::receive_journals::MaxAckRanges;
use sakuya_stream_v1::receive::read::ReadError;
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
    stream_id::{Directionality, StreamId},
    transport_parameters::{
        TransportParameterSlots, TransportParameters, codec::write_transport_parameters,
        integer::InitialMaxStreamsBidi,
    },
};

use crate::fixtures::{
    CLIENT_DCID, Routing, SERVER_CID, ServerEngine, args, arrived, cid, first_local, link,
    poll_now, server_capacities, server_engine, tls_clock,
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
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    common::events::RecordingEvents,
    sakuya_connection::send_strategy::ranked::RankedSendStrategy<I>,
    LockedStreamSetFamily
);

impl ResetStreamAtChoices for ServerChoices {}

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

            pub struct DriverChoices;
            native_reset_composition!(ServerChoices, Parts, $name);

            fn server_arguments(preread: bool) -> v1::ConnectionArgs<ServerChoices, Parts> {
                let clock = tls_clock();
                let client_dcid = cid(&CLIENT_DCID);
                let (routing, mut receiver) = Routing::new(&[client_dcid, cid(&SERVER_CID)]);
                let limits = MessageLimits::default();
                let first_flight = if preread {
                    common::reset_links();
                    advance_to(ms(0));
                    let (client_routing, client_receiver) = Routing::new(&[client_dcid]);
                    let mut client = client::start(
                        true,
                        &clock,
                        TestLink(link()),
                        client_receiver,
                        &client_routing,
                    );
                    assert!(Outer::new().poll(&mut client).is_pending());
                    let sent = common::take_sent();
                    assert!(!sent.is_empty(), "the client sends its first flight");
                    let server_link = link();
                    let mut read = FirstFlightReadState::<ServerChoices>::new(
                        &RingBackend,
                        &client_dcid,
                        &server_capacities(),
                        MaxAckRanges::DEFAULT,
                        16,
                    );
                    let datagrams = sent
                        .into_iter()
                        .map(|(_, payload)| arrived(payload, &server_link));
                    assert!(matches!(
                        poll_now(read_first_flight::<ServerChoices, Parts, _, _, _, _>(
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
                    HandshakeStart::new(server_engine(&clock), limits),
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
                driver_with_args(announce_reset, server_arguments(false))
            }

            fn driver_with_args(
                announce_reset: bool,
                args: v1::ConnectionArgs<ServerChoices, Parts>,
            ) -> Driver<DriverChoices> {
                let ($start_var, $v1) = args.into_driver_inputs();
                let $extension = extension_args(announce_reset);
                Driver::new(TestClock, list![$($start),*], list![$($args),*, ()], ConnectionPriority::Normal)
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
                            requests.push(NodeRequest::new(root.clone(), ConnectionRequest::AddEstablished));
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
                        .run_scoped::<Root, ChangePeerParameters, _>(
                            &KeyAddress::here(),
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
                    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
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

                fn accept_peer_bidi(&mut self) -> StreamWriterCredential {
                    self.with_streams(|streams, publisher| {
                        let id = StreamId::from(VarInt::from_u32(0));
                        let frame = StreamFrame::new(
                            sakuya_var_int::VarIntField::shortest(id), None, Bytes::from_static(b"x"), false,
                        ).unwrap().into_without_length();
                        Self::lent(streams)
                            .on_stream_frame(publisher, EncryptionLevel::OneRtt, frame.into())
                            .unwrap();
                        let mut cx = Context::from_waker(core::task::Waker::noop());
                        assert!(matches!(
                            Self::lent(streams).poll_accept_held(&mut cx, Directionality::Bidirectional),
                            Poll::Ready(Ok(accepted)) if accepted == id
                        ));
                        StreamWriterCredential::new(id)
                    })
                }

                fn open_bidi(&mut self) -> Result<StreamId, TryOpenStreamError<CloseCauseOf<ServerChoices, Parts>>> {
                    self.with_streams(|streams, publisher| {
                        Self::lent(streams).open_held(publisher, Directionality::Bidirectional, None)
                    })
                }

                fn reset_at(
                    &mut self,
                    writer: &StreamWriterCredential,
                ) -> Result<(), ResetAtError<CloseCauseOf<ServerChoices, Parts>>> {
                    self.with_streams(|streams, publisher| {
                        Self::lent(streams).reset_with(
                            publisher,
                            writer,
                            ResetStreamAtRequest {
                                code: ApplicationErrorCode::new(VarInt::from_u32(7)),
                                reliable_size: VarInt::from_u32(0),
                            },
                        )
                    })
                }

                fn lent(streams: &mut StreamsOf<ServerChoices, Parts>) -> &mut impl StreamSet<
                    CloseCauseOf<ServerChoices, Parts>,
                    SendTypes<ServerChoices, Parts>,
                    ReliableStreamResets,
                    SendParameters = SendParametersOf<ServerChoices>,
                > {
                    streams
                }
            }

            #[test]
            fn the_formal_handshake_writes_the_reset_stream_at_parameter() {
                let mut driver = driver_with_args(true, server_arguments(true));
                let root = KeyAddress::<Root, Root>::here();
                driver.operate(&root, |view| {
                    view.requests.push(NodeRequest::new(
                        root.clone(), ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                    ));
                    assert!(ViewField::<
                        LocalTransportParameters<sakuya_connection_reset_stream_at::Part>,
                    >::into_field(view).sent().is_none());
                }).unwrap().unwrap();
                assert!(Outer::new().poll(&mut driver).is_pending());
                driver.operate(&root, |view| {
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
                        .run_scoped::<Root, HandshakeParameters, _>(&KeyAddress::here(), |mut batch| {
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
                let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
                let mut fixture = Fixture { driver: driver(true) };
                fixture.driver
                    .operate(
                        &root, |RootView { requests, .. }| requests.push(NodeRequest::new(
                            root.clone(), ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                        )),
                    )
                    .unwrap()
                    .unwrap();

                let facts = DispatchFacts::new(
                    ReceivedProtection::OneRtt { key_generation: 0 },
                    cid(&SERVER_CID), ms(0), link(),
                );
                let dispatch = |fixture: &mut Fixture,
                                bytes: Bytes,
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
                let error = dispatch(&mut fixture, reset.clone(), false).unwrap_err();
                assert!(matches!(
                    uninject::<reset_stream_at::ResetStreamAtConnectionErrorOf<Parts>, _, _>(error.0),
                    Ok(reset_stream_at::ConnectionError::NotAnnounced)
                ));

                let written = fixture.driver
                    .run_scoped::<Root, HandshakeParameters, _>(&root, |mut batch| {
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
                    .operate(&root, |view| {
                        let local = ViewField::<
                            LocalTransportParameters<sakuya_connection_reset_stream_at::Part>,
                        >::into_field(view);
                        assert_eq!(local.sent(), Some(&list![Some(ResetStreamAt)]));
                    })
                    .unwrap()
                    .unwrap();
                let error = dispatch(&mut fixture, reset.clone(), false).unwrap_err();
                assert!(matches!(
                    uninject::<reset_stream_at::ResetStreamAtConnectionErrorOf<Parts>, _, _>(error.0),
                    Ok(reset_stream_at::ConnectionError::NoEstablishedLayer)
                ));
                dispatch(&mut fixture, reset.clone(), true).unwrap();

                fixture.establish();
                let prefix = b"ok";
                let data = StreamFrame::new(
                    VarIntField::shortest(stream), None, Bytes::from_static(prefix), false,
                )
                .unwrap()
                .into_without_length()
                .into();
                let mut bytes = reset.to_vec();
                write_stream_frame(&mut bytes, data);
                dispatch(&mut fixture, Bytes::from(bytes), false).unwrap();

                fixture.with_streams(|streams, publisher| {
                    let streams = Fixture::lent(streams);
                    let mut cx = Context::from_waker(core::task::Waker::noop());
                    assert!(matches!(
                        streams.poll_accept_held(&mut cx, Directionality::Bidirectional),
                        Poll::Ready(Ok(accepted)) if accepted == stream
                    ));
                    let reader = StreamReaderCredential::new(stream);
                    let mut bytes = Vec::new();
                    assert!(matches!(
                        streams.poll_read_into(publisher, &reader, &mut cx, &mut bytes),
                        Poll::Ready(Ok(2))
                    ));
                    assert_eq!(bytes.as_slice(), prefix);
                    let Poll::Ready(Err(ReadError::Reset { reset, .. })) =
                        streams.poll_read_into(publisher, &reader, &mut cx, &mut bytes)
                    else {
                        panic!("the stream did not report its reliable reset");
                    };
                    assert_eq!(reset.code(), code);
                    assert_eq!(reset.reliable_size(), reliable_size);
                    assert_eq!(reset.final_size(), final_size);
                });
            }

            build_cases!();
            refresh_cases!();
        }
    };
}

use build::build_cases;
use refresh::refresh_cases;

native_stream_set_order!();
