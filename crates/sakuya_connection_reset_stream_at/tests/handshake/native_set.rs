//! Build and update the reliable stream set through the driver's tree.

use core::{marker::PhantomData, task::Context};

use frunk_core::{hlist, hlist_pat};
use nitori_driver::{
    capability::Contributed,
    driver::Driver,
    need::{Cap, Mut, Plus, Requests},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    dispatch::{DispatchFacts, FrameReceivers, ReceivedProtection},
    error::ConnectionErrorOf,
    kind::{Connection, ConnectionPriority, ConnectionRequest, Established, LogicalPath},
    part::DriverPartsOf,
    share::SoleLogicalPath,
    v1::{
        CloseCauseOf, SendParametersOf,
        application_handles::established_layer::TryOpenStreamError,
        component_events::PeerTransportParametersKnown,
        parameters::{LocalTransportParameters, PeerTransportParameters},
        send::SendTypes,
        send_planning::{PublisherOf, SendStrategyPublisher},
        streams::{
            StreamReaderCredential, StreamSet, StreamWriterCredential, StreamsOf,
            locked::LockedStreamSetFamily, native_set::DriverStreamSetOf,
        },
    },
};
use sakuya_connection_reset_stream_at::{ReliableStreamResets, ResetStreamAtRequest};
use sakuya_var_int::VarIntField;
use sakuya_wire_reset_stream_at::{ResetStreamAtFrame, codec::write_reset_stream_at_frame};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::{
        set::Frames,
        stream::{StreamFrame, codec::write_stream_frame},
    },
    stream_id::{Directionality, StreamId},
    transport_parameters::TransportParameterSlots,
};

use super::*;

mod build;
mod refresh;

choices!(
    ServerChoices,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    common::events::RecordingEvents,
    sakuya_connection::send_strategy::ranked::RankedSendStrategy<I>,
    LockedStreamSetFamily
);

impl ResetStreamAtChoices for ServerChoices {}

macro_rules! native_stream_set {
    ($name:ident, [$first:ty, $second:ty], $start_var:ident,
        [$($start:expr),*], [$($args:expr),*], $v1:ident, $extension:ident) => {
        mod $name {
            use super::*;

            type Parts = HList![$first, $second];
            type Root = Connection<ServerChoices, Parts>;
            type Layer = Established<ServerChoices, Parts>;
            type Streams = DriverStreamSetOf<ServerChoices, Parts>;
            type Publisher = SendStrategyPublisher<PublisherOf<ServerChoices, Parts>>;
            type Peer = PeerTransportParameters<TransportParameterSlots<Parts>>;
            type SetNeeds = HList![Mut<Streams>, Mut<Publisher>];
            type ChangePeer = Plus<HList![Mut<Peer>, Cap<PeerTransportParametersKnown>]>;

            type DriverParts = DriverPartsOf<ServerChoices, Parts, DriverChoices>;
            struct DriverChoices;
            nitori_driver::composition!(impl for DriverChoices: Root, DriverParts, TestClock, ConnectionPriority);

            fn driver(announce_reset: bool) -> Driver<DriverChoices> {
                let ($start_var, $v1) = server_driver_args!(Parts).into_driver_inputs();
                let $extension = ResetStreamAtConnectionArgs {
                    transport_parameters: hlist![announce_reset.then_some(ResetStreamAt)],
                    resumed_parameters_policy: UseConfiguredParameters,
                };
                Driver::new(TestClock, hlist![$($start),*], hlist![$($args),*, ()], ConnectionPriority::Normal)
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
                        .operate::<Root, Requests<NodeRequest<Root, Root>>, _, _, _>(&root, |requests| {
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
                        .operate::<Root, ChangePeer, _, _, _>(&KeyAddress::here(), |mut needs| {
                            if change(needs.take::<Mut<Peer>, _>()) {
                                needs.take::<Cap<PeerTransportParametersKnown>, _>().fire(());
                            }
                        })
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
                        .operate::<Layer, SetNeeds, _, _, _>(
                            &layer,
                            |hlist_pat![streams, publisher]| op(streams.streams_mut(), publisher.publisher_mut()),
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
            fn reset_stream_at_is_received_only_after_the_local_parameter_is_sent() {
                type Path = LogicalPath<ServerChoices, Parts>;
                type Local = LocalTransportParameters<reset_stream_at::Part>;
                type Receivers = Contributed<FrameReceivers, DriverChoices>;
                let root = KeyAddress::<Root, Root>::here();
                let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
                let mut fixture = Fixture { driver: driver(true) };
                fixture.establish();
                fixture.driver
                    .operate::<Root, Requests<NodeRequest<Root, Root>>, _, _, _>(
                        &root, |requests| requests.push(NodeRequest::new(
                            root.clone(), ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                        )),
                    )
                    .unwrap()
                    .unwrap();

                let facts = DispatchFacts::new(
                    ReceivedProtection::OneRtt { key_generation: 0 },
                    cid(&SERVER_CID), ms(0), link(),
                );
                let dispatch = |fixture: &mut Fixture, bytes: Bytes| -> Result<(), ConnectionErrorOf<Parts>> {
                    let mut frames = Frames::new(bytes, PhantomData::<Parts>);
                    let frame = frames.next().unwrap().unwrap();
                    assert!(frames.next().is_none());
                    fixture.driver
                        .operate::<Path, Receivers, _, _, _>(&path, |mut receivers| {
                            receivers.dispatch_sum(frame, (&facts, false))
                        })
                        .unwrap()
                        .unwrap()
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
                let error = dispatch(&mut fixture, reset.clone()).unwrap_err();
                assert!(matches!(
                    error.0.uninject::<reset_stream_at::ResetStreamAtConnectionErrorOf<Parts>, _>(),
                    Ok(reset_stream_at::ConnectionError::NotAnnounced)
                ));

                fixture.driver
                    .operate::<Root, Mut<Local>, _, _, _>(&root, |local| {
                        assert!(local.send_with(|configured| *configured).is_some());
                        assert_eq!(local.sent(), Some(&hlist![Some(ResetStreamAt)]));
                    })
                    .unwrap()
                    .unwrap();
                dispatch(&mut fixture, reset).unwrap();
                let prefix = b"ok";
                let data = StreamFrame::new(
                    VarIntField::shortest(stream), None, Bytes::from_static(prefix), false,
                )
                .unwrap()
                .into_without_length()
                .into();
                let mut bytes = Vec::new();
                write_stream_frame(&mut bytes, data);
                dispatch(&mut fixture, Bytes::from(bytes)).unwrap();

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

native_stream_set!(
    v1_first,
    [v1::Part, reset_stream_at::Part],
    start,
    [start, ()],
    [v1, extension],
    v1,
    extension
);
native_stream_set!(
    extension_first,
    [reset_stream_at::Part, v1::Part],
    start,
    [(), start],
    [extension, v1],
    v1,
    extension
);
