//! Build and update the reliable stream set through the driver's tree.

use core::task::Context;

use frunk_core::{
    hlist,
    hlist::HCons,
    hlist_pat,
    indices::{Here, There},
};
use nitori_driver::{
    driver::Driver,
    need::{Cap, Mut, Plus, Requests},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    kind::{Connection, ConnectionPriority, ConnectionRequest, Established},
    part::{DriverPart, DriverPartsOf},
    send_strategy::{InHead, InTail},
    v1::{
        CloseCauseOf, SendParametersOf,
        application_handles::established_layer::TryOpenStreamError,
        component_events::PeerTransportParametersKnown,
        parameters::PeerTransportParameters,
        send::SendTypes,
        send_planning::{PublisherOf, SendStrategyPublisher},
        streams::{
            StreamSet, StreamWriterCredential, StreamsOf,
            locked::LockedStreamSetFamily,
            native_set::{DriverStreamSet, StreamSetDriverPart},
        },
    },
};
use sakuya_connection_reset_stream_at::{ReliableStreamResets, ResetStreamAtRequest};
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel,
    frame::stream::StreamFrame,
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

type Next2<I> = There<There<I>>;
type Next4<I> = Next2<Next2<I>>;
type FlowSlots<I> = (
    Next4<I>,
    There<Next4<I>>,
    Next2<Next4<I>>,
    There<Next2<Next4<I>>>,
    Next4<Next4<I>>,
    There<Next4<Next4<I>>>,
);
type V1StreamIntent = InHead<Next4<There<Here>>>;

macro_rules! native_stream_set {
    ($name:ident, [$first:ty, $second:ty], $flow:ty, $intent:ty, $start_var:ident,
        [$($start:expr),*], [$($args:expr),*], $v1:ident, $extension:ident) => {
        mod $name {
            use super::*;

            type Parts = HList![$first, $second];
            type Root = Connection<ServerChoices, Parts>;
            type Layer = Established<ServerChoices, Parts>;
            type Streams = DriverStreamSet<StreamsOf<ServerChoices, Parts>, $flow, $intent>;
            type Publisher = SendStrategyPublisher<PublisherOf<ServerChoices, Parts>>;
            type Peer = PeerTransportParameters<TransportParameterSlots<Parts>>;
            type SetNeeds = HList![Mut<Streams>, Mut<Publisher>];
            type ChangePeer = Plus<HList![Mut<Peer>, Cap<PeerTransportParametersKnown>]>;

            type DriverParts = HCons<
                DriverPart<$first, ServerChoices, Parts>,
                HCons<DriverPart<$second, ServerChoices, Parts>,
                    HCons<StreamSetDriverPart<ServerChoices, Parts, $flow, $intent>,
                        DriverPartsOf<ServerChoices, HNil, DriverChoices>>>,
            >;
            struct DriverChoices;
            nitori_driver::composition!(impl for DriverChoices: Root, DriverParts, TestClock, ConnectionPriority);

            fn driver() -> Driver<DriverChoices> {
                let ($start_var, $v1) = server_driver_args!(Parts).into_driver_inputs();
                let $extension = ResetStreamAtConnectionArgs {
                    transport_parameters: hlist![None],
                    resumed_parameters_policy: UseConfiguredParameters,
                };
                Driver::new(TestClock, hlist![$($start),*], hlist![$($args),*, (), ()], ConnectionPriority::Normal)
            }

            struct Fixture {
                driver: Driver<DriverChoices>,
            }

            impl Fixture {
                fn new() -> Self {
                    Self { driver: driver() }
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
                            .on_stream_frame::<$intent, _>(publisher, EncryptionLevel::OneRtt, frame.into())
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
                        Self::lent(streams).open_held::<$intent, _>(publisher, Directionality::Bidirectional, None)
                    })
                }

                fn reset_at(
                    &mut self,
                    writer: &StreamWriterCredential,
                ) -> Result<(), ResetAtError<CloseCauseOf<ServerChoices, Parts>>> {
                    self.with_streams(|streams, publisher| {
                        Self::lent(streams).reset_with::<$intent, _>(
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
    FlowSlots<Here>,
    V1StreamIntent,
    start,
    [start, ()],
    [v1, extension],
    v1,
    extension
);
native_stream_set!(
    extension_first,
    [reset_stream_at::Part, v1::Part],
    FlowSlots<There<Here>>,
    InTail<V1StreamIntent>,
    start,
    [(), start],
    [extension, v1],
    v1,
    extension
);
