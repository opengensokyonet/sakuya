use super::*;

use frunk_core::{hlist, hlist_pat};
use nitori_driver::{
    driver::Driver,
    need::{Ref, Requests},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::{
    kind::{Connection, ConnectionPriority, ConnectionRequest, Established},
    v1::application_handles::connection::ConnectionHandleStateOf,
};

#[test]
fn the_driver_builds_version_1_from_its_part_arguments() {
    use core::num::NonZeroU64;

    use frunk_core::{hlist, hlist_pat};
    use nitori_driver::{driver::Driver, need::Ref, structure::KeyAddress};
    use sakuya_connection::{
        clock::InstantOf,
        kind::{Connection, ConnectionPriority},
        part::DriverPartsOf,
        v1::{
            aead_usage::{AeadUsage, KeyUpdateThreshold},
            confirmation::HandshakeConfirmation,
            keys::{HandshakeKeys, OneRttKeys, PacketProtectionBackend},
            parameters::LocalTransportParameters,
        },
    };

    type ProtocolParts = HList![v1::Part];
    type Root = Connection<ServerChoices, ProtocolParts>;
    type DriverParts = DriverPartsOf<ServerChoices, ProtocolParts, DriverChoices>;
    struct DriverChoices;
    nitori_driver::composition!(impl for DriverChoices: Root, DriverParts, TestClock, ConnectionPriority);

    let mut args = server_driver_args!(ProtocolParts);
    let factor = AntiAmplificationFactor::new(1).unwrap();
    args.common.anti_amplification = factor;
    let threshold = KeyUpdateThreshold {
        after_packets: NonZeroU64::new(7),
    };
    args.state.key_update = threshold;
    let parameters = args.common.transport_parameters;
    let (start, args) = args.into_driver_inputs();
    let mut driver = Driver::<DriverChoices>::new(
        TestClock,
        hlist![start],
        hlist![args, ()],
        ConnectionPriority::Normal,
    );
    type Needs = HList![
        Ref<HandshakeConfirmation>,
        Ref<AntiAmplificationFactor>,
        Ref<LocalTransportParameters<v1::Part>>,
        Ref<HandshakeKeys<RingBackend>>,
        Ref<OneRttKeys<RingBackend, InstantOf<ServerChoices>>>,
        Ref<PacketProtectionBackend<RingBackend>>,
        Ref<AeadUsage>,
    ];
    driver
        .operate::<Root, Needs, _, _, _>(
            &KeyAddress::here(),
            |hlist_pat![
                confirmation,
                amplification,
                local,
                handshake,
                application,
                backend,
                usage
            ]| {
                assert_eq!(*confirmation, HandshakeConfirmation::NotConfirmed);
                assert_eq!(*amplification, factor);
                assert_eq!(local.configured(), Some(&parameters));
                assert!(matches!(handshake, HandshakeKeys::NotYet));
                assert!(matches!(application, OneRttKeys::NotYet));
                let RingBackend = backend.0;
                assert_eq!(*usage, AeadUsage::with_threshold(threshold));
            },
        )
        .unwrap()
        .unwrap();
}

type ProtocolParts = HList![v1::Part];
type Root = Connection<ServerChoices, ProtocolParts>;
#[cfg(not(feature = "test-util"))]
type DriverParts =
    sakuya_connection::part::DriverPartsOf<ServerChoices, ProtocolParts, DriverChoices>;
#[cfg(feature = "test-util")]
type DriverParts = HList![
    sakuya_connection::part::DriverPart<v1::Part, ServerChoices, ProtocolParts>,
    stream_set::StreamSetPart,
    nitori_driver_timer::Part<DriverChoices>,
];
struct DriverChoices;
nitori_driver::composition!(impl for DriverChoices: Root, DriverParts, TestClock, ConnectionPriority);

fn driver() -> Driver<DriverChoices> {
    let (start, args) = server_driver_args!(ProtocolParts).into_driver_inputs();
    #[cfg(feature = "test-util")]
    let args = hlist![args, (), ()];
    #[cfg(not(feature = "test-util"))]
    let args = hlist![args, ()];
    Driver::<DriverChoices>::new(TestClock, hlist![start], args, ConnectionPriority::Normal)
}

#[test]
fn the_driver_tracks_the_identity_of_an_established_layer_across_rebuild() {
    type Layer = Established<ServerChoices, ProtocolParts>;
    type HandleState = ConnectionHandleStateOf<ServerChoices, ProtocolParts>;
    let mut driver = driver();
    let root = KeyAddress::<Root, Root>::here();
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());

    let latest_layer = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate::<Root, HList![Ref<HandleState>], _, _, _>(&root, |hlist_pat![state]| {
                state.latest_layer()
            })
            .unwrap()
            .expect("the root exists")
    };
    let layer_exists = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate::<Layer, HList![], _, _, _>(&layer, |_| ())
            .unwrap()
            .is_some()
    };
    let request_layer = |driver: &mut Driver<DriverChoices>, request| {
        driver
            .operate::<Root, HList![Requests<NodeRequest<Root, Root>>], _, _, _>(
                &root,
                |hlist_pat![requests]| requests.push(NodeRequest::new(root.clone(), request)),
            )
            .unwrap()
            .expect("the request was lent at the root");
    };

    assert_eq!(latest_layer(&mut driver), None);
    assert!(!layer_exists(&mut driver));

    request_layer(&mut driver, ConnectionRequest::AddEstablished);
    let first = latest_layer(&mut driver).expect("building the layer assigned an identity");
    assert!(layer_exists(&mut driver));

    request_layer(&mut driver, ConnectionRequest::RebuildEstablished);
    let rebuilt = latest_layer(&mut driver).expect("the replacement layer has an identity");
    assert_ne!(rebuilt, first);
    assert!(layer_exists(&mut driver));
}

#[cfg(feature = "test-util")]
#[test]
fn the_root_transfers_its_first_close_reason_to_the_retained_handle_state() {
    use nitori_driver::need::Mut;
    use sakuya_connection::v1::close::CloseReasonRecord;

    type HandleState = ConnectionHandleStateOf<ServerChoices, ProtocolParts>;
    type Reason = CloseReasonRecord<CloseCauseOf<ServerChoices, ProtocolParts>>;
    let root = KeyAddress::<Root, Root>::here();

    // The same keeps slot is observable outside the tree whether the
    // root ends via an explicit request or the host drops the driver.
    for (write_reason, request_end) in [(true, true), (true, false), (false, false)] {
        let mut driver = driver();
        let retained = driver
            .operate::<Root, Mut<HandleState>, _, _, _>(&root, |state| state.retain_after_end())
            .unwrap()
            .unwrap();
        assert!(retained.closed().is_none());

        if write_reason {
            driver
                .operate::<Root, Mut<Reason>, _, _, _>(&root, |record| {
                    assert!(record.record(CloseReason::IdleTimeout).is_some());
                    assert!(
                        record
                            .record(CloseReason::Aborted(AbortCause::DriverDropped))
                            .is_none()
                    );
                })
                .unwrap()
                .unwrap();
        }
        if request_end {
            driver
                .operate::<Root, Requests<NodeRequest<Root, Root>>, _, _, _>(&root, |requests| {
                    requests.push(NodeRequest::new(
                        root.clone(),
                        ConnectionRequest::EndConnection,
                    ))
                })
                .unwrap()
                .unwrap();
            assert!(matches!(retained.closed(), Some(CloseReason::IdleTimeout)));
        }

        drop(driver);
        let reason = retained.closed();
        assert!(matches!(
            (write_reason, reason),
            (true, Some(CloseReason::IdleTimeout))
                | (false, Some(CloseReason::Aborted(AbortCause::DriverDropped)))
        ));
    }
}

#[cfg(feature = "test-util")]
mod stream_set {
    use super::*;
    use frunk_core::indices::{Here, There};
    use nitori_driver::{component::Part, id::Numbered, need::Mut, structure::Share};
    use sakuya_connection::{
        send_strategy::InHead,
        v1::{
            application_handles::established_layer::TryOpenStreamError,
            parameters::PeerTransportParameters,
            send::SendTypes,
            send_planning::{PublisherOf, SendStrategyPublisher},
            streams::{StreamSet, StreamsOf, native_set::DriverStreamSet},
        },
    };
    use sakuya_stream_sets::resets::StreamResetsOfParts;
    use sakuya_wire_v1::{
        stream_id::Directionality, transport_parameters::TransportParameterSlots,
    };

    type Layer = Established<ServerChoices, ProtocolParts>;
    type Next2<I> = There<There<I>>;
    type Next4<I> = Next2<Next2<I>>;
    type MaxData = Next4<Here>;
    type BidiLocal = There<MaxData>;
    type BidiRemote = There<BidiLocal>;
    type UniData = There<BidiRemote>;
    type BidiCount = There<UniData>;
    type UniCount = There<BidiCount>;
    type FlowSlots = (MaxData, BidiLocal, BidiRemote, UniData, BidiCount, UniCount);
    type StreamIntent = InHead<Next4<There<Here>>>;
    type Streams =
        DriverStreamSet<StreamsOf<ServerChoices, ProtocolParts>, FlowSlots, StreamIntent>;

    #[derive(Numbered)]
    pub(super) struct StreamSetPart;

    impl<L> Part<L> for StreamSetPart {
        type Args = ();
        type Shares = HList![Share<Layer, HList![Streams]>];
    }

    #[test]
    fn the_established_stream_set_uses_the_peers_bidirectional_limit() {
        type Peer = PeerTransportParameters<TransportParameterSlots<ProtocolParts>>;
        type Publisher = SendStrategyPublisher<PublisherOf<ServerChoices, ProtocolParts>>;
        let root = KeyAddress::<Root, Root>::here();
        let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());

        for received in [false, true] {
            let mut driver = driver();
            if received {
                let mut parameters = TransportParameters::<Vec<u8>, ProtocolParts>::new();
                parameters.set(InitialMaxStreamsBidi::new(StreamCount::new(1).unwrap()));
                driver
                    .operate::<Root, Mut<Peer>, _, _, _>(&root, |peer| {
                        assert!(peer.receive(parameters.known).is_some());
                    })
                    .unwrap()
                    .unwrap();
            }
            driver
                .operate::<Root, Requests<NodeRequest<Root, Root>>, _, _, _>(&root, |requests| {
                    requests.push(NodeRequest::new(
                        root.clone(),
                        ConnectionRequest::AddEstablished,
                    ));
                })
                .unwrap()
                .unwrap();
            driver
                .operate::<Layer, HList![Mut<Streams>, Mut<Publisher>], _, _, _>(
                    &layer,
                    |hlist_pat![streams, publisher]| {
                        let streams = streams.streams_mut();
                        let mut open_bidi = || {
                            <StreamsOf<ServerChoices, ProtocolParts> as StreamSet<
                                CloseCauseOf<ServerChoices, ProtocolParts>,
                                SendTypes<ServerChoices, ProtocolParts>,
                                StreamResetsOfParts<ProtocolParts>,
                            >>::open_held::<StreamIntent, _>(
                                streams,
                                publisher.publisher_mut(),
                                Directionality::Bidirectional,
                                None,
                            )
                        };
                        if received {
                            assert!(open_bidi().is_ok());
                        }
                        assert!(matches!(open_bidi(), Err(TryOpenStreamError::AtLimit)));
                    },
                )
                .unwrap()
                .unwrap();
        }
    }
}
