use super::*;
use sakuya_test_support::connection_driver::{ServerChoices, ServerDriver as DriverChoices};

use nitori_driver::{
    driver::{Driver, ViewField},
    request::NodeRequest,
    structure::KeyAddress,
};
use sakuya_connection::kind::{Connection, ConnectionPriority, ConnectionRequest, Established};

#[test]
fn the_driver_builds_version_1_from_its_part_arguments() {
    use core::num::NonZeroU64;

    use sakuya_connection::v1::{
        aead_usage::{AeadUsage, KeyUpdateThreshold},
        confirmation::HandshakeConfirmation,
        keys::{HandshakeKeys, OneRttKeys, PacketProtectionBackend},
        parameters::LocalTransportParameters,
    };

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
        nitori_hetero::list![start],
        nitori_hetero::list![args, false, ()],
        ConnectionPriority::Normal,
    );
    driver
        .operate(&KeyAddress::here(), |view| {
            let nitori_hetero::list_pat![
                confirmation,
                amplification,
                local,
                handshake,
                application,
                backend,
                usage,
            ] = view.into_fields::<nitori_hetero::List![
                HandshakeConfirmation,
                AntiAmplificationFactor,
                LocalTransportParameters<v1::Part>,
                HandshakeKeys<AwsLcBackend>,
                OneRttKeys<AwsLcBackend, std::time::Duration>,
                PacketProtectionBackend<AwsLcBackend>,
                AeadUsage,
            ]>();
            assert_eq!(*confirmation, HandshakeConfirmation::NotConfirmed);
            assert_eq!(*amplification, factor);
            assert_eq!(local.configured(), Some(&parameters));
            assert!(matches!(handshake, HandshakeKeys::NotYet));
            assert!(matches!(application, OneRttKeys::NotYet));
            let AwsLcBackend = backend.0;
            assert_eq!(*usage, AeadUsage::with_threshold(threshold));
        })
        .unwrap()
        .unwrap();
}

type ProtocolParts = sakuya_wire::parts::List![v1::Part];
type Root = Connection<ServerChoices, ProtocolParts>;

fn driver() -> Driver<DriverChoices> {
    let (start, args) = server_driver_args!(ProtocolParts).into_driver_inputs();
    let args = nitori_hetero::list![args, false, ()];
    Driver::<DriverChoices>::new(
        TestClock,
        nitori_hetero::list![start],
        args,
        ConnectionPriority::Normal,
    )
}

#[test]
fn the_driver_tracks_the_identity_of_an_established_layer_across_rebuild() {
    type Layer = Established<ServerChoices, ProtocolParts>;
    let mut driver = driver();
    let root = KeyAddress::<Root, Root>::here();
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());

    let latest_layer = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate(&root, |view| {
                let state = ViewField::<
                    v1::application_handles::connection::ConnectionHandleStateOf<
                        ServerChoices,
                        ProtocolParts,
                    >,
                >::field(&view);
                state.latest_layer()
            })
            .unwrap()
            .expect("the root exists")
    };
    let layer_exists =
        |driver: &mut Driver<DriverChoices>| driver.operate(&layer, |_| ()).unwrap().is_some();
    let request_layer = |driver: &mut Driver<DriverChoices>, request| {
        driver
            .operate(&root, |view| {
                let requests = view.requests;
                requests.push(NodeRequest::new(root.clone(), request))
            })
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
    let root = KeyAddress::<Root, Root>::here();

    // The same keeps slot is observable outside the tree whether the
    // root ends via an explicit request or the host drops the driver.
    for (write_reason, request_end) in [(true, true), (true, false), (false, false)] {
        let mut driver = driver();
        let retained = driver
            .operate(&root, |view| {
                let state = ViewField::<
                    v1::application_handles::connection::ConnectionHandleStateOf<
                        ServerChoices,
                        ProtocolParts,
                    >,
                >::into_field(view);
                state.retain_after_end()
            })
            .unwrap()
            .unwrap();
        assert!(retained.closed().is_none());

        if write_reason {
            driver
                .operate(&root, |mut view| {
                    let record = ViewField::<
                        v1::close::CloseReasonRecord<
                            v1::CloseCauseOf<ServerChoices, ProtocolParts>,
                        >,
                    >::field_mut(&mut view);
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
                .operate(&root, |view| {
                    let requests = view.requests;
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
    use sakuya_connection::protocol::StreamResetsOfParts;
    use sakuya_connection::v1::{
        application_handles::established_layer::TryOpenStreamError,
        send::SendTypes,
        send_planning::{PublisherOf, SendStrategyPublisher},
        streams::{StreamSet, StreamsOf, native_set::DriverStreamSetOf},
    };
    use sakuya_wire_v1::stream_id::{Directionality, StreamId};

    type Layer = Established<ServerChoices, ProtocolParts>;
    fn receive_bidirectional_limit(driver: &mut Driver<DriverChoices>, limit: u64) {
        let mut parameters = TransportParameters::<Vec<u8>, ProtocolParts>::new();
        parameters.set(InitialMaxStreamsBidi::new(StreamCount::new(limit).unwrap()));
        driver
            .operate_named()
            .publish_peer_parameters(&KeyAddress::here(), |mut phases| {
                let (_, known) =
                    phases
                        .reborrow()
                        .next(|nitori_driver::nitori_hetero::list_pat![peer, _]| {
                            assert!(peer.receive(parameters.known).is_some());
                        });
                known.next(|mut firing| firing.fire(()));
            })
            .unwrap()
            .unwrap();
    }

    fn establish(driver: &mut Driver<DriverChoices>) {
        let root = KeyAddress::<Root, Root>::here();
        driver
            .operate(&root, |view| {
                let requests = view.requests;
                requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddEstablished,
                ));
            })
            .unwrap()
            .unwrap();
    }

    fn open_bidi(
        driver: &mut Driver<DriverChoices>,
    ) -> Result<StreamId, TryOpenStreamError<CloseCauseOf<ServerChoices, ProtocolParts>>> {
        let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
        driver
            .operate(&layer, |view| {
                let nitori_hetero::list_pat![streams, publisher] = view
                    .into_fields::<nitori_hetero::List![
                        DriverStreamSetOf<ServerChoices, ProtocolParts>,
                        SendStrategyPublisher<PublisherOf<ServerChoices, ProtocolParts>>,
                    ]>();
                <StreamsOf<ServerChoices, ProtocolParts> as StreamSet<
                    CloseCauseOf<ServerChoices, ProtocolParts>,
                    SendTypes<ServerChoices, ProtocolParts>,
                    StreamResetsOfParts<ProtocolParts>,
                >>::open_held(
                    streams.streams_mut(),
                    publisher.publisher_mut(),
                    Directionality::Bidirectional,
                    None,
                )
            })
            .unwrap()
            .unwrap()
    }

    #[test]
    fn the_established_stream_set_uses_the_peers_bidirectional_limit() {
        for received in [false, true] {
            let mut driver = driver();
            if received {
                receive_bidirectional_limit(&mut driver, 1);
            }
            establish(&mut driver);
            if received {
                assert!(open_bidi(&mut driver).is_ok());
            }
            assert!(matches!(
                open_bidi(&mut driver),
                Err(TryOpenStreamError::AtLimit)
            ));
        }
    }

    #[test]
    fn the_established_stream_set_updates_the_peers_bidirectional_limit() {
        let mut driver = driver();
        establish(&mut driver);
        assert!(matches!(
            open_bidi(&mut driver),
            Err(TryOpenStreamError::AtLimit)
        ));
        receive_bidirectional_limit(&mut driver, 1);
        assert!(open_bidi(&mut driver).is_ok());
        assert!(matches!(
            open_bidi(&mut driver),
            Err(TryOpenStreamError::AtLimit)
        ));
    }
}
