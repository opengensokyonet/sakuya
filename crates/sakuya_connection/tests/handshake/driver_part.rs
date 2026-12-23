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
    let mut driver = sakuya_connection::kind::driver_with_phases::<DriverChoices, _, _>(
        TestClock,
        nitori_hetero::list![start],
        nitori_hetero::list![args, false, ()],
        ConnectionPriority::Normal,
    );
    assert_eq!(
        driver.lend::<Root, sakuya_connection::v1::driver_declarations::Cap<
            sakuya_connection::v1::confirmation::HandshakeConfirmation,
        >, _>(&KeyAddress::here(), |state| state),
        Ok(Some(HandshakeConfirmation::NotConfirmed))
    );
    let open = sakuya_connection::kind::Open::<ServerChoices, ProtocolParts>::at();
    driver
        .operate(&open, |view| {
            let nitori_hetero::list_pat![
                amplification,
                local,
                handshake,
                application,
                backend,
                usage,
            ] = view.into_fields::<nitori_hetero::List![
                AntiAmplificationFactor,
                LocalTransportParameters<v1::Part>,
                HandshakeKeys<AwsLcBackend>,
                OneRttKeys<AwsLcBackend, std::time::Duration>,
                PacketProtectionBackend<AwsLcBackend>,
                AeadUsage,
            ]>();
            assert_eq!(*amplification, factor);
            assert_eq!(local.configured(), Some(&parameters));
            assert!(matches!(handshake, HandshakeKeys::NotYet));
            assert!(matches!(application, OneRttKeys::NotYet));
            let &AwsLcBackend = backend.backend();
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
    sakuya_connection::kind::driver_with_phases::<DriverChoices, _, _>(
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
    let layer = Layer::at();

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

    request_layer(&mut driver, ConnectionRequest::test_add_established());
    let first = latest_layer(&mut driver).expect("building the layer assigned an identity");
    assert!(layer_exists(&mut driver));

    request_layer(&mut driver, ConnectionRequest::test_rebuild_established());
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
                        ConnectionRequest::test_end_connection(),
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
    use sakuya_connection::v1::{
        application_handles::established_layer::TryOpenStreamError,
        send_planning::{PublisherOf, SendStrategyPublisher},
        streams::native_set::{DriverStreamSetOf, StreamSetPositions},
    };
    use sakuya_test_support::lent_layer::LentLayer;
    use sakuya_wire_v1::stream_id::StreamId;

    type Layer = Established<ServerChoices, ProtocolParts>;
    fn receive_bidirectional_limit(driver: &mut Driver<DriverChoices>, limit: u64) {
        let mut parameters = TransportParameters::<Vec<u8>, ProtocolParts>::new();
        parameters.set(InitialMaxStreamsBidi::new(StreamCount::new(limit).unwrap()));
        let open = sakuya_connection::kind::Open::<ServerChoices, ProtocolParts>::at();
        driver
            .operate_named()
            .publish_peer_parameters(&open, |mut phases| {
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
                    ConnectionRequest::test_add_established(),
                ));
            })
            .unwrap()
            .unwrap();
    }

    /// Open a stream and give it up again; it still counts against the limit.
    fn open_bidi(
        driver: &mut Driver<DriverChoices>,
    ) -> Result<StreamId, TryOpenStreamError<CloseCauseOf<ServerChoices, ProtocolParts>>> {
        let layer = Layer::at();
        driver
            .operate(&layer, |view| {
                let nitori_hetero::list_pat![streams, publisher] = view
                    .into_fields::<nitori_hetero::List![
                        DriverStreamSetOf<ServerChoices, ProtocolParts>,
                        SendStrategyPublisher<PublisherOf<ServerChoices, ProtocolParts>>,
                    ]>();
                LentLayer::over(streams.streams_mut(), publisher.publisher_mut())
                    .try_open_bi::<<ProtocolParts as StreamSetPositions>::Intent, kasen_handshake::role::Server>()
                    .map(|(writer, _reader)| writer.stream_id())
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
    fn the_first_open_uses_the_limit_received_after_layer_creation() {
        use std::sync::atomic::Ordering;

        let mut driver = driver();
        establish(&mut driver);
        let count = driver
            .operate(&Layer::at(), |view| {
                ViewField::<DriverStreamSetOf<ServerChoices, ProtocolParts>>::into_field(view)
                    .construction_count()
            })
            .unwrap()
            .unwrap();
        receive_bidirectional_limit(&mut driver, 1);
        assert_eq!(count.load(Ordering::Relaxed), 0);
        assert!(open_bidi(&mut driver).is_ok());
        assert!(matches!(
            open_bidi(&mut driver),
            Err(TryOpenStreamError::AtLimit)
        ));
        assert_eq!(count.load(Ordering::Relaxed), 1);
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
