//! Application tasks borrow the selected streams without owning the driver.
use super::*;
use nitori_io::ReadChunkHostExt as _;
use sakuya_connection::v1::continuation::{ApplicationDriver, ApplicationSlot, SharedApplication};
use sakuya_stream_v1::send_options::destination::AnyActiveLinkPath;
use std::{future::poll_fn, num::NonZeroUsize};

type Storage = Rc<RefCell<ApplicationSlot<Live>>>;
type Driver = ApplicationDriver<Storage, Live>;

fn tick(network: &mut Network, driver: &mut Driver, server: &mut (impl Future + Unpin)) {
    advance_to(common::now() + ms(1));
    poll_and_deliver(
        &network.server_outer,
        server,
        &network.client_routing,
        &network.client_link,
    );
    let mut cx = Context::from_waker(network.client_outer.waker());
    assert!(network.client_outer.poll(driver).is_pending());
    driver
        .with_driver(|transport| poll_handshake(transport, &mut network.flow, &mut cx))
        .expect("the original ticket reader still has the transport");
    assert!(network.client_outer.poll(driver).is_pending());
    deliver_to_server(&network.server_routing, &network.server_link);
}

#[cfg(feature = "test-util")]
fn construction_count(client: &mut Live) -> std::sync::Arc<std::sync::atomic::AtomicUsize> {
    client.with_driver(|driver| {
        use nitori_driver::driver::ViewField;
        use sakuya_connection::{kind::Established, v1::streams::native_set::DriverStreamSetOf};
        driver
            .operate(&Established::<ClientChoices, Parts>::at(), |view| {
                ViewField::<DriverStreamSetOf<ClientChoices, Parts>>::into_field(view)
                    .construction_count()
            })
            .unwrap()
            .unwrap()
    })
}

#[cfg(feature = "test-util")]
#[path = "../../common/protected_one_rtt.rs"]
mod protected_one_rtt;

#[cfg(feature = "test-util")]
#[test]
fn max_streams_starts_the_selected_set_before_the_first_open() {
    use nitori_driver::driver::ViewField;
    use sakuya_connection::v1::application_handles::established_layer::TryOpenStreamError;
    use sakuya_var_int::VarIntField;
    use sakuya_wire_v1::{
        frame::max_streams::{MaxStreamsFrame, codec::write_max_streams_frame},
        stream_count::StreamCount,
    };
    use std::{sync::atomic::Ordering, time::Duration};

    // The server grants only bidirectional streams in the handshake.
    let (mut client, _handle, network, _server) = connected();
    let count = construction_count(&mut client);
    let direction = Directionality::Unidirectional;
    let mut payload = Vec::new();
    write_max_streams_frame(
        &mut payload,
        MaxStreamsFrame::new(
            direction,
            VarIntField::shortest(StreamCount::new(1).unwrap()),
        ),
    );
    let packet = client.with_driver(|driver| {
        driver
            .operate(&KeyAddress::<ClientRoot, ClientRoot>::here(), |view| {
                let keys = ViewField::<OneRttKeys<AwsLcBackend, Duration>>::field(&view);
                protected_one_rtt::seal(keys, &CLIENT_CID, 100, &payload)
            })
            .unwrap()
            .unwrap()
    });
    assert_eq!(count.load(Ordering::Relaxed), 0);
    network.client_routing.deliver(packet, &network.client_link);
    let mut cx = Context::from_waker(network.client_outer.waker());
    assert!(client.poll_step(&mut cx).is_pending());
    assert_eq!(count.load(Ordering::Relaxed), 1);

    client
        .with_stream_access(|access| {
            let HeldStream::Sending(_writer) = access.open_held(direction, None).unwrap() else {
                panic!("a local unidirectional stream has only a writer");
            };
            assert!(matches!(
                access.open_held(direction, None),
                Err(TryOpenStreamError::AtLimit)
            ));
        })
        .unwrap();
    assert_eq!(count.load(Ordering::Relaxed), 1);
}

#[test]
fn clones_exchange_stream_halves_and_driver_drop_ends_all_access() {
    let (client, observer, mut network, mut server) = at_selection();
    let Err(not_ready) = client.share_established(|slot| Rc::new(RefCell::new(slot))) else {
        panic!("handshake completion alone cannot grant application access")
    };
    let mut client = not_ready
        .running
        .select(
            UseStreams::<LockedStreamSetFamily>::new(Default::default()),
            InDriver,
        )
        .expect("the returned owner can still choose its components");
    for round in 0..100 {
        network.tick(&mut client, &mut server);
        let confirmed = client.with_driver(|driver| {
            handshake_complete!(*driver, ClientRoot, ClientChoices, Parts, Role::Client)
        });
        if confirmed && handshake_complete!(*server, ServerRoot, ServerChoices, Parts, Role::Server)
        {
            break;
        }
        assert!(round < 99, "the same handshake must complete at both ends");
    }

    #[cfg(feature = "test-util")]
    let count = construction_count(&mut client);
    let SharedApplication { handle, mut driver } = client
        .share_established(|slot| Rc::new(RefCell::new(slot)))
        .unwrap();
    let opener = handle.clone();
    let acceptor = handle.clone();
    let facts = ready(observer.handshake_completed()).unwrap();
    assert!(network.client_outer.poll(&mut driver).is_pending());
    #[cfg(feature = "test-util")]
    assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 0);

    let mut open = Waiting::new(async move {
        opener
            .with_stream_access(|access| {
                access
                    .open_held(Directionality::Bidirectional, None)
                    .unwrap()
            })
            .unwrap()
    });
    let Poll::Ready(HeldStream::Bidirectional { writer, reader }) = open.poll() else {
        panic!("the peer granted a bidirectional stream")
    };
    assert_eq!(writer.stream_id(), reader.stream_id());
    let mut waiting = None;
    let mut incoming = Waiting::new(poll_fn(move |cx| {
        acceptor
            .with_stream_access(|access| {
                access.poll_accept_held(
                    Directionality::Bidirectional,
                    StreamWaiter::new(&mut waiting, cx.waker()),
                )
            })
            .unwrap()
    }));
    assert!(incoming.poll().is_pending());
    #[cfg(feature = "test-util")]
    assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 1);

    let mut server = server.into_shared();
    let peer = ConnectionHandle::new(server.connection);
    let layer = ready(peer.established()).unwrap();
    let (mut peer_writer, _response) = layer.try_open_bi().unwrap();
    let mut request = Waiting::new(async {
        let (_reply, mut input) = layer.accept_bi().await.unwrap();
        let mut data = Vec::new();
        while let Some(segment) = input
            .read_chunk_unpin(NonZeroUsize::new(64).unwrap())
            .await
            .unwrap()
        {
            data.extend_from_slice(&segment.chunk);
        }
        data
    });
    assert!(request.poll().is_pending());

    // Send through the original handle using the opener’s halves.
    let task = Outer::new();
    let mut cx = Context::from_waker(task.waker());
    handle
        .with_stream_access(|access| {
            let mut writer = access.writer(&writer).unwrap();
            let mut data = &b"shared"[..];
            assert!(matches!(
                writer
                    .poll_write_with(&mut cx, &mut data, &Default::default(), &AnyActiveLinkPath,),
                Poll::Ready(Ok(_))
            ));
            assert!(data.is_empty());
            writer.close().unwrap();
            assert!(access.reader(&reader).is_some());
        })
        .unwrap();

    let mut bytes = &b"peer"[..];
    assert!(matches!(
        peer_writer.poll_write_with(
            &mut cx,
            &mut bytes,
            &Default::default(),
            &sakuya_stream_v1::send_options::destination::AnyActiveLinkPath
        ),
        Poll::Ready(Ok(_))
    ));
    assert!(bytes.is_empty());
    peer_writer.close().unwrap();
    let mut request_wakes = 0;
    let mut observed = None;
    for round in 0..100 {
        tick(&mut network, &mut driver, &mut server.driver);
        if observed.is_none() && request.wakes() > request_wakes {
            request_wakes = request.wakes();
            if let Poll::Ready(bytes) = request.poll() {
                observed = Some(bytes);
            }
        }
        if observed.is_some() && incoming.wakes() > 0 {
            break;
        }
        assert!(
            round < 99,
            "both stream waiters must be woken by actual data"
        );
    }
    assert_eq!(observed.unwrap(), b"shared");
    let Poll::Ready(Ok(HeldStream::Bidirectional {
        writer: peer_send,
        reader: peer_receive,
    })) = incoming.poll()
    else {
        panic!("the peer stream must be available after the wake")
    };
    assert_eq!(peer_receive.stream_id().initiator(), Initiator::Server);
    handle
        .with_stream_access(|access| {
            let mut data = Vec::new();
            assert!(matches!(
                access
                    .reader(&peer_receive)
                    .unwrap()
                    .poll_read_into(&mut cx, &mut data),
                Poll::Ready(Ok(4))
            ));
            assert_eq!(data, b"peer");
            assert!(access.writer(&peer_send).is_some());
        })
        .unwrap();

    let waiter = handle.clone();
    let mut waiting = None;
    let mut pending = Waiting::new(poll_fn(move |cx| {
        match waiter.with_stream_access(|access| {
            access.poll_accept_held(
                Directionality::Bidirectional,
                StreamWaiter::new(&mut waiting, cx.waker()),
            )
        }) {
            Some(result) => result.map(Some),
            None => Poll::Ready(None),
        }
    }));
    let mut closed = Waiting::new(observer.closed());
    assert!(pending.poll().is_pending() && closed.poll().is_pending());
    let previous = (pending.wakes(), closed.wakes());
    drop(driver);
    assert!(pending.wakes() > previous.0 && closed.wakes() > previous.1);
    assert!(matches!(pending.poll(), Poll::Ready(None)));
    assert!(matches!(
        closed.poll(),
        Poll::Ready(CloseReason::Aborted(AbortCause::DriverDropped))
    ));
    assert_eq!(ready(observer.handshake_completed()).unwrap(), facts);
    for end in [
        writer.end(),
        reader.end(),
        peer_send.end(),
        peer_receive.end(),
    ] {
        assert!(matches!(
            end,
            Some(LayerEnd::ConnectionClosed(CloseReason::Aborted(
                AbortCause::DriverDropped
            )))
        ));
    }
    assert!(handle.with_stream_access(|_| ()).is_none());
}

#[test]
fn closing_from_the_original_handle_finishes_the_shared_driver() {
    let (client, observer, network, _server) = connected();
    let SharedApplication { handle, mut driver } = client
        .share_established(|slot| Rc::new(RefCell::new(slot)))
        .unwrap();
    let mut closed = Waiting::new(observer.closed());
    assert!(closed.poll().is_pending());
    let owner = &network.client_outer;
    assert!(owner.poll(&mut driver).is_pending());
    let wakes = owner.wakes();
    observer.close(common::AppClose(87));
    assert!(owner.wakes() > wakes && closed.wakes() > 0);
    assert!(
        matches!(closed.poll(), Poll::Ready(CloseReason::Local(reason))
        if matches!(&*reason, LocalCloseCause::Application(common::AppClose(87))))
    );
    // Drive only on a wake. A poll can enqueue another closing action
    // before the driver is waiting solely for its deadline.
    let mut elapsed = false;
    let end = (0..32)
        .find_map(|_| {
            let wakes = owner.wakes();
            if let Poll::Ready(end) = owner.poll(&mut driver) {
                return Some(end);
            }
            if owner.wakes() == wakes {
                assert!(!elapsed, "the driver stalled after the closing interval");
                elapsed = true;
                advance_to(common::now() + ms(60_000));
                assert!(
                    owner.wakes() > wakes,
                    "the closing timer must wake the owner"
                );
            }
            None
        })
        .expect("closing must finish without polling a dormant task");
    assert!(matches!(end, CloseReason::Local(reason)
        if matches!(&*reason, LocalCloseCause::Application(common::AppClose(87)))));
    assert!(handle.with_stream_access(|_| ()).is_none());
    assert!(driver.with_driver(|_| ()).is_none());
}
