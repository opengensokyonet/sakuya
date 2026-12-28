//! Application tasks borrow the selected streams without owning the driver.
use super::*;
use nitori_driver::driver::ExternalAuthority;
use nitori_io::ReadChunkHostExt as _;
use sakuya_connection::v1::{
    CloseCauseOf,
    continuation::{
        ApplicationDriver, ApplicationHandle, ApplicationSlot, ContinueFrom, Participant,
        SharedApplication, Start,
    },
    send_planning::PublisherOf,
};
use std::{future::poll_fn, num::NonZeroUsize, pin::Pin};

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
            let mut writer = StreamWriter::new(access.writer(&writer).unwrap());
            let mut data = &b"shared"[..];
            assert!(matches!(
                Pin::new(&mut writer).poll_write(&mut cx, &mut data, &()),
                Poll::Ready(Ok(_))
            ));
            assert!(data.is_empty());
            writer.close().unwrap();
            assert!(access.reader(&reader).is_some());
        })
        .unwrap();

    let mut bytes = &b"peer"[..];
    assert!(matches!(
        Pin::new(&mut peer_writer).poll_write(&mut cx, &mut bytes, &()),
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
            let mut reader = access.reader(&peer_receive).unwrap();

            skip_one(&mut reader, &mut cx);
            let read = nitori_io::PollReadExt::poll_read(Pin::new(&mut reader), &mut cx, &mut data);
            assert!(matches!(read, Poll::Ready(Ok(Some(s))) if s.count.get() == 3));
            assert_eq!(data, b"eer");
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

/// Polls the closing `driver` until it ends. It drives only on a wake: a poll
/// can enqueue another closing action before the driver waits solely for its
/// deadline.
fn drive_to_the_end<D: Future + Unpin>(owner: &Outer, driver: &mut D) -> D::Output {
    let mut elapsed = false;
    (0..32)
        .find_map(|_| {
            let wakes = owner.wakes();
            if let Poll::Ready(end) = owner.poll(driver) {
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
        .expect("closing must finish without polling a dormant task")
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
    let end = drive_to_the_end(owner, &mut driver);
    assert!(matches!(end, CloseReason::Local(reason)
        if matches!(&*reason, LocalCloseCause::Application(common::AppClose(87)))));
    assert!(handle.with_stream_access(|_| ()).is_none());
    assert!(driver.with_driver(|_| ()).is_none());
}

/// Runs `run`, and checks that it drops the tree of a connection whose
/// application driver is in `storage`, with `storage` let go.
fn check_storage_is_free_as_the_tree_drops<S: 'static, O>(
    storage: Rc<RefCell<S>>,
    run: impl FnOnce() -> O,
) -> O {
    // Whether the storage could be borrowed at each drop of the link's wait.
    let found = Rc::new(RefCell::new(Vec::new()));
    common::on_link_wait_drop(Some(Rc::new({
        let found = Rc::clone(&found);
        move || found.borrow_mut().push(storage.try_borrow_mut().is_ok())
    })));
    let out = run();
    let found = found.take();
    common::on_link_wait_drop(None);

    assert!(
        !found.is_empty(),
        "the tree is dropped as the connection ends"
    );
    assert!(found.iter().all(|&free| free), "{found:?}");
    out
}

/// Runs `end`, which ends the connection, on a client whose handles stay, and
/// checks that its tree is dropped with the slot let go. The driver `end`
/// returns is kept until then.
fn check_tree_drops_with_the_slot_let_go(
    end: impl FnOnce(&Handle, &Outer, Driver) -> Option<Driver>,
) {
    let (client, observer, network, _server) = connected();
    let mut storage = None;
    let SharedApplication { handle, mut driver } = client
        .share_established(|slot| {
            let slot = Rc::new(RefCell::new(slot));
            storage = Some(Rc::clone(&slot));
            slot
        })
        .unwrap();
    let storage = storage.expect("the slot was wrapped");
    assert!(network.client_outer.poll(&mut driver).is_pending());

    let driver = check_storage_is_free_as_the_tree_drops(storage, || {
        end(&observer, &network.client_outer, driver)
    });
    drop((driver, handle));
}

#[test]
fn a_finished_shared_application_drops_its_tree_once_its_storage_is_let_go() {
    check_tree_drops_with_the_slot_let_go(|observer, outer, mut driver| {
        observer.close(common::AppClose(87));
        drive_to_the_end(outer, &mut driver);
        Some(driver)
    });
}

/// As a task that is cancelled drops its future: the connection has not
/// ended, and the tree is ended for it.
#[test]
fn a_dropped_application_driver_drops_its_tree_once_its_storage_is_let_go() {
    check_tree_drops_with_the_slot_let_go(|_, _, driver| {
        drop(driver);
        None
    });
}

/// Ends the tree of `transport` in an entry of its driver.
fn end_tree(transport: &mut ConnectionDriver<Client>) {
    use nitori_driver::{
        need::{Mut, Requests},
        request::NodeRequest,
        structure::KeyAddress,
    };
    use nitori_hetero::{List, list_pat};
    use sakuya_connection::{
        kind::{Connection, ConnectionRequest},
        v1::close::CloseReasonRecord,
    };

    type Root = Connection<ClientChoices, Parts>;
    type EndNeeds = List![
        Mut<CloseReasonRecord<CloseCauseOf<ClientChoices, Parts>>>,
        Requests<NodeRequest<Root, Root>>,
    ];

    transport
        .lend::<_, EndNeeds, _>(&KeyAddress::here(), |list_pat![record, requests]| {
            assert!(record.record(CloseReason::IdleTimeout).is_some());
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::test_end_connection(),
            ));
        })
        .expect("the driver is live")
        .expect("the root exists");
}

#[test]
fn a_transport_operation_that_ends_the_connection_drops_its_tree_once_the_slot_is_let_go() {
    check_tree_drops_with_the_slot_let_go(|_, _, mut driver| {
        driver
            .with_driver(end_tree)
            .expect("the application is live");
        Some(driver)
    });
}

/// A driver operation that ends the tree and then panics still hands the ended
/// nodes out of the connection and drops them once the storage is let go,
/// rather than leaving them stranded in the driver.
#[test]
fn a_panic_in_a_driver_operation_after_the_tree_ends_drops_the_tree_once_the_storage_is_let_go() {
    check_tree_drops_with_the_slot_let_go(|_, _, mut driver| {
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            let _ = driver.with_driver(|transport| {
                end_tree(transport);
                std::panic::panic_any(Interrupted);
            });
        }));
        assert!(unwound.is_err_and(|payload| payload.is::<Interrupted>()));
        Some(driver)
    });
}

/// A direct borrow of a shared connection that ends the tree and then panics
/// still drops the ended nodes once the connection is let go.
#[test]
fn a_panic_in_a_shared_connection_borrow_after_the_tree_ends_drops_the_tree_once_let_go() {
    use sakuya_connection::v1::continuation::DriverOwner as _;

    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let (started, _routing, _link) = start_client();
    let shared = Rc::new(RefCell::new(started.driver));
    let mut owner = SharedConnectionDriver::new(Rc::clone(&shared));
    assert!(Outer::new().poll(&mut owner).is_pending());

    let found = Rc::new(RefCell::new(Vec::new()));
    common::on_link_wait_drop(Some(Rc::new({
        let found = Rc::clone(&found);
        let shared = Rc::clone(&shared);
        move || found.borrow_mut().push(shared.try_borrow_mut().is_ok())
    })));
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        owner.with_driver(|transport| {
            end_tree(transport);
            std::panic::panic_any(Interrupted);
        });
    }));
    common::on_link_wait_drop(None);

    assert!(unwound.is_err_and(|payload| payload.is::<Interrupted>()));
    let found = found.take();
    assert!(
        !found.is_empty(),
        "the ended tree is dropped as the panicking borrow leaves the connection"
    );
    assert!(found.iter().all(|&free| free), "{found:?}");
    drop((owner, shared, started.handshake));
}

/// The waker is dropped with the storage still borrowed. The nodes that ended
/// in the same operation are dropped as its panic leaves the storage.
#[test]
fn a_waker_that_panics_as_it_is_dropped_leaves_the_ended_tree_until_the_slot_is_let_go() {
    check_tree_drops_with_the_slot_let_go(|_, _, mut driver| {
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            driver.with_driver(|transport| {
                end_tree(transport);
                // Its driver gives the waker up at once, as the tree ended.
                let waker = RunsOnDrop::waker();
                let polled = std::pin::Pin::new(transport).poll(&mut Context::from_waker(&waker));
                assert!(polled.is_ready());
                drop(waker);
                common::on_waker_drop(Some(Rc::new(|| std::panic::panic_any(Interrupted))));
            })
        }));
        common::on_waker_drop(None);
        assert!(unwound.is_err_and(|payload| payload.is::<Interrupted>()));
        Some(driver)
    });
}

struct Interrupted;

/// An extension that keeps no state in the tree, so that nothing its author
/// runs on it enters the driver.
#[derive(Default)]
struct Extension {
    panics_at_polls: bool,
    panics_at_its_end: bool,
    keep_retained: bool,
    take_retained_calls: Rc<std::cell::Cell<usize>>,
}

impl ExternalAuthority for Extension {
    type Authority = ();
}

impl Participant<ClientChoices, Parts> for Extension {
    const SELECTED: bool = true;
    fn register(&mut self, _: &std::task::Waker) {
        if self.panics_at_polls {
            std::panic::panic_any(Interrupted);
        }
    }
    fn take_retained(&mut self) -> Option<()> {
        self.take_retained_calls
            .set(self.take_retained_calls.get() + 1);
        if self.panics_at_its_end {
            std::panic::panic_any(Interrupted);
        }
        self.keep_retained.then_some(())
    }
    fn synchronize(&mut self, _: Option<&mut PublisherOf<ClientChoices, Parts>>) {}
}

impl ContinueFrom<ClientChoices, Parts, InDriver> for Extension {
    type Next = Self;
    fn continue_from(self, _: Option<InDriver>, _: &mut Start<'_, ClientChoices, Parts>) -> Self {
        self
    }
}

type Extended =
    Running<Owner, SelectedStreams<ClientChoices, Parts, LockedStreamSetFamily>, Extension>;
type ExtendedStorage = Rc<RefCell<ApplicationSlot<Extended>>>;

/// Runs `op` as the author of the extension.
fn with_extension<O>(
    handle: &ApplicationHandle<ExtendedStorage>,
    op: impl FnOnce(&mut Extension) -> O,
) -> Option<O> {
    handle
        .with_extension((), |running| {
            running.with_extension((), |_, extension| op(extension))
        })
        .flatten()
}

/// Checks that a panic of the extension in `interrupt`, which no entry of the
/// driver sees, ends the connection as one in an entry does.
fn check_an_interrupted_extension_ends_the_connection(
    interrupt: impl FnOnce(
        &ApplicationHandle<ExtendedStorage>,
        &Outer,
        &mut ApplicationDriver<ExtendedStorage, Extended>,
    ),
) {
    let (client, observer, network, _server) = at_selection();
    let client = client
        .select(
            UseStreams::<LockedStreamSetFamily>::new(Default::default()),
            Extension::default(),
        )
        .expect("the handshake completed");
    let mut storage = None;
    let SharedApplication { handle, mut driver } = client
        .share_established(|slot| {
            let slot = Rc::new(RefCell::new(slot));
            storage = Some(Rc::clone(&slot));
            slot
        })
        .unwrap();
    let storage = storage.expect("the slot was wrapped");
    let owner = &network.client_outer;
    assert!(owner.poll(&mut driver).is_pending());
    let mut closed = Waiting::new(observer.closed());
    assert!(closed.poll().is_pending());
    assert!(with_extension(&handle, |_| ()).is_some());
    let opened = handle
        .with_stream_access(|access| access.open_held(Directionality::Bidirectional, None))
        .expect("the application is live");
    let Ok(HeldStream::Bidirectional { writer, reader }) = opened else {
        panic!("the server grants a stream in the handshake")
    };

    let wakes = owner.wakes();
    let unwound = catch_unwind(AssertUnwindSafe(|| interrupt(&handle, owner, &mut driver)));
    assert!(unwound.is_err_and(|payload| payload.is::<Interrupted>()));

    assert!(owner.wakes() > wakes, "the driving task is to end it");
    // The component may be half changed: nobody is lent it again.
    let lent = check_storage_is_free_as_the_tree_drops(storage, || with_extension(&handle, |_| ()));
    assert!(lent.is_none());
    for end in [writer.end(), reader.end()] {
        assert!(matches!(
            end,
            Some(LayerEnd::ConnectionClosed(CloseReason::Aborted(
                AbortCause::Panicked
            )))
        ));
    }
    assert!(handle.with_stream_access(|_| ()).is_none());
    assert!(closed.wakes() > 0);
    assert!(matches!(
        closed.poll(),
        Poll::Ready(CloseReason::Aborted(AbortCause::Panicked))
    ));
    assert!(matches!(
        owner.poll(&mut driver),
        Poll::Ready(CloseReason::Aborted(AbortCause::Panicked))
    ));
    assert!(with_extension(&handle, |_| ()).is_none());
}

#[test]
fn a_panic_of_an_operation_on_an_extension_ends_the_shared_application() {
    check_an_interrupted_extension_ends_the_connection(|handle, _, _| {
        with_extension(handle, |_| std::panic::panic_any(Interrupted));
    });
}

#[test]
fn a_panic_of_an_extension_as_it_takes_the_driving_waker_ends_the_shared_application() {
    check_an_interrupted_extension_ends_the_connection(|handle, owner, driver| {
        with_extension(handle, |extension| extension.panics_at_polls = true);
        let _ = owner.poll(driver);
    });
}

/// The connection ends in the poll that asks the extension for its records.
#[test]
fn a_panic_of_an_extension_as_it_ends_drops_the_tree_once_the_storage_is_let_go() {
    let take_calls = Rc::new(std::cell::Cell::new(0));
    let (client, observer, network, _server) = at_selection();
    let extension = Extension {
        panics_at_its_end: true,
        take_retained_calls: Rc::clone(&take_calls),
        ..Extension::default()
    };
    let client = client
        .select(
            UseStreams::<LockedStreamSetFamily>::new(Default::default()),
            extension,
        )
        .expect("the handshake completed");
    let mut storage = None;
    let SharedApplication { handle, mut driver } = client
        .share_established(|slot| {
            let slot = Rc::new(RefCell::new(slot));
            storage = Some(Rc::clone(&slot));
            slot
        })
        .unwrap();
    let storage = storage.expect("the slot was wrapped");
    assert!(network.client_outer.poll(&mut driver).is_pending());

    observer.close(common::AppClose(88));
    let unwound = check_storage_is_free_as_the_tree_drops(storage, || {
        catch_unwind(AssertUnwindSafe(|| {
            drive_to_the_end(&network.client_outer, &mut driver)
        }))
    });
    assert!(unwound.is_err_and(|payload| payload.is::<Interrupted>()));
    assert_eq!(take_calls.get(), 1);
    // The slot is already ended: dropping the driver does not ask the
    // extension for its records again.
    drop(driver);
    assert_eq!(take_calls.get(), 1);
    assert!(handle.with_stream_access(|_| ()).is_none());
    assert!(handle.with_extension_records((), |_| ()).is_none());
    drop(handle);
}

/// The connection ends as its driver is dropped and the extension panics when
/// asked for its records: the ended tree still drops once the storage is let
/// go, without waiting for remaining handles to be dropped.
#[test]
fn a_panic_of_an_extension_as_a_dropped_driver_ends_drops_the_tree_once_the_storage_is_let_go() {
    let take_calls = Rc::new(std::cell::Cell::new(0));
    let (client, _observer, network, _server) = at_selection();
    let extension = Extension {
        panics_at_its_end: true,
        take_retained_calls: Rc::clone(&take_calls),
        ..Extension::default()
    };
    let client = client
        .select(
            UseStreams::<LockedStreamSetFamily>::new(Default::default()),
            extension,
        )
        .expect("the handshake completed");
    let mut storage = None;
    let SharedApplication { handle, mut driver } = client
        .share_established(|slot| {
            let slot = Rc::new(RefCell::new(slot));
            storage = Some(Rc::clone(&slot));
            slot
        })
        .unwrap();
    let storage = storage.expect("the slot was wrapped");
    assert!(network.client_outer.poll(&mut driver).is_pending());

    let unwound = check_storage_is_free_as_the_tree_drops(storage, || {
        catch_unwind(AssertUnwindSafe(|| drop(driver)))
    });
    assert!(unwound.is_err_and(|payload| payload.is::<Interrupted>()));
    assert_eq!(take_calls.get(), 1);
    assert!(handle.with_stream_access(|_| ()).is_none());
    assert!(handle.with_extension_records((), |_| ()).is_none());
    drop(handle);
}

/// Dropping an application driver that already completed keeps the records its
/// extension left in the ended slot.
#[test]
fn a_finished_driver_drop_keeps_the_extensions_retained_records() {
    let take_calls = Rc::new(std::cell::Cell::new(0));
    let (client, observer, network, _server) = at_selection();
    let extension = Extension {
        keep_retained: true,
        take_retained_calls: Rc::clone(&take_calls),
        ..Extension::default()
    };
    let client = client
        .select(
            UseStreams::<LockedStreamSetFamily>::new(Default::default()),
            extension,
        )
        .expect("the handshake completed");
    let SharedApplication { handle, mut driver } = client
        .share_established(|slot| Rc::new(RefCell::new(slot)))
        .unwrap();
    assert!(network.client_outer.poll(&mut driver).is_pending());

    observer.close(common::AppClose(89));
    let _ = drive_to_the_end(&network.client_outer, &mut driver);
    assert_eq!(take_calls.get(), 1);
    assert!(handle.with_extension_records((), |_| ()).is_some());

    drop(driver);
    assert_eq!(take_calls.get(), 1);
    assert!(handle.with_extension_records((), |_| ()).is_some());
    drop(handle);
}

mod end_notification;

/// The task runs on this thread. Its executor may immediately use the
/// same application handle, including while dropping its last waker.
#[test]
fn writer_notifications_leave_the_application_slot_and_connection_first() {
    use sakuya_connection::v1::streams::{SendBufferLimit, locked::LockedStreamSetConfig};
    use sakuya_var_int::VarInt;
    use sakuya_wire_v1::application_error::ApplicationErrorCode;
    use std::{
        sync::Arc,
        task::{Wake, Waker},
    };

    type Visit = Box<dyn Fn(&'static str)>;
    thread_local! {
        static VISIT: RefCell<Option<Visit>> = const { RefCell::new(None) };
    }
    struct Probe;
    impl Wake for Probe {
        fn wake(self: Arc<Self>) {
            VISIT.with_borrow(|visit| visit.as_ref().unwrap()("wake"));
        }
    }
    impl Drop for Probe {
        fn drop(&mut self) {
            VISIT.with_borrow(|visit| visit.as_ref().unwrap()("drop"));
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Finish {
        Ack,
        Cancel,
        Unwind,
    }

    for finish in [Finish::Ack, Finish::Cancel, Finish::Unwind] {
        let (client, _observer, mut network, mut server) = at_selection();
        let config = LockedStreamSetConfig {
            send_buffer_limit: SendBufferLimit::Fixed(NonZeroUsize::MIN),
            ..Default::default()
        };
        let mut client = client
            .select(UseStreams::<LockedStreamSetFamily>::new(config), InDriver)
            .unwrap();
        for round in 0..100 {
            network.tick(&mut client, &mut server);
            if client.with_driver(|driver| {
                handshake_complete!(*driver, ClientRoot, ClientChoices, Parts, Role::Client)
            }) && handshake_complete!(*server, ServerRoot, ServerChoices, Parts, Role::Server)
            {
                break;
            }
            assert!(round < 99, "handshake did not complete");
        }
        let mut storage = None;
        let SharedApplication { handle, mut driver } = client
            .share_established(|slot| {
                let slot = Rc::new(RefCell::new(slot));
                storage = Some(slot.clone());
                slot
            })
            .unwrap();
        let slot = storage.unwrap();
        let connection = network.connection.upgrade().unwrap();
        let (held, _reader) = handle
            .with_stream_access(|access| {
                let HeldStream::Bidirectional { writer, reader } = access
                    .open_held(Directionality::Bidirectional, None)
                    .unwrap()
                else {
                    unreachable!()
                };
                (Rc::new(writer), reader)
            })
            .unwrap();

        let calls = Rc::new(RefCell::new(Vec::new()));
        VISIT.set(Some(Box::new({
            let calls = calls.clone();
            let handle = handle.clone();
            let held = held.clone();
            move |what| {
                let slot_free = slot.try_borrow_mut().is_ok();
                let connection_free = connection.try_borrow_mut().is_ok();
                // Looking up the same writer and flushing it takes the set
                // and direction locks. Only a live layer can be reentered.
                let reentered = slot_free
                    && connection_free
                    && matches!(finish, Finish::Ack)
                    && handle.with_stream_access(|access| {
                        let mut writer = access.writer(&held).unwrap();
                        ready(writer.flush()).is_ok()
                    }) == Some(true);
                calls
                    .borrow_mut()
                    .push((what, slot_free, connection_free, reentered));
            }
        })));
        let write = |waker: &Waker| {
            handle
                .with_stream_access(|access| {
                    let mut writer = StreamWriter::new(access.writer(&held).unwrap());
                    let mut data = &b"x"[..];
                    Pin::new(&mut writer)
                        .poll_write(&mut Context::from_waker(waker), &mut data, &())
                        .map_ok(|segment| segment.unwrap().count.get())
                })
                .unwrap()
        };
        assert!(matches!(write(Waker::noop()), Poll::Ready(Ok(1))));
        assert!(write(&Waker::from(Arc::new(Probe))).is_pending());
        assert!(calls.borrow().is_empty());

        match finish {
            Finish::Ack => {
                for _ in 0..100 {
                    tick(&mut network, &mut driver, &mut server);
                    if !calls.borrow().is_empty() {
                        break;
                    }
                }
                assert_eq!(*calls.borrow(), [("wake", true, true, true)]);
                assert!(matches!(write(Waker::noop()), Poll::Ready(Ok(1))));
            }
            Finish::Cancel => drop(driver),
            Finish::Unwind => {
                let panic = catch_unwind(AssertUnwindSafe(|| {
                    handle.with_stream_access(|access| {
                        access
                            .writer(&held)
                            .unwrap()
                            .reset(ApplicationErrorCode::new(VarInt::ZERO))
                            .unwrap();
                        assert!(calls.borrow().is_empty());
                        panic!("after reset")
                    })
                }))
                .unwrap_err();
                assert_eq!(panic.downcast_ref::<&str>(), Some(&"after reset"));
            }
        }
        VISIT.take();
        let live = matches!(finish, Finish::Ack);
        assert_eq!(
            *calls.borrow(),
            [("wake", true, true, live), ("drop", true, true, live)],
            "{finish:?}"
        );
    }
}

fn skip_one<R: nitori_io::Skip<Count = usize> + nitori_call::Receiver<Family = R> + Unpin>(
    reader: &mut R,
    cx: &mut Context<'_>,
) {
    let view = core::pin::pin!(nitori_call::Receiver::view(Pin::new(reader)));
    assert!(matches!(
        R::poll_skip(view, cx, 1usize),
        Poll::Ready(Ok(Some(1)))
    ));
}
