//! The application's handles over the connection driver: the connection
//! handle and the established layer's handle read the handshake, the layer
//! and the close through the driver, and every wait ends once the tree
//! ended, by the root's end, the driving future's drop or a panic, with the
//! reason in the connection's record (application-handles «连接先结束时各个等待的结果»,
//! «没有发出关闭帧的结束», «panic 之后流与数据报上的等待怎样结束»).

use std::{
    cell::{Cell, RefCell},
    panic::{AssertUnwindSafe, catch_unwind, panic_any, resume_unwind},
    pin::{Pin, pin},
    rc::Rc,
    sync::Arc,
    task::{Context, Wake, Waker},
};

use nitori_driver::request::NodeRequest;
use nitori_io::{PollWriteExt as _, ReadChunkHostExt as _};
use sakuya_connection::{
    connection_driver::ConnectionComposition,
    kind::{ConnectionRequest, StartInitialPath},
    prelude::*,
    shared::{SharedConnection, SharedConnectionDriver},
    v1::{
        application_handles::{
            connection::{ConnectionAccess, ConnectionHandle},
            entry::LayerLoan,
            established_layer::{AcceptStreams, EstablishedLayerHandle, OpenStreams},
            stream::{AllAcknowledgedError, CloseStream},
        },
        close::LocalCloseCause,
    },
};
use sakuya_stream_v1::{
    connection::{AbortCause, CloseReason, LayerEnd},
    receive::read::ReadError,
};

use sakuya_test_support::driving::SharedStart;

use super::*;

type ServerConnection = ConnectionDriver<ServerDriver>;
type ServerCause = v1::CloseCauseOf<ServerChoices, Parts>;

/// The driver of a test, shared with its handles (`Shared`), as the host's
/// wrapper shares it: the driver itself, or the one the fixture lends.
struct Shared<D> {
    driver: Rc<RefCell<D>>,
    borrows: Rc<Cell<usize>>,
}

impl<D> Shared<D> {
    fn new(driver: D) -> Self {
        Self::of(Rc::new(RefCell::new(driver)))
    }

    fn of(driver: Rc<RefCell<D>>) -> Self {
        Self {
            driver,
            borrows: Rc::new(Cell::new(0)),
        }
    }
}

impl<D> Clone for Shared<D> {
    fn clone(&self) -> Self {
        Self {
            driver: Rc::clone(&self.driver),
            borrows: Rc::clone(&self.borrows),
        }
    }
}

impl<C: ConnectionComposition> SharedConnection for Shared<ConnectionDriver<C>> {
    type Composition = C;

    fn with<R>(&self, op: impl FnOnce(&mut ConnectionDriver<C>) -> R) -> R {
        self.borrows.set(self.borrows.get() + 1);
        op(&mut self.driver.borrow_mut())
    }
}

impl SharedConnection for Shared<&mut sakuya_test_support::driving::Direct<ServerDriver>> {
    type Composition = ServerDriver;

    fn with<R>(&self, op: impl FnOnce(&mut ServerConnection) -> R) -> R {
        self.borrows.set(self.borrows.get() + 1);
        op(&mut self.driver.borrow_mut())
    }
}

type Handle = ConnectionHandle<Shared<ServerConnection>>;
type Layer = EstablishedLayerHandle<Shared<ServerConnection>>;

/// Run `after_handshake` with a server whose handshake completed, shared, as
/// [`with_native_handshake`] does with a server it lends.
fn with_shared_server(after_handshake: impl FnOnce(Shared<ServerConnection>, &TestLinkId, &Outer)) {
    let clock = tls_clock();
    let mut drivers = native_drivers(
        ServerFirstFlight::Read,
        client_configuration(&clock, 1),
        server_configuration(&clock),
        None,
    );
    drivers.run_handshake();
    // kept to the end of the test: dropping it ends the connection
    let SharedStart {
        connection,
        driver: _driving,
    } = drivers.server.into_shared();
    after_handshake(
        Shared::of(connection),
        &drivers.server_link,
        &drivers.server_outer,
    );
}

/// The server's handle and its established layer, after the handshake.
fn handle_and_layer(shared: &Shared<ServerConnection>) -> (Handle, Layer) {
    let handle = ConnectionHandle::new(shared.clone());
    let layer = match poll_now(handle.established()) {
        Poll::Ready(Ok(layer)) => layer,
        _ => panic!("the handshake completed"),
    };
    (handle, layer)
}

/// The reason the connection closed for, which the handle gives at once.
fn closed_now(handle: &Handle) -> CloseReason<ServerCause> {
    match poll_now(handle.closed()) {
        Poll::Ready(reason) => reason,
        Poll::Pending => panic!("the connection closed"),
    }
}

/// How the layer ended, which its handle gives at once.
fn ended_now(layer: &Layer) -> LayerEnd<ServerCause> {
    match poll_now(layer.ended()) {
        Poll::Ready(end) => end,
        Poll::Pending => panic!("the layer ended"),
    }
}

fn is_application(reason: &CloseReason<ServerCause>, code: u32) -> bool {
    matches!(
        reason,
        CloseReason::Local(cause)
            if matches!(**cause, LocalCloseCause::Application(common::AppClose(found)) if found == code)
    )
}

fn is_aborted(reason: &CloseReason<ServerCause>, abort: AbortCause) -> bool {
    matches!(reason, CloseReason::Aborted(found) if *found == abort)
}

fn is_panicked_end(end: &LayerEnd<ServerCause>) -> bool {
    matches!(end, LayerEnd::ConnectionClosed(reason) if is_aborted(reason, AbortCause::Panicked))
}

fn is_link_ended(reason: &CloseReason<ServerCause>) -> bool {
    matches!(reason, CloseReason::Local(cause) if matches!(**cause, LocalCloseCause::LinkEnded(())))
}

struct InjectedPanic;

fn assert_injected_panic(operation: impl FnOnce()) {
    let payload = catch_unwind(AssertUnwindSafe(operation)).expect_err("the injection panicked");
    if !payload.is::<InjectedPanic>() {
        resume_unwind(payload);
    }
}

/// Reading the exporter needs no ability to clone the handshake facts.
fn exporter_available<S>(handle: &ConnectionHandle<S>) -> bool
where
    S: SharedConnection<Composition: ConnectionAccess>,
{
    matches!(poll_now(handle.exporter()), Poll::Ready(Ok(_)))
}

#[test]
fn cancelling_one_wait_leaves_the_handshake_and_the_other_waits_running() {
    with_native_drivers(
        ServerFirstFlight::Datagrams,
        1,
        |client, client_outer, client_routing, client_link, server, routing, link, outer| {
            let shared = Shared::new(server);
            let first = ConnectionHandle::new(shared.clone());
            let other = ConnectionHandle::new(shared.clone());
            let mut first_result = pin!(first.handshake_completed());
            let mut other_result = pin!(other.handshake_completed());
            let first_waiter = Outer::new();
            let other_waiter = Outer::new();
            assert!(first_waiter.poll(&mut first_result).is_pending());
            assert!(other_waiter.poll(&mut other_result).is_pending());
            {
                // The same task may be waiting twice. It can cancel one
                // wait without losing the wake for the one it keeps.
                let mut cancelled = pin!(first.handshake_completed());
                assert!(first_waiter.poll(&mut cancelled).is_pending());
            }
            let before = first_waiter.wakes();
            let other_before = other_waiter.wakes();
            {
                let mut driver = shared.driver.borrow_mut();
                run_native_handshake(
                    client,
                    client_outer,
                    client_routing,
                    client_link,
                    &mut driver,
                    routing,
                    link,
                    outer,
                );
            }
            assert!(first_waiter.wakes() > before);
            assert!(other_waiter.wakes() > other_before);
            let Poll::Ready(Ok(facts)) = first_waiter.poll(&mut first_result) else {
                panic!("the first observer can read the completed handshake")
            };
            let Poll::Ready(Ok(also)) = other_waiter.poll(&mut other_result) else {
                panic!("the other observer can read the same result")
            };
            assert!(!facts.resumed);
            assert_eq!(facts.resumed, also.resumed);
            assert_eq!(
                facts.selected.application_protocol,
                also.selected.application_protocol
            );
            assert!(matches!(
                poll_now(first.handshake_completed()),
                Poll::Ready(Ok(_))
            ));
            assert!(poll_now(other.closed()).is_pending());
        },
    );
}

#[test]
fn dropping_the_driver_before_handshake_completion_resolves_each_wait_with_the_cause() {
    with_native_drivers(ServerFirstFlight::Read, 1, |_, _, _, _, server, _, _, _| {
        let shared = Shared::new(server);
        let handle = ConnectionHandle::new(shared.clone());
        let mut completed = pin!(handle.handshake_completed());
        let mut exporter = pin!(handle.exporter());
        let observer = Outer::new();
        let consumer = Outer::new();
        assert!(observer.poll(&mut completed).is_pending());
        assert!(consumer.poll(&mut exporter).is_pending());
        drop(SharedConnectionDriver::new(shared.clone()));
        assert!(observer.wakes() > 0);
        assert!(consumer.wakes() > 0);
        assert!(matches!(
            observer.poll(&mut completed),
            Poll::Ready(Err(error)) if is_aborted(error.reason(), AbortCause::DriverDropped)
        ));
        assert!(matches!(
            consumer.poll(&mut exporter),
            Poll::Ready(Err(error)) if is_aborted(error.reason(), AbortCause::DriverDropped)
        ));
    });
}

#[test]
fn the_handles_read_the_handshake_and_the_layer_through_the_driver() {
    with_shared_server(|shared, _, _| {
        let (handle, layer) = handle_and_layer(&shared);

        assert!(matches!(
            poll_now(handle.handshake_completed()),
            Poll::Ready(Ok(_))
        ));
        assert!(exporter_available(&handle));
        // The server's layer is there before the handshake completes.
        let before = shared.borrows.get();
        assert!(matches!(poll_now(handle.early()), Poll::Ready(Ok(Some(_)))));
        assert_eq!(shared.borrows.get(), before + 1);
        assert!(poll_now(handle.closed()).is_pending());
        assert!(poll_now(layer.ended()).is_pending());
        assert!(
            layer
                .reach()
                .lend_layer::<nitori_hetero::List![], (), _>(|loan| matches!(
                    loan,
                    LayerLoan::Live(_)
                )),
            "the layer is the connection's"
        );
    });
}

#[test]
fn closing_through_the_handle_keeps_the_first_reason_and_ends_after_the_closing_period() {
    with_shared_server(|shared, _, outer| {
        let (handle, layer) = handle_and_layer(&shared);
        let waiter = Outer::new();
        let mut waiting = pin!(handle.closed());
        assert!(waiter.poll(&mut waiting).is_pending());

        handle.close(common::AppClose(7));
        handle.close(common::AppClose(8));

        assert!(waiter.wakes() > 0, "the wait for the close is woken");
        assert!(is_application(&closed_now(&handle), 7));
        assert!(
            shared.with(|driver| outer.poll(driver)).is_pending(),
            "the server is closing"
        );
        assert!(!common::take_sent().is_empty(), "the close was sent");

        let mut ended = false;
        for _ in 0..100 {
            advance_to(common::now() + ms(10));
            if shared.with(|driver| outer.poll(driver)).is_ready() {
                ended = true;
                break;
            }
        }
        assert!(ended, "the closing period ended");
        assert!(is_application(&closed_now(&handle), 7));
        assert!(matches!(
            ended_now(&layer),
            LayerEnd::ConnectionClosed(reason) if is_application(&reason, 7)
        ));
        assert!(layer.reach().lend_layer::<nitori_hetero::List![], (), _>(
            |loan| matches!(
                loan,
                LayerLoan::Ended(ended)
                    if matches!(&ended.end, LayerEnd::ConnectionClosed(reason) if is_application(reason, 7))
            )
        ));
        // What happened before the end stays.
        let before = shared.borrows.get();
        assert!(matches!(poll_now(handle.early()), Poll::Ready(Ok(Some(_)))));
        assert_eq!(shared.borrows.get(), before + 1);
        assert!(matches!(
            poll_now(handle.handshake_completed()),
            Poll::Ready(Ok(_))
        ));
        assert!(matches!(poll_now(handle.established()), Poll::Ready(Ok(_))));
        // A close after the end does nothing.
        handle.close(common::AppClose(9));
        assert!(is_application(&closed_now(&handle), 7));
    });
}

#[test]
fn the_root_ending_ends_the_waits_with_its_reason() {
    with_shared_server(|shared, link, outer| {
        let (handle, layer) = handle_and_layer(&shared);
        let closed = Outer::new();
        let ended = Outer::new();
        let mut wait_closed = pin!(handle.closed());
        let mut wait_ended = pin!(layer.ended());
        assert!(closed.poll(&mut wait_closed).is_pending());
        assert!(ended.poll(&mut wait_ended).is_pending());

        common::end_link(link);
        assert!(shared.with(|driver| outer.poll(driver)).is_ready());

        assert!(closed.wakes() > 0 && ended.wakes() > 0);
        assert!(is_link_ended(&closed_now(&handle)));
        assert!(matches!(
            ended_now(&layer),
            LayerEnd::ConnectionClosed(reason) if is_link_ended(&reason)
        ));
        assert!(matches!(poll_now(handle.established()), Poll::Ready(Ok(_))));
    });
}

#[test]
fn dropping_the_driving_future_ends_the_waits_as_aborted() {
    with_shared_server(|shared, _, _| {
        let (handle, layer) = handle_and_layer(&shared);
        let closed = Outer::new();
        let mut wait_closed = pin!(handle.closed());
        assert!(closed.poll(&mut wait_closed).is_pending());

        drop(SharedConnectionDriver::new(shared.clone()));

        assert!(closed.wakes() > 0);
        assert!(is_aborted(&closed_now(&handle), AbortCause::DriverDropped));
        assert!(matches!(
            ended_now(&layer),
            LayerEnd::ConnectionClosed(reason) if is_aborted(&reason, AbortCause::DriverDropped)
        ));
    });
}

#[test]
fn dropped_waits_for_acknowledgment_leave_no_waker() {
    with_shared_server(|shared, _, _| {
        let (_handle, layer) = handle_and_layer(&shared);
        let (mut writer, _reader) = layer.try_open_bi().expect("the client allows a stream");
        writer.close().expect("open");
        let kept: Vec<_> = (0..1000)
            .map(|_| {
                let mut wait = Waiting::new(writer.all_acknowledged());
                assert!(wait.poll().is_pending());
                wait.wakes
            })
            .filter(|wakes| Arc::strong_count(wakes) > 1)
            .collect();
        assert_eq!(
            kept.len(),
            0,
            "the stream keeps the wakers of dropped waits"
        );
    });
}

#[test]
fn a_panic_ends_the_waits_on_the_handles_and_on_a_stream() {
    with_shared_server(|shared, _, outer| {
        let (handle, layer) = handle_and_layer(&shared);
        let (mut writer, _reader) = match poll_now(layer.open_bi()) {
            Poll::Ready(Ok(stream)) => stream,
            _ => panic!("the client allows a bidirectional stream"),
        };
        let mut input: &[u8] = b"waiting for its acknowledgement";
        assert!(matches!(
            Pin::new(&mut writer).poll_write(
                &mut Context::from_waker(Waker::noop()),
                &mut input,
                &()
            ),
            Poll::Ready(Ok(_))
        ));
        let closed = Outer::new();
        let acknowledged = Outer::new();
        let mut all_acknowledged = pin!(writer.all_acknowledged());
        let mut wait_closed = pin!(handle.closed());
        assert!(closed.poll(&mut wait_closed).is_pending());
        assert!(acknowledged.poll(&mut all_acknowledged).is_pending());

        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            shared.with(|driver| {
                let _ = driver.operate(&root, |_| panic!("an operation panics"));
            });
        }));
        assert!(unwound.is_err());
        assert!(shared.with(|driver| outer.poll(driver)).is_ready());

        assert!(closed.wakes() > 0, "the connection handle's wait is woken");
        assert!(acknowledged.wakes() > 0, "the stream's wait is woken");
        assert!(is_aborted(&closed_now(&handle), AbortCause::Panicked));
        assert!(is_panicked_end(&ended_now(&layer)));
        match acknowledged.poll(&mut all_acknowledged) {
            Poll::Ready(Err(AllAcknowledgedError::LayerEnded { source })) => {
                assert!(is_panicked_end(source.end()));
            }
            _ => panic!("the stream's wait ends with the layer's end"),
        }
    });
}

#[test]
fn a_panic_after_a_close_keeps_the_close_as_the_reason_everywhere() {
    with_shared_server(|shared, _, outer| {
        let (handle, layer) = handle_and_layer(&shared);
        handle.close(common::AppClose(5));
        assert!(shared.with(|driver| outer.poll(driver)).is_pending());

        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            shared.with(|driver| {
                let _ = driver.operate(&root, |_| panic!("an operation panics"));
            });
        }));
        assert!(unwound.is_err());
        assert!(shared.with(|driver| outer.poll(driver)).is_ready());

        assert!(is_application(&closed_now(&handle), 5));
        assert!(matches!(
            ended_now(&layer),
            LayerEnd::ConnectionClosed(reason) if is_application(&reason, 5)
        ));
    });
}

#[test]
fn a_panic_after_recording_the_reason_before_reacting_keeps_the_first_reason() {
    with_shared_server(|shared, _, outer| {
        let (handle, layer) = handle_and_layer(&shared);
        let Poll::Ready(Ok((mut writer, _reader))) = poll_now(layer.open_bi()) else {
            panic!("the client allows a bidirectional stream");
        };
        let mut input: &[u8] = b"waiting for its acknowledgement";
        assert!(matches!(
            Pin::new(&mut writer).poll_write(
                &mut Context::from_waker(Waker::noop()),
                &mut input,
                &()
            ),
            Poll::Ready(Ok(_))
        ));
        let close_waiter = Outer::new();
        let end_waiter = Outer::new();
        let acknowledged = Outer::new();
        let mut closed = pin!(handle.closed());
        let mut ended = pin!(layer.ended());
        let mut all_acknowledged = pin!(writer.all_acknowledged());
        assert!(close_waiter.poll(&mut closed).is_pending());
        assert!(end_waiter.poll(&mut ended).is_pending());
        assert!(acknowledged.poll(&mut all_acknowledged).is_pending());
        let close_wakes = close_waiter.wakes();
        let end_wakes = end_waiter.wakes();
        let ack_wakes = acknowledged.wakes();

        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        assert_injected_panic(|| {
            shared.with(|driver| {
                let _ = driver.operate(&root, |mut view| {
                    let record = ViewField::<CloseReasonRecord<ServerCause>>::field_mut(&mut view);
                    assert!(record.record(CloseReason::IdleTimeout).is_some());
                    // Unwind before publishing CloseReasonWritten.
                    panic_any(InjectedPanic);
                });
            });
        });
        assert!(shared.with(|driver| outer.poll(driver)).is_ready());

        assert!(close_waiter.wakes() > close_wakes, "closed is woken");
        assert!(end_waiter.wakes() > end_wakes, "ended is woken");
        assert!(
            acknowledged.wakes() > ack_wakes,
            "the stream's wait is woken"
        );
        assert!(matches!(
            close_waiter.poll(&mut closed),
            Poll::Ready(CloseReason::IdleTimeout)
        ));
        assert!(matches!(
            end_waiter.poll(&mut ended),
            Poll::Ready(LayerEnd::ConnectionClosed(CloseReason::IdleTimeout))
        ));
        assert!(matches!(
            acknowledged.poll(&mut all_acknowledged),
            Poll::Ready(Err(AllAcknowledgedError::LayerEnded { source }))
                if matches!(source.end(), LayerEnd::ConnectionClosed(CloseReason::IdleTimeout))
        ));
    });
}

#[test]
fn a_panic_wakes_pending_stream_accept_open_and_read() {
    with_shared_server(|shared, _, outer| {
        let (_, layer) = handle_and_layer(&shared);
        let Poll::Ready(Ok((_writer, mut reader))) = poll_now(layer.open_bi()) else {
            panic!("the client allows a bidirectional stream");
        };
        let accept_waiter = Outer::new();
        let open_waiter = Outer::new();
        let read_waiter = Outer::new();
        // The client opened no stream and granted no unidirectional streams.
        let mut accept = pin!(layer.accept_bi());
        let mut open = pin!(layer.open_uni());
        let mut read = pin!(reader.read_chunk_unpin(NonZeroUsize::MIN));
        assert!(accept_waiter.poll(&mut accept).is_pending());
        assert!(open_waiter.poll(&mut open).is_pending());
        assert!(read_waiter.poll(&mut read).is_pending());
        let accept_wakes = accept_waiter.wakes();
        let open_wakes = open_waiter.wakes();
        let read_wakes = read_waiter.wakes();

        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        assert_injected_panic(|| {
            shared.with(|driver| {
                let _ = driver.operate(&root, |_| panic_any(InjectedPanic));
            });
        });
        assert!(shared.with(|driver| outer.poll(driver)).is_ready());

        assert!(accept_waiter.wakes() > accept_wakes, "accept is woken");
        assert!(open_waiter.wakes() > open_wakes, "open is woken");
        assert!(read_waiter.wakes() > read_wakes, "read is woken");
        assert!(matches!(
            accept_waiter.poll(&mut accept),
            Poll::Ready(Err(error)) if is_panicked_end(error.end())
        ));
        assert!(matches!(
            open_waiter.poll(&mut open),
            Poll::Ready(Err(error)) if is_panicked_end(error.end())
        ));
        assert!(matches!(
            read_waiter.poll(&mut read),
            Poll::Ready(Err(ReadError::LayerEnded { source })) if is_panicked_end(source.end())
        ));
    });
}

#[test]
fn dropping_the_shared_driving_future_after_a_panic_wakes_the_handles() {
    with_shared_server(|shared, _, outer| {
        let mut driving = SharedConnectionDriver::new(shared.clone());
        assert!(outer.poll(&mut driving).is_pending());
        let (handle, layer) = handle_and_layer(&shared);
        let close_waiter = Outer::new();
        let end_waiter = Outer::new();
        let accept_waiter = Outer::new();
        let mut closed = pin!(handle.closed());
        let mut ended = pin!(layer.ended());
        let mut accept = pin!(layer.accept_bi());
        assert!(close_waiter.poll(&mut closed).is_pending());
        assert!(end_waiter.poll(&mut ended).is_pending());
        assert!(accept_waiter.poll(&mut accept).is_pending());

        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        assert_injected_panic(|| {
            shared.with(|driver| {
                let _ = driver.operate(&root, |_| panic_any(InjectedPanic));
            });
        });
        let close_wakes = close_waiter.wakes();
        let end_wakes = end_waiter.wakes();
        let accept_wakes = accept_waiter.wakes();
        drop(driving);

        assert!(close_waiter.wakes() > close_wakes, "closed is woken");
        assert!(end_waiter.wakes() > end_wakes, "ended is woken");
        assert!(accept_waiter.wakes() > accept_wakes, "accept is woken");
        assert!(matches!(
            close_waiter.poll(&mut closed),
            Poll::Ready(reason) if is_aborted(&reason, AbortCause::Panicked)
        ));
        assert!(matches!(end_waiter.poll(&mut ended), Poll::Ready(end) if is_panicked_end(&end)));
        assert!(matches!(
            accept_waiter.poll(&mut accept),
            Poll::Ready(Err(error)) if is_panicked_end(error.end())
        ));
    });
}

struct PanicOnWake;

impl Wake for PanicOnWake {
    fn wake(self: Arc<Self>) {
        // A failed test can also wake the waiter while dropping the driver.
        if !std::thread::panicking() {
            panic_any(InjectedPanic);
        }
    }
}

#[test]
fn a_panic_during_layer_end_keeps_the_layer_end_for_streams() {
    with_shared_server(|shared, _, outer| {
        let (handle, layer) = handle_and_layer(&shared);
        let Poll::Ready(Ok((_writer, mut reader))) = poll_now(layer.open_bi()) else {
            panic!("the client allows a bidirectional stream");
        };
        let read_waiter = Outer::new();
        let mut read = pin!(reader.read_chunk_unpin(NonZeroUsize::MIN));
        assert!(read_waiter.poll(&mut read).is_pending());
        let reads_before = read_waiter.wakes();

        // The lifecycle component wakes this waiter after recording the end.
        // The stream set's end hook is next and has yet to wake the reader.
        let waker = Waker::from(Arc::new(PanicOnWake));
        let mut ended = pin!(layer.ended());
        assert!(
            ended
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        assert_injected_panic(|| {
            shared.with(|driver| {
                let _ = driver.lend::<_, StartInitialPath<ServerChoices, Parts>, _>(
                    &root,
                    |list_pat![requests, _]| {
                        requests.push(NodeRequest::new(
                            root.clone(),
                            ConnectionRequest::test_rebuild_established(),
                        ));
                    },
                );
            });
        });
        assert_eq!(
            read_waiter.wakes(),
            reads_before,
            "the stream end hook was interrupted"
        );
        assert!(matches!(
            shared.with(|driver| ended::once_ended(driver, |ended| ended
                .kept
                .layer_end(layer.reach().id()))),
            Some(Some(LayerEnd::ZeroRttRejected))
        ));
        assert!(shared.with(|driver| outer.poll(driver)).is_ready());

        assert!(is_aborted(&closed_now(&handle), AbortCause::Panicked));
        assert!(matches!(
            outer.poll(&mut ended),
            Poll::Ready(LayerEnd::ZeroRttRejected)
        ));
        assert!(
            read_waiter.wakes() > reads_before,
            "tree drop wakes the reader"
        );
        assert!(matches!(
            read_waiter.poll(&mut read),
            Poll::Ready(Err(ReadError::LayerEnded { source }))
                if matches!(source.end(), LayerEnd::ZeroRttRejected)
        ));
    });
}

#[test]
fn a_panic_inside_the_driving_poll_then_drop_keeps_the_link_end_reason() {
    with_shared_server(|shared, link, outer| {
        let mut driving = SharedConnectionDriver::new(shared.clone());
        assert!(outer.poll(&mut driving).is_pending());
        let (handle, layer) = handle_and_layer(&shared);
        let Poll::Ready(Ok((_writer, mut reader))) = poll_now(layer.open_bi()) else {
            panic!("the client allows a bidirectional stream");
        };
        let read_waiter = Outer::new();
        let mut read = pin!(reader.read_chunk_unpin(NonZeroUsize::MIN));
        assert!(read_waiter.poll(&mut read).is_pending());

        events::on_close(Role::Server, || panic_any(InjectedPanic));
        common::end_link(link);
        assert_injected_panic(|| {
            let _ = outer.poll(&mut driving);
        });
        let reads_before = read_waiter.wakes();
        drop(driving);

        assert!(is_link_ended(&closed_now(&handle)));
        assert!(matches!(
            ended_now(&layer),
            LayerEnd::ConnectionClosed(reason) if is_link_ended(&reason)
        ));
        assert!(read_waiter.wakes() > reads_before, "drop wakes the reader");
        assert!(matches!(
            read_waiter.poll(&mut read),
            Poll::Ready(Err(ReadError::LayerEnded { source }))
                if matches!(source.end(), LayerEnd::ConnectionClosed(reason) if is_link_ended(reason))
        ));
    });
}

#[test]
fn writing_a_stream_wakes_the_driver_and_the_data_goes_out() {
    with_shared_server(|shared, _, outer| {
        let (_handle, layer) = handle_and_layer(&shared);
        // Let what the handshake left go out, until a poll leaves the
        // driving future with no wake pending: the driver wakes it once
        // until its next poll.
        let mut quiet = false;
        for _ in 0..50 {
            advance_to(common::now() + ms(1));
            let before = outer.wakes();
            assert!(shared.with(|driver| outer.poll(driver)).is_pending());
            if outer.wakes() == before {
                quiet = true;
                break;
            }
        }
        assert!(quiet, "the driver settles after the handshake");
        common::take_sent();

        let (mut writer, _reader) = match poll_now(layer.open_bi()) {
            Poll::Ready(Ok(stream)) => stream,
            _ => panic!("the client allows a bidirectional stream"),
        };
        let woken = outer.wakes();
        let mut input: &[u8] = b"stream data";
        assert!(matches!(
            Pin::new(&mut writer).poll_write(
                &mut Context::from_waker(Waker::noop()),
                &mut input,
                &()
            ),
            Poll::Ready(Ok(_))
        ));
        assert!(outer.wakes() > woken, "writing wakes the driving future");

        assert!(shared.with(|driver| outer.poll(driver)).is_pending());
        assert!(
            !common::take_sent().is_empty(),
            "the stream's data went out"
        );
    });
}

fn acknowledge_held_stream(outcome: common::SendOutcome) {
    use sakuya_connection::{kind::Recovery, v1::recovery::LinkPathCongestionState};
    use std::time::Duration;

    let clock = tls_clock();
    let mut pair = native_drivers(
        ServerFirstFlight::Read,
        client_configuration(&clock, 1),
        server_configuration(&clock),
        None,
    );
    pair.run_handshake();
    // Complete delayed handshake ACKs before isolating the stream packet.
    let start = common::now();
    for tick in 0..=50 {
        advance_to(start + ms(tick));
        poll_and_deliver(
            &pair.client_outer,
            &mut pair.client,
            &pair.server_routing,
            &pair.server_link,
        );
        poll_and_deliver(
            &pair.server_outer,
            &mut pair.server,
            &pair.client_routing,
            &pair.client_link,
        );
    }
    let recovery = LogicalPath::<ServerChoices, Parts>::below(
        SoleLogicalPath,
        KeyAddress::below::<LinkPath<ServerChoices, Parts>, _, _>(
            pair.server_link.clone(),
            KeyAddress::child::<Recovery<ServerChoices, Parts>, _>(()),
        ),
    );
    let mut server = pair.server.into_shared();
    let shared = Shared::of(server.connection);
    let (_handle, layer) = handle_and_layer(&shared);
    let (mut writer, _reader) = layer.try_open_bi().unwrap();
    let mut input: &[u8] = b"one packet and FIN";
    assert!(matches!(
        Pin::new(&mut writer).poll_write(&mut Context::from_waker(Waker::noop()), &mut input, &()),
        Poll::Ready(Ok(_))
    ));
    assert!(input.is_empty());
    writer.close().unwrap();
    let waiter = Outer::new();
    let mut delivered = pin!(writer.all_acknowledged());
    assert!(waiter.poll(&mut delivered).is_pending());

    common::watch_next_held_batch();
    common::plan_sends([outcome]);
    advance_to(common::now() + ms(1));
    assert!(pair.server_outer.poll(&mut server.driver).is_pending());
    let held = common::take_held_batch();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0][0] & 0x80, 0);
    assert!(common::take_sent().is_empty());
    pair.client_routing
        .deliver(held[0].clone(), &pair.client_link);
    assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    advance_to(common::now() + ms(30));
    assert!(pair.client_outer.poll(&mut pair.client).is_pending());
    let acks = common::take_sent();
    assert_eq!(acks.len(), 1);
    for (_, ack) in acks {
        pair.server_routing.deliver(ack, &pair.server_link);
    }
    assert!(pair.server_outer.poll(&mut server.driver).is_pending());
    assert!(waiter.poll(&mut delivered).is_pending());
    let wakes = waiter.wakes();

    advance_to(common::now() + ms(1));
    common::release_held_send();
    assert!(pair.server_outer.poll(&mut server.driver).is_pending());
    assert!(waiter.wakes() > wakes);
    assert!(matches!(waiter.poll(&mut delivered), Poll::Ready(Ok(()))));
    let flight = shared.with(|driver| {
        driver
            .operate(&recovery, |view| {
                ViewField::<LinkPathCongestionState<Duration>>::field(&view).bytes_in_flight()
            })
            .unwrap()
            .unwrap()
    });
    assert_eq!(flight, 0);
    match outcome {
        common::SendOutcome::HoldThenGiveUp => {
            assert_eq!(common::take_given_up(), held);
            assert!(common::take_sent().is_empty());
        }
        common::SendOutcome::Hold(_) => assert_eq!(common::take_sent().len(), 1),
        _ => unreachable!(),
    }
    // Let the pause after a refusal expire without delivering a second ACK.
    advance_to(common::now() + ms(30));
    assert!(pair.server_outer.poll(&mut server.driver).is_pending());
    assert!(common::take_sent().is_empty());
}

#[test]
fn an_ack_before_link_acceptance_wakes_the_stream_and_fin_waiter() {
    acknowledge_held_stream(common::SendOutcome::Hold(usize::MAX));
}

#[test]
fn a_refusal_after_the_stream_ack_does_not_retransmit_data_or_fin() {
    acknowledge_held_stream(common::SendOutcome::HoldThenGiveUp);
}
