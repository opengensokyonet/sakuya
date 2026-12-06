//! The application's handles over the connection driver: the connection
//! handle and the established layer's handle read the handshake, the layer
//! and the close through the driver, and every wait ends once the tree
//! ended, by the root's end, the driving future's drop or a panic, with the
//! reason in the connection's record (application-handles «连接先结束时各个等待的结果»,
//! «没有发出关闭帧的结束», «panic 之后流与数据报上的等待怎样结束»).

use std::{
    cell::RefCell,
    panic::{AssertUnwindSafe, catch_unwind, panic_any, resume_unwind},
    pin::pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Wake, Waker},
};

use nitori_driver::request::NodeRequest;
use nitori_io::ReadChunkHostExt as _;
use sakuya_connection::{
    kind::{ConnectionRequest, StartInitialPath},
    shared::{DrivenFromOutside, SharedConnection, SharedConnectionDriver},
    v1::{
        application_handles::{
            connection::{ConnectionHandle, LayerSelectionOf},
            established_layer::{AcceptStreams, EstablishedLayerHandle, OpenStreams},
            stream::{AllAcknowledgedError, StreamWrite},
        },
        close::LocalCloseCause,
    },
};
use sakuya_stream_v1::{
    connection::{AbortCause, CloseReason, LayerEnd},
    receive::read::ReadError,
};

use super::*;

type ServerConnection = ConnectionDriver<ServerDriver>;
type ServerCause = v1::CloseCauseOf<ServerChoices, Parts>;

/// The driver the fixture lends, shared with the handles for the length of
/// a test (`Shared`), as the host's wrapper shares it.
struct Shared<'a, D>(Rc<RefCell<&'a mut D>>);

impl<'a, D> Shared<'a, D> {
    fn new(driver: &'a mut D) -> Self {
        Self(Rc::new(RefCell::new(driver)))
    }
}

impl<D> Clone for Shared<'_, D> {
    fn clone(&self) -> Self {
        Self(Rc::clone(&self.0))
    }
}

impl<D> SharedConnection for Shared<'_, D> {
    type Driver = D;

    fn with<R>(&self, op: impl FnOnce(&mut D) -> R) -> R {
        op(&mut self.0.borrow_mut())
    }
}

type Handle<'a> = ConnectionHandle<ServerChoices, Parts, Shared<'a, ServerConnection>>;
type Layer<'a> = EstablishedLayerHandle<
    ServerChoices,
    Parts,
    Shared<'a, ServerConnection>,
    LayerSelectionOf<ServerChoices>,
>;

/// The server's handle and its established layer, after the handshake.
fn handle_and_layer<'a>(shared: &Shared<'a, ServerConnection>) -> (Handle<'a>, Layer<'a>) {
    let handle = ConnectionHandle::new(shared.clone());
    let layer = match poll_now(handle.established()) {
        Poll::Ready(Ok(layer)) => layer,
        _ => panic!("the handshake completed"),
    };
    (handle, layer)
}

/// The reason the connection closed for, which the handle gives at once.
fn closed_now(handle: &Handle<'_>) -> CloseReason<ServerCause> {
    match poll_now(handle.closed()) {
        Poll::Ready(reason) => reason,
        Poll::Pending => panic!("the connection closed"),
    }
}

/// How the layer ended, which its handle gives at once.
fn ended_now(layer: &Layer<'_>) -> LayerEnd<ServerCause> {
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

#[test]
fn the_handles_read_the_handshake_and_the_layer_through_the_driver() {
    with_native_handshake(|server, _, _, _| {
        let shared = Shared::new(server);
        let (handle, layer) = handle_and_layer(&shared);

        assert!(matches!(
            poll_now(handle.handshake_completed()),
            Poll::Ready(Ok(_))
        ));
        assert!(matches!(
            poll_now(handle.exporter()),
            Poll::Ready(Ok(Some(_)))
        ));
        // The server's layer is there before the handshake completes.
        assert!(matches!(poll_now(handle.early()), Poll::Ready(Ok(Some(_)))));
        assert!(poll_now(handle.closed()).is_pending());
        assert!(poll_now(layer.ended()).is_pending());
        assert!(
            layer
                .with_layer_needs::<nitori_hetero::List![], _>(|_| ())
                .is_ok(),
            "the layer is the connection's"
        );
    });
}

#[test]
fn closing_through_the_handle_keeps_the_first_reason_and_ends_after_the_closing_period() {
    with_native_handshake(|server, _, _, outer| {
        let shared = Shared::new(server);
        let (handle, layer) = handle_and_layer(&shared);
        let waiter = Outer::new();
        assert!(waiter.poll(&mut pin!(handle.closed())).is_pending());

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
        assert!(matches!(
            layer.with_layer_needs::<nitori_hetero::List![], _>(|_| ()),
            Err(LayerEnd::ConnectionClosed(reason)) if is_application(&reason, 7)
        ));
        // What happened before the end stays.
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
    with_native_handshake(|server, _, link, outer| {
        let shared = Shared::new(server);
        let (handle, layer) = handle_and_layer(&shared);
        let closed = Outer::new();
        let ended = Outer::new();
        assert!(closed.poll(&mut pin!(handle.closed())).is_pending());
        assert!(ended.poll(&mut pin!(layer.ended())).is_pending());

        common::end_link(link);
        assert_eq!(shared.with(|driver| outer.poll(driver)), Poll::Ready(()));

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
    with_native_handshake(|server, _, _, _| {
        let shared = Shared::new(server);
        let (handle, layer) = handle_and_layer(&shared);
        let closed = Outer::new();
        assert!(closed.poll(&mut pin!(handle.closed())).is_pending());

        shared.with(|driver| driver.driving_dropped());

        assert!(closed.wakes() > 0);
        assert!(is_aborted(&closed_now(&handle), AbortCause::DriverDropped));
        assert!(matches!(
            ended_now(&layer),
            LayerEnd::ConnectionClosed(reason) if is_aborted(&reason, AbortCause::DriverDropped)
        ));
    });
}

#[test]
fn a_panic_ends_the_waits_on_the_handles_and_on_a_stream() {
    with_native_handshake(|server, _, _, outer| {
        let shared = Shared::new(server);
        let (handle, layer) = handle_and_layer(&shared);
        let (mut writer, _reader) = match poll_now(layer.open_bi()) {
            Poll::Ready(Ok(stream)) => stream,
            _ => panic!("the client allows a bidirectional stream"),
        };
        let mut input: &[u8] = b"waiting for its acknowledgement";
        assert!(matches!(
            writer.poll_write(&mut Context::from_waker(Waker::noop()), &mut input),
            Poll::Ready(Ok(_))
        ));
        let closed = Outer::new();
        let acknowledged = Outer::new();
        let mut all_acknowledged = pin!(writer.all_acknowledged());
        assert!(closed.poll(&mut pin!(handle.closed())).is_pending());
        assert!(acknowledged.poll(&mut all_acknowledged).is_pending());

        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            shared.with(|driver| {
                let _ = driver.operate(&root, |_| panic!("an operation panics"));
            });
        }));
        assert!(unwound.is_err());
        assert_eq!(shared.with(|driver| outer.poll(driver)), Poll::Ready(()));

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
    with_native_handshake(|server, _, _, outer| {
        let shared = Shared::new(server);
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
        assert_eq!(shared.with(|driver| outer.poll(driver)), Poll::Ready(()));

        assert!(is_application(&closed_now(&handle), 5));
        assert!(matches!(
            ended_now(&layer),
            LayerEnd::ConnectionClosed(reason) if is_application(&reason, 5)
        ));
    });
}

#[test]
fn a_panic_after_recording_the_reason_before_reacting_keeps_the_first_reason() {
    with_native_handshake(|server, _, _, outer| {
        let shared = Shared::new(server);
        let (handle, layer) = handle_and_layer(&shared);
        let Poll::Ready(Ok((mut writer, _reader))) = poll_now(layer.open_bi()) else {
            panic!("the client allows a bidirectional stream");
        };
        let mut input: &[u8] = b"waiting for its acknowledgement";
        assert!(matches!(
            writer.poll_write(&mut Context::from_waker(Waker::noop()), &mut input),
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
        assert_eq!(shared.with(|driver| outer.poll(driver)), Poll::Ready(()));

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
    with_native_handshake(|server, _, _, outer| {
        let shared = Shared::new(server);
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
        assert_eq!(shared.with(|driver| outer.poll(driver)), Poll::Ready(()));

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
    with_native_handshake(|server, _, _, outer| {
        let shared = Shared::new(server);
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
    with_native_handshake(|server, _, _, outer| {
        let shared = Shared::new(server);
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
                            ConnectionRequest::RebuildEstablished,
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
            shared.with(|driver| driver
                .remains()
                .layer_end_after_panic(Some(layer.reach().id()))),
            LayerEnd::ZeroRttRejected
        ));
        assert_eq!(shared.with(|driver| outer.poll(driver)), Poll::Ready(()));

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
    with_native_handshake(|server, _, link, outer| {
        let shared = Shared::new(server);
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
    with_native_handshake(|server, _, _, outer| {
        let shared = Shared::new(server);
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
            writer.poll_write(&mut Context::from_waker(Waker::noop()), &mut input),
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
