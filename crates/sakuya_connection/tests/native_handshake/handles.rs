//! The application's handles over the connection driver: the connection
//! handle and the established layer's handle read the handshake, the layer
//! and the close through the driver, and every wait ends once the tree
//! ended, by the root's end, the driving future's drop or a panic, with the
//! reason in the connection's record (application-handles «连接先结束时各个等待的结果»,
//! «没有发出关闭帧的结束», «panic 之后流与数据报上的等待怎样结束»).

use std::{
    cell::RefCell,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::pin,
    rc::Rc,
    task::{Context, Waker},
};

use sakuya_connection::{
    shared::{DrivenFromOutside, SharedConnection},
    v1::{
        application_handles::{
            connection::{ConnectionHandle, LayerSelectionOf},
            established_layer::{EstablishedLayerHandle, OpenStreams},
            stream::{AllAcknowledgedError, StreamWrite},
        },
        close::LocalCloseCause,
    },
};
use sakuya_stream_v1::connection::{AbortCause, CloseReason, LayerEnd};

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
                .lend_layer::<nitori_hetero::List![], _>(|_| ())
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
            layer.lend_layer::<nitori_hetero::List![], _>(|_| ()),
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
        let link_ended = |reason: &CloseReason<ServerCause>| matches!(reason, CloseReason::Local(cause) if matches!(**cause, LocalCloseCause::LinkEnded(())));
        assert!(link_ended(&closed_now(&handle)));
        assert!(matches!(
            ended_now(&layer),
            LayerEnd::ConnectionClosed(reason) if link_ended(&reason)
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
        let panicked = |end: &LayerEnd<ServerCause>| matches!(end, LayerEnd::ConnectionClosed(reason) if is_aborted(reason, AbortCause::Panicked));
        assert!(panicked(&ended_now(&layer)));
        match acknowledged.poll(&mut all_acknowledged) {
            Poll::Ready(Err(AllAcknowledgedError::LayerEnded { source })) => {
                assert!(panicked(source.end()));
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
