use std::{
    panic::{AssertUnwindSafe, catch_unwind, panic_any},
    pin::{Pin, pin},
    sync::{Arc, Mutex},
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};

use nitori_driver::{driver::ViewField, need::Mut};
use sakuya_connection::protocol::StreamResetsOfParts;
use sakuya_connection::{
    kind::{LinkEntry, LinkPath, LogicalPath},
    role::LinkPathRole,
    shared::{DrivenFromOutside, SharedConnection, SharedConnectionDriver},
    v1::{
        application_handles::{
            connection::{ConnectionHandle, LayerSelectionOf, RetainedHandleStateOf},
            established_layer::EstablishedLayerHandle,
        },
        close::LocalCloseCause,
        send::SendTypes,
        streams::{StreamSet, StreamsOf, native_set::DriverStreamSetOf},
    },
};
use sakuya_stream_v1::connection::{AbortCause, CloseReason, LayerEnd};
use sakuya_wire_v1::{role::Role, stream_id::Directionality};

use super::*;

type Cause = v1::CloseCauseOf<ServerChoices, Parts>;
type Handle = ConnectionHandle<ServerChoices, Parts, SharedServer>;
type LayerHandle =
    EstablishedLayerHandle<ServerChoices, Parts, SharedServer, LayerSelectionOf<ServerChoices>>;

fn handles(server: &SharedServer) -> (Handle, LayerHandle) {
    let handle = Handle::new(Rc::clone(server));
    let Poll::Ready(Ok(layer)) = poll_now(handle.established()) else {
        panic!("the server has given the established layer");
    };
    (handle, layer)
}

fn is_application(reason: &CloseReason<Cause>, code: u32) -> bool {
    matches!(
        reason,
        CloseReason::Local(cause)
            if matches!(**cause, LocalCloseCause::Application(common::AppClose(found)) if found == code)
    )
}

fn is_link_end(reason: &CloseReason<Cause>) -> bool {
    matches!(reason, CloseReason::Local(cause) if matches!(**cause, LocalCloseCause::LinkEnded(())))
}

fn assert_layer_closed(layer: &LayerHandle, code: u32) {
    assert!(matches!(
        poll_now(layer.ended()),
        Poll::Ready(LayerEnd::ConnectionClosed(reason)) if is_application(&reason, code)
    ));
}

fn link_path(link: TestLinkId) -> KeyAddress<Root, LinkPath<ServerChoices, Parts>> {
    KeyAddress::below::<LogicalPath<ServerChoices, Parts>, _, _>(
        SoleLogicalPath,
        KeyAddress::child::<LinkPath<ServerChoices, Parts>, _>(link),
    )
}

#[test]
fn rebuilding_ends_the_old_layer_as_rejected_and_assigns_a_fresh_identity() {
    let (server, outer, link) = connected_server();
    let (handle, first) = handles(&server);
    let id = first.reach().id();
    let waiter = Outer::new();
    let mut ended = pin!(first.ended());
    assert!(waiter.poll(&mut ended).is_pending());
    let before = waiter.wakes();

    server.with(|server| request(server, ConnectionRequest::RebuildEstablished));

    assert!(waiter.wakes() > before, "the old layer's waiter was woken");
    assert!(matches!(
        waiter.poll(&mut ended),
        Poll::Ready(LayerEnd::ZeroRttRejected)
    ));
    let replacement_waiter = Outer::new();
    let replacement = server.with(|server| {
        let replacement = latest_layer(server).expect("the replacement was built");
        assert_ne!(replacement, id);
        // The handshake has already given its layer selection away. Wait on
        // the replacement's own stream set without issuing another layer handle.
        let accept = server
            .lend::<_, Mut<DriverStreamSetOf<ServerChoices, Parts>>, _>(&layer(), |set| {
                <StreamsOf<ServerChoices, Parts> as StreamSet<
                    Cause,
                    SendTypes<ServerChoices, Parts>,
                    StreamResetsOfParts<Parts>,
                >>::poll_accept_held(
                    set.streams_mut(),
                    &mut Context::from_waker(replacement_waiter.waker()),
                    Directionality::Bidirectional,
                )
            })
            .unwrap()
            .expect("the replacement exists");
        assert!(accept.is_pending());
        replacement
    });

    handle.close(common::AppClose(8));
    assert!(
        replacement_waiter.wakes() > 0,
        "the replacement's stream set ended"
    );
    assert_eq!(
        server.with(|server| server.operate(&layer(), |_| ())),
        Ok(None)
    );
    assert!(server.with(|server| server.remains().closed().is_none()));

    common::end_link(&link);
    assert!(server.with(|server| outer.poll(server)).is_ready());
    assert!(matches!(
        server.with(|server| server.remains().layer_end_after_panic(Some(replacement))),
        LayerEnd::ConnectionClosed(reason) if is_application(&reason, 8)
    ));
    assert!(matches!(
        poll_now(first.ended()),
        Poll::Ready(LayerEnd::ZeroRttRejected)
    ));
}

#[test]
fn application_close_ends_the_layer_before_the_link_path_and_root() {
    let (server, outer, link) = connected_server();
    let (handle, live_layer) = handles(&server);
    assert!(poll_now(live_layer.ended()).is_pending());
    let id = live_layer.reach().id();
    let entry = KeyAddress::<Root, Root>::child::<LinkEntry<ServerChoices, Parts>, _>(link.clone());
    let path = link_path(link);

    handle.close(common::AppClose(7));

    assert!(server.with(|server| outer.poll(server)).is_pending());
    assert_layer_closed(&live_layer, 7);
    let deadline = server.with(|server| {
        assert_eq!(server.operate(&layer(), |_| ()), Ok(None));
        assert_eq!(latest_layer(server), Some(id), "the layer was not replaced");
        assert_eq!(server.operate(&entry, |_| ()), Ok(Some(())));
        assert!(
            server.remains().closed().is_none(),
            "the root is still live"
        );
        let Ok(Some(LinkPathRole::Closing(deadline))) = server.operate(&path, |view| {
            *ViewField::<LinkPathRole<Duration>>::field(&view)
        }) else {
            panic!("the link path is still in the closing period");
        };
        deadline
    });

    advance_to(deadline - ms(1));
    assert!(server.with(|server| outer.poll(server)).is_pending());
    advance_to(deadline);
    assert!(server.with(|server| outer.poll(server)).is_ready());
    assert_eq!(
        server.with(|server| server.operate(&entry, |_| ())),
        Err(OperateError::Ended),
    );
    assert_layer_closed(&live_layer, 7);
    assert!(matches!(poll_now(handle.closed()), Poll::Ready(reason) if is_application(&reason, 7)));
}

/// Keep each observed layer end, including the end visible to a waiter
/// woken while the driver is being dropped.
struct ObserveLayerEnd {
    retained: RetainedHandleStateOf<ServerChoices, Parts>,
    id: LayerId,
    observed: Mutex<Vec<LayerEnd<Cause>>>,
}

impl Wake for ObserveLayerEnd {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let end = self.retained.layer_end_after_panic(Some(self.id));
        self.observed.lock().unwrap().push(end);
    }
}

#[test]
fn dropping_the_driving_future_ends_the_layer_and_keeps_the_drop_reason() {
    let (server, outer, link) = connected_server();
    let (handle, live_layer) = handles(&server);
    let mut driving = SharedConnectionDriver::new(Rc::clone(&server));
    assert!(outer.poll(&mut driving).is_pending());
    let observed = Arc::new(ObserveLayerEnd {
        retained: server.with(|server| server.remains().clone()),
        id: live_layer.reach().id(),
        observed: Mutex::new(Vec::new()),
    });
    let waker = Waker::from(Arc::clone(&observed));
    let mut end = pin!(live_layer.ended());
    assert!(
        end.as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );

    drop(driving);

    let ends = observed.observed.lock().unwrap();
    assert!(!ends.is_empty());
    assert!(ends.iter().all(|end| matches!(
        end,
        LayerEnd::ConnectionClosed(CloseReason::Aborted(AbortCause::DriverDropped))
    )));
    assert!(matches!(
        outer.poll(&mut end),
        Poll::Ready(LayerEnd::ConnectionClosed(CloseReason::Aborted(
            AbortCause::DriverDropped
        )))
    ));
    assert!(matches!(
        poll_now(handle.closed()),
        Poll::Ready(CloseReason::Aborted(AbortCause::DriverDropped))
    ));
    let wakes = outer.wakes();
    common::end_link(&link);
    assert_eq!(outer.wakes(), wakes, "the old link waker is inert");
}

#[test]
fn dropping_after_normal_end_leaves_the_record_and_does_not_wake_again() {
    let (server, outer, link) = connected_server();
    let (handle, live_layer) = handles(&server);
    let mut driving = SharedConnectionDriver::new(Rc::clone(&server));
    let waiter = Outer::new();
    let mut ended = pin!(live_layer.ended());
    assert!(waiter.poll(&mut ended).is_pending());

    common::end_link(&link);
    assert!(outer.poll(&mut driving).is_ready());
    assert!(waiter.wakes() > 0);
    let wakes = waiter.wakes();
    drop(driving);
    server.with(DrivenFromOutside::driving_dropped);

    assert_eq!(waiter.wakes(), wakes);
    assert!(
        matches!(waiter.poll(&mut ended), Poll::Ready(LayerEnd::ConnectionClosed(reason)) if is_link_end(&reason))
    );
    assert!(matches!(poll_now(handle.closed()), Poll::Ready(reason) if is_link_end(&reason)));
}

#[derive(Debug)]
struct InjectedPanic;

#[test]
fn a_panic_in_the_poll_is_kept_if_the_host_catches_it_then_drops_the_driver() {
    let (server, outer, link) = connected_server();
    let (handle, live_layer) = handles(&server);
    let mut driving = SharedConnectionDriver::new(Rc::clone(&server));
    let waiter = Outer::new();
    let mut ended = pin!(live_layer.ended());
    assert!(waiter.poll(&mut ended).is_pending());

    events::on_close(Role::Server, || panic_any(InjectedPanic));
    common::end_link(&link);
    let panic = catch_unwind(AssertUnwindSafe(|| outer.poll(&mut driving)))
        .expect_err("the close observer unwinds through the poll");
    assert!(panic.is::<InjectedPanic>());
    assert!(server.with(|server| server.remains().closed().is_none()));

    drop(driving);

    assert!(waiter.wakes() > 0);
    assert!(
        matches!(waiter.poll(&mut ended), Poll::Ready(LayerEnd::ConnectionClosed(reason)) if is_link_end(&reason))
    );
    assert!(matches!(poll_now(handle.closed()), Poll::Ready(reason) if is_link_end(&reason)));
}

#[test]
fn dropping_during_an_unrelated_unwind_still_ends_the_driver_as_dropped() {
    let mut server = server();
    let outer = Outer::new();
    assert!(outer.poll(&mut server).is_pending());
    let retained = server.remains().clone();

    let panic = catch_unwind(AssertUnwindSafe(move || {
        let _server = server;
        panic_any(InjectedPanic);
    }))
    .expect_err("the host unwinds while it owns the driver");
    assert!(panic.is::<InjectedPanic>());
    assert!(matches!(
        retained.closed(),
        Some(CloseReason::Aborted(AbortCause::DriverDropped))
    ));
}

#[test]
fn dropping_after_an_operation_panic_reports_panicked_without_a_close_reason() {
    let mut server = server();
    let retained = server.remains().clone();
    let panic = catch_unwind(AssertUnwindSafe(|| {
        let _ = server.operate(&root(), |_| panic_any(InjectedPanic));
    }))
    .expect_err("an operation unwinds through the driver");
    assert!(panic.is::<InjectedPanic>());
    assert!(retained.closed().is_none());

    drop(server);

    assert!(matches!(
        retained.closed(),
        Some(CloseReason::Aborted(AbortCause::Panicked))
    ));
}

#[test]
fn ending_established_without_close_reason_notifies_layer_and_streams() {
    let (server, _outer, _link) = connected_server();
    let (_handle, live_layer) = handles(&server);
    let layer_waiter = Outer::new();
    let mut layer_ended = pin!(live_layer.ended());
    assert!(layer_waiter.poll(&mut layer_ended).is_pending());

    let stream_waiter = Outer::new();
    server.with(|server| {
        let accept = server
            .lend::<_, Mut<DriverStreamSetOf<ServerChoices, Parts>>, _>(&layer(), |set| {
                <StreamsOf<ServerChoices, Parts> as StreamSet<
                    Cause,
                    SendTypes<ServerChoices, Parts>,
                    StreamResetsOfParts<Parts>,
                >>::poll_accept_held(
                    set.streams_mut(),
                    &mut Context::from_waker(stream_waiter.waker()),
                    Directionality::Bidirectional,
                )
            })
            .unwrap()
            .expect("the established layer exists");
        assert!(accept.is_pending());
        assert!(server.remains().closed().is_none());
        request(server, ConnectionRequest::EndEstablished);
    });

    assert!(layer_waiter.wakes() > 0, "the layer waiter was woken");
    assert!(stream_waiter.wakes() > 0, "the stream set waiter was woken");
    assert!(matches!(
        layer_waiter.poll(&mut layer_ended),
        Poll::Ready(LayerEnd::ConnectionClosed(CloseReason::Aborted(
            AbortCause::DriverDropped
        )))
    ));
}

#[test]
fn completed_and_cancelled_shared_drivers_release_outer_waker_while_handles_live() {
    use core::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct CountedWake(AtomicUsize);
    impl Wake for CountedWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    // Normal completion releases both ConnectionDriver::outer and CloseRequestCell's taker.
    {
        let (server, _outer, link) = connected_server();
        let (handle, live_layer) = handles(&server);
        let mut driving = SharedConnectionDriver::new(Rc::clone(&server));
        let counted = Arc::new(CountedWake::default());
        let waker = Waker::from(Arc::clone(&counted));
        assert!(
            Pin::new(&mut driving)
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        assert!(
            Arc::strong_count(&counted) > 2,
            "the active driver retains outer and close wakers"
        );

        common::end_link(&link);
        assert!(
            Pin::new(&mut driving)
                .poll(&mut Context::from_waker(&waker))
                .is_ready()
        );
        // Drain thread-local test link/clock tables whose pending futures do not clear on drop.
        common::reset_links();
        advance_to(Duration::MAX);
        drop(waker);
        assert_eq!(
            Arc::strong_count(&counted),
            1,
            "normal completion releases outer and close wakers even while handles stay alive"
        );
        drop((driving, handle, live_layer));
    }

    // Cancelling the driving future before completion also releases both waker slots.
    {
        let (server, _outer, _link) = connected_server();
        let (handle, live_layer) = handles(&server);
        let mut driving = SharedConnectionDriver::new(Rc::clone(&server));
        let counted = Arc::new(CountedWake::default());
        let waker = Waker::from(Arc::clone(&counted));
        assert!(
            Pin::new(&mut driving)
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        assert!(Arc::strong_count(&counted) > 2);

        drop(driving);
        common::reset_links();
        advance_to(Duration::MAX);
        drop(waker);
        assert_eq!(
            Arc::strong_count(&counted),
            1,
            "dropping the driving future releases outer and close wakers while handles stay alive"
        );
        drop((handle, live_layer));
    }
}
