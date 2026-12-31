//! Read queued DATAGRAMs only after the selected layer ends.

use super::*;
use datagram::{DatagramLayerRemains, DatagramOverflow, DatagramQueueBounds};
use sakuya_stream_v1::connection::{CloseReason, ImmediateClose};

fn pair() -> SelectedPair {
    selected_pair(crate::QueueConfig {
        receive: DatagramQueueBounds {
            bytes: 2 * sakuya_connection_datagram::RECEIVE_DATAGRAM_OVERHEAD + 12,
            overflow: DatagramOverflow::RejectNew,
        },
        ..Default::default()
    })
}

// Wait for each packet's ACK before sending the next. This fixes arrival
// order without polling a reader or assuming a number of driver polls.
fn fill(layer: &ServerLayer, mut exchange: impl FnMut()) {
    let mut writer = layer.datagram_writer();
    for payload in [&b"first"[..], b"second", b"overflow"] {
        let mut ticket = writer
            .sync_send_unpin(Bytes::from_static(payload), ())
            .unwrap();
        let settlement = until("DATAGRAM acknowledgment", || {
            exchange();
            poll_now(ticket.settled())
        });
        assert_eq!(settlement, DatagramSettlement::Acknowledged);
        drop(ticket);
    }
}

fn close(
    server: &mut driving::Shared<ServerState>,
    handle: &ConnectionHandle<ServerState>,
    client_route: &Routing,
    client_link: &common::TestLinkId,
    mut client_done: impl FnMut() -> Poll<CloseReason<Cause>>,
) {
    handle.close(common::AppClose(7));
    let server_outer = Outer::new();
    let mut server_ended = false;
    let reason = until("the client finishes draining", || {
        if !server_ended {
            server_ended = server_outer.poll(server).is_ready();
            deliver(client_route, client_link);
        }
        client_done()
    });
    assert!(matches!(
        reason,
        CloseReason::Peer(ImmediateClose::Application(close)) if close.code.get().get() == 7
    ));
}

#[test]
fn a_direct_owner_drains_the_unread_queue_after_peer_close() {
    let SelectedPair {
        mut client,
        mut tls,
        mut server,
        handle,
        layer,
        client_link,
        server_link,
        client_route,
        server_route,
        outer,
        server_outer,
        before,
    } = pair();
    assert_eq!(client.with_datagram_remains(|_| ()), None);
    assert_eq!(test_queue_constructions(), before);
    let mut cx = Context::from_waker(outer.waker());
    fill(&layer, || {
        assert!(server_outer.poll(&mut server).is_pending());
        deliver(&client_route, &client_link);
        assert!(poll_client!(client, tls, cx).is_pending());
        deliver(&server_route, &server_link);
    });
    assert_eq!(client.with_datagram_remains(|_| ()), None);
    assert_eq!(
        client.with_datagrams(|queues, _| {
            <Queues as DatagramQueues<Cause, Strategy>>::dropped_datagrams(queues)
        }),
        Some(1)
    );
    close(&mut server, &handle, &client_route, &client_link, || {
        let step = client.poll_step(&mut cx);
        deliver(&server_route, &server_link);
        step.map(Result::unwrap_err)
    });
    assert!(client.with_datagrams(|_, _| ()).is_none());
    client
        .with_datagram_remains(|records| {
            assert_eq!(records.dropped(), 1);
            assert_eq!(
                records.pop_received().map(|datagram| datagram.value),
                Some(Bytes::from_static(b"first"))
            );
        })
        .unwrap();
    client
        .with_datagram_remains(|records| {
            assert_eq!(
                records.pop_received().map(|datagram| datagram.value),
                Some(Bytes::from_static(b"second"))
            );
            assert_eq!(records.pop_received(), None);
            assert_eq!(records.dropped(), 1);
        })
        .unwrap();
    assert_eq!(test_queue_constructions(), before + 2);
}

#[test]
fn shared_handles_first_access_the_same_records_after_peer_close() {
    drain_shared(true);
}

#[test]
fn shared_handles_first_access_the_same_records_after_driver_drop() {
    drain_shared(false);
}

fn drain_shared(peer_close: bool) {
    let SelectedPair {
        client,
        mut tls,
        mut server,
        handle,
        layer,
        client_link,
        server_link,
        client_route,
        server_route,
        outer,
        server_outer,
        before,
    } = pair();
    let mut shared = client
        .share_established(|slot| Rc::new(RefCell::new(slot)))
        .unwrap();
    let mut first = shared.handle;
    let mut second = first.clone();
    let mut cx = Context::from_waker(outer.waker());
    fill(&layer, || {
        assert!(server_outer.poll(&mut server).is_pending());
        deliver(&client_route, &client_link);
        assert!(outer.poll(&mut shared.driver).is_pending());
        shared
            .driver
            .with_driver(|driver| {
                assert!(tls(driver, &mut cx).is_pending());
            })
            .unwrap();
        assert!(outer.poll(&mut shared.driver).is_pending());
        deliver(&server_route, &server_link);
    });
    assert_eq!(test_queue_constructions(), before + 2);
    if peer_close {
        close(&mut server, &handle, &client_route, &client_link, || {
            let step = outer.poll(&mut shared.driver);
            deliver(&server_route, &server_link);
            step
        });
    }
    drop(shared.driver);

    // Neither handle has borrowed the layer, even to ask about its records.
    first
        .with_datagram_remains(|records| {
            assert_eq!(records.dropped(), 1);
            assert_eq!(
                records.pop_received().map(|datagram| datagram.value),
                Some(Bytes::from_static(b"first"))
            );
        })
        .unwrap();
    second
        .with_datagram_remains(|records| {
            assert_eq!(
                records.pop_received().map(|datagram| datagram.value),
                Some(Bytes::from_static(b"second"))
            );
            assert_eq!(records.dropped(), 1);
        })
        .unwrap();
    for application in [&mut first, &mut second] {
        application
            .with_datagram_remains(|records| {
                assert_eq!(records.pop_received(), None);
                assert_eq!(records.dropped(), 1);
            })
            .unwrap();
        assert!(application.with_datagrams(|_, _| ()).is_none());
    }
    assert_eq!(test_queue_constructions(), before + 2);
}

#[test]
fn unused_shared_queues_leave_no_records() {
    let pair = pair();
    let before = pair.before;
    let mut shared = pair
        .client
        .share_established(|slot| Rc::new(RefCell::new(slot)))
        .unwrap();
    drop(shared.driver);
    assert_eq!(shared.handle.with_datagram_remains(|_| ()), None);
    assert_eq!(test_queue_constructions(), before);
}

// The test transport uses a thread-local receive queue. Run the other
// borrowed entry at the exact unlock boundary, before the first entry
// returns to its caller and releases the deferred tree.
struct Interleaved {
    connection: RefCell<LateConnection>,
    after_unlock: std::cell::Cell<Option<Box<dyn FnOnce()>>>,
}

impl nitori_sync::MutState for Interleaved {
    type State = LateConnection;

    fn with_mut<R>(&mut self, op: impl FnOnce(&mut Self::State) -> R) -> R {
        nitori_sync::SharedState::with(self, op)
    }
}

impl nitori_sync::SharedState for Interleaved {
    fn with<R>(&self, op: impl FnOnce(&mut Self::State) -> R) -> R {
        let out = op(&mut self.connection.borrow_mut());
        if let Some(after) = self.after_unlock.take() {
            after();
        }
        out
    }
}

#[test]
fn continuing_before_the_panicked_tree_drops_finishes_both_components() {
    use sakuya_connection::v1::streams::StreamWaiter;
    use sakuya_stream_v1::connection::AbortCause;
    use sakuya_wire_v1::stream_id::Directionality;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let mut storage = None;
    let SelectedPair {
        mut client,
        mut tls,
        mut server,
        layer,
        client_link,
        server_link,
        client_route,
        server_route,
        outer,
        server_outer,
        ..
    } = selected_pair_with(Default::default(), |connection| {
        let shared = Rc::new(Interleaved {
            connection: RefCell::new(connection),
            after_unlock: Default::default(),
        });
        storage = Some(shared.clone());
        ConnectionDriver::new(shared).unwrap()
    });
    let storage = storage.unwrap();
    let observer = ConnectionHandle::new(storage.clone()).unwrap();
    let mut cx = Context::from_waker(outer.waker());
    fill(&layer, || {
        assert!(server_outer.poll(&mut server).is_pending());
        deliver(&client_route, &client_link);
        assert!(poll_client!(client, tls, cx).is_pending());
        deliver(&server_route, &server_link);
    });
    let stream = Outer::new();
    let datagram = Outer::new();
    let mut registration = None;
    client
        .with_stream_access(|access| {
            assert!(
                access
                    .poll_accept_held(
                        Directionality::Bidirectional,
                        StreamWaiter::new(&mut registration, stream.waker())
                    )
                    .is_pending()
            );
        })
        .unwrap();
    let task = sakuya_connection_datagram::application::prepare_datagram_waker(datagram.waker());
    let ticket = client
        .with_datagram_access(|mut access| {
            let ticket = access
                .send_with(
                    Bytes::from_static(b"unsent"),
                    &Urgency::default(),
                    &AnyActiveLinkPath,
                )
                .unwrap();
            assert_eq!(
                access.poll_settled(&ticket, &mut Context::from_waker(&task)),
                Some(Poll::Pending)
            );
            ticket
        })
        .unwrap();
    assert_eq!((stream.wakes(), datagram.wakes()), (0, 0));

    // A failed handle operation publishes the close reason while borrowed.
    // Continue from its unlock hook, before it releases the detached tree.
    storage.after_unlock.set(Some(Box::new(move || {
        let mut cx = Context::from_waker(outer.waker());
        assert!(matches!(
            client.poll_step(&mut cx),
            Poll::Ready(Err(CloseReason::Aborted(AbortCause::Panicked)))
        ));
        assert_eq!(
            ticket.finished_settlement(),
            Some(DatagramSettlement::Withdrawn(
                datagram::send::DatagramWithdrawCause::LayerEnded
            ))
        );
        client
            .with_datagram_remains(|records| {
                assert_eq!(
                    records.pop_received().unwrap().value,
                    Bytes::from_static(b"first")
                );
                assert_eq!(
                    records.pop_received().unwrap().value,
                    Bytes::from_static(b"second")
                );
            })
            .expect("records are available before the tree drops");
    })));
    struct Interrupted;
    let interrupted = catch_unwind(AssertUnwindSafe(|| {
        observer.lend_connection::<nitori_driver::nitori_hetero::list::List0, (), ()>(|_| {
            std::panic::panic_any(Interrupted);
        });
    }));
    assert!(interrupted.is_err_and(|payload| payload.is::<Interrupted>()));
    assert!(storage.after_unlock.take().is_none());
    assert!(matches!(
        poll_now(observer.closed()),
        Poll::Ready(CloseReason::Aborted(AbortCause::Panicked))
    ));
    assert_eq!((stream.wakes(), datagram.wakes()), (1, 1));
}
