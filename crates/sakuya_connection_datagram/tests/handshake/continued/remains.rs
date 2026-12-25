//! Read queued DATAGRAMs only after the selected layer ends.

use super::*;
use datagram::{DatagramLayerRemains, DatagramOverflow, DatagramQueueBounds};
use sakuya_stream_v1::connection::{CloseReason, ImmediateClose};
use std::num::NonZeroUsize;

fn pair() -> SelectedPair {
    selected_pair(crate::QueueConfig {
        receive: DatagramQueueBounds {
            datagrams: NonZeroUsize::new(2).unwrap(),
            bytes: 1024,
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
