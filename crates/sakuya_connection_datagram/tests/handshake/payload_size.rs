//! How much a datagram can hold now is asked of the established layer, and
//! its changes are watched there: a watch misses no change, whatever is
//! read, waited for or dropped in between, and fails once the layer ended.

use crate::poll_datagram;
use nitori_io::prelude::*;
use std::{cell::RefCell, sync::Arc, task::Poll};

use sakuya_connection::{
    prelude::*,
    send_strategy::AnyActiveLinkPath,
    v1::application_handles::{
        connection::ConnectionHandle, established_layer::EstablishedLayerHandle,
    },
};
use sakuya_connection_datagram::{
    DatagramConnectionArgs,
    application::{
        DatagramPayloadSize, DatagramPayloadSizeWatcher, Datagrams, DroppedDatagrams,
        WatchDatagramPayloadSize,
    },
    driver::test_queue_constructions,
};
use sakuya_stream_v1::connection::{CloseReason, LayerEnd, LayerEndedError};
use sakuya_var_int::VarInt;
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_v1::role::Role;

use crate::{
    QueueConfig, common,
    fixtures::{Waiting, poll_now},
    hooked::Hooked,
    loopback::{self, Run, handshake},
    panic_planner::room_wakers_given,
};

/// Run a handshake with a server that takes DATAGRAM frames of up to
/// `server` bytes, until the client's layer is there, then run `test` on it.
/// Neither end makes its queues.
fn on_the_clients_layer(
    server: u32,
    mut test: impl FnMut(&Run, &EstablishedLayerHandle<loopback::Client>),
) {
    let before = test_queue_constructions();
    handshake(
        |role| {
            let size = match role {
                Role::Server => server,
                Role::Client => 65535,
            };
            DatagramConnectionArgs {
                transport_parameters: sakuya_wire::parts::list![Some(MaxDatagramFrameSize::new(
                    VarInt::from_u32(size)
                ))],
                queues: QueueConfig::default(),
                resumed_parameters_policy: Default::default(),
            }
        },
        |run| {
            let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
                return false;
            };
            test(run, &client);
            true
        },
    );
    assert_eq!(test_queue_constructions(), before);
}

/// The link of the client reports a change of its ceiling to `size`, and
/// the client's driver reads the report.
fn change_ceiling(run: &Run, size: usize) {
    common::set_link_ceiling(&run.client_link, size);
    common::report_link_ceiling_changed(&run.client_link);
    run.poll_client();
}

/// Whether `ended` is the end of a layer whose application closed the
/// connection.
fn closed_by_the_application<C>(ended: Poll<Result<(), LayerEndedError<C>>>) -> bool {
    matches!(
        ended,
        Poll::Ready(Err(error))
            if matches!(error.end(), LayerEnd::ConnectionClosed(CloseReason::Local(_)))
    )
}

/// The link reports a higher ceiling while no application datagram is
/// queued. The path MTU still caps the payload, but the report reaches
/// both a waiting task and a wait that has yet to be polled.
#[test]
fn a_link_ceiling_change_wakes_a_watch_of_an_idle_layer() {
    on_the_clients_layer(65535, |run, client| {
        let mut watch = client.watch_datagram_payload_size(AnyActiveLinkPath);
        // The short header, eight-byte CID, packet number and tag take
        // 29 bytes. A final DATAGRAM needs only its type beside the data.
        assert_eq!(watch.read(), Some(1170));
        assert_eq!(client.datagram_payload_size(&AnyActiveLinkPath), Some(1170));
        let mut waiting = Waiting::new(watch.changed());
        let before_first_poll = watch.changed();
        assert!(waiting.poll().is_pending());
        assert_eq!(waiting.wakes(), 0);

        change_ceiling(run, 1400);
        assert!(waiting.wakes() > 0, "the ceiling report wakes the wait");
        assert!(matches!(waiting.poll(), Poll::Ready(Ok(()))));
        assert!(matches!(poll_now(before_first_poll), Poll::Ready(Ok(()))));
        drop(waiting);
        assert_eq!(watch.read(), Some(1170));
    });
}

/// Code that knows only that a layer tells how much a datagram can hold
/// follows the size until the layer ends, and is told the end.
#[test]
fn code_generic_over_the_layer_follows_the_size() {
    async fn follow<L: WatchDatagramPayloadSize>(
        layer: &L,
        destination: L::Destination,
        sizes: &RefCell<Vec<Option<usize>>>,
    ) -> LayerEndedError<L::CloseCause> {
        let mut watch = layer.watch_datagram_payload_size(destination);
        loop {
            let size = watch.read();
            sizes.borrow_mut().push(size);
            if let Err(ended) = watch.changed().await {
                return ended;
            }
        }
    }

    on_the_clients_layer(65535, |run, client| {
        let sizes = RefCell::new(Vec::new());
        let mut following = Waiting::new(follow(client, AnyActiveLinkPath, &sizes));
        assert!(following.poll().is_pending());
        assert_eq!(*sizes.borrow(), [Some(1170)]);

        change_ceiling(run, 1400);
        assert!(following.wakes() > 0, "the ceiling report wakes the wait");
        assert!(following.poll().is_pending());
        assert_eq!(*sizes.borrow(), [Some(1170), Some(1170)]);

        run.client_handle.close(common::AppClose(7));
        run.poll_client();
        assert!(closed_by_the_application(following.poll().map(Err)));
        assert_eq!(sizes.borrow().len(), 2, "the end is no change to read");
    });
}

/// No link path can carry a datagram for a moment: the size is `None`, and
/// the wait goes on, as the layer did not end. It is woken as the link
/// recovers.
#[test]
fn a_watch_waits_while_no_link_path_can_carry_a_datagram() {
    on_the_clients_layer(65535, |run, client| {
        let mut watch = client.watch_datagram_payload_size(AnyActiveLinkPath);
        // Read directly from the link before the driver can close the
        // connection for losing its only viable path.
        common::set_link_ceiling(&run.client_link, 1199);
        assert!(poll_now(client.ended()).is_pending());
        common::report_link_ceiling_changed(&run.client_link);
        assert_eq!(watch.read(), None);
        assert_eq!(client.datagram_payload_size(&AnyActiveLinkPath), None);
        let mut recovery = Waiting::new(watch.changed());
        assert!(recovery.poll().is_pending());
        // Both reports reach the driver together. Its planner still sees
        // the old ceiling, although the application saw the lower one.
        change_ceiling(run, 1400);
        assert!(recovery.wakes() > 0, "the link recovered before planning");
        assert!(matches!(recovery.poll(), Poll::Ready(Ok(()))));
        drop(recovery);
        assert_eq!(watch.read(), Some(1170));
    });
}

/// A change counts from the last read, or from when the watch was taken
/// while nothing was read: one before the wait began ends it at once, and
/// goes on ending waits until the size is read.
#[test]
fn a_change_before_the_wait_is_not_missed() {
    on_the_clients_layer(65535, |run, client| {
        let mut watch = client.watch_datagram_payload_size(AnyActiveLinkPath);
        assert!(poll_now(watch.changed()).is_pending());
        change_ceiling(run, 1400);
        assert!(matches!(poll_now(watch.changed()), Poll::Ready(Ok(()))));

        assert_eq!(watch.read(), Some(1170));
        assert!(poll_now(watch.changed()).is_pending());
        change_ceiling(run, 1300);
        assert!(matches!(poll_now(watch.changed()), Poll::Ready(Ok(()))));
        assert!(matches!(poll_now(watch.changed()), Poll::Ready(Ok(()))));

        assert_eq!(watch.read(), Some(1170));
        assert!(poll_now(watch.changed()).is_pending());
    });
}

/// A read borrows the connection for which change it is, then for the size. A
/// change that comes between the two is after the one read: the wait that
/// follows ends at once.
#[test]
fn a_change_within_a_read_is_not_missed() {
    on_the_clients_layer(65535, |run, _| {
        let connection = Hooked::new(run.client.clone());
        let handle = ConnectionHandle::new(connection.clone()).unwrap();
        let Poll::Ready(Ok(layer)) = poll_now(handle.established()) else {
            panic!("the client's layer is there");
        };
        let mut watch = layer.watch_datagram_payload_size(AnyActiveLinkPath);
        connection.after_the_next_borrow(|| change_ceiling(run, 1400));
        assert_eq!(watch.read(), Some(1170));
        assert!(matches!(poll_now(watch.changed()), Poll::Ready(Ok(()))));
        assert_eq!(watch.read(), Some(1170));
        assert!(poll_now(watch.changed()).is_pending());
    });
}

/// A clone starts from what the watch had read, and then each remembers its
/// own reads.
#[test]
fn a_clone_remembers_its_own_reads() {
    on_the_clients_layer(65535, |run, client| {
        let mut watch = client.watch_datagram_payload_size(AnyActiveLinkPath);
        let before = watch.clone();
        change_ceiling(run, 1400);
        let mut clone = watch.clone();
        assert_eq!(watch.read(), Some(1170));
        let after = watch.clone();
        assert!(poll_now(watch.changed()).is_pending());
        assert!(poll_now(after.changed()).is_pending());
        assert!(matches!(poll_now(before.changed()), Poll::Ready(Ok(()))));
        assert!(matches!(poll_now(clone.changed()), Poll::Ready(Ok(()))));
        assert_eq!(clone.read(), Some(1170));
        assert!(poll_now(clone.changed()).is_pending());
    });
}

/// A wait dropped takes its task's waker back at once, without a change or
/// another wait, and the change that comes after it is not missed.
#[test]
fn a_dropped_wait_leaves_no_waker_and_loses_no_change() {
    on_the_clients_layer(65535, |run, client| {
        let mut watch = client.watch_datagram_payload_size(AnyActiveLinkPath);
        assert_eq!(watch.read(), Some(1170));
        let mut waiting = Waiting::new(watch.changed());
        let wakes = Arc::clone(&waiting.wakes);
        let unregistered = Arc::strong_count(&wakes);
        assert!(waiting.poll().is_pending());
        assert!(waiting.poll().is_pending());
        assert_eq!(Arc::strong_count(&wakes), unregistered + 1);
        drop(waiting);
        assert_eq!(Arc::strong_count(&wakes), 1);

        change_ceiling(run, 1400);
        assert!(matches!(poll_now(watch.changed()), Poll::Ready(Ok(()))));
    });
}

/// A wait polled with a new waker each time keeps the last one only, and the
/// strategy is given one waker for all the waits until the next change.
#[test]
fn a_wait_polled_with_new_wakers_keeps_the_last() {
    on_the_clients_layer(65535, |run, client| {
        let mut watch = client.watch_datagram_payload_size(AnyActiveLinkPath);
        assert_eq!(watch.read(), Some(1170));
        for ceiling in [1400, 1500] {
            let given = room_wakers_given();
            let mut waiting = Waiting::new(watch.changed());
            let mut other = Waiting::new(watch.changed());
            let tasks: [_; 3] = std::array::from_fn(|_| Arc::default());
            for task in &tasks {
                waiting.wakes = Arc::clone(task);
                assert!(waiting.poll().is_pending());
                assert!(other.poll().is_pending());
            }
            // the last is also held by `waiting` itself, and by the layer
            assert_eq!(tasks.each_ref().map(Arc::strong_count), [1, 1, 3]);
            assert_eq!(room_wakers_given() - given, 1);

            change_ceiling(run, ceiling);
            assert!(waiting.wakes() > 0 && other.wakes() > 0);
            assert_eq!(tasks.each_ref().map(Arc::strong_count), [1, 1, 2]);
            assert!(matches!(waiting.poll(), Poll::Ready(Ok(()))));
            drop((waiting, other));
            assert_eq!(watch.read(), Some(1170));
        }
    });
}

/// Once the layer ended, every wait fails with the end, at once and each
/// time: one that was waiting, one of a watch with a change it has not
/// read, one of a clone, and one of a watch taken only then. Nothing can be
/// sent, so the size is `None`.
#[test]
fn the_layers_end_fails_every_wait() {
    on_the_clients_layer(100, |run, client| {
        let unread = client.watch_datagram_payload_size(AnyActiveLinkPath);
        change_ceiling(run, 1400);
        assert!(matches!(poll_now(unread.changed()), Poll::Ready(Ok(()))));

        let mut watch = client.watch_datagram_payload_size(AnyActiveLinkPath);
        assert_eq!(watch.read(), Some(97));
        assert_eq!(client.dropped_datagrams(), 0);
        let mut waiting = Waiting::new(watch.changed());
        assert!(waiting.poll().is_pending());
        assert_eq!(waiting.wakes(), 0);

        run.client_handle.close(common::AppClose(7));
        run.poll_client();
        assert!(poll_now(client.ended()).is_ready());
        assert!(waiting.wakes() > 0, "the layer's end wakes the wait");
        assert!(closed_by_the_application(waiting.poll()));
        drop(waiting);

        let late = client.watch_datagram_payload_size(AnyActiveLinkPath);
        for mut watch in [
            unread.clone(),
            unread,
            watch.clone(),
            watch,
            late.clone(),
            late,
        ] {
            assert!(closed_by_the_application(poll_now(watch.changed())));
            assert_eq!(watch.read(), None);
            assert!(closed_by_the_application(poll_now(watch.changed())));
            assert!(closed_by_the_application(poll_now(watch.changed())));
        }
        assert_eq!(client.datagram_payload_size(&AnyActiveLinkPath), None);
        assert!(matches!(
            poll_datagram(&mut client.datagram_reader()),
            Poll::Ready(Err(_))
        ));
    });
}

/// Code generic over `Datagrams + WatchDatagramPayloadSize` handles layer end
/// errors from both the datagram reader and the payload-size watch under one
/// `L::CloseCause`, without an extra associated-type equality bound.
#[test]
fn datagrams_and_payload_size_watch_unify_close_cause() {
    async fn observe_end<L>(
        layer: &L,
        destination: L::Destination,
    ) -> (
        LayerEndedError<L::CloseCause>,
        LayerEndedError<L::CloseCause>,
    )
    where
        L: Datagrams + WatchDatagramPayloadSize,
    {
        let watch = layer.watch_datagram_payload_size(destination);
        let mut reader = layer.datagram_reader();
        let watch_end = watch.changed().await.expect_err("layer ended");
        let Err(reader_end) = reader.receive_item_unpin().await else {
            panic!("layer ended");
        };
        (watch_end, reader_end)
    }

    handshake(
        |_| DatagramConnectionArgs {
            transport_parameters: sakuya_wire::parts::list![Some(MaxDatagramFrameSize::new(
                VarInt::from_u32(65535),
            ))],
            queues: QueueConfig::default(),
            resumed_parameters_policy: Default::default(),
        },
        |run| {
            let Poll::Ready(Ok(client)) = poll_now(run.client_handle.established()) else {
                return false;
            };
            let mut observing = Waiting::new(observe_end(&client, AnyActiveLinkPath));
            assert!(observing.poll().is_pending());

            run.client_handle.close(common::AppClose(7));
            run.poll_client();
            let Poll::Ready((watch_end, reader_end)) = observing.poll() else {
                panic!("both waits end with the layer");
            };
            assert!(closed_by_the_application(Poll::Ready(Err(watch_end))));
            assert!(closed_by_the_application(Poll::Ready(Err(reader_end))));
            true
        },
    );
}
