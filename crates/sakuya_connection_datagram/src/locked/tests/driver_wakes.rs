//! The driver that waits for something to send is woken by what the queues
//! publish and withdraw with their lock free: its waker may run it at once,
//! and it then takes that lock to write the datagram.

use super::{wakes::Seen, *};

/// The driver finds nothing it can send now, as the congestion window leaves
/// `window` bytes, and waits; what its waker sees.
fn wait(queues: &Queues, core: &mut Core, planner: &mut Planner, window: usize) -> Arc<Seen> {
    let _ = planner.observe(DatagramLimits {
        congestion_window_left: window,
        ..limits()
    });
    let (seen, waker) = wakes::probe(&queues.shared, Weak::new());
    let driver = sakuya_connection::send_strategy::DriverContent::default();
    let planned = planner.poll_plan(
        core,
        &mut Publisher::default(),
        &driver,
        &mut Context::from_waker(&waker),
    );
    assert!(planned.is_pending(), "nothing can be sent yet");
    seen
}

#[test]
fn a_datagram_sent_wakes_the_driver_outside_the_lock() {
    let (queues, mut core, _handle, mut writer) = sending(1200, DatagramQueueBounds::default());
    let mut planner = planner(&mut core);
    let seen = wait(&queues, &mut core, &mut planner, 12_000);
    let _ticket = writer
        .sync_send_unpin(Bytes::from_static(b"new"), ())
        .expect("taken");
    seen.assert_woken_outside();
}

/// Without room, content that waits keeps the driver waiting, and one withdrawn
/// wakes it: the oldest for a new datagram, one published again as its intent
/// was not fulfilled, and all as the layer ends.
#[test]
fn a_datagram_withdrawn_wakes_the_driver_outside_the_lock() {
    let withdrawing: [fn(&Queues, &mut Writer); 3] = [
        |_, writer| {
            writer
                .sync_send_unpin(Bytes::from_static(b"new"), ())
                .expect("the oldest makes room");
        },
        |queues, _| {
            queues
                .shared
                .unfulfilled(DatagramKey::FIRST, Unfulfilled::Ended);
        },
        |queues, _| queues.shared.end(idle()),
    ];
    for withdraw in withdrawing {
        let (queues, mut core, _handle, mut writer) = sending(
            1200,
            bounds(
                crate::SEND_DATAGRAM_OVERHEAD + 32,
                DatagramOverflow::DropOldest,
            ),
        );
        let mut planner = planner(&mut core);
        let _waiting = writer
            .sync_send_unpin(Bytes::from_static(b"waiting"), ())
            .expect("taken");
        let seen = wait(&queues, &mut core, &mut planner, 0);
        withdraw(&queues, &mut writer);
        seen.assert_woken_outside();
    }
}

/// The driver that writes a datagram whose ticket nobody holds left its waker
/// with the plan: the write leaves nothing to plan again for.
#[test]
fn a_datagram_written_does_not_wake_the_driver_that_wrote_it() {
    let (mut queues, mut core, _handle, mut writer) = sending(1200, DatagramQueueBounds::default());
    let mut planner = planner(&mut core);
    writer
        .sync_send_unpin(Bytes::from_static(b"data"), ())
        .expect("taken");
    let wakes = Arc::new(CountingWake::default());
    let waker = Waker::from(Arc::clone(&wakes));
    supply_next_for(&mut queues, &mut planner, &mut core, || {}, &waker).expect("planned");
    assert_eq!(wakes.count(), 0);
}
