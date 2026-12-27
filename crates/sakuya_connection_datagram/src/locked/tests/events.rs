//! Reentrant event delivery and the state left by an unwinding observer.

use super::*;
use std::{
    cell::Cell,
    panic::{AssertUnwindSafe, catch_unwind},
};

#[derive(Clone, Default)]
pub(crate) struct Observer(Rc<Probe>);

#[derive(Default)]
struct Probe {
    events: Recording,
    fail: Cell<Option<DatagramDropped>>,
    writer: RefCell<std::rc::Weak<WriterOf<Observer>>>,
    state: RefCell<Weak<Mutex<QueuesState<Ticket, AnyActiveLinkPath>>>>,
    oldest: RefCell<Option<DatagramTicket<Ticket, AnyActiveLinkPath, Urgency>>>,
    observations: Cell<usize>,
    reenter: Cell<bool>,
}

impl Observer {
    pub(crate) fn panic_on_drop(&self, reason: DatagramDropped) {
        self.0.fail.set(Some(reason));
    }

    pub(crate) fn taken(&self) -> Vec<RecordedDatagram> {
        self.0.events.taken()
    }
}

impl SharedEvents for Observer {
    const ENABLED: bool = true;

    fn enabled(&self) -> bool {
        if let Some(state) = self.0.state.borrow().upgrade() {
            assert!(state.try_lock().is_ok(), "enabled under the queue lock");
        }
        true
    }

    fn stream_state(
        &self,
        _: sakuya_wire_v1::stream_id::StreamId,
        _: sakuya_connection::v1::events::StreamStateChange,
        _: sakuya_connection::v1::events::EventInitiator,
    ) {
        unreachable!()
    }

    fn stream_data_moved(&self, _: &sakuya_connection::v1::events::StreamDataMoved) {
        unreachable!()
    }

    type PartEvents = Sum1<DatagramEvent>;

    fn part_event(&self, event: Self::PartEvents) {
        let Sum1::V0(event) = event;
        self.0.events.part_event(Sum1::V0(event));
        if let Some(writer) = self.0.writer.borrow().upgrade() {
            // Fail immediately instead of hanging on a recursive lock.
            let state = self.0.state.borrow().upgrade().unwrap();
            assert!(state.try_lock().is_ok(), "event under the queue lock");
            assert_eq!(writer.datagram_limits().unwrap().unwrap().peer, 97);
            self.0.observations.set(self.0.observations.get() + 1);
            if matches!(
                event,
                DatagramEvent::Dropped {
                    dropped: DatagramDropped::SendQueueFull,
                    ..
                }
            ) {
                assert_eq!(
                    self.0.oldest.borrow().as_ref().unwrap().state(),
                    DatagramState::Withdrawn(DatagramWithdrawCause::DroppedOldest)
                );
                let charge = lock(&state).waiting_bytes;
                if self.0.reenter.take() {
                    assert_eq!(charge, crate::SEND_DATAGRAM_OVERHEAD + 2);
                    writer
                        .as_ref()
                        .clone()
                        .sync_send_unpin(Bytes::from_static(b"ccc"), ())
                        .unwrap();
                } else {
                    assert_eq!(charge, crate::SEND_DATAGRAM_OVERHEAD + 3);
                }
            }
        }
        if let DatagramEvent::Dropped { dropped, .. } = event
            && self.0.fail.get() == Some(dropped)
        {
            self.0.fail.set(None);
            panic!("observer panicked on a committed drop");
        }
    }
}

#[test]
fn an_observer_can_consult_a_writer_on_every_event() {
    use DataLocation::{Application, Transport};
    use DatagramDropped::{ReceiveQueueFull, SendQueueFull};
    let observer = Observer::default();
    let (mut queues, _core, handle) = queues_with(
        100,
        LockedDatagramQueuesConfig {
            send: bounds(
                crate::SEND_DATAGRAM_OVERHEAD + 3,
                DatagramOverflow::DropOldest,
            ),
            receive: bounds(
                crate::RECEIVE_DATAGRAM_OVERHEAD + 3,
                DatagramOverflow::DropOldest,
            ),
        },
        observer.clone(),
    );
    let saved = Rc::new(handle.datagram_writer());
    *observer.0.writer.borrow_mut() = Rc::downgrade(&saved);
    *observer.0.state.borrow_mut() = Arc::downgrade(&queues.shared.state);
    let mut writer = handle.datagram_writer();
    let old = writer
        .sync_send_unpin(Bytes::from_static(b"a"), ())
        .unwrap();
    *observer.0.oldest.borrow_mut() = Some(old);
    writer
        .sync_send_unpin(Bytes::from_static(b"new"), ())
        .unwrap();
    for data in [b"ab".as_slice(), b"abc", b"long"] {
        lent(&mut queues).on_datagram_frame(EncryptionLevel::OneRtt, frame(data));
    }
    assert_eq!(received(&handle), [b"abc".as_slice()]);
    assert_eq!(observer.0.observations.get(), 6);
    assert_eq!(
        observer.taken(),
        [
            RecordedDatagram::Moved(1, Application, Transport),
            RecordedDatagram::Dropped(1, SendQueueFull),
            RecordedDatagram::Moved(3, Application, Transport),
            RecordedDatagram::Dropped(2, ReceiveQueueFull),
            RecordedDatagram::Dropped(4, ReceiveQueueFull),
            RecordedDatagram::Moved(3, Transport, Application),
        ]
    );
}

#[test]
fn an_observer_panic_leaves_the_replacement_published_without_an_orphan_ticket() {
    let observer = Observer::default();
    let (queues, _core, handle) = queues_with(
        100,
        LockedDatagramQueuesConfig {
            send: bounds(
                crate::SEND_DATAGRAM_OVERHEAD + 3,
                DatagramOverflow::DropOldest,
            ),
            ..Default::default()
        },
        observer.clone(),
    );
    let mut writer = handle.datagram_writer();
    let first = writer.sync_send_unpin(Bytes::new(), ()).unwrap();
    observer.taken();
    observer.panic_on_drop(DatagramDropped::SendQueueFull);
    let key = lock(&queues.shared.state).next_key.unwrap();
    let panic = catch_unwind(AssertUnwindSafe(|| {
        queues.shared.send_held(
            Bytes::from_static(b"new"),
            Urgency::default(),
            AnyActiveLinkPath,
        )
    }))
    .unwrap_err();
    assert_eq!(
        panic.downcast_ref::<&str>(),
        Some(&"observer panicked on a committed drop")
    );
    assert_eq!(
        first.state(),
        DatagramState::Withdrawn(DatagramWithdrawCause::DroppedOldest)
    );
    assert_eq!(
        observer.taken(),
        [RecordedDatagram::Dropped(0, DatagramDropped::SendQueueFull)]
    );
    {
        let state = queues.shared.state.try_lock().unwrap();
        assert_eq!(state.next_key, key.next());
        assert_eq!(state.waiting_bytes, crate::SEND_DATAGRAM_OVERHEAD + 3);
        assert_eq!(state.waiting.keys().copied().collect::<Vec<_>>(), [key]);
        assert!(state.tickets.is_empty());
        assert_eq!(queues.shared.left.ticket_count(), 0);
    }
    writer.sync_send_unpin(Bytes::new(), ()).unwrap();
    assert_eq!(
        observer.taken(),
        [
            // The attempted drop is not retried. The untouched move
            // precedes the next eviction even after the callback unwinds.
            RecordedDatagram::Moved(3, DataLocation::Application, DataLocation::Transport),
            RecordedDatagram::Dropped(3, DatagramDropped::SendQueueFull),
            RecordedDatagram::Moved(0, DataLocation::Application, DataLocation::Transport)
        ]
    );
}

#[test]
fn a_send_from_the_drop_callback_cannot_overtake_the_replacement() {
    use DataLocation::{Application, Transport};
    use DatagramDropped::SendQueueFull;
    let observer = Observer::default();
    let (queues, _core, handle) = queues_with(
        100,
        LockedDatagramQueuesConfig {
            send: bounds(
                crate::SEND_DATAGRAM_OVERHEAD + 3,
                DatagramOverflow::DropOldest,
            ),
            ..Default::default()
        },
        observer.clone(),
    );
    let saved = Rc::new(handle.datagram_writer());
    *observer.0.writer.borrow_mut() = Rc::downgrade(&saved);
    *observer.0.state.borrow_mut() = Arc::downgrade(&queues.shared.state);
    let mut writer = handle.datagram_writer();
    let a = writer
        .sync_send_unpin(Bytes::from_static(b"a"), ())
        .unwrap();
    *observer.0.oldest.borrow_mut() = Some(a);
    observer.0.reenter.set(true);
    let b = writer
        .sync_send_unpin(Bytes::from_static(b"bb"), ())
        .unwrap();
    assert_eq!(
        b.state(),
        DatagramState::Withdrawn(DatagramWithdrawCause::DroppedOldest)
    );
    assert_eq!(observer.0.observations.get(), 5);
    assert_eq!(
        observer.taken(),
        [
            RecordedDatagram::Moved(1, Application, Transport),
            RecordedDatagram::Dropped(1, SendQueueFull),
            RecordedDatagram::Moved(2, Application, Transport),
            RecordedDatagram::Dropped(2, SendQueueFull),
            RecordedDatagram::Moved(3, Application, Transport),
        ]
    );
    let state = queues.shared.state.try_lock().unwrap();
    assert_eq!(
        (state.waiting.len(), state.waiting_bytes),
        (1, crate::SEND_DATAGRAM_OVERHEAD + 3)
    );
}

/// The first callback pauses after committing B. A second thread must
/// finish sending C without running either of its callbacks yet.
#[test]
fn a_concurrent_writer_leaves_delivery_to_the_active_observer() {
    use DataLocation::{Application, Transport};
    use DatagramDropped::SendQueueFull;
    use std::{sync::mpsc, time::Duration};
    const DEADLINE: Duration = Duration::from_secs(5);

    #[derive(Clone)]
    struct Paused {
        log: Recording,
        entered: mpsc::Sender<()>,
        resume: Arc<Mutex<mpsc::Receiver<()>>>,
    }

    impl SharedEvents for Paused {
        const ENABLED: bool = true;
        fn enabled(&self) -> bool {
            true
        }
        fn stream_state(
            &self,
            _: sakuya_wire_v1::stream_id::StreamId,
            _: sakuya_connection::v1::events::StreamStateChange,
            _: sakuya_connection::v1::events::EventInitiator,
        ) {
            unreachable!()
        }
        fn stream_data_moved(&self, _: &sakuya_connection::v1::events::StreamDataMoved) {
            unreachable!()
        }
        type PartEvents = Sum1<DatagramEvent>;
        fn part_event(&self, event: Self::PartEvents) {
            let pause = matches!(event, Sum1::V0(DatagramEvent::Dropped { length: 1, .. }));
            self.log.part_event(event);
            if pause {
                self.entered.send(()).unwrap();
                lock(&self.resume)
                    .recv_timeout(DEADLINE)
                    .expect("second writer blocked on observer");
            }
        }
    }

    let (entered, paused) = mpsc::channel();
    let (resume, wait) = mpsc::channel();
    let log = Recording::default();
    let (_queues, _core, handle) = queues_with(
        100,
        LockedDatagramQueuesConfig {
            send: bounds(
                crate::SEND_DATAGRAM_OVERHEAD + 3,
                DatagramOverflow::DropOldest,
            ),
            ..Default::default()
        },
        Paused {
            log: log.clone(),
            entered,
            resume: Arc::new(Mutex::new(wait)),
        },
    );
    let mut writer = handle.datagram_writer();
    writer
        .sync_send_unpin(Bytes::from_static(b"a"), ())
        .unwrap();
    std::thread::scope(|scope| {
        let mut first = writer.clone();
        let sending = scope.spawn(move || {
            first
                .sync_send_unpin(Bytes::from_static(b"bb"), ())
                .unwrap()
        });
        paused
            .recv_timeout(DEADLINE)
            .expect("first writer did not report the eviction");
        writer
            .sync_send_unpin(Bytes::from_static(b"ccc"), ())
            .unwrap();
        let before = log.taken();
        resume.send(()).unwrap();
        sending.join().unwrap();
        assert_eq!(
            before,
            [
                RecordedDatagram::Moved(1, Application, Transport),
                RecordedDatagram::Dropped(1, SendQueueFull),
            ]
        );
    });
    assert_eq!(
        log.taken(),
        [
            RecordedDatagram::Moved(2, Application, Transport),
            RecordedDatagram::Dropped(2, SendQueueFull),
            RecordedDatagram::Moved(3, Application, Transport),
        ]
    );
}

/// Even when the diagnostic backlog is full and an eviction omits its own
/// event slot, the in-flight withdrawal still blocks draining until it returns.
#[test]
fn a_full_backlog_still_holds_the_withdrawal_barrier() {
    use crate::SEND_DATAGRAM_OVERHEAD as H;
    use std::{
        sync::{
            atomic::{AtomicBool, Ordering},
            mpsc,
        },
        time::Duration,
    };
    const DEADLINE: Duration = Duration::from_secs(5);

    struct WithdrawGate {
        armed: AtomicBool,
        entered: Mutex<Option<mpsc::Sender<()>>>,
        resume: Mutex<mpsc::Receiver<()>>,
    }

    #[derive(Clone)]
    struct GatedPolicy(Arc<WithdrawGate>);

    impl HoldWakes for GatedPolicy {
        type Hold = ();
        fn hold_wakes(&self) {}
    }

    impl IntentTicketWithdraw for GatedPolicy {
        type Report = ();
        fn withdraw(self) {
            if self.0.armed.swap(false, Ordering::AcqRel) {
                lock(&self.0.entered).take().unwrap().send(()).unwrap();
                lock(&self.0.resume)
                    .recv_timeout(DEADLINE)
                    .expect("test released paused withdrawal");
            }
        }
    }

    impl SendIntentHandle<DatagramIntent<Urgency>, AnyActiveLinkPath> for GatedPolicy {
        type Outcome = GatedPolicy;
        fn publish_to(&self, _: DatagramIntent<Urgency>, _: AnyActiveLinkPath) -> GatedPolicy {
            self.clone()
        }
    }

    #[derive(Clone)]
    struct PausedObserver {
        log: Recording,
        entered: Arc<Mutex<Option<mpsc::Sender<()>>>>,
        resume: Arc<Mutex<mpsc::Receiver<()>>>,
    }

    impl SharedEvents for PausedObserver {
        const ENABLED: bool = true;
        fn enabled(&self) -> bool {
            true
        }
        fn stream_state(
            &self,
            _: sakuya_wire_v1::stream_id::StreamId,
            _: sakuya_connection::v1::events::StreamStateChange,
            _: sakuya_connection::v1::events::EventInitiator,
        ) {
            unreachable!()
        }
        fn stream_data_moved(&self, _: &sakuya_connection::v1::events::StreamDataMoved) {
            unreachable!()
        }
        type PartEvents = Sum1<DatagramEvent>;
        fn part_event(&self, event: Self::PartEvents) {
            self.log.part_event(event);
            if matches!(
                event,
                Sum1::V0(DatagramEvent::Dropped {
                    dropped: DatagramDropped::SendQueueFull,
                    ..
                })
            ) && let Some(entered) = lock(&self.entered).take()
            {
                entered.send(()).unwrap();
                lock(&self.resume)
                    .recv_timeout(DEADLINE)
                    .expect("test released paused observer");
            }
        }
    }

    let (obs_entered_tx, obs_entered_rx) = mpsc::channel();
    let (obs_resume_tx, obs_resume_rx) = mpsc::channel();
    let (wd_entered_tx, wd_entered_rx) = mpsc::channel();
    let (wd_resume_tx, wd_resume_rx) = mpsc::channel();
    let log = Recording::default();
    let policy = GatedPolicy(Arc::new(WithdrawGate {
        armed: AtomicBool::new(false),
        entered: Mutex::new(Some(wd_entered_tx)),
        resume: Mutex::new(wd_resume_rx),
    }));
    let config = LockedDatagramQueuesConfig {
        send: bounds(H + 1, DatagramOverflow::DropOldest),
        receive: bounds(
            crate::RECEIVE_DATAGRAM_OVERHEAD + 1,
            DatagramOverflow::DropOldest,
        ),
    };
    let queue = Arc::new(QueuesShare::<
        (),
        GatedPolicy,
        TestSide,
        GatedPolicy,
        PausedObserver,
        AnyActiveLinkPath,
    >::new(
        DatagramQueuesFacts {
            peer: MaxDatagramFrameSize::new(VarInt::from_u32(100)),
        },
        config,
        DatagramEventSink::new::<In<0>>(PausedObserver {
            log: log.clone(),
            entered: Arc::new(Mutex::new(Some(obs_entered_tx))),
            resume: Arc::new(Mutex::new(obs_resume_rx)),
        }),
        policy.clone(),
    ));

    // Seed one datagram so the next send triggers an eviction and pauses in the observer.
    let _seed = queue
        .send(
            Bytes::from_static(b"a"),
            Urgency::default(),
            AnyActiveLinkPath,
        )
        .unwrap();
    let _ = log.taken();

    std::thread::scope(|scope| {
        let q1 = Arc::clone(&queue);
        let first_drainer = scope.spawn(move || {
            q1.send(
                Bytes::from_static(b"b"),
                Urgency::default(),
                AnyActiveLinkPath,
            )
            .unwrap()
        });
        obs_entered_rx
            .recv_timeout(DEADLINE)
            .expect("observer paused on first eviction");

        // Fill the diagnostic backlog to its exact limit (1024) while draining is paused.
        for _ in 0..520 {
            let _ = queue
                .send(
                    Bytes::from_static(b"f"),
                    Urgency::default(),
                    AnyActiveLinkPath,
                )
                .unwrap();
        }
        assert_eq!(lock(&queue.state).events.backlog_len(), 1024);

        // Trigger one more eviction at full capacity and pause inside withdraw().
        policy.0.armed.store(true, Ordering::Release);
        let q2 = Arc::clone(&queue);
        let pausing_withdraw = scope.spawn(move || {
            q2.send(
                Bytes::from_static(b"x"),
                Urgency::default(),
                AnyActiveLinkPath,
            )
            .unwrap()
        });
        wd_entered_rx
            .recv_timeout(DEADLINE)
            .expect("eviction paused in strategy withdrawal");
        assert_eq!(lock(&queue.state).events.in_flight_withdrawals(), 1);

        // Release the original drainer: it must stop at the withdrawal barrier
        // rather than draining the full backlog while withdrawal is in flight.
        obs_resume_tx.send(()).unwrap();
        first_drainer.join().unwrap();
        let delivered_during_withdrawal = log.taken();
        assert_eq!(
            delivered_during_withdrawal,
            [RecordedDatagram::Dropped(1, DatagramDropped::SendQueueFull)]
        );
        assert_eq!(lock(&queue.state).events.backlog_len(), 1024);

        // A concurrent send using the freed budget must also respect the barrier.
        let _concurrent = queue
            .send(
                Bytes::from_static(b"y"),
                Urgency::default(),
                AnyActiveLinkPath,
            )
            .unwrap();
        assert!(log.taken().is_empty());
        assert_eq!(lock(&queue.state).events.in_flight_withdrawals(), 1);

        // Once the withdrawal completes, draining resumes and empties the backlog.
        wd_resume_tx.send(()).unwrap();
        pausing_withdraw.join().unwrap();
    });

    assert_eq!(lock(&queue.state).events.in_flight_withdrawals(), 0);
    assert_eq!(lock(&queue.state).events.backlog_len(), 0);
    assert_eq!(log.taken().len(), 1024);
}
