use super::*;

#[test]
fn close_publishes_the_reason_before_notifying_room_waiters() {
    struct ObserveEnd(CellIntentTicket<()>, CellIntentTicket<()>, AtomicUsize);
    impl Wake for ObserveEnd {
        fn wake(self: Arc<Self>) {
            for ticket in [&self.0, &self.1] {
                assert_eq!(
                    ticket.state(),
                    IntentState::Ended(ConnectionClosedError::new(CloseReason::IdleTimeout))
                );
            }
            self.2.fetch_add(1, Ordering::Relaxed);
        }
    }

    let (mut core, _, handle) = setup(1200);
    let accepted = publish(&handle, data(1, 3));
    core.take_in(&mut RankedSendPublisher::default());
    let queued = publish(&handle, data(2, 3));
    let observer = Arc::new(ObserveEnd(accepted, queued, AtomicUsize::new(0)));
    core.wake_on_datagram_room_change(&Waker::from(observer.clone()));
    core.no_more_active_link_paths(CloseReason::IdleTimeout);
    assert_eq!(observer.2.load(Ordering::Relaxed), 1);
    let ObserveEnd(accepted, queued, _) = Arc::into_inner(observer).unwrap();
    for ticket in [accepted, queued] {
        assert_eq!(
            ticket.withdraw(),
            IntentWithdrawReport::Ended(ConnectionClosedError::new(CloseReason::IdleTimeout))
        );
    }
}

#[test]
fn accepted_tickets_can_be_read_and_withdrawn_while_the_driver_closes() {
    let (mut core, _, handle) = setup(1200);
    let tickets: Vec<_> = (0..256).map(|id| publish(&handle, data(id, 3))).collect();
    core.take_in(&mut RankedSendPublisher::default());
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let reason = ConnectionClosedError::new(CloseReason::IdleTimeout);
            start.wait();
            for ticket in tickets {
                let state = ticket.state();
                match ticket.withdraw() {
                    IntentWithdrawReport::Withdrawn => assert_eq!(state, IntentState::Waiting),
                    IntentWithdrawReport::Ended(end) => {
                        assert_eq!(end, reason);
                        assert!(
                            state == IntentState::Waiting
                                || state == IntentState::Ended(reason.clone())
                        );
                    }
                    IntentWithdrawReport::Consumed => panic!("no plan consumed any ticket"),
                }
            }
        });
        start.wait();
        core.no_more_active_link_paths(CloseReason::IdleTimeout);
    });
}

#[test]
fn the_first_intake_after_close_ends_new_tickets_with_the_original_reason() {
    let mut core = Core::new();
    core.no_more_active_link_paths(CloseReason::StatelessReset);
    let reason = ConnectionClosedError::new(CloseReason::StatelessReset);
    let handle = core.intake().handle::<TestIntent, _>();
    let ticket = publish(&handle, data(1, 3));
    assert_eq!(ticket.state(), IntentState::Ended(reason.clone()));
    assert_eq!(ticket.withdraw(), IntentWithdrawReport::Ended(reason));
}
