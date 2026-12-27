//! A policy synchronously withdraws another waiting datagram on the same queue.
use super::*;
use crate::SEND_DATAGRAM_OVERHEAD as H;
use sakuya_stream_v1::send_options::destination::DestinationFallback;
use std::panic::{AssertUnwindSafe, catch_unwind};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Trigger {
    Withdraw,
    Fallback,
    PanicDuringFallback,
}

type Queue = QueuesShare<(), Policy, TestSide, Policy, NoEvents, Policy>;
type Other = DatagramTicket<Policy, Policy, Urgency>;

struct Script {
    trigger: Trigger,
    queue: OnceLock<Weak<Queue>>,
    other: Mutex<Option<Other>>,
}

#[derive(Clone)]
struct Policy(Arc<Script>);

impl Policy {
    fn withdraw_other(&self) {
        let other = lock(&self.0.other).take();
        if let Some(other) = other {
            let queue = self.0.queue.get().unwrap().upgrade().unwrap();
            let before = queue
                .state
                .try_lock()
                .expect("policy ran under queue lock")
                .waiting_bytes;
            assert_eq!(other.withdraw(), WithdrawReport::Withdrawn);
            assert_eq!(lock(&queue.state).waiting_bytes, before - (H + 1));
        }
    }
}

impl HoldWakes for Policy {
    type Hold = ();
    fn hold_wakes(&self) {}
}

impl IntentTicketWithdraw for Policy {
    type Report = ();
    fn withdraw(self) {
        if self.0.trigger == Trigger::Withdraw {
            self.withdraw_other();
        }
    }
}

impl SendIntentHandle<DatagramIntent<Urgency>, Policy> for Policy {
    type Outcome = Policy;
    fn publish_to(&self, _: DatagramIntent<Urgency>, _: Policy) -> Policy {
        self.clone()
    }
}

impl SendDestination for Policy {
    type Current = Self;
    fn current(&self) -> Self {
        self.clone()
    }

    fn on_unfulfilled(&mut self, _: Unfulfilled) -> DestinationFallback {
        self.withdraw_other();
        if self.0.trigger == Trigger::PanicDuringFallback {
            panic!("fallback failed");
        }
        DestinationFallback::Exhausted
    }
}

fn pair(trigger: Trigger) -> (Arc<Queue>, Other) {
    let policy = Policy(Arc::new(Script {
        trigger,
        queue: OnceLock::new(),
        other: Mutex::new(None),
    }));
    let queue = Arc::new(Queue::new(
        DatagramQueuesFacts {
            peer: MaxDatagramFrameSize::new(VarInt::from_u32(100)),
        },
        LockedDatagramQueuesConfig {
            send: bounds(2 * (H + 1), DatagramOverflow::DropOldest),
            ..Default::default()
        },
        DatagramEventSink::new::<In<0>>(NoEvents),
        policy.clone(),
    ));
    policy.0.queue.set(Arc::downgrade(&queue)).unwrap();
    let send = |payload| {
        queue
            .send(
                Bytes::from_static(payload),
                Urgency::default(),
                policy.clone(),
            )
            .unwrap()
    };
    let a = send(b"a");
    *lock(&policy.0.other) = Some(send(b"b"));
    (queue, a)
}

#[test]
fn withdrawing_an_evicted_intent_can_withdraw_a_second_ticket() {
    let (queue, mut a) = pair(Trigger::Withdraw);
    let c = queue
        .send(
            Bytes::from_static(b"c"),
            Urgency::default(),
            queue.intake.clone(),
        )
        .unwrap();
    assert_eq!(
        poll_now(a.settled()),
        Poll::Ready(DatagramSettlement::Withdrawn(
            DatagramWithdrawCause::DroppedOldest
        ))
    );
    assert!(lock(&queue.intake.0.other).is_none());
    assert_eq!(lock(&queue.state).waiting_bytes, H + 1);
    assert_eq!(c.withdraw(), WithdrawReport::Withdrawn);
    assert_eq!(lock(&queue.state).waiting_bytes, 0);
}

#[test]
fn a_fallback_can_withdraw_another_ticket_even_when_it_panics() {
    for trigger in [Trigger::Fallback, Trigger::PanicDuringFallback] {
        let (queue, mut a) = pair(trigger);
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            queue.unfulfilled(DatagramKey::FIRST, Unfulfilled::Ended)
        }));
        if trigger == Trigger::PanicDuringFallback {
            assert_eq!(
                outcome.unwrap_err().downcast_ref::<&str>(),
                Some(&"fallback failed")
            );
        } else {
            outcome.unwrap();
        }
        assert_eq!(
            poll_now(a.settled()),
            Poll::Ready(DatagramSettlement::Withdrawn(
                DatagramWithdrawCause::DestinationExhausted
            ))
        );
        assert!(lock(&queue.intake.0.other).is_none());
        let state = queue.state.try_lock().unwrap();
        assert!(state.waiting.is_empty());
        assert_eq!(state.waiting_bytes, 0);
    }
}
