//! An eviction stays committed across a strategy or observer panic.
use super::*;
use crate::locked::tests::events::Observer;
use sakuya_connection::send_strategy::MinimumLengths;
use std::panic::{AssertUnwindSafe, catch_unwind};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Failure {
    Withdraw,
    Publish,
    Observe,
}

#[derive(Default)]
struct Strategy(Option<Failure>);

impl IntentPublisher<DatagramIntent<Urgency>, AnyActiveLinkPath> for Strategy {
    type Ticket = ();

    fn publish_to(&mut self, _: DatagramIntent<Urgency>, _: AnyActiveLinkPath) {
        if self.0 == Some(Failure::Publish) {
            panic!("publish");
        }
    }

    fn withdraw(&mut self, (): ()) {
        if self.0 == Some(Failure::Withdraw) {
            panic!("withdraw");
        }
    }

    fn resize(&mut self, _: &mut (), _: MinimumLengths) {
        unreachable!()
    }
    fn release_written(&mut self, (): ()) {
        unreachable!()
    }
    fn waits_too_large(&self, _: &()) -> bool {
        false
    }
}

#[test]
fn an_eviction_refunds_the_charge_and_preserves_the_last_key_on_unwind() {
    use DataLocation::{Application, Transport};
    use DatagramDropped::SendQueueFull;
    for failure in [Failure::Withdraw, Failure::Publish, Failure::Observe] {
        let events = Observer::default();
        let mut queues = OwnedDatagramQueues::<(), (), TestSide, Observer>::made(
            DatagramQueuesFacts {
                peer: MaxDatagramFrameSize::new(VarInt::from_u32(100)),
            },
            OwnedDatagramQueuesConfig {
                send: bounds(
                    crate::SEND_DATAGRAM_OVERHEAD + 3,
                    DatagramOverflow::DropOldest,
                ),
                ..Default::default()
            },
            DatagramEventSink::new::<In<0>>(events.clone()),
        );
        let send = |queues: &mut OwnedDatagramQueues<(), (), TestSide, Observer>,
                    strategy: &mut Strategy| {
            queues
                .send_through(
                    strategy,
                    Bytes::from_static(b"old"),
                    Urgency::default(),
                    AnyActiveLinkPath,
                    &mut SettledWakes::default(),
                )
                .unwrap()
        };
        let mut strategy = Strategy::default();
        let key = send(&mut queues, &mut strategy);
        queues.next_key = Some(DatagramKey::LAST);
        strategy.0 = Some(failure);
        if failure == Failure::Observe {
            events.panic_on_drop(SendQueueFull);
        }
        let panic =
            catch_unwind(AssertUnwindSafe(|| send(&mut queues, &mut strategy))).unwrap_err();
        let message = match failure {
            Failure::Withdraw => "withdraw",
            Failure::Publish => "publish",
            Failure::Observe => "observer panicked on a committed drop",
        };
        assert_eq!(panic.downcast_ref::<&str>(), Some(&message));
        assert_eq!((queues.waiting, queues.waiting_bytes), (0, 0));
        assert_eq!(queues.next_key, Some(DatagramKey::LAST));
        let terminal = DatagramState::Withdrawn(DatagramWithdrawCause::DroppedOldest);
        assert_eq!(queues.held_state(key, |_| false), terminal);
        assert_eq!(queues.left.ticket(key), Some(terminal));
        let mut expected = vec![RecordedDatagram::Moved(3, Application, Transport)];
        if failure != Failure::Withdraw {
            expected.push(RecordedDatagram::Dropped(3, SendQueueFull));
        }
        assert_eq!(events.taken(), expected);
        strategy.0 = None;
        assert_eq!(send(&mut queues, &mut strategy), DatagramKey::LAST);
        assert_eq!(queues.next_key, None);
        assert_eq!(
            (queues.waiting, queues.waiting_bytes),
            (1, crate::SEND_DATAGRAM_OVERHEAD + 3)
        );
        assert_eq!(
            events.taken(),
            [RecordedDatagram::Moved(3, Application, Transport)]
        );
    }
}
