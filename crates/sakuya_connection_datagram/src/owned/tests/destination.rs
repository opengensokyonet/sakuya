//! A queue keeps the fallback policy and publishes only its current choice.

use super::*;
use crate::send::tests::Preferred as Destination;
use sakuya_connection::send_strategy::MinimumLengths;

#[derive(Default)]
pub(super) struct Publications(pub(super) Vec<(DatagramKey, Destination)>);

impl IntentPublisher<DatagramIntent<Urgency>, Destination> for Publications {
    type Ticket = ();

    fn publish_to(&mut self, intent: DatagramIntent<Urgency>, destination: Destination) {
        self.0.push((intent.key(), destination));
    }

    fn resize(&mut self, _: &mut (), _: MinimumLengths) {
        unreachable!("a datagram has a fixed length")
    }

    fn withdraw(&mut self, (): ()) {}

    fn release_written(&mut self, (): ()) {
        unreachable!("neither intent was fulfilled")
    }

    fn waits_too_large(&self, _: &()) -> bool {
        false
    }
}

#[test]
fn publishes_the_current_choice_and_keeps_the_fallback_for_the_same_datagram() {
    let mut queues = OwnedDatagramQueues::<(), (), TestSide, NoEvents, Destination>::made(
        DatagramQueuesFacts {
            peer: MaxDatagramFrameSize::new(VarInt::from_u32(1200)),
        },
        OwnedDatagramQueuesConfig::default(),
        DatagramEventSink::new::<In<0>>(NoEvents),
    );
    let mut publications = Publications::default();
    let key = queues
        .send_through(
            &mut publications,
            Bytes::from_static(b"data"),
            Urgency::default(),
            Destination::PreferPrimary,
            true,
            &mut SettledWakes::default(),
        )
        .expect("taken");
    assert_eq!(publications.0, [(key, Destination::Primary)]);
    queues.on_intent_unfulfilled_through(&mut publications, key, Unfulfilled::Rejected);
    assert_eq!(
        publications.0,
        [(key, Destination::Primary), (key, Destination::Backup)]
    );
    queues.on_intent_unfulfilled_through(&mut publications, key, Unfulfilled::Ended);
    assert_eq!(publications.0.len(), 2);
    assert_eq!(
        queues.held_state(key, |_| false),
        DatagramState::Withdrawn(DatagramWithdrawCause::DestinationExhausted)
    );
}
