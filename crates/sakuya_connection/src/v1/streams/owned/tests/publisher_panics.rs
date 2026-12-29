//! The strategy's publisher panics as the owned set ends its layer, having
//! taken out who waits: they are woken all the same.

use super::*;
use crate::send_strategy::MinimumLengths;
use crate::v1::application_handles::stream::{PeerReceiveTarget as Target, SendTarget};

/// Publishes through `inner`, and panics at the withdrawal after `left` of
/// them.
struct WithdrawalPanics<H> {
    inner: H,
    left: usize,
}

impl<H> IntentPublisher<StreamIntent<Urgency>, AnyActiveLinkPath> for WithdrawalPanics<H>
where
    H: IntentPublisher<StreamIntent<Urgency>, AnyActiveLinkPath>,
{
    type Ticket = H::Ticket;

    fn publish_to(
        &mut self,
        intent: StreamIntent<Urgency>,
        destination: AnyActiveLinkPath,
    ) -> H::Ticket {
        self.inner.publish_to(intent, destination)
    }

    fn resize(&mut self, ticket: &mut H::Ticket, min: MinimumLengths) {
        self.inner.resize(ticket, min);
    }

    fn withdraw(&mut self, ticket: H::Ticket) {
        assert!(self.left > 0, "withdrawing panics");
        self.left -= 1;
        self.inner.withdraw(ticket);
    }

    fn release_written(&mut self, ticket: H::Ticket) {
        self.inner.release_written(ticket);
    }

    fn waits_too_large(&self, ticket: &H::Ticket) -> bool {
        self.inner.waits_too_large(ticket)
    }
}

/// The set withdraws, in order: its STREAMS_BLOCKED, before it takes out who
/// waits to open; the data of two sending parts; the STOP_SENDING of two
/// receiving parts. A panic at each of these leaves nobody waiting.
#[test]
fn a_panic_as_the_layer_ends_leaves_nobody_waiting() {
    for withdrawn in 0..5 {
        let mut set = client_set(500, 1000);
        let mut watched = Watched::new();
        let waits: [_; 7] = core::array::from_fn(|_| counting());
        let [open, size_2, size_6, end_3, end_7, further_3, further_7] =
            waits.each_ref().map(|(_, waker)| waker);

        // the peer allows two
        let sending: [_; 2] = core::array::from_fn(|_| {
            let held = lent(&mut set)
                .open_held::<_, _>(&mut watched.publisher, Directionality::Unidirectional, None)
                .expect("a stream");
            assert_eq!(
                write(&mut set, &mut watched, held, 1, Waker::noop()),
                Poll::Ready(1)
            );
            held
        });
        let mut token = None;
        assert!(
            lent(&mut set)
                .open_held::<_, _>(
                    &mut watched.publisher,
                    Directionality::Unidirectional,
                    Some(StreamWaiter::new(&mut token, open)),
                )
                .is_err()
        );
        let receiving = [3, 7].map(|stream| {
            data(&mut set, &mut watched, stream);
            let Poll::Ready(Ok(held)) = lent(&mut set).poll_accept_held(
                Directionality::Unidirectional,
                StreamWaiter::new(&mut None, Waker::noop()),
            ) else {
                panic!("the peer opened stream {stream}");
            };
            lent(&mut set)
                .stop::<_, _>(&mut watched.publisher, held, code(1))
                .expect("open");
            held
        });
        for (held, waker) in sending.into_iter().zip([size_2, size_6]) {
            assert!(
                lent(&mut set)
                    .poll_send(held, &mut Context::from_waker(waker), SendTarget::FinalSize)
                    .is_pending()
            );
        }
        for (held, (end, further)) in receiving
            .into_iter()
            .zip([(end_3, further_3), (end_7, further_7)])
        {
            assert!(
                lent(&mut set)
                    .poll_peer(held, &mut Context::from_waker(end), Target::FinalSize)
                    .is_pending()
            );
            assert!(
                lent(&mut set)
                    .poll_peer(
                        held,
                        &mut Context::from_waker(further),
                        Target::Beyond(v(10))
                    )
                    .is_pending()
            );
        }

        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut publish = WithdrawalPanics {
                inner: placed::<_, Urgency, _>(&mut watched.publisher),
                left: withdrawn,
            };
            set.layer_ended_now(&mut publish, LayerEnd::ZeroRttRejected);
        }));
        assert!(unwound.is_err(), "too little was withdrawn: {withdrawn}");
        lent(&mut set).driver_panicked(LayerEnd::ZeroRttRejected);

        for (at, (wakes, _)) in waits.iter().enumerate() {
            assert!(
                (wakes.0.load(Ordering::Relaxed) > 0) == !matches!(at, 3 | 4),
                "waiter {at} was not woken, panicking at withdrawal {withdrawn}"
            );
        }
        for held in sending {
            assert!(matches!(
                lent(&mut set).poll_send(
                    held,
                    &mut Context::from_waker(Waker::noop()),
                    SendTarget::FinalSize
                ),
                Poll::Ready(Err(_))
            ));
        }
        for held in receiving {
            assert!(lent(&mut set).accounted_end(held).is_err());
        }
    }
}
