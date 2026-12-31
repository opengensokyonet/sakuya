use super::*;
use core::{
    pin::Pin,
    task::{Context, Poll},
};
use nitori_driver::{call::Respond, need::Cap};
use v1::{
    application_handles::atomic_caps::RecordCloseCap,
    continuation::{Layer, Selection},
    packet_service::{ApplicationPlacement, Attached, Placement},
};

impl<S: ConnectionState> Unpin for ConnectionDriver<S> {}
impl<S, C> Future for ConnectionDriver<S>
where
    S: ConnectionState<Composition = C>,
    C: ConnectionComposition,
{
    type Output = CloseReason<CloseCauseOf<C::Choices, C::Protocol>>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let task = crate::shared::DeferredWakes(this.writers.clone()).wrap(cx.waker().clone());
        scope::<C, _>(|deferred| {
            assert!(!this.returned, "a connection is not polled after it ended");
            let poll = this.with_claim(deferred, |tx| {
                let mut entry = ConnectionEntry::<C> {
                    tx: Entry::Claim(tx),
                };
                if entry.waiting(&task, false) {
                    entry.discard_task(task);
                    return Poll::Pending;
                }
                tx.poll(task).map(|()| {
                    ConnectionEntry::<C> {
                        tx: Entry::Claim(tx),
                    }
                    .reason()
                })
            });
            this.returned = poll.is_ready();
            poll
        })
    }
}
impl<S, C> ConnectionDriver<S>
where
    S: ConnectionState<Composition = C>,
    C: ConnectionComposition,
{
    pub(crate) fn poll_attached<X: Layer<C>>(
        &mut self,
        task: Waker,
        layer: &mut Attached<X>,
        deferred: &mut Cleanup<C::Driver>,
    ) -> Poll<Result<Selection, <Self as Future>::Output>>
    where
        Attached<X>: Respond<C::Driver>,
    {
        assert!(!self.returned, "a connection is not polled after it ended");
        // A handshake must not replace the layer between checking its
        // attachment and dispatching a packet to the responder.
        let (live, poll) = self.with_claim(deferred, |tx| {
            let mut entry = ConnectionEntry::<C> {
                tx: Entry::Claim(tx),
            };
            let live = layer.0.flush(&mut entry);
            if live && !entry.is_stopped() {
                layer.0.register(&task);
            }
            let poll = if entry.waiting(&task, true) {
                entry.discard_task(task);
                Poll::Pending
            } else {
                tx.poll_with(task, layer)
            };
            let mut entry = ConnectionEntry::<C> {
                tx: Entry::Claim(tx),
            };
            let reason = poll.map(|()| entry.reason());
            let still_live = layer.0.flush(&mut entry);
            let selection = entry.selection();
            let outcome = match reason {
                Poll::Ready(reason) => Poll::Ready(Err(reason)),
                Poll::Pending => selection.map_or(Poll::Pending, |choice| Poll::Ready(Ok(choice))),
            };
            (live && still_live, outcome)
        });
        self.returned = matches!(poll, Poll::Ready(Err(_)));
        if !live {
            layer.0.ended();
        }
        poll
    }
}

impl<C: ConnectionComposition> ConnectionEntry<'_, '_, '_, C> {
    fn discard_task(&mut self, task: Waker) {
        self.tx.update(|_, deferred| deferred.wakes().discard(task));
    }

    fn waiting(&mut self, task: &Waker, attached: bool) -> bool {
        if self.is_stopped() {
            return false;
        }
        self.poll_handshake_watch(task);
        if !<ApplicationPlacement<C::Choices, C::Protocol> as Placement>::SELECT_AT_HANDOFF {
            return false;
        }
        // The handshake may request a selection even without transport work.
        // Only a connection-local proxy is cloned under the borrow.
        self.tx.update(|records, deferred| {
            if let Some(old) = records.selection_task.replace(task.clone()) {
                deferred.wakes().discard(old);
            }
            if let Some(old) = records.selection_wait.take() {
                deferred.later().discard(old);
            }
        });
        match self.attachment() {
            Attachment::Transport => return false,
            Attachment::Selected if attached => return false,
            Attachment::Choosing(_) | Attachment::Selected => {}
        }
        let mut waiter = Some(task.clone());
        let waiting = self.lend::<_, Cap<RecordCloseCap<C::Choices, C::Protocol>>, _>(
            &KeyAddress::here(),
            |mut close| close.wait_at_selection(&mut waiter),
        );
        self.tx.update(|records, deferred| {
            if let Some(unused) = waiter {
                deferred.wakes().discard(unused);
            }
            if let Ok(Some(Some(wait))) = waiting {
                records.selection_wait = Some(wait);
                true
            } else {
                records.attachment = Attachment::Transport;
                false
            }
        })
    }
}
