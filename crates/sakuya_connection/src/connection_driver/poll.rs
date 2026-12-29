//! Polling the transport alone or with the selected application attached.

use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use nitori_driver::{driver::Driver, structure::KeyAddress};
use sakuya_stream_v1::connection::CloseReason;

use super::{
    Attachment, CloseCauseOf, ConnectionComposition, ConnectionDriver, EndedInEntry, Tree, v1,
};

impl<C: ConnectionComposition> Future for ConnectionDriver<C> {
    type Output = CloseReason<CloseCauseOf<C::Choices, C::Protocol>>;

    /// Run the tree; see [`Driver`]'s poll. Ready once the root ended, after
    /// a panic through an entry, or once the future that drives it was
    /// dropped.
    ///
    /// # Panics
    ///
    /// When polled again after it completed.
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut()
            .poll_entry(cx, false, |driver, cx| Pin::new(driver).poll(cx))
    }
}

impl<C: ConnectionComposition> ConnectionDriver<C> {
    pub(crate) fn wake_driver(&self) {
        if let Some(waker) = &self.outer {
            crate::shared::writer_wakes::isolate(|| waker.wake_by_ref());
        }
    }

    pub(crate) fn poll_attached<X>(
        &mut self,
        cx: &mut Context<'_>,
        application: &mut v1::packet_service::Attached<X>,
    ) -> Poll<<Self as Future>::Output>
    where
        v1::packet_service::Attached<X>: nitori_driver::call::Respond<C::Driver>,
    {
        self.poll_entry(cx, true, |driver, cx| driver.poll_with(cx, application))
    }

    fn poll_entry(
        &mut self,
        cx: &mut Context<'_>,
        attached: bool,
        poll: impl FnOnce(&mut Driver<C::Driver>, &mut Context<'_>) -> Poll<()>,
    ) -> Poll<<Self as Future>::Output> {
        assert!(!self.completed, "a connection is not polled after it ended");
        // Shared entries already supplied a proxy. For a direct poll,
        // clone the executor task before entering the driver loan.
        let mut selection_task = (matches!(self.attachment, Attachment::Choosing(_))
            || matches!(self.attachment, Attachment::Selected) && !attached)
            .then(|| cx.waker().clone());
        self.with_loan(|this| {
            this.poll_handshake_watch(cx.waker());
            // Do not admit another packet until this owner has selected a
            // representation. A close or an abandoned handshake still runs.
            if selection_task.is_some() {
                use crate::v1::application_handles::atomic_caps::RecordCloseCap;
                use nitori_driver::need::Cap;
                let waiting = this
                    .lend_public::<_, Cap<RecordCloseCap<C::Choices, C::Protocol>>, _>(
                        &KeyAddress::here(),
                        |mut close| close.wait_at_selection(&mut selection_task),
                    );
                if let Ok(Some(wait @ Some(_))) = waiting {
                    let replaced = core::mem::replace(&mut this.selection_wait, wait);
                    this.discarded.selection_wait.extend(replaced);
                    this.keep_outer(cx.waker());
                    this.drop_discarded();
                    return Poll::Pending;
                }
                this.attachment = Attachment::Transport;
            }
            this.give_up_after_panic();
            this.keep_outer(cx.waker());
            let driver = match &mut this.tree {
                Tree::Running(driver) => &mut **driver,
                Tree::Dropped(_) => return Poll::Ready(this.complete()),
            };
            this.entered = true;
            let polled = poll(driver, cx);
            let ended = EndedInEntry::take_from(driver);
            this.entered = false;
            this.give_up_ended(ended);
            // Once ready, the root has ended, so outside records are settled, and
            // its tree was given up; keep the driver so subsequent entries
            // continue to report `OperateError::Ended`.
            polled.map(|()| this.complete())
        })
    }

    /// The driving future is done: the reason it returns.
    fn complete(&mut self) -> CloseReason<CloseCauseOf<C::Choices, C::Protocol>> {
        self.completed = true;
        self.give_up_waits();
        self.drop_discarded();
        self.close_reason_once_ended()
    }
}
