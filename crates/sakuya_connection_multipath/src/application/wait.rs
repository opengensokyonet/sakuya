//! A registration belongs to one future, even when several futures share
//! a task. A wake takes its waker, leaving its slot until that future is
//! dropped, finishes, or polls again.
//!
//! A waker that was not woken and that its future replaces or withdraws is
//! handed out of the loan of the connection before it is dropped.

use alloc::vec::Vec;
use core::{
    future::poll_fn,
    mem,
    task::{Poll, Waker},
};

use nitori_driver::nitori_hetero::list;

use super::{
    Choices, ConnectionErrorsOf, ConnectionHandle, ConnectionLoan, ConnectionState,
    LogicalPathKeys, MULTIPATH_AUTH, MultipathChoices, PartStarts, PathAccess, PathAdmissions,
    PathId, PathWaitNeeds, SharedState, list_pat,
};
use sakuya_connection::connection_driver::ConnectionComposition;

#[derive(Debug, Clone, Copy)]
pub(super) struct WaitSlot(usize);

#[derive(Debug)]
enum Slot {
    Vacant,
    Notified,
    Waiting(Waker),
}

impl Slot {
    fn into_waker(self) -> Option<Waker> {
        match self {
            Self::Waiting(waker) => Some(waker),
            Self::Vacant | Self::Notified => None,
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct Waiters(Vec<Slot>);

pub(super) struct Waiter<'a> {
    slot: &'a mut Option<WaitSlot>,
    waker: &'a Waker,
    /// The waker this poll replaces or withdraws.
    given_up: &'a mut Option<Waker>,
}

impl<'a> Waiter<'a> {
    pub(super) fn new(
        slot: &'a mut Option<WaitSlot>,
        waker: &'a Waker,
        given_up: &'a mut Option<Waker>,
    ) -> Self {
        Self {
            slot,
            waker,
            given_up,
        }
    }

    /// Release a completed wait in the poll's own loan of the connection.
    pub(super) fn finish(self, states: &mut super::PathHandleStates, path: Option<PathId>) {
        if let Some(slot) = self.slot.take() {
            *self.given_up = states.cancel_wait(path, slot);
        }
    }
}

impl Waiters {
    pub(super) fn keep(&mut self, waiter: Waiter<'_>) {
        let WaitSlot(index) = *waiter.slot.get_or_insert_with(|| {
            if let Some(index) = self.0.iter().position(|slot| matches!(slot, Slot::Vacant)) {
                return WaitSlot(index);
            }
            self.0.push(Slot::Vacant);
            WaitSlot(self.0.len() - 1)
        });
        let waiting = Slot::Waiting(waiter.waker.clone());
        *waiter.given_up = mem::replace(&mut self.0[index], waiting).into_waker();
    }

    /// Release the slot, and give the waker that still waited in it.
    #[must_use = "the waker is dropped once the connection is let go"]
    pub(super) fn cancel(&mut self, WaitSlot(index): WaitSlot) -> Option<Waker> {
        // Only the owning future releases this slot. Neither a wake nor
        // the cancellation of another wait moves it.
        let given_up = mem::replace(&mut self.0[index], Slot::Vacant).into_waker();
        while matches!(self.0.last(), Some(Slot::Vacant)) {
            self.0.pop();
        }
        given_up
    }

    pub(super) fn wake(&mut self) {
        for slot in &mut self.0 {
            // taken first: a waker that panics is not woken again as the
            // waits end
            if matches!(slot, Slot::Waiting(_))
                && let Some(waker) = mem::replace(slot, Slot::Notified).into_waker()
            {
                sakuya_connection::protocol::wake_after_loan(waker);
            }
        }
    }
}

struct Registration<F: Fn(WaitSlot)> {
    slot: Option<WaitSlot>,
    cancel: F,
}

impl<F: Fn(WaitSlot)> Drop for Registration<F> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot {
            (self.cancel)(slot);
        }
    }
}

/// Borrow the connection on cancellation only if the future registered.
/// A path ID never names another path once its record goes away.
pub(super) async fn wait_for<S, R>(
    handle: &ConnectionHandle<S>,
    path: Option<PathId>,
    mut poll: impl FnMut(Waiter<'_>) -> Poll<R>,
) -> R
where
    S: SharedState + Clone + ConnectionState<Composition: PathAccess>,
    <S::Composition as ConnectionComposition>::Choices: Choices<Host: MultipathChoices>,
    <S::Composition as ConnectionComposition>::Protocol: LogicalPathKeys<Key = PathId, Admission = PathAdmissions>
        + PartStarts<
            <S::Composition as ConnectionComposition>::Choices,
            <S::Composition as ConnectionComposition>::Protocol,
        > + ConnectionErrorsOf
        + 'static,
{
    let mut registration = Registration {
        slot: None,
        cancel: |slot| {
            let given_up =
                handle.lend_connection_with::<PathWaitNeeds<
                    <S::Composition as ConnectionComposition>::Choices,
                    <S::Composition as ConnectionComposition>::Protocol,
                >, (), _>(list![MULTIPATH_AUTH, ()], (), |loan| match loan {
                    ConnectionLoan::Live(list_pat![states, _]) => states.cancel_wait(path, slot),
                    ConnectionLoan::Ended(_) => None,
                });
            drop(given_up);
        },
    };
    poll_fn(|cx| {
        // Dropped after the poll's loan of the connection.
        let mut given_up = None;
        poll(Waiter::new(
            &mut registration.slot,
            cx.waker(),
            &mut given_up,
        ))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        panic::{AssertUnwindSafe, catch_unwind},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::Wake,
    };

    /// Counts its wakes, and panics in each.
    #[derive(Default)]
    struct Panics(AtomicUsize);

    impl Wake for Panics {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
            panic!("the waker panics");
        }
    }

    /// A waker that panics as it is woken has been woken: the end of the
    /// waits does not wake it again.
    #[test]
    fn a_waker_that_panics_is_woken_once() {
        let task = Arc::new(Panics::default());
        let mut waiters = Waiters::default();
        let (mut slot, mut given_up) = (None, None);
        waiters.keep(Waiter::new(
            &mut slot,
            &Waker::from(Arc::clone(&task)),
            &mut given_up,
        ));
        assert!(catch_unwind(AssertUnwindSafe(|| waiters.wake())).is_err());
        waiters.wake();
        assert_eq!(task.0.load(Ordering::Relaxed), 1);
        assert!(waiters.cancel(slot.expect("kept")).is_none());
    }
}
