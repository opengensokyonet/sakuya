//! Lifetime of the responsibility to make progress on this handshake.
//!
//! The owner can be dropped while another entry borrows the connection.
//! Only the driver's next poll competes to write the first close reason.

use core::task::Waker;
use futures_util::{future::AbortHandle, task::AtomicWaker};
use nitori_driver::{need::Cap, structure::KeyAddress};
use std::sync::{Arc, OnceLock, Weak};

use super::{ConnectionComposition, ConnectionEntry, PartsRetainedOf};
use crate::v1::{
    OpenStart, application_handles::atomic_caps::RecordCloseCap, handshake::Handshake,
};

enum End {
    ServerComplete,
    Abandoned,
}

#[derive(Default)]
struct Signal {
    end: OnceLock<End>,
    task: AtomicWaker,
}

/// The handshake can neither keep the driver alive nor be used on a
/// different connection with the same composition.
pub(crate) struct Owner {
    signal: Weak<Signal>,
}

impl Owner {
    pub(crate) fn driver_gone(&self) -> bool {
        self.signal.strong_count() == 0
    }

    pub(crate) fn finish(&self) {
        if let Some(signal) = self.signal.upgrade()
            && signal.end.set(End::ServerComplete).is_ok()
        {
            // Ticket issuance still uses the instance identity, but the
            // server need no longer keep a wake registration for abandonment.
            drop(signal.task.take());
        }
    }

    /// Give the handshake up, as dropping its owner does.
    pub(crate) fn abandon(&self) {
        if let Some(signal) = self.signal.upgrade()
            && signal.end.set(End::Abandoned).is_ok()
        {
            crate::shared::writer_wakes::isolate(|| signal.task.wake());
        }
    }

    /// Whether the handshake was given up, and the driver has yet to close
    /// the connection for it.
    pub(crate) fn abandoned(&self) -> bool {
        self.signal
            .upgrade()
            .is_some_and(|signal| matches!(signal.end.get(), Some(End::Abandoned)))
    }

    pub(crate) fn matches<C: ConnectionComposition>(
        &self,
        driver: &ConnectionEntry<'_, '_, '_, C>,
    ) -> bool {
        driver
            .tx
            .host()
            .lifecycle()
            .handshake_watch
            .as_ref()
            .is_some_and(|watch| Weak::ptr_eq(&self.signal, &Arc::downgrade(&watch.signal)))
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.abandon();
    }
}

pub(super) struct Watch {
    signal: Arc<Signal>,
    cancellation: AbortHandle,
}

impl Watch {
    pub(super) fn new<C: ConnectionComposition>(
        open: &mut OpenStart<C::Choices>,
        versions: crate::v1::handshake::version::VersionParameters<C::Protocol>,
        outside: Arc<PartsRetainedOf<C::Choices, C::Protocol>>,
    ) -> (Self, Handshake<C>) {
        let signal = Arc::new(Signal::default());
        let owner = Owner {
            signal: Arc::downgrade(&signal),
        };
        let cancellation = open.handshake_cancellation.handle().clone();
        (
            Self {
                signal,
                cancellation,
            },
            Handshake::new(owner, open, versions, outside),
        )
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        // The driver can also end without a normal closing transition.
        crate::shared::writer_wakes::isolate(|| self.cancellation.abort());
    }
}

impl<C: ConnectionComposition> ConnectionEntry<'_, '_, '_, C> {
    pub(super) fn poll_handshake_watch(&mut self, waker: &Waker) {
        let Some(watch) = self.tx.host().lifecycle().handshake_watch.as_ref() else {
            return;
        };
        let signal = &watch.signal;
        if matches!(signal.end.get(), Some(End::ServerComplete)) {
            return;
        }
        signal.task.register(waker);
        match signal.end.get() {
            None => return,
            Some(End::ServerComplete) => {
                drop(signal.task.take());
                return;
            }
            Some(End::Abandoned) => {}
        }
        // The reason is written before the handshake's task is woken: whoever
        // kept a handshake it gave up reads it then, from any thread. If an
        // earlier panic ended the tree, its retained reason wins.
        let _ = self.lend::<_, Cap<RecordCloseCap<C::Choices, C::Protocol>>, _>(
            &KeyAddress::here(),
            |mut close| close.handshake_abandoned(),
        );
        self.tx.update(|records, deferred| {
            if let Some(watch) = records.handshake_watch.take() {
                deferred.later().discard(watch);
            }
        });
    }
}
