//! The core shared by the candidates of one datagram under the on-unclaimed
//! policy
//!
//! Only a group whose finish policy hands unclaimed datagrams off has a core;
//! a last-takes group has none. The core keeps the copy of the datagram the
//! handoff would take (the reflow copy), the handoff, whether some candidate
//! claimed, and whether the candidate set was committed. Its strong
//! references belong only to the candidates that have not decided yet: the
//! preparer's own reference is released when the set is committed, a
//! candidate releases its reference when it claims or is dropped, and no
//! observer, guard or weak reference to the core leaves the mechanism. The
//! number of undecided candidates is therefore the strong count, which the
//! mechanism never reads: releasing the last reference drops the core, and
//! [`Drop`] gets exclusive access through `&mut self` without locking.

use core::fmt;
use core::mem;
use core::sync::SyncView;

#[cfg(not(sakuya_loom))]
use alloc::sync::Arc;
#[cfg(not(sakuya_loom))]
use core::sync::atomic::{AtomicBool, Ordering};
// Under `cfg(sakuya_loom)` the core's reference count and atomics are
// loom's, so that a loom model explores their interleavings and memory
// orderings; nothing else changes.
#[cfg(sakuya_loom)]
use loom::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use super::finish::UnclaimedHandoff;

/// The finish policy of one datagram.
///
/// The two policies are exclusive; see the [module
/// documentation](super#finish-policies).
pub enum DatagramFinishPolicy<Handoff> {
    /// No core: claiming changes nothing, and a datagram every candidate
    /// left is released.
    LastTakes,
    /// A core: when the last candidate decides and none claimed, the reflow
    /// copy goes to the handoff, once.
    OnUnclaimed(Handoff),
}

/// The reference count a [`ClaimCore`] is shared by.
pub(super) type CoreArc<T> = Arc<T>;

/// The private core shared by the candidates of one datagram under the
/// on-unclaimed policy.
pub(super) struct ClaimCore<Inner, Handoff: UnclaimedHandoff<Inner>> {
    /// Some candidate claimed.
    claimed: AtomicBool,
    /// The candidate set is complete and was delivered.
    committed: AtomicBool,
    /// The reflow copy and the handoff, taken only through `&mut self` in
    /// `Drop`; the view makes the core `Sync` without requiring them to be.
    reflow: SyncView<Option<(ReflowCopy<Inner>, Handoff)>>,
}

/// What the reflow of one datagram holds: the copy, or the fact that the
/// handoff declined to have one made.
pub(super) enum ReflowCopy<Inner> {
    /// The copy a handoff takes.
    Made(Inner),
    /// The handoff declined the copy ([`UnclaimedHandoff::admit_copy`]).
    Refused,
}

impl<Inner, Handoff: UnclaimedHandoff<Inner>> ClaimCore<Inner, Handoff> {
    /// Creates an uncommitted core that hands `reflow` to `handoff`, or tells
    /// it the copy was refused, unless some candidate claims.
    pub(super) fn new(reflow: ReflowCopy<Inner>, handoff: Handoff) -> Arc<Self> {
        Arc::new(Self {
            claimed: AtomicBool::new(false),
            committed: AtomicBool::new(false),
            reflow: SyncView::new(Some((reflow, handoff))),
        })
    }

    /// Marks the candidate set complete, just before the first delivery.
    ///
    /// Before this point, dropping every candidate only releases the reflow
    /// copy; after it, the handoff applies.
    pub(super) fn commit(&self) {
        // The final reference count decrement, which releases after this
        // store, orders it before `Drop` reads it.
        self.committed.store(true, Ordering::Relaxed);
    }

    /// Records that a candidate claimed; its reference is released right
    /// after.
    pub(super) fn claim(&self) {
        // As for `commit`: the candidate's own decrement follows.
        self.claimed.store(true, Ordering::Relaxed);
    }
}

impl<Inner, Handoff: UnclaimedHandoff<Inner>> Drop for ClaimCore<Inner, Handoff> {
    fn drop(&mut self) {
        #[cfg(not(sakuya_loom))]
        let (claimed, committed) = (*self.claimed.get_mut(), *self.committed.get_mut());
        // loom's atomics give no `get_mut`; with `&mut self` no other access
        // can race these reads.
        #[cfg(sakuya_loom)]
        let (claimed, committed) = (
            self.claimed.load(Ordering::Relaxed),
            self.committed.load(Ordering::Relaxed),
        );
        let reflow = mem::take(self.reflow.as_mut());
        if committed
            && !claimed
            && let Some((copy, handoff)) = reflow
        {
            match copy {
                ReflowCopy::Made(datagram) => handoff.hand_off(datagram),
                ReflowCopy::Refused => handoff.copy_refused(),
            }
        }
    }
}

impl<Inner, Handoff: UnclaimedHandoff<Inner>> fmt::Debug for ClaimCore<Inner, Handoff> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimCore").finish_non_exhaustive()
    }
}
