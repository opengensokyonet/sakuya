//! Preparing and dispatching the candidate set of one datagram
//!
//! Routing completes every lookup that needs the datagram while the link
//! still lends it, freezes the matched entries, and then calls
//! [`prepare_claim`] with its finish policy and the frozen entries.
//! Preparation builds only light objects: one candidate per entry and, under
//! the on-unclaimed policy, the shared core with its reflow copy; it calls no
//! author code. Routing then leaves the accesses of its index and calls
//! [`PreparedClaim::dispatch`], which commits the set and delivers the
//! borrowed datagram with each candidate to its deliverer in order.
//!
//! | Frozen entries | Last takes | On unclaimed |
//! | --- | --- | --- |
//! | none | nothing is copied | a reflow copy, if the handoff admits it, is handed off at dispatch |
//! | one or more | one candidate each, no core | one candidate each, sharing a core with the reflow copy |
//!
//! A group of one is delivered as a group of several: there is no direct
//! path for a single candidate.
//!
//! Dropping a prepared set without dispatching it, for example while
//! unwinding, delivers nothing, calls no author code and never hands off: the
//! reflow copy and the prepared candidates are simply released.

use alloc::sync::Arc;

use sakuya_link::{Link, ReceivedDatagram};
use smallvec::SmallVec;

use super::candidate::DatagramClaimCandidate;
use super::erased::ErasedDatagramDeliverer;
use super::finish::UnclaimedHandoff;
use super::route_match::DatagramRouteMatchInfo;
use super::shared::{ClaimCore, CoreArc, DatagramFinishPolicy, ReflowCopy};

/// The complete candidate set of one datagram, ready to be dispatched.
#[must_use = "a prepared claim delivers nothing until dispatched"]
pub(crate) struct PreparedClaim<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>, Target: ?Sized> {
    prepared: Prepared<Inner, L, Handoff, Target>,
}

/// Each candidate's deliverer and candidate.
type Candidates<Inner, L, Handoff, Target> = SmallVec<
    [(
        Arc<Target>,
        DatagramClaimCandidate<Inner, <L as Link>::Local, Handoff>,
    ); 4],
>;

enum Prepared<Inner, L: Link, Handoff: UnclaimedHandoff<Inner>, Target: ?Sized> {
    /// No entry, and nothing to hand off.
    Release,
    /// No entry: the reflow copy goes to the handoff at once, or the handoff
    /// is told that it declined one.
    Unclaimed {
        reflow: ReflowCopy<Inner>,
        handoff: Handoff,
    },
    /// One candidate per entry, and the core they share under the
    /// on-unclaimed policy.
    Candidates {
        core: Option<CoreArc<ClaimCore<Inner, Handoff>>>,
        candidates: Candidates<Inner, L, Handoff, Target>,
    },
}

/// Builds the candidate set for one datagram and its frozen route entries.
///
/// Each entry pairs the deliverer bound to a route entry with the match
/// information routing recorded for it. The same deliverer may appear more than
/// once, for example under two interpretations; each appearance is its own
/// candidate. `reflow` makes the copy a handoff would take, of a datagram of
/// `len` bytes; it is called only under the on-unclaimed policy, and only if
/// the handoff admits a copy of that length
/// ([`UnclaimedHandoff::admit_copy`]). Because this may call external
/// `handoff.admit_copy` and `reflow` callbacks, routing must call it after
/// leaving any access of its index, just as for
/// [`dispatch`](PreparedClaim::dispatch).
pub(crate) fn prepare_claim<Inner, L, Handoff, Target, Entries>(
    finish: DatagramFinishPolicy<Handoff>,
    len: usize,
    reflow: impl FnOnce() -> Inner,
    entries: Entries,
) -> PreparedClaim<Inner, L, Handoff, Target>
where
    L: Link,
    Handoff: UnclaimedHandoff<Inner>,
    Target: ?Sized + ErasedDatagramDeliverer<Inner, L, Handoff>,
    Entries: IntoIterator<Item = (Arc<Target>, DatagramRouteMatchInfo<L::Local>)>,
{
    let mut entries = entries.into_iter().peekable();
    let prepared = match (finish, entries.peek().is_some()) {
        (DatagramFinishPolicy::LastTakes, false) => Prepared::Release,
        (DatagramFinishPolicy::OnUnclaimed(mut handoff), false) => Prepared::Unclaimed {
            reflow: copy_if_admitted(&mut handoff, len, reflow),
            handoff,
        },
        (finish, true) => {
            let core = match finish {
                DatagramFinishPolicy::LastTakes => None,
                DatagramFinishPolicy::OnUnclaimed(mut handoff) => {
                    let copy = copy_if_admitted(&mut handoff, len, reflow);
                    Some(ClaimCore::new(copy, handoff))
                }
            };
            let candidates = entries
                .map(|(target, route)| {
                    (
                        target,
                        DatagramClaimCandidate::new(core.as_ref().map(CoreArc::clone), route),
                    )
                })
                .collect();
            Prepared::Candidates { core, candidates }
        }
    };
    PreparedClaim { prepared }
}

/// The reflow copy, made only when `handoff` admits one of `len` bytes.
fn copy_if_admitted<Inner, Handoff: UnclaimedHandoff<Inner>>(
    handoff: &mut Handoff,
    len: usize,
    reflow: impl FnOnce() -> Inner,
) -> ReflowCopy<Inner> {
    if handoff.admit_copy(len) {
        ReflowCopy::Made(reflow())
    } else {
        ReflowCopy::Refused
    }
}

impl<Inner, L, Handoff, Target> PreparedClaim<Inner, L, Handoff, Target>
where
    L: Link,
    Handoff: UnclaimedHandoff<Inner>,
    Target: ?Sized + ErasedDatagramDeliverer<Inner, L, Handoff>,
{
    /// Commits the set and delivers `datagram` with every candidate to its
    /// deliverer, in order.
    ///
    /// The preparer's reference to the shared core is released before the
    /// first delivery, so that only the candidates keep it alive. Deliverers
    /// run on this call stack. If a delivery panics, the candidates not yet
    /// delivered decide not to want the datagram while unwinding.
    pub(crate) fn dispatch(self, datagram: &ReceivedDatagram<&[u8], L>) {
        match self.prepared {
            Prepared::Release => {}
            Prepared::Unclaimed { reflow, handoff } => match reflow {
                ReflowCopy::Made(datagram) => handoff.hand_off(datagram),
                ReflowCopy::Refused => handoff.copy_refused(),
            },
            Prepared::Candidates { core, candidates } => {
                if let Some(core) = core {
                    core.commit();
                }
                for (target, candidate) in candidates {
                    target.dispatch_delivery(datagram, candidate);
                }
            }
        }
    }
}
