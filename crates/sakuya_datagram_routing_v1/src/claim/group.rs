//! Preparing and dispatching the candidate set of one datagram
//!
//! Routing completes every lookup that needs the datagram while the link
//! still lends it, freezes the matched entries, leaves the accesses of its
//! index, and then calls [`dispatch_claim`] with its finish policy and the
//! frozen entries.
//!
//! Under the last-takes policy the candidates share nothing, so each is built
//! where it is delivered. Under the on-unclaimed policy [`prepare_claim`]
//! first builds the complete set: one candidate per entry and the shared core
//! with its reflow copy. [`PreparedClaim::dispatch`] then commits the set and
//! delivers the borrowed datagram with each candidate to its deliverer in
//! order.
//!
//! | Frozen entries | Last takes | On unclaimed |
//! | --- | --- | --- |
//! | none | nothing is copied | a reflow copy, if the handoff admits it, is handed off at dispatch |
//! | one or more | one candidate each, no core | one candidate each, sharing a core with the reflow copy |
//!
//! A group of one is delivered as a group of several.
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
    /// No entry: the reflow copy goes to the handoff at once, or the handoff
    /// is told that it declined one.
    Unclaimed {
        reflow: ReflowCopy<Inner>,
        handoff: Handoff,
    },
    /// One candidate per entry, and the core they share.
    Candidates {
        core: CoreArc<ClaimCore<Inner, Handoff>>,
        candidates: Candidates<Inner, L, Handoff, Target>,
    },
}

/// Delivers `datagram` to the deliverers of its frozen route entries, in
/// order, each with its candidate under `finish`.
///
/// Each entry pairs the deliverer bound to a route entry with the match
/// information routing recorded for it. The same deliverer may appear more than
/// once, for example under two interpretations; each appearance is its own
/// candidate. `reflow` makes the copy a handoff would take; it is called only
/// under the on-unclaimed policy, and only if the handoff admits a copy of that
/// length ([`UnclaimedHandoff::admit_copy`]). Because this calls the
/// deliverers and may call external `handoff.admit_copy` and `reflow`
/// callbacks, routing must call it after leaving any access of its index.
///
/// Deliverers run on this call stack. If a delivery panics, the entries after
/// it are not delivered, and none of them wants the datagram.
pub(crate) fn dispatch_claim<Inner, L, Handoff, Target, Entries>(
    datagram: &ReceivedDatagram<&[u8], L>,
    finish: DatagramFinishPolicy<Handoff>,
    reflow: impl FnOnce() -> Inner,
    entries: Entries,
) where
    L: Link,
    Handoff: UnclaimedHandoff<Inner>,
    Target: ?Sized + ErasedDatagramDeliverer<Inner, L, Handoff>,
    Entries: IntoIterator<Item = (Arc<Target>, DatagramRouteMatchInfo<L::Local>)>,
{
    match finish {
        DatagramFinishPolicy::LastTakes => {
            for (target, route) in entries {
                target.dispatch_delivery(datagram, DatagramClaimCandidate::new(None, route));
            }
        }
        DatagramFinishPolicy::OnUnclaimed(handoff) => {
            prepare_claim(handoff, datagram.payload().len(), reflow, entries).dispatch(datagram);
        }
    }
}

/// Builds the candidate set for one datagram of `len` bytes and its frozen
/// route entries under the on-unclaimed policy, as [`dispatch_claim`] delivers
/// it. It calls no deliverer.
pub(crate) fn prepare_claim<Inner, L, Handoff, Target, Entries>(
    mut handoff: Handoff,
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
    let reflow = copy_if_admitted(&mut handoff, len, reflow);
    let prepared = if entries.peek().is_none() {
        Prepared::Unclaimed { reflow, handoff }
    } else {
        let core = ClaimCore::new(reflow, handoff);
        let candidates = entries
            .map(|(target, route)| {
                (
                    target,
                    DatagramClaimCandidate::new(Some(CoreArc::clone(&core)), route),
                )
            })
            .collect();
        Prepared::Candidates { core, candidates }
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
            Prepared::Unclaimed { reflow, handoff } => match reflow {
                ReflowCopy::Made(datagram) => handoff.hand_off(datagram),
                ReflowCopy::Refused => handoff.copy_refused(),
            },
            Prepared::Candidates { core, candidates } => {
                core.commit();
                for (target, candidate) in candidates {
                    target.dispatch_delivery(datagram, candidate);
                }
            }
        }
    }
}
