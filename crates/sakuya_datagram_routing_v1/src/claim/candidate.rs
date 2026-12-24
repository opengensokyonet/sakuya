//! Claim candidates: one route entry's say in one datagram

use core::fmt;

use super::finish::UnclaimedHandoff;
use super::route_match::DatagramRouteMatchInfo;
use super::shared::{ClaimCore, CoreArc};

/// One route entry's say in one datagram (`DatagramClaimCandidate`).
///
/// A candidate keeps the route match information routing recorded for its
/// entry, and, when the datagram's finish policy is on-unclaimed, a share of
/// the core of the datagram's group. It refers to no deliverer, holds no
/// bytes and stores no judgment state: whoever holds it judges with its own
/// state, on its own copy of the datagram. Which entries get a candidate is
/// settled before the first is delivered; only the mechanism can create one,
/// and it cannot be cloned. Its decision can be [taken
/// out](Self::take_decision) as a candidate of its own, which leaves this
/// one without a say.
///
/// It has two decisions: [`claim`](Self::claim) says the holder wants the
/// datagram; dropping it says the holder does not. Not wanting is the same
/// whether the holder judged so, was cancelled or closed, or unwound from a
/// panic. Neither decision calls a deliverer, reroutes or produces a packet.
/// Several candidates of one datagram may all claim; each then processes its
/// own copy.
///
/// Under the last-takes policy both decisions do nothing more. Under the
/// on-unclaimed policy the last candidate to decide, the one whose decision
/// releases the core, hands the group's reflow copy to the routing domain's
/// handoff when none claimed. Holding a candidate indefinitely keeps the
/// group undecided, and its reflow copy, indefinitely.
pub struct DatagramClaimCandidate<Inner, Local, Handoff: UnclaimedHandoff<Inner>> {
    /// The share of the group's core, under the on-unclaimed policy and
    /// until the candidate decides.
    core: Option<CoreArc<ClaimCore<Inner, Handoff>>>,
    route: DatagramRouteMatchInfo<Local>,
}

impl<Inner, Local, Handoff: UnclaimedHandoff<Inner>> DatagramClaimCandidate<Inner, Local, Handoff> {
    pub(super) fn new(
        core: Option<CoreArc<ClaimCore<Inner, Handoff>>>,
        route: DatagramRouteMatchInfo<Local>,
    ) -> Self {
        Self { core, route }
    }

    /// What routing recorded about this candidate's match.
    pub fn route_match(&self) -> &DatagramRouteMatchInfo<Local> {
        &self.route
    }

    /// Says that the holder wants the datagram: under the on-unclaimed
    /// policy, the group's reflow copy is not handed off. Under the
    /// last-takes policy it does nothing more than dropping would.
    ///
    /// It decides only about the reflow: it does not mean that the datagram
    /// belongs to the holder, nor that any packet is authenticated.
    pub fn claim(mut self) {
        self.claim_in_place();
    }

    /// Takes the decision out of the candidate: the one returned decides for
    /// both, and the one left behind is decided, so that neither its claim nor
    /// its drop says anything more about the datagram.
    ///
    /// A deliverer that can tell that the datagram is its receiver's keeps the
    /// decision while it [posts](super::queue::DatagramDeliveryPoster::post)
    /// the datagram with the decided candidate. It claims once the queue took
    /// the datagram, or lost it for want of room, so that the reflow copy goes
    /// at once instead of waiting for the receiver to read. When the queue
    /// turns out to be [closed](super::queue::PostRefusedError::Closed), it
    /// drops the decision, and the datagram is one nobody here wanted.
    #[must_use = "dropping the decision says that the datagram is not wanted"]
    pub fn take_decision(&mut self) -> Self
    where
        Local: Clone,
    {
        Self {
            core: self.core.take(),
            route: self.route.clone(),
        }
    }

    /// Claims as [`claim`](Self::claim) does and leaves a decided candidate
    /// behind, whose drop says nothing more about the datagram.
    pub(super) fn claim_in_place(&mut self) {
        if let Some(core) = self.core.take() {
            core.claim();
        }
    }

    /// The memory the candidate keeps allocated for the group: the shared
    /// core until the candidate decides, and nothing after that or under the
    /// last-takes policy. Every undecided candidate of the group counts the
    /// core in full, since each can be the one that keeps it.
    pub(crate) fn core_bytes(&self) -> usize {
        match &self.core {
            Some(_) => ClaimCore::<Inner, Handoff>::ALLOCATED_BYTES,
            None => 0,
        }
    }

    /// Whether the candidate still has a say in the group's reflow.
    #[cfg(test)]
    pub(crate) fn undecided(&self) -> bool {
        self.core.is_some()
    }
}

impl<Inner, Local: fmt::Debug, Handoff: UnclaimedHandoff<Inner>> fmt::Debug
    for DatagramClaimCandidate<Inner, Local, Handoff>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramClaimCandidate")
            .field("route", &self.route)
            .field("undecided", &self.core.is_some())
            .finish()
    }
}
