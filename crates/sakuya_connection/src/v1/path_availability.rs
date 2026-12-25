//! Connection-wide decisions when the last usable path disappears.
//!
//! The driver consults the policy before releasing the path's state, also
//! when link paths still being validated remain: the policy sees the link
//! paths that remain, and can wait for one of them. The default waits until
//! the latest instant a remaining candidate's validation gives up at, as
//! it stands when the policy is asked, and closes at once when no candidate
//! is being validated. A wait ends when a path becomes usable again; at its
//! end the connection closes as appropriate to the cause of the loss. The
//! driver still enforces idle timeout and mandatory termination
//! independently. In particular, an address validation failure requiring a
//! silent close (RFC 9000 §9.3.2) is never a reason to ask this policy.

#[doc(hidden)]
pub mod driver;

use core::time::Duration;

use sakuya_recovery_v1::rtt::RttEstimate;
use sakuya_wire_v1::role::Role;

use crate::send_strategy::LinkPathRoleKind;

/// Why the connection lost its last usable path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathLossReason {
    /// The underlying logical link ended.
    LinkEnded,
    /// A link or its validated address cannot carry the minimum datagram.
    BelowMinimum,
    /// This endpoint sent PATH_ABANDON.
    LocalAbandonment,
    /// The peer sent PATH_ABANDON.
    PeerAbandonment,
}

/// A link path the connection still has when its last usable path is
/// removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RemainingLinkPath<'a, K, Id, I> {
    /// The logical path it belongs to.
    pub path: &'a K,
    /// The link it goes over.
    pub link: &'a Id,
    /// What it does.
    pub role: LinkPathRoleKind,
    /// Whether its logical path was abandoned (RFC 10069 §3.4), so that it
    /// cannot become usable again.
    pub path_abandoned: bool,
    /// When its path validation gives up unless a response comes: for one
    /// whose first challenge is yet to be sent, when it would give up were
    /// the challenge sent now. The validation of its ability to carry 1200
    /// bytes may go on beyond it, which does not prolong a wait until this
    /// instant. `None` when no validation is under way.
    pub validation_gives_up_at: Option<I>,
}

/// The last usable path at the moment of its removal, and the link paths
/// that remain. A path without a recovery layer can lack timing
/// measurements.
#[derive(Debug)]
#[non_exhaustive]
pub struct NoViablePathContext<'a, K, Id, I, R> {
    /// This endpoint's role.
    pub role: Role,
    /// What removed the path from consideration.
    pub reason: PathLossReason,
    /// The connection clock at the decision.
    pub now: I,
    /// The logical path being removed.
    pub path: &'a K,
    /// The last link, if the path still has one.
    pub link: Option<&'a Id>,
    /// The last RTT estimate, when available.
    pub rtt: Option<RttEstimate>,
    /// The path's probe timeout, when available.
    pub pto: Option<Duration>,
    /// The link paths that remain besides those being removed, as
    /// [`RemainingLinkPath`] items.
    pub remaining_link_paths: R,
}

/// The policy can only extend the connection's lifetime to a finite instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoViablePathDecision<I> {
    /// Apply the close appropriate to the cause of the loss. When the last
    /// path was abandoned, the connection drains: it sends nothing and ends
    /// after three probe timeouts.
    Close,
    /// End the connection at once, discarding its state without sending
    /// and without a closing or draining period (RFC 9000 §10.1). For the
    /// end of a link this is the same as [`Close`](Self::Close).
    CloseSilently,
    /// Wait for a usable path until this instant on the connection clock.
    WaitUntil(I),
}

/// What to do when no usable path remains and the protocol allows waiting.
pub trait NoViablePathPolicy<K, Id, I> {
    /// Decide once for this loss of connectivity.
    fn on_no_viable_path<'a>(
        &mut self,
        context: NoViablePathContext<
            'a,
            K,
            Id,
            I,
            impl Iterator<Item = RemainingLinkPath<'a, K, Id, I>>,
        >,
    ) -> NoViablePathDecision<I>;
}

/// Wait for the candidates being validated when no usable path remains,
/// and close as appropriate to the cause of the loss when none is or when
/// they all gave up.
///
/// It waits until the latest instant a remaining candidate's validation
/// gives up at, among the candidates whose logical path was not abandoned.
/// The wait ends when a path becomes usable again. Without such a
/// candidate it closes at once.
#[derive(Debug, Default)]
pub struct CloseWithoutPath;

impl<K, Id, I: Ord + Copy> NoViablePathPolicy<K, Id, I> for CloseWithoutPath {
    fn on_no_viable_path<'a>(
        &mut self,
        context: NoViablePathContext<
            'a,
            K,
            Id,
            I,
            impl Iterator<Item = RemainingLinkPath<'a, K, Id, I>>,
        >,
    ) -> NoViablePathDecision<I> {
        context
            .remaining_link_paths
            .filter(|remaining| {
                remaining.role == LinkPathRoleKind::Candidate && !remaining.path_abandoned
            })
            .filter_map(|candidate| candidate.validation_gives_up_at)
            .max()
            .map_or(NoViablePathDecision::Close, NoViablePathDecision::WaitUntil)
    }
}

/// The policy and outstanding wait of one connection. The driver owns
/// the actual timer, as it does for the connection's idle timeout.
#[derive(Debug)]
pub struct PathAvailability<P, I, C = ()> {
    policy: P,
    waiting: Option<Wait<I, C>>,
}

#[derive(Debug)]
struct Wait<I, C> {
    deadline: I,
    cause: C,
}

impl<P, I: Copy + Ord> PathAvailability<P, I> {
    /// Start with the initial path and no pending timeout.
    pub fn new(policy: P) -> Self {
        Self {
            policy,
            waiting: None,
        }
    }

    /// Record loss of the last usable path. Repeated observations while
    /// waiting cannot restart the timer or extend the deadline.
    #[must_use]
    pub fn lost<'a, K, Id, R>(
        &mut self,
        context: NoViablePathContext<'a, K, Id, I, R>,
    ) -> NoViablePathDecision<I>
    where
        P: NoViablePathPolicy<K, Id, I>,
        R: Iterator<Item = RemainingLinkPath<'a, K, Id, I>>,
    {
        self.decide(context, || ())
    }

    /// Consume an expired wait once. A stale or early wake has no effect.
    #[must_use]
    pub fn expire(&mut self, now: I) -> bool {
        self.expired_cause(now).is_some()
    }
}

impl<P, I: Copy + Ord, C> PathAvailability<P, I, C> {
    fn decide<'a, K, Id, R>(
        &mut self,
        context: NoViablePathContext<'a, K, Id, I, R>,
        cause: impl FnOnce() -> C,
    ) -> NoViablePathDecision<I>
    where
        P: NoViablePathPolicy<K, Id, I>,
        R: Iterator<Item = RemainingLinkPath<'a, K, Id, I>>,
    {
        use NoViablePathDecision::{Close, CloseSilently, WaitUntil};
        let now = context.now;
        if let Some(waiting) = &self.waiting {
            if waiting.deadline > now {
                return WaitUntil(waiting.deadline);
            }
            self.waiting = None;
            return Close;
        }
        match self.policy.on_no_viable_path(context) {
            WaitUntil(deadline) if deadline > now => {
                self.waiting = Some(Wait {
                    deadline,
                    cause: cause(),
                });
                WaitUntil(deadline)
            }
            WaitUntil(_) | Close => Close,
            CloseSilently => CloseSilently,
        }
    }

    /// The instant the driver should arm, if waiting for a path.
    pub fn deadline(&self) -> Option<I> {
        self.waiting.as_ref().map(|waiting| waiting.deadline)
    }

    /// A path became usable again. Any wake for the old timer is stale.
    pub fn restored(&mut self) {
        self.waiting = None;
    }

    fn expired_cause(&mut self, now: I) -> Option<C> {
        self.waiting
            .take_if(|wait| wait.deadline <= now)
            .map(|wait| wait.cause)
    }
}

#[cfg(test)]
mod tests;
