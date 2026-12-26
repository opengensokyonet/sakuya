//! Connection migration on a logical path (RFC 9000 §9): which packets
//! from a logical link with no link path make one, and when the active link
//! path changes.
//!
//! The migration policy ([`MigrationPolicy`]) is a data component of each
//! logical path, inside its [`ConnectionMigration`]. The host picks its type
//! ([`StateHostChoices::MigrationPolicy`](super::state_choices::StateHostChoices::MigrationPolicy)),
//! which only has to be [`Default`] there; what it implements is asked where
//! version 1 uses it. It answers five questions, and the fixed part does
//! the rest:
//!
//! - [`admit`](MigrationPolicy::admit): a packet arrived over a logical link
//!   with no link path in the logical path, and opened, and is no
//!   duplicate. Accepting builds a `Candidate` link path over the link and
//!   first ends the link paths the answer names; dropping drops every packet
//!   of the datagram for the connection: nothing is built or recorded, the
//!   datagram counts toward no anti-amplification limit, and no stateless
//!   reset is sent (RFC 9000 §9).
//! - [`on_peer_moved`](MigrationPolicy::on_peer_moved): the non-probing
//!   packet of the highest number arrived on a link path that is neither
//!   active nor validated: switch to it now or once it is validated, with
//!   the recovery layer of the active one or a new one.
//! - [`challenge_timing`](MigrationPolicy::challenge_timing): when a
//!   PATH_CHALLENGE is sent again, and when path validation gives up.
//! - [`settling_for`](MigrationPolicy::settling_for): how long a link path
//!   that enters `Settling` keeps.
//! - [`on_old_local_address`](MigrationPolicy::on_old_local_address): a
//!   packet arrived at a local end the active link path moved away from, as
//!   a server's does once it moved to its preferred address: drop it, or
//!   process it, and whether it may switch back (§9.6.2).
//!
//! What the fixed part keeps to:
//!
//! - Only a server builds link paths for new logical links, for 1-RTT
//!   packets only: a client discards packets from a server address it does
//!   not know (RFC 9000 §9), and the set of link paths changes only once
//!   the handshake completed. Nothing is built once the connection closes.
//! - The active link path and the fallbacks are never ended by an admission.
//!   There are at most two while the active link path is not validated, or
//!   not known to carry 1200 bytes: the one left last whose address is
//!   validated but which is not known to carry them, and the one left last
//!   that is known to. Path validation of the active one failing reverts to
//!   the first (RFC 9000 §9.3.2), whose own validation goes on; when that
//!   fails too, or when only the second has a connection ID to send with, to
//!   the second.
//! - Only the non-probing packet of the highest number moves the active link
//!   path (RFC 9000 §9.3). One that arrives on a validated link path, a
//!   `Settling` one or a fallback among the candidates, switches back to
//!   it without asking the policy (§9.3, §9.3.2). A switch waiting for
//!   validation follows the latest such packet too. An older candidate can
//!   take over only while there is no active link path yet or its address has
//!   failed with no fallback.
//!   The peer returning to a previously validated active address cancels
//!   the waiting switches, even after its challenge failed.
//! - The recovery layer moves only with a [`SameNetworkAddressChange`] of
//!   exactly the two link paths of the switch; any other answer gets the new
//!   active link path a new recovery layer (RFC 9000 §9.4: resetting is
//!   always allowed, keeping only when the network address stayed). A link
//!   path that has a recovery layer already, a `Settling` one, keeps its
//!   own.
//! - The link path that stops being active enters `Candidate` when its
//!   recovery layer moved away, and `Settling` otherwise, for as long as
//!   the policy says; while it is a fallback, the path validation of the
//!   active link path holds it until that validation gives up. When its own
//!   challenge gives up first, it ends, unless its address is the last one
//!   validated: then once the new address is. A link path left before its
//!   own validation completed is a fallback as soon as its address is
//!   validated, and takes the place of the last known to carry 1200 bytes
//!   once it is known to as well; one the peer left before that one is not
//!   looked at any more. One that was never validated itself ends when its
//!   first validation fails.
//! - A switch back to a validated address drops the challenge its link path
//!   got for the switch away, still under way, whose failure would close the
//!   connection. The first validation of a link path goes on although its
//!   address is known valid, as from another logical path.
//! - A switch to a link path whose address is not validated validates both
//!   link paths: a PATH_CHALLENGE becomes due on the new active one and on
//!   the one it took over from (RFC 9000 §9.3, §9.3.3), and so it does on
//!   the active one when the switch waits for validation. A candidate
//!   challenges its address as soon as it is built (§9.6.3). What path
//!   validation concludes comes back to these rules
//!   ([`path_validation`](super::path_validation)).
//! - A client follows the peer only on a logical path opened to allow
//!   that, and validates a new address before switching. On the initial
//!   path it migrates to a preferred address it chose only once the
//!   path validation of that address succeeds (§9.6.1, §9.6.2), with a new
//!   recovery layer, the peer's address having changed; a failed one leaves
//!   it on the server's original address (MUST). Until then the candidate
//!   only probes (§21.5.3). Choosing the address and obtaining the link
//!   happen outside the connection ([`super::preferred_address`]).
//! - A link path whose local end differs from the active one's, which only
//!   a server's preferred address makes, waits for validation whatever the
//!   policy would say of the peer's move: the active link path switches to
//!   it only once its validation succeeded and a non-probing packet of a new
//!   largest packet number arrived on it, with a new recovery layer, and the
//!   active link path is not challenged for it (RFC 9000 §9.6.2). Once the
//!   active link path left a local end, each packet that opens at that end
//!   goes to [`on_old_local_address`](MigrationPolicy::on_old_local_address)
//!   before its frames are handled.
//!
//! The policy's own events are only these calls: what follows from them,
//! validation, reverting and switching back, the fixed part does, and the
//! policy sees the result in the context of its next call.

use core::{fmt, time::Duration};

use sakuya_link::{LinkId, PeerAddress, same_network_address};

use super::amplification::AddressValidation;
use crate::send_strategy::LinkPathRoleKind;

pub(super) mod driver;
pub mod rules;

#[cfg(test)]
mod tests;

/// The migration policy of a logical path: the choices of connection
/// migration that RFC 9000 leaves to the endpoint. `Lo` and `P` are the
/// types of the two ends of a link, `I` an instant of the connection's
/// clock. What the fixed part keeps to whatever the policy answers is in
/// the [module documentation](self).
///
/// Each link path the connection keeps when it closes, the active one and
/// those still settling, seals a close packet of its own, and 1024 of the
/// packets each sending key may seal are kept for them (RFC 9001 §6.6). A
/// policy ends link paths early enough that no more than that are left, over
/// all the logical paths together.
pub trait MigrationPolicy<Lo, P, I> {
    /// A packet arrived over `cx.link`, which has no link path in the
    /// logical path; it opened and is no duplicate. Whether a link path is
    /// built for it, and which link paths end first.
    fn admit(&mut self, cx: &LinkPathAdmissionContext<'_, Lo, P, I>) -> LinkPathAdmission<Lo, P>;

    /// The non-probing packet of the highest number in its space arrived on
    /// the link path over `cx.to`, which is neither active nor validated,
    /// once its frames were handled: when the active link path switches to
    /// it, and with which recovery layer. Called once for each such link
    /// path until its validation has a result.
    fn on_peer_moved(&mut self, cx: &PeerMovedContext<'_, Lo, P, I>) -> MigrationDecision<Lo, P>;

    /// A link path is to send a new PATH_CHALLENGE: how long until it is
    /// sent again, and how long path validation tries.
    fn challenge_timing(&self, cx: &PathChallengeContext) -> PathChallengeTiming;

    /// A link path enters `Settling`: how long it keeps. Asked once, as it
    /// enters.
    fn settling_for(&self, cx: &SettlingContext) -> Duration;

    /// A packet opened, and is no duplicate, on a link path whose local end
    /// is one the active link path moved away from, as a server's original
    /// address once it moved to its preferred one (RFC 9000 §9.6.2); its
    /// frames are not handled yet, so whether it is a non-probing packet is
    /// not known. What becomes of it.
    fn on_old_local_address(
        &mut self,
        cx: &OldLocalAddressContext,
    ) -> OldLocalAddressPacketHandling;
}

/// What [`MigrationPolicy::admit`] is told.
#[derive(Debug)]
#[non_exhaustive]
pub struct LinkPathAdmissionContext<'a, Lo, P, I> {
    /// The logical link the packet arrived over, which the link path would
    /// be over.
    pub link: &'a LinkId<Lo, P>,
    /// The link paths of the logical path, in no order.
    pub link_paths: &'a [LinkPathFacts<Lo, P, I>],
    /// Whether this side sent the `disable_active_migration` transport
    /// parameter (RFC 9000 §18.2). A peer that migrates all the same may
    /// have its packets dropped, or its migration followed (§9).
    pub local_disabled_active_migration: bool,
    /// Whether the packet is sent to another of this side's connection IDs
    /// than the peer last used on the active link path.
    pub peer_switched_local_id: bool,
    /// When the packet arrived.
    pub now: I,
}

/// What the fixed part tells a migration policy of one link path.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct LinkPathFacts<Lo, P, I> {
    /// The link path's logical link.
    pub link: LinkId<Lo, P>,
    /// Its role.
    pub role: LinkPathRoleKind,
    /// When it entered the role.
    pub since: I,
    /// Whether the address of its logical link is validated.
    pub validation: AddressValidation,
    /// Whether it is a fallback, which a failed path validation of the
    /// active link path reverts to while that one is not validated, or not
    /// known to carry 1200 bytes (RFC 9000 §9.3.2): the link path left last
    /// whose address is validated but which is not known to carry 1200 bytes,
    /// or the one left last that is known to. At most two link paths are.
    pub fallback: bool,
}

/// What a migration policy answers for a packet from a logical link with no
/// link path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkPathAdmission<Lo, P> {
    /// Build a `Candidate` link path over the logical link, after ending the
    /// link paths over `end`; the active link path and the fallbacks among
    /// them are kept.
    Accept {
        /// The logical links of the link paths to end first.
        end: Vec<LinkId<Lo, P>>,
    },
    /// Drop the packets of the datagram for the connection, with nothing
    /// built, recorded or counted, and no stateless reset sent.
    Drop,
}

/// What [`MigrationPolicy::on_peer_moved`] is told.
#[derive(Debug)]
#[non_exhaustive]
pub struct PeerMovedContext<'a, Lo, P, I> {
    /// The logical link of the active link path.
    pub from: &'a LinkId<Lo, P>,
    /// The logical link of the link path the packet arrived on.
    pub to: &'a LinkId<Lo, P>,
    /// Whether the peer uses another of this side's connection IDs on `to`
    /// than it last used on `from`: RFC 9000 §9.3.3 takes a peer that did as
    /// more likely to migrate on purpose than to be rebound.
    pub peer_switched_local_id: bool,
    /// When the packet arrived.
    pub now: I,
}

/// When the active link path switches to the one a packet moved to, and
/// with which recovery layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationDecision<Lo, P> {
    /// When it switches.
    pub timing: SwitchTiming,
    /// With which recovery layer.
    pub recovery: SwitchRecovery<Lo, P>,
}

/// When the active link path switches to the one a packet moved to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchTiming {
    /// At once: until the new address is validated, what it is sent is held
    /// by the anti-amplification limit (RFC 9000 §9.3, §9.3.1).
    Now,
    /// Once path validation of the new link path succeeds; until then it
    /// only probes.
    AfterValidation,
}

/// Which recovery layer the link path the active one switches to gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwitchRecovery<Lo, P> {
    /// A new one: what the congestion controller and the RTT estimator
    /// start from (RFC 9000 §9.4). Once the switch waits for validation, the
    /// new layer starts with the time from the PATH_CHALLENGE to its
    /// PATH_RESPONSE as its RTT (RFC 9002 §6.2.2).
    New,
    /// The active link path's, moved by value, as the change proves allowed
    /// (RFC 9000 §9.4). A change that is not of the two link paths of the
    /// switch is taken as [`New`](Self::New).
    Move(SameNetworkAddressChange<Lo, P>),
}

/// A change from one logical link to another whose network addresses are
/// the same, with this side's end and the transport the same too: the only
/// change in the peer's address is within its network address, a port of
/// UDP, which lets the recovery state be kept (RFC 9000 §9.4).
///
/// It is made only by [`check`](Self::check), which looks at the peer's
/// network address ([`PeerAddress`]); the fixed part compares the two
/// logical links by identity, so a policy that never checks one only ever
/// gets a new recovery layer.
#[derive(Clone, PartialEq, Eq)]
pub struct SameNetworkAddressChange<Lo, P> {
    from: LinkId<Lo, P>,
    to: LinkId<Lo, P>,
}

impl<Lo: Clone + Eq, P: PeerAddress + Clone + Eq> SameNetworkAddressChange<Lo, P> {
    /// The change from `from` to `to`, when this side's end is the same,
    /// the peer's ends differ, and both have the same network address, which
    /// both can state; `None` otherwise.
    pub fn check(from: &LinkId<Lo, P>, to: &LinkId<Lo, P>) -> Option<Self> {
        let same = from.local == to.local
            && from.peer != to.peer
            && same_network_address(&from.peer, &to.peer);
        same.then(|| Self {
            from: from.clone(),
            to: to.clone(),
        })
    }
}

impl<Lo, P> SameNetworkAddressChange<Lo, P> {
    /// The logical link the change is from.
    pub fn from(&self) -> &LinkId<Lo, P> {
        &self.from
    }

    /// The logical link the change is to.
    pub fn to(&self) -> &LinkId<Lo, P> {
        &self.to
    }

    /// Whether it is the change from `from` to `to`.
    pub(crate) fn is(&self, from: &LinkId<Lo, P>, to: &LinkId<Lo, P>) -> bool {
        self.from == *from && self.to == *to
    }

    /// The change back. The network addresses that are the same one way are
    /// the same the other way, as their equality is.
    pub(crate) fn reversed(self) -> Self {
        Self {
            from: self.to,
            to: self.from,
        }
    }
}

impl<Lo, P> fmt::Debug for SameNetworkAddressChange<Lo, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SameNetworkAddressChange")
            .finish_non_exhaustive()
    }
}

/// What [`MigrationPolicy::challenge_timing`] is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PathChallengeContext {
    /// Which PATH_CHALLENGE of the validation this is: 1 for the first. It
    /// counts anew for the validation of the path's ability to carry 1200
    /// bytes, and each time that goes on.
    pub attempt: u8,
    /// The probe timeout of the link path, when it has a recovery layer.
    pub path_pto: Option<Duration>,
    /// The probe timeout of the active link path.
    pub active_pto: Duration,
    /// The probe timeout of a new path, from the initial RTT (`kInitialRtt`,
    /// RFC 9002 §6.2.2).
    pub initial_pto: Duration,
}

/// When a PATH_CHALLENGE is sent again, and when path validation gives up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathChallengeTiming {
    /// How long after this challenge the next is sent, unless a response
    /// comes. The fixed part keeps it at least the link path's probe
    /// timeout (RFC 9000 §9.4, §8.2.1).
    pub resend_after: Duration,
    /// How long after its first challenge a validation gives up; taken at
    /// that challenge only. The validation of the path's ability to carry
    /// 1200 bytes goes on for as long again whenever a packet of at least
    /// that size was acknowledged in the meantime.
    pub abandon_after: Duration,
}

/// What [`MigrationPolicy::settling_for`] is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SettlingContext {
    /// The probe timeout of the link path that enters `Settling`.
    pub pto: Duration,
}

/// What [`MigrationPolicy::on_old_local_address`] is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct OldLocalAddressContext {
    /// Whether the packet's number is larger than any received on the
    /// active link path: a newer packet, not a delayed one (RFC 9000
    /// §9.6.2).
    pub newer: bool,
}

/// What becomes of a packet that arrived at a local end the active link
/// path moved away from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OldLocalAddressPacketHandling {
    /// It is dropped before its frames are handled.
    Drop,
    /// It is processed, and does not switch the active link path back.
    Process,
    /// It is processed and may switch back to a validated link path.
    /// As for the move to the preferred address, the packet must be
    /// non-probing and its number must exceed all those processed so far.
    ProcessAndMaySwitchBack,
}
/// The migration policy RFC 9000 recommends, version 1's default.
///
/// - It admits every link path, and keeps at most four candidates once the
///   new one is built and one `Settling` link path, so two once a switch
///   puts the active one in `Settling`: the oldest beyond these end,
///   except the fallbacks, which stay beside them.
///   `disable_active_migration` sent changes nothing: a peer rebound by a
///   NAT changes its address without migrating on purpose, and following it
///   keeps the connection (RFC 9000 §9).
/// - It switches at once, with the recovery layer of the active link path
///   when the network address is the same ([`SameNetworkAddressChange`])
///   and a new one otherwise.
/// - The first PATH_CHALLENGE is sent again after the link path's probe
///   timeout, or the one of a new path when it has none, and each one after
///   twice as long as the one before (RFC 9000 §9.4, §8.2.1); validation
///   gives up after three times the larger of the active link path's probe
///   timeout and the one of a new path (§8.2.4).
/// - A `Settling` link path keeps for three probe timeouts.
/// - Once the active link path left a local end, a newer packet that
///   arrives there is dropped (RFC 9000 §9.6.2 SHOULD), and a delayed one is
///   processed without switching back (MAY).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rfc9000MigrationPolicy;

impl Rfc9000MigrationPolicy {
    /// The candidates kept once a new one is built.
    const CANDIDATES: usize = 4;
    /// The `Settling` link paths kept when a new candidate is built.
    const SETTLING: usize = 1;
}

impl<Lo: Clone + Eq, P: PeerAddress + Clone + Eq, I: Copy + Ord> MigrationPolicy<Lo, P, I>
    for Rfc9000MigrationPolicy
{
    fn admit(&mut self, cx: &LinkPathAdmissionContext<'_, Lo, P, I>) -> LinkPathAdmission<Lo, P> {
        let mut end = Vec::new();
        let candidates = cx
            .link_paths
            .iter()
            .filter(|facts| facts.role == LinkPathRoleKind::Candidate)
            .count();
        // the new one is a candidate too
        oldest_beyond(
            cx.link_paths,
            |role| *role == LinkPathRoleKind::Candidate,
            (candidates + 1).saturating_sub(Self::CANDIDATES),
            &mut end,
        );
        let settling = cx
            .link_paths
            .iter()
            .filter(|facts| facts.role == LinkPathRoleKind::Settling)
            .count();
        oldest_beyond(
            cx.link_paths,
            |role| *role == LinkPathRoleKind::Settling,
            settling.saturating_sub(Self::SETTLING),
            &mut end,
        );
        LinkPathAdmission::Accept { end }
    }

    fn on_peer_moved(&mut self, cx: &PeerMovedContext<'_, Lo, P, I>) -> MigrationDecision<Lo, P> {
        let recovery = SameNetworkAddressChange::check(cx.from, cx.to)
            .map_or(SwitchRecovery::New, SwitchRecovery::Move);
        MigrationDecision {
            timing: SwitchTiming::Now,
            recovery,
        }
    }

    fn challenge_timing(&self, cx: &PathChallengeContext) -> PathChallengeTiming {
        let base = cx.path_pto.unwrap_or(cx.initial_pto);
        let doublings = u32::from(cx.attempt.saturating_sub(1));
        let resend_after = 1u32
            .checked_shl(doublings)
            .map_or(Duration::MAX, |factor| base.saturating_mul(factor));
        PathChallengeTiming {
            resend_after,
            abandon_after: cx.active_pto.max(cx.initial_pto).saturating_mul(3),
        }
    }

    fn settling_for(&self, cx: &SettlingContext) -> Duration {
        cx.pto.saturating_mul(3)
    }

    fn on_old_local_address(
        &mut self,
        cx: &OldLocalAddressContext,
    ) -> OldLocalAddressPacketHandling {
        if cx.newer {
            OldLocalAddressPacketHandling::Drop
        } else {
            OldLocalAddressPacketHandling::Process
        }
    }
}

/// Add to `end` the logical links of the `count` oldest link paths of
/// `link_paths` whose role `is` one of a kind, but no fallback.
fn oldest_beyond<Lo: Clone, P: Clone, I: Copy + Ord>(
    link_paths: &[LinkPathFacts<Lo, P, I>],
    is: impl Fn(&LinkPathRoleKind) -> bool,
    count: usize,
    end: &mut Vec<LinkId<Lo, P>>,
) {
    if count == 0 {
        return;
    }
    let mut kind: Vec<_> = link_paths
        .iter()
        .filter(|facts| is(&facts.role) && !facts.fallback)
        .collect();
    kind.sort_by_key(|facts| facts.since);
    end.extend(kind.into_iter().take(count).map(|facts| facts.link.clone()));
}

/// The connection migration of a logical path: its migration policy `M`,
/// and what the fixed part keeps across packets. `Lo` and `P` are the types
/// of the two ends of a link.
pub struct ConnectionMigration<M, Lo, P> {
    policy: M,
    /// An additional logical path has not yet activated its first link.
    opening: bool,
    /// The link path left last whose address is validated but which is not
    /// known to carry 1200 bytes, while the active one is not either: the
    /// first to revert to.
    address_fallback: Option<LeftLinkPath<Lo, P>>,
    /// The link path left last that is known to carry 1200 bytes, while the
    /// active one is not: the one to revert to when there is no
    /// `address_fallback`, or it cannot send, or after it.
    fallback: Option<Fallback<Lo, P>>,
    /// A link path whose own validation failed while it was a fallback, and
    /// which is that no more: it is to end.
    unusable_fallback: Option<LinkId<Lo, P>>,
    /// The link path the active one last changed from before its address was
    /// validated. It becomes a fallback when that is.
    left_unvalidated: Option<LeftLinkPath<Lo, P>>,
    /// The active link path whose validation failed while a switch waited
    /// for another's, with no fallback: the connection goes on until that
    /// one concludes, or the address of the link path left before it is
    /// validated and the connection reverts to that.
    failed_active: Option<LinkId<Lo, P>>,
    /// The change the recovery layer last moved by, kept to move it back
    /// when the switch reverts.
    moved: Option<SameNetworkAddressChange<Lo, P>>,
    /// The local end the active link path last moved away from.
    left_local: Option<Lo>,
    /// The link path of the packet being received, when the policy said it
    /// is processed without switching back.
    holds_back: Option<LinkId<Lo, P>>,
    /// Whether a switch to a link path may wait for its validation: set
    /// when one starts to, cleared when the link paths were looked at.
    may_await: bool,
    /// What the policy said of the packet of this number that arrived at a
    /// local end the active link path moved away from, over this link,
    /// before a link path was built for it: it is not asked again once the
    /// link path is there.
    answered: Option<(LinkId<Lo, P>, u64, OldLocalAddressPacketHandling)>,
    /// The path was abandoned in the current item: its send side, which
    /// holds this state, ends with the next structural change. Until then
    /// nothing switches (RFC 10069 §3.4).
    abandoned: bool,
    /// Whether this client follows the peer to a new address at the local
    /// end of one of the path's link paths, validating it before switching:
    /// `None` until the path's first link path started, which sets it from
    /// what its request said. A server, which follows the peer on every
    /// path, keeps it `Some(false)`.
    follows_peer: Option<bool>,
    /// Whether the current active link path (if any) has completed path validation.
    active_path_validated: bool,
    /// Epoch assigned to `AutoActivate` candidates.
    auto_activate_epoch: u64,
    /// Minimum epoch permitted to auto-activate upon validation.
    min_auto_activate_epoch: u64,
}

/// The link path a switch makes the active one leave, as it is before.
pub(crate) struct FormerValidation<Lo, P> {
    pub(crate) link: LinkId<Lo, P>,
    /// Whether its address is known valid.
    pub(crate) address_validated: bool,
    /// Whether no validation it needs itself is under way.
    pub(crate) validated: bool,
}

/// A link path the active one changed from.
#[derive(Clone)]
struct LeftLinkPath<Lo, P> {
    link: LinkId<Lo, P>,
    /// The change its recovery layer moved away by, if it did.
    moved: Option<SameNetworkAddressChange<Lo, P>>,
}

/// What there was to revert to before a switch.
pub(crate) struct FallbacksBefore<Lo, P> {
    address_fallback: Option<LeftLinkPath<Lo, P>>,
    fallback: Option<Fallback<Lo, P>>,
    left_unvalidated: Option<LeftLinkPath<Lo, P>>,
}

/// The link path left last that is known to carry 1200 bytes.
#[derive(Clone)]
struct Fallback<Lo, P> {
    left: LeftLinkPath<Lo, P>,
    /// Its own address was challenged again and did not answer. It is still
    /// the last one validated, which RFC 9000 §9.3.2 reverts to: there is no
    /// `address_fallback` then.
    challenge_failed: bool,
}

impl<M: Default, Lo, P> Default for ConnectionMigration<M, Lo, P> {
    fn default() -> Self {
        Self {
            policy: M::default(),
            opening: false,
            address_fallback: None,
            fallback: None,
            unusable_fallback: None,
            left_unvalidated: None,
            failed_active: None,
            moved: None,
            left_local: None,
            holds_back: None,
            may_await: false,
            answered: None,
            abandoned: false,
            follows_peer: None,
            active_path_validated: true,
            auto_activate_epoch: 0,
            min_auto_activate_epoch: 0,
        }
    }
}

impl<M, Lo, P> ConnectionMigration<M, Lo, P> {
    pub(super) fn for_additional_path() -> Self
    where
        M: Default,
    {
        Self {
            opening: true,
            active_path_validated: false,
            ..Self::default()
        }
    }

    /// The migration policy.
    pub fn policy(&self) -> &M {
        &self.policy
    }

    /// The logical link of the link path to revert to first, if there is one,
    /// while the active one is not validated, or not known to carry 1200
    /// bytes: the one left last whose address is validated but which is not
    /// known to carry 1200 bytes, or else the one left last that is known to.
    /// With the former there may be the latter as well, which comes after it;
    /// [`LinkPathFacts::fallback`] is set for both. When only the latter has a
    /// connection ID of the peer's to send with, the connection reverts to
    /// that one at once.
    pub fn fallback(&self) -> Option<&LinkId<Lo, P>> {
        self.fallbacks().next()
    }

    /// The logical links of the link paths to revert to, in that order: at
    /// most two.
    pub(crate) fn fallbacks(&self) -> impl Iterator<Item = &LinkId<Lo, P>> {
        let last = self.fallback.as_ref().map(|fallback| &fallback.left);
        self.address_fallback
            .iter()
            .chain(last)
            .map(|left| &left.link)
    }

    /// The link path `left`, known to carry 1200 bytes, is the last one the
    /// active one changed from: there is no other to revert to.
    fn keep_fallback(&mut self, left: LeftLinkPath<Lo, P>) {
        self.address_fallback = None;
        self.left_unvalidated = None;
        self.replace_fallback(Some(left));
    }

    /// The address of `left` is the last one validated, but it is not known
    /// to carry 1200 bytes: it is reverted to before the last that is, which
    /// is of no use if it did not answer its own challenge.
    fn keep_address_fallback(&mut self, left: LeftLinkPath<Lo, P>) {
        self.address_fallback = Some(left);
        self.left_unvalidated = None;
        self.drop_failed_fallback();
    }

    /// The active link path carries 1200 bytes, its address validated:
    /// there is nothing to revert to.
    pub(crate) fn drop_fallbacks(&mut self) {
        self.address_fallback = None;
        self.left_unvalidated = None;
        self.replace_fallback(None);
    }

    /// What there is to revert to, for [`Self::keep_reverting`] after a
    /// switch.
    pub(crate) fn fallbacks_before(&self) -> FallbacksBefore<Lo, P>
    where
        Lo: Clone,
        P: Clone,
    {
        FallbacksBefore {
            address_fallback: self.address_fallback.clone(),
            fallback: self.fallback.clone(),
            left_unvalidated: self.left_unvalidated.clone(),
        }
    }

    /// The active link path is now `to`, whose own validation is not
    /// complete. What there was to revert to stays, but for what the link
    /// path `former`, left last, takes the place of.
    pub(crate) fn keep_reverting(
        &mut self,
        before: FallbacksBefore<Lo, P>,
        to: &LinkId<Lo, P>,
        former: Option<FormerValidation<Lo, P>>,
    ) where
        Lo: Clone + PartialEq,
        P: Clone + PartialEq,
    {
        self.address_fallback = before.address_fallback.filter(|kept| kept.link != *to);
        self.fallback = before.fallback.filter(|kept| kept.left.link != *to);
        self.left_unvalidated = before.left_unvalidated.filter(|left| left.link != *to);
        let kept = self.fallback.as_ref().map(|kept| &kept.left.link);
        self.unusable_fallback
            .take_if(|link| kept == Some(&*link) || *link == *to);
        let Some(former) = former else {
            return;
        };
        let left = LeftLinkPath {
            moved: self
                .moved
                .clone()
                .filter(|moved| moved.is(&former.link, to)),
            link: former.link,
        };
        if former.validated {
            self.keep_fallback(left);
        } else if former.address_validated {
            self.keep_address_fallback(left);
        } else {
            self.left_unvalidated = Some(left);
        }
    }

    /// The address of `link`, not active, is validated, and its validation
    /// `complete`: if it is the link path left last, it is one to revert to.
    pub(crate) fn left_link_path_validated(&mut self, link: &LinkId<Lo, P>, complete: bool)
    where
        Lo: PartialEq,
        P: PartialEq,
    {
        if let Some(left) = self.left_unvalidated.take_if(|left| left.link == *link) {
            if complete {
                self.keep_fallback(left);
            } else {
                self.keep_address_fallback(left);
            }
        } else if complete
            && let Some(left) = self.address_fallback.take_if(|left| left.link == *link)
        {
            self.replace_fallback(Some(left));
        }
    }

    fn replace_fallback(&mut self, left: Option<LeftLinkPath<Lo, P>>) {
        let next = left.map(|left| Fallback {
            left,
            challenge_failed: false,
        });
        if let Some(former) = core::mem::replace(&mut self.fallback, next)
            && former.challenge_failed
        {
            self.unusable_fallback = Some(former.left.link);
        }
    }

    /// The challenge of the address of `link`, validated before, was not
    /// answered while that of the active link path is not validated. Whether
    /// `link` stays to be reverted to, its address being the last one
    /// validated (RFC 9000 §9.3.2).
    pub(crate) fn keep_failed_fallback(&mut self, link: &LinkId<Lo, P>) -> bool
    where
        Lo: PartialEq,
        P: PartialEq,
    {
        if self.address_fallback.is_none()
            && let Some(fallback) = &mut self.fallback
            && fallback.left.link == *link
        {
            fallback.challenge_failed = true;
            return true;
        }
        false
    }

    /// Another address is the last one validated: a fallback whose own
    /// validation failed is of no use any more.
    pub(crate) fn drop_failed_fallback(&mut self) {
        if self
            .fallback
            .as_ref()
            .is_some_and(|fallback| fallback.challenge_failed)
        {
            self.replace_fallback(None);
        }
    }

    /// The link path to end, being no fallback any more nor usable, taken.
    pub(crate) fn take_unusable_fallback(&mut self) -> Option<LinkId<Lo, P>> {
        self.unusable_fallback.take()
    }

    /// How the recovery layer goes back from `active` to `to`: the way it
    /// moved, if it moved between the two.
    fn recovery_back(&self, to: &LinkId<Lo, P>, active: &LinkId<Lo, P>) -> SwitchRecovery<Lo, P>
    where
        Lo: Clone + PartialEq,
        P: Clone,
    {
        let left = self.fallback.as_ref().map(|fallback| &fallback.left);
        self.address_fallback
            .iter()
            .chain(left)
            .filter_map(|left| left.moved.as_ref())
            .chain(&self.moved)
            .find(|moved| moved.is(to, active))
            .map_or(SwitchRecovery::New, |moved| {
                SwitchRecovery::Move(moved.clone().reversed())
            })
    }

    /// The active link path whose validation failed while a switch waited
    /// for another's, if one did.
    pub(crate) fn failed_active(&self) -> Option<&LinkId<Lo, P>> {
        self.failed_active.as_ref()
    }

    /// The validation of the active link path over `link` failed while a
    /// switch waited for another's, with no fallback; `None` once the
    /// connection switched away from it, whatever for, or is over.
    pub(crate) fn set_failed_active(&mut self, link: Option<LinkId<Lo, P>>) {
        self.failed_active = link;
    }

    /// A switch to a link path started to wait for its validation.
    pub(crate) fn switch_awaits(&mut self) {
        self.may_await = true;
    }

    /// Whether a switch to a link path may wait for its validation, which
    /// is then forgotten: the link paths are to be looked at.
    pub(crate) fn take_may_await(&mut self) -> bool {
        core::mem::take(&mut self.may_await)
    }

    /// The migration policy, to ask.
    pub(crate) fn policy_mut(&mut self) -> &mut M {
        &mut self.policy
    }

    /// The local end the active link path last moved away from, if it ever
    /// did: a server's original address once it moved to its preferred one.
    pub fn left_local(&self) -> Option<&Lo> {
        self.left_local.as_ref()
    }

    /// A link path of the path started; `follows_peer` is whether this
    /// client is to follow the peer to a new address on the path, which
    /// only the path's first link path sets.
    pub(crate) fn link_path_started(&mut self, follows_peer: bool) {
        self.follows_peer.get_or_insert(follows_peer);
    }

    /// Whether this client follows the peer to a new address at the local
    /// end of one of the path's link paths, validating it before switching
    /// to it: what the request for the path's first link path said in
    /// [`LinkPathStart::peer_address_may_change`](crate::kind::LinkPathStart::peer_address_may_change).
    /// Always `false` for a server.
    pub fn follows_peer(&self) -> bool {
        self.follows_peer == Some(true)
    }

    /// The path is abandoned: no switch, switch back or admission from
    /// now until the send side, with this state, ends.
    pub(crate) fn abandon(&mut self) {
        self.abandoned = true;
    }

    /// Whether this logical path has been marked abandoned on its send side.
    pub fn is_abandoned(&self) -> bool {
        self.abandoned
    }

    /// An active link path started on this logical path, so it is no longer
    /// waiting for its first active link path.
    pub(crate) fn note_active(&mut self) {
        self.opening = false;
    }

    /// Whether this logical path has not yet opened an active link path.
    pub(crate) fn is_opening(&self) -> bool {
        self.opening
    }

    /// Whether the current active link path (if any) has completed path validation.
    pub(crate) fn is_active_path_validated(&self) -> bool {
        self.active_path_validated
    }

    /// Records whether the current active link path has completed path validation.
    pub(crate) fn set_active_validated(&mut self, validated: bool) {
        self.active_path_validated = validated;
    }

    /// Assigns the epoch for a newly started `AutoActivate` candidate.
    ///
    /// Candidates on an unopened path or without a validated active link join
    /// the current epoch so concurrent probes race fairly; explicit or
    /// inbound migrations when a validated active link is already present
    /// advance both `auto_activate_epoch` and `min_auto_activate_epoch` to
    /// supersede earlier incomplete probes.
    pub(crate) fn assign_auto_activate_epoch(&mut self, has_validated_active: bool) -> u64 {
        if !self.opening && has_validated_active {
            self.advance_auto_activate_epoch();
        }
        self.auto_activate_epoch
    }

    /// Returns whether an `AutoActivate` candidate with `epoch` is still
    /// eligible to switch the active link path.
    pub(crate) fn allows_auto_activate(&self, epoch: u64) -> bool {
        epoch >= self.min_auto_activate_epoch
    }

    /// Advances the auto-activate epoch after an activation switch so losing
    /// or older candidates cannot hijack the newly active link path.
    pub(crate) fn advance_auto_activate_epoch(&mut self) {
        self.auto_activate_epoch += 1;
        self.min_auto_activate_epoch = self.auto_activate_epoch;
    }

    /// The link path over `link` ended: it is no longer a fallback, and a
    /// change of the recovery layer that involves it moves nothing back.
    pub(crate) fn link_path_ended(&mut self, link: &LinkId<Lo, P>) {
        self.address_fallback.take_if(|left| left.link == *link);
        self.fallback.take_if(|kept| kept.left.link == *link);
        if self.unusable_fallback.as_ref() == Some(link) {
            self.unusable_fallback = None;
        }
        self.left_unvalidated.take_if(|left| left.link == *link);
        if self.holds_back.as_ref() == Some(link) {
            self.holds_back = None;
        }
        if self.failed_active.as_ref() == Some(link) {
            self.failed_active = None;
        }
        let left = self.fallback.as_mut().map(|fallback| &mut fallback.left);
        let changes = [&mut self.address_fallback, &mut self.left_unvalidated]
            .into_iter()
            .flatten()
            .chain(left)
            .map(|left| &mut left.moved)
            .chain([&mut self.moved]);
        for change in changes {
            change.take_if(|moved| moved.from == *link || moved.to == *link);
        }
    }
}

impl<M, Lo, P> fmt::Debug for ConnectionMigration<M, Lo, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionMigration")
            .field("fallbacks", &self.fallbacks().count())
            .field("moved", &self.moved.is_some())
            .field("left_local", &self.left_local.is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AwaitingValidation<Lo, P> {
    PeerPacket {
        recovery: SwitchRecovery<Lo, P>,
        superseded: bool,
    },
    AutoActivate {
        epoch: Option<u64>,
    },
    /// The link path was validated after a later packet superseded the
    /// switch to it: nothing waits, but its address is the last one
    /// validated, to go to if that of the active link path fails.
    Standby,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AwaitingKind {
    None,
    Standby,
    PeerPacket { superseded: bool },
    AutoActivate(Option<u64>),
}

/// What connection migration keeps in a link path: when it entered its
/// role, and the answer of the migration policy that waits for its
/// validation. `Lo` and `P` are the types of the two ends of a link, `I` an
/// instant of the connection's clock.
pub struct LinkPathMigration<Lo, P, I> {
    /// `None` until the link path started.
    since: Option<I>,
    /// What waits for this link path's validation to complete.
    awaiting: Option<AwaitingValidation<Lo, P>>,
    last_new_ack_at: Option<I>,
    /// The largest number of the packets that opened on the link path.
    largest_received: Option<u64>,
    /// What the request for the link path said of its logical path in
    /// [`LinkPathStart::peer_address_may_change`](crate::kind::LinkPathStart::peer_address_may_change),
    /// which the path's migration state takes if this is its first link path.
    peer_address_may_change: bool,
    /// Whether a validation under way is one started for a switch away from
    /// the link path (RFC 9000 §9.3.3), and not the first it needs itself.
    revalidates: bool,
}

impl<Lo, P, I> Default for LinkPathMigration<Lo, P, I> {
    fn default() -> Self {
        Self {
            since: None,
            awaiting: None,
            last_new_ack_at: None,
            largest_received: None,
            peer_address_may_change: false,
            revalidates: false,
        }
    }
}

impl<Lo, P, I: Copy> LinkPathMigration<Lo, P, I> {
    /// When the link path entered its role, once it started.
    pub fn since(&self) -> Option<I> {
        self.since
    }

    /// The latest arrival time of an ACK that newly acknowledged a packet
    /// sent on this link path. Only ACKs processed while it is active count.
    /// This starts at `None` and stays with the link path when recovery moves.
    pub fn last_new_ack_at(&self) -> Option<I> {
        self.last_new_ack_at
    }

    pub(crate) fn record_new_ack(&mut self, at: I)
    where
        I: Ord,
    {
        self.last_new_ack_at = self.last_new_ack_at.max(Some(at));
    }

    /// Whether a switch to the link path waits for its validation.
    pub fn awaits_validation(&self) -> bool {
        !matches!(self.awaiting, None | Some(AwaitingValidation::Standby))
    }

    /// Returns what kind of validation wait is currently active on this link
    /// path, including the candidate epoch for `AutoActivate`.
    pub(crate) fn awaiting_kind(&self) -> AwaitingKind {
        match &self.awaiting {
            None => AwaitingKind::None,
            Some(AwaitingValidation::Standby) => AwaitingKind::Standby,
            Some(AwaitingValidation::PeerPacket { superseded, .. }) => AwaitingKind::PeerPacket {
                superseded: *superseded,
            },
            Some(AwaitingValidation::AutoActivate { epoch }) => AwaitingKind::AutoActivate(*epoch),
        }
    }

    /// The link path started at `now`, in the role it was built with.
    pub(crate) fn started(&mut self, now: I) {
        self.since.get_or_insert(now);
    }

    /// Whether the request for the link path said the peer's address on
    /// its logical path may change.
    pub(crate) fn peer_address_may_change(&self) -> bool {
        self.peer_address_may_change
    }

    /// The active link path is challenged for a switch away from it;
    /// `under_way` is whether a validation of it already was.
    pub(crate) fn challenged_for_switch(&mut self, under_way: bool) {
        self.revalidates |= !under_way;
    }

    /// Whether a validation of its address under way is not needed for the
    /// link path to be active: it was before that started.
    pub(crate) fn revalidates(&self) -> bool {
        self.revalidates
    }

    /// The link path entered a role at `now`; nothing waits for it.
    pub(crate) fn entered_role(&mut self, now: I) {
        self.since = Some(now);
        self.awaiting = None;
    }

    /// A switch to the link path waits for its validation, with `recovery`.
    pub(crate) fn await_validation(&mut self, recovery: SwitchRecovery<Lo, P>) {
        self.awaiting = Some(AwaitingValidation::PeerPacket {
            recovery,
            superseded: false,
        });
    }

    /// Even a superseded switch can rescue a failed active address.
    pub(crate) fn set_peer_superseded(&mut self, superseded: bool) {
        if let Some(AwaitingValidation::PeerPacket {
            superseded: prior, ..
        }) = &mut self.awaiting
        {
            *prior = superseded;
        }
    }

    /// Returns whether this link path is awaiting validation for automatic
    /// activation.
    pub(crate) fn is_auto_activate(&self) -> bool {
        matches!(self.awaiting, Some(AwaitingValidation::AutoActivate { .. }))
    }

    /// Binds the auto-activate epoch once the link path node has started.
    pub(crate) fn set_auto_activate_epoch(&mut self, epoch: u64) {
        if let Some(AwaitingValidation::AutoActivate { epoch: slot }) = &mut self.awaiting {
            *slot = Some(epoch);
        }
    }

    /// The switch to the link path that waited for its validation, which
    /// waits no more.
    pub(crate) fn take_awaiting(&mut self) -> Option<AwaitingValidation<Lo, P>> {
        self.awaiting.take()
    }

    /// Clears only what a peer's packet left waiting or standing by,
    /// preserving any explicit or candidate `AutoActivate` intent.
    pub(crate) fn clear_peer_awaiting(&mut self) {
        if matches!(
            self.awaiting,
            Some(AwaitingValidation::PeerPacket { .. } | AwaitingValidation::Standby)
        ) {
            self.awaiting = None;
        }
    }

    /// The link path was validated although the switch to it had been
    /// superseded, the last of the path's to be.
    pub(crate) fn stand_by(&mut self) {
        self.awaiting = Some(AwaitingValidation::Standby);
    }

    /// Another address was validated since.
    pub(crate) fn clear_standby(&mut self) {
        self.awaiting
            .take_if(|awaiting| matches!(awaiting, AwaitingValidation::Standby));
    }

    /// The largest number of the packets that opened on the link path, and
    /// were no duplicates, once one did.
    pub fn largest_received(&self) -> Option<u64> {
        self.largest_received
    }

    /// A packet numbered `number` opened on the link path, and is no
    /// duplicate.
    pub(crate) fn received(&mut self, number: u64) {
        self.largest_received = Some(self.largest_received.map_or(number, |l| l.max(number)));
    }
}

impl<Lo, P, I: fmt::Debug> fmt::Debug for LinkPathMigration<Lo, P, I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkPathMigration")
            .field("since", &self.since)
            .field("awaiting", &self.awaiting.is_some())
            .field("last_new_ack_at", &self.last_new_ack_at)
            .field("largest_received", &self.largest_received)
            .finish()
    }
}
