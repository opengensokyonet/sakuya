//! The fixed part of connection migration: what it does with the answers of
//! the migration policy, as the [parent module](super) says.
//!
//! [`ConnectionMigration`] decides from the link paths' states alone: each
//! of its rules takes the states of the link paths involved and returns what
//! changes ([`MigrationStep`], [`FailedValidation`]). The receiving call
//! reads the states from the logical path, applies the result to its link
//! paths and queues the resulting structural requests.
//!
//! Path validation reports whether the address was validated, whether the
//! link path can carry 1200 bytes, or whether validation failed. When the
//! response returned over the challenged link path, the result carries its
//! RTT. The receiving call applies each conclusion and closes the connection
//! when required ([`PathValidationClose`]).
//!
//! Validation records reachability even when a later non-probing packet
//! superseded the peer's move (§9.3). Only the latest move takes effect,
//! unless the active address failed with no fallback or an additional path
//! has no active link path yet. Then the first waiting address validated
//! takes over and a newer move can still follow.
//! One validated before that failure stands by: should the active address
//! fail with no fallback, the connection goes to it, as to the address
//! validated last (§9.3.2).
//! A return to the previously validated active address cancels these
//! switches without cancelling an explicit request to activate a candidate.
//!
//! There are at most two fallbacks until the active link path is known to
//! carry 1200 bytes. The first is the link path left last whose address is
//! validated but whose ability to carry them is not: the connection reverts
//! to it, as to the address validated last (RFC 9000 §9.3.2). Its own
//! validation goes on, whether it is active again or not. The second is the
//! link path known to carry 1200 bytes that was left last. The connection
//! reverts to it when there is no first one, when the first one has no
//! connection ID of the peer's to send with, not even that of the failed one,
//! and this one does, and when the first one, active again, turns out not to
//! carry them. Once the first one is known to, it takes the place of the
//! second. An active link path that cannot carry 1200 bytes closes the
//! connection with NO_VIABLE_PATH when there is no fallback (§8.2.4, §14). One
//! whose validation fails while a switch waits for another's, with no
//! fallback, keeps the connection until that one concludes (§8.2.4), or until
//! the address of a link path left before it is validated, to which the
//! connection then reverts. When the active link path's validation sets the
//! instant it gives up at, the fallbacks in `Settling` keep at least until
//! then ([`hold_fallback`]), and until it does, however long its first
//! challenge waits to be sent.
//!
//! The second fallback is challenged too (§9.3.3), and a reversion to the
//! first changes nothing of that. When the challenge gives up, it ends,
//! unless its address is still the last one validated, which §9.3.2 reverts
//! to: there is no first fallback, and the active link path's address is not
//! validated either. It ends once one is.
//!
//! A link path left before its address is validated is a fallback once that
//! is, if no other was left since. One that was never validated itself does
//! not stay: it ends when its first validation gives up.
//!
//! A switch to a link path whose address is not validated makes a
//! PATH_CHALLENGE due on it and on the link path it took over from (RFC
//! 9000 §9.3, §9.3.3), and so does a switch that waits for the validation of
//! its link path, on the active one; a switch back to a validated address
//! challenges neither, and drops the challenge of that address still under
//! way, as does the peer coming back to the active link path before such a
//! switch: were it to give up, the connection would close for an address
//! that was validated and that the peer is at.
use crate::v1::state_choices::StateChoices;
use core::time::Duration;

use sakuya_link::{Link, LinkId};

use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::connection_id::ConnectionId;
use sakuya_wire_v1::transport_parameters::disable_active_migration::DisableActiveMigration;

use super::{
    AwaitingKind, ConnectionMigration, LeftLinkPath, LinkPathAdmission, LinkPathAdmissionContext,
    LinkPathFacts, LinkPathMigration, MigrationPolicy, OldLocalAddressContext,
    OldLocalAddressPacketHandling, PeerMovedContext, SettlingContext, SwitchRecovery, SwitchTiming,
};
use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    component_event::Happened,
    role::{LinkPathExpiryChanged, driver::LinkPathExpiry},
    send_strategy::LinkPathRoleKind,
    v1::{
        MigrationPolicyOf,
        amplification::AddressValidation,
        connection_ids::{LocalConnectionIdUsedByPeer, LocalHandshakeConnectionId},
        link::LinkFacts,
        parameters::LocalTransportParameters,
    },
};

/// This side's end of the links of the choices `T`.
type LocalOf<T> = <<T as ConnectionChoices>::Link as Link>::Local;
/// The peer's end of the links of the choices `T`.
type PeerOf<T> = <<T as ConnectionChoices>::Link as Link>::Peer;

/// The connection migration of a logical path of the choices `T`.
pub type ConnectionMigrationOf<T> =
    ConnectionMigration<MigrationPolicyOf<T>, LocalOf<T>, PeerOf<T>>;

/// What connection migration keeps in a link path of the choices `T`.
pub type LinkPathMigrationOf<T> = LinkPathMigration<LocalOf<T>, PeerOf<T>, InstantOf<T>>;

/// What the rules of connection migration are told of one link path.
#[derive(Debug, Clone, Copy)]
pub struct LinkPathState<'a, Lo, P> {
    /// Its logical link.
    pub link: &'a LinkId<Lo, P>,
    /// Its role.
    pub role: LinkPathRoleKind,
    /// Whether the address of its logical link is validated.
    pub validation: AddressValidation,
    /// Its probe timeout when it has a recovery layer; `None` without one.
    pub pto: Option<Duration>,
}

impl<Lo, P> LinkPathState<'_, Lo, P> {
    fn validated(&self) -> bool {
        self.validation == AddressValidation::Validated
    }
}

/// How the former active link path leaves the active role during a switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormerActive<Lo, P, I> {
    /// The logical link of the former active link path.
    pub link: LinkId<Lo, P>,
    /// When it stops settling, or `None` when it returns directly to
    /// `Candidate` (its recovery layer moved away or it had none).
    pub settling_until: Option<I>,
}

/// A change of the active link path: to `to`, the former active one leaving
/// as `from` says, with the recovery layer `layer` says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Switch<Lo, P, I> {
    /// The logical link of the link path that becomes active.
    pub to: LinkId<Lo, P>,
    /// The former active link path and its settling deadline, if any;
    /// `None` when there was no former active link path.
    pub from: Option<FormerActive<Lo, P, I>>,
    /// The recovery layer of the link path that becomes active.
    pub layer: SwitchLayer,
}

/// The recovery layer a link path that becomes active gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchLayer {
    /// The one it has: it was `Settling`.
    Keep,
    /// The former active link path's, moved by value.
    Move,
    /// A new one, which starts with `initial_rtt` as its RTT when given
    /// (RFC 9002 §6.2.2).
    New {
        /// The time from a PATH_CHALLENGE to its PATH_RESPONSE.
        initial_rtt: Option<Duration>,
    },
}

/// What a processed packet or a validation changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationStep<Lo, P, I> {
    /// Nothing.
    Stay,
    /// The switch to the link path waits for its validation, with the
    /// recovery layer the policy chose.
    Await(SwitchRecovery<Lo, P>),
    /// The active link path changes.
    Switch(Switch<Lo, P, I>),
}

/// What a path validation that gave up changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailedValidation<Lo, P, I> {
    /// The link path ends: no switch involves it, or one only waited for
    /// it.
    End(LinkId<Lo, P>),
    /// The active link path, whose validation failed, gives way to the
    /// fallback the connection reverts to, and ends (RFC 9000 §9.3.2).
    Revert {
        /// The switch back to that fallback.
        switch: Switch<Lo, P, I>,
        /// The logical link of the failed link path.
        end: LinkId<Lo, P>,
    },
    /// The active link path failed and no validated address is left to
    /// revert to: the connection closes silently, discarding its state
    /// without sending (RFC 9000 §9.3.2).
    NoFallback,
}

/// How the connection closes for what its path validations concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathValidationClose {
    /// The active link path's address failed validation, on the initial
    /// logical path, with no validated address left to revert to: the
    /// connection closes silently,
    /// discarding its state without sending (RFC 9000 §9.3.2).
    Silently,
    /// The active link path cannot carry 1200 bytes, its address
    /// validated, and no fallback is left: the connection closes with
    /// NO_VIABLE_PATH (RFC 9000 §8.2.4, §14).
    ///
    /// On a logical path other than the initial one, either failure
    /// ends here instead of closing the connection: the link path ends,
    /// and the connection's policy for losing its last usable path decides
    /// whether the connection goes on without it.
    NoViablePath,
}

impl<M, Lo: Clone + PartialEq, P: Clone> ConnectionMigration<M, Lo, P> {
    /// The policy's admission of a link path for a packet from
    /// `cx.link`: `None` to drop the datagram's packets; otherwise the
    /// logical links of the link paths to end first, which are among
    /// `cx.link_paths` and neither the active one nor a fallback.
    pub fn admit<I: Copy>(
        &mut self,
        cx: &LinkPathAdmissionContext<'_, Lo, P, I>,
    ) -> Option<Vec<LinkId<Lo, P>>>
    where
        M: MigrationPolicy<Lo, P, I>,
    {
        let LinkPathAdmission::Accept { mut end } = self.policy.admit(cx) else {
            return None;
        };
        end.retain(|link| {
            cx.link_paths.iter().any(|facts| {
                facts.link == *link && facts.role != LinkPathRoleKind::Active && !facts.fallback
            })
        });
        end.dedup();
        Some(end)
    }

    /// When `moves`, the packet processed on `arrival` has the highest
    /// number among non-probing packets in its space, and among all packets
    /// for a change of local end. `active` is the active
    /// link path, unless `arrival` is or none is; `awaits` says whether a
    /// switch to `arrival` already waits for its validation.
    ///
    /// A packet the policy said to process without switching back
    /// ([`OldLocalAddressPacketHandling::Process`])
    /// moves nothing. A link path at another local end than the active
    /// one's waits for its validation, with a new recovery layer, without
    /// asking the policy (RFC 9000 §9.6.2). On a path whose client
    /// [follows the peer](ConnectionMigration::follows_peer), a link path
    /// whose address is not validated waits for its validation too, whatever
    /// the policy says.
    #[allow(clippy::too_many_arguments)]
    pub fn on_processed<I: Copy>(
        &mut self,
        arrival: &LinkPathState<'_, Lo, P>,
        awaits: bool,
        active: Option<&LinkPathState<'_, Lo, P>>,
        moves: bool,
        peer_switched_local_id: bool,
        now: I,
        checked_add: impl Fn(I, Duration) -> Option<I>,
    ) -> MigrationStep<Lo, P, I>
    where
        M: MigrationPolicy<Lo, P, I>,
    {
        let held_back = self
            .holds_back
            .take()
            .is_some_and(|link| link == *arrival.link);
        if !moves
            || self.abandoned
            || held_back
            || !matches!(
                arrival.role,
                LinkPathRoleKind::Candidate | LinkPathRoleKind::Settling
            )
        {
            return MigrationStep::Stay;
        }
        let recovery = if arrival.validated() {
            // back to a validated address: the layer goes back the way it
            // moved, if it was from here to the active one
            active.map_or(SwitchRecovery::New, |active| {
                self.recovery_back(arrival.link, active.link)
            })
        } else if awaits {
            return MigrationStep::Stay;
        } else if let Some(active) = active {
            if active.link.local != arrival.link.local {
                // a server's preferred address: its validation and a
                // non-probing packet of a new largest number both come first
                // (RFC 9000 §9.6.2); the recovery state stays with the other
                // local end
                return MigrationStep::Await(SwitchRecovery::New);
            }
            let decision = self.policy.on_peer_moved(&PeerMovedContext {
                from: active.link,
                to: arrival.link,
                peer_switched_local_id,
                now,
            });
            // a client that follows the peer on this path validates the
            // new address first (RFC 9000 §9.3 lets a client not migrate)
            if decision.timing == SwitchTiming::AfterValidation || self.follows_peer() {
                return MigrationStep::Await(decision.recovery);
            }
            decision.recovery
        } else if self.opening || self.follows_peer() {
            // The first non-probing packet on an additional path is valid,
            // but the server must validate the peer before sending data
            // (RFC 10069 §3.1). There is no previous link to migrate from.
            return MigrationStep::Await(SwitchRecovery::New);
        } else {
            // with no active link path, nothing else is there to send on
            SwitchRecovery::New
        };
        MigrationStep::Switch(self.switch(arrival, active, recovery, None, now, checked_add))
    }

    /// The link path `validated` was validated; `awaiting` is the switch to
    /// it that waited for this, if one did, and `initial_rtt` the time from
    /// its PATH_CHALLENGE to the response, when the response came back over
    /// it. `active` is the active link path, unless `validated` is.
    pub fn on_validated<I: Copy>(
        &mut self,
        validated: &LinkPathState<'_, Lo, P>,
        awaiting: Option<SwitchRecovery<Lo, P>>,
        active: Option<&LinkPathState<'_, Lo, P>>,
        initial_rtt: Option<Duration>,
        now: I,
        checked_add: impl Fn(I, Duration) -> Option<I>,
    ) -> MigrationStep<Lo, P, I>
    where
        M: MigrationPolicy<Lo, P, I>,
    {
        if validated.role == LinkPathRoleKind::Active {
            // the active link path is validated: nothing to revert to
            self.drop_fallbacks();
            return MigrationStep::Stay;
        }
        if self.abandoned {
            return MigrationStep::Stay;
        }
        let Some(recovery) = awaiting else {
            return MigrationStep::Stay;
        };
        let state = LinkPathState {
            validation: AddressValidation::Validated,
            ..*validated
        };
        MigrationStep::Switch(self.switch(&state, active, recovery, initial_rtt, now, checked_add))
    }

    /// The path validation of `failed` gave up. `fallback` is the link path
    /// to revert to, when there is one: the
    /// [first](ConnectionMigration::fallback), or the other when only that one
    /// can send. When it is not known to carry 1200 bytes, what else there is
    /// to revert to stays.
    pub fn on_validation_failed<I: Copy>(
        &mut self,
        failed: &LinkPathState<'_, Lo, P>,
        fallback: Option<&LinkPathState<'_, Lo, P>>,
        now: I,
        checked_add: impl Fn(I, Duration) -> Option<I>,
    ) -> FailedValidation<Lo, P, I>
    where
        M: MigrationPolicy<Lo, P, I>,
    {
        if failed.role != LinkPathRoleKind::Active {
            return FailedValidation::End(failed.link.clone());
        }
        let Some(fallback) = fallback else {
            return FailedValidation::NoFallback;
        };
        let recovery = self.recovery_back(fallback.link, failed.link);
        // what stays when the first of two is active again, not known to
        // carry 1200 bytes
        let others = self
            .address_fallback
            .take_if(|left| left.link == *fallback.link)
            .map(|_| (self.fallback.take(), self.left_unvalidated.take()));
        let switch = self.switch(fallback, Some(failed), recovery, None, now, checked_add);
        if let Some((fallback, left_unvalidated)) = others {
            self.fallback = fallback;
            self.left_unvalidated = left_unvalidated;
        }
        self.set_active_validated(true);
        FailedValidation::Revert {
            switch,
            end: failed.link.clone(),
        }
    }

    /// The switch of the active link path from `from` to `to` with
    /// `recovery`, as the [parent module](super) says; the fallbacks and
    /// the change the layer moved by follow it.
    fn switch<I: Copy>(
        &mut self,
        to: &LinkPathState<'_, Lo, P>,
        from: Option<&LinkPathState<'_, Lo, P>>,
        recovery: SwitchRecovery<Lo, P>,
        initial_rtt: Option<Duration>,
        now: I,
        checked_add: impl Fn(I, Duration) -> Option<I>,
    ) -> Switch<Lo, P, I>
    where
        M: MigrationPolicy<Lo, P, I>,
    {
        self.opening = false;
        let has_layer = to.pto.is_some();
        let (layer, moved) = match recovery {
            _ if has_layer => (SwitchLayer::Keep, None),
            SwitchRecovery::Move(change)
                if from.is_some_and(|from| from.pto.is_some() && change.is(from.link, to.link)) =>
            {
                (SwitchLayer::Move, Some(change))
            }
            SwitchRecovery::Move(_) | SwitchRecovery::New => {
                (SwitchLayer::New { initial_rtt }, None)
            }
        };
        if to.validated() {
            self.drop_fallbacks();
        } else if let Some(from) = from.filter(|from| from.validated()) {
            self.keep_fallback(LeftLinkPath {
                link: from.link.clone(),
                moved: moved.clone(),
            });
        }
        // back on what was a fallback: it is active now
        self.unusable_fallback.take_if(|link| link == to.link);
        if let Some(from) = from.filter(|from| from.link.local != to.link.local) {
            self.left_local = Some(from.link.local.clone());
        }
        self.moved = moved;
        let from = from.map(|from| {
            let settling_until = match from.pto {
                Some(pto) if layer != SwitchLayer::Move => {
                    let settling = self.policy.settling_for(&SettlingContext { pto });
                    // an end past what the instant type represents is none:
                    // the link path settles until now
                    Some(checked_add(now, settling).unwrap_or(now))
                }
                _ => None,
            };
            FormerActive {
                link: from.link.clone(),
                settling_until,
            }
        });
        Switch {
            to: to.link.clone(),
            from,
            layer,
        }
    }
}

impl<M, Lo: Clone + PartialEq, P: Clone + PartialEq> ConnectionMigration<M, Lo, P> {
    pub(super) fn packet_on_current_or_answered_local(
        &mut self,
        link: &LinkId<Lo, P>,
        number: u64,
    ) -> Option<bool> {
        self.holds_back = None;
        if self.left_local.as_ref() != Some(&link.local) {
            return Some(true);
        }
        self.answered.take().and_then(|(over, answered, handling)| {
            (over == *link && answered == number).then(|| handle_old_local(self, link, handling))
        })
    }

    pub(super) fn opened_on_old_local<I>(
        &mut self,
        link: &LinkId<Lo, P>,
        number: u64,
        built: bool,
        largest: Option<u64>,
    ) -> bool
    where
        M: MigrationPolicy<Lo, P, I>,
    {
        let cx = OldLocalAddressContext {
            newer: largest.is_none_or(|largest| number > largest),
        };
        let handling = self.policy_mut().on_old_local_address(&cx);
        if !built && handling != OldLocalAddressPacketHandling::Drop {
            self.answered = Some((link.clone(), number, handling));
        }
        handle_old_local(self, link, handling)
    }
}

/// When a fallback's expiry is `Settling`, it keeps at least until
/// `until`, the instant the path validation of the active link path gives
/// up at, so that a failure still has it to revert to (RFC 9000 §9.3.2).
/// What happened, when the end moved.
#[must_use = "what happened is to be published in the lend"]
pub fn hold_fallback<I: Copy + Ord>(
    expiry: &mut LinkPathExpiry<I>,
    until: I,
) -> Option<Happened<LinkPathExpiryChanged>> {
    expiry.hold_settling_until(until)
}

/// A link path admitted for a packet from a new logical link: the link
/// paths to end before it is built, and whether the packet is sent to
/// another of this side's connection IDs than the peer last used on the
/// active link path. `Id` is the identity of a logical link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedLinkPath<Id> {
    /// The logical links of the link paths to end first.
    pub end: Vec<Id>,
    /// Whether the peer switched to another of this side's connection IDs.
    pub peer_switched_local_id: bool,
}

/// What the rules of connection migration read of a link path of a lend.
struct Gathered<T: StateChoices> {
    link: LinkIdOf<T>,
    role: LinkPathRoleKind,
    since: Option<InstantOf<T>>,
    awaits: AwaitingKind,
    used: Option<ConnectionId>,
    validation: AddressValidation,
    pto: Option<Duration>,
}

impl<T: StateChoices> Gathered<T> {
    fn state(&self) -> LinkPathState<'_, LocalOf<T>, PeerOf<T>> {
        LinkPathState {
            link: &self.link,
            role: self.role,
            validation: self.validation,
            pto: self.pto,
        }
    }

    pub(crate) fn is_awaiting<M, Lo, P>(&self, migration: &ConnectionMigration<M, Lo, P>) -> bool {
        match self.awaits {
            AwaitingKind::None | AwaitingKind::Standby => false,
            AwaitingKind::PeerPacket { .. } => true,
            AwaitingKind::AutoActivate(epoch) => {
                epoch.is_some_and(|e| migration.allows_auto_activate(e))
            }
        }
    }
}

fn admit_path<T: StateChoices>(
    migration: &mut ConnectionMigrationOf<T>,
    gathered: &[Gathered<T>],
    link: &LinkIdOf<T>,
    destination: ConnectionId,
    zero_length: bool,
    disabled: bool,
    now: InstantOf<T>,
) -> Option<AdmittedLinkPath<LinkIdOf<T>>>
where
    MigrationPolicyOf<T>: MigrationPolicy<LocalOf<T>, PeerOf<T>, InstantOf<T>>,
{
    if migration.abandoned {
        return None;
    }
    let facts: Vec<_> = gathered
        .iter()
        .map(|each| LinkPathFacts {
            link: each.link.clone(),
            role: each.role,
            since: each.since.unwrap_or(now),
            validation: each.validation,
            fallback: migration.fallbacks().any(|link| *link == each.link),
        })
        .collect();
    let active_used = gathered
        .iter()
        .find(|each| each.role == LinkPathRoleKind::Active)
        .and_then(|each| each.used);
    let peer_switched_local_id = !zero_length && active_used != Some(destination);
    let cx = LinkPathAdmissionContext {
        link,
        link_paths: &facts,
        local_disabled_active_migration: disabled,
        peer_switched_local_id,
        now,
    };
    Some(AdmittedLinkPath {
        end: migration.admit(&cx)?,
        peer_switched_local_id,
    })
}

#[doc(hidden)]
pub mod native;

/// What else a step of the rules does besides the roles and the recovery
/// layer: whether its link path's address is not validated, so that a
/// PATH_CHALLENGE becomes due on it and on the active link path (RFC 9000
/// §9.3, §9.3.3); the active link path, unless it is the step's; and the
/// fallbacks once the step is decided.
struct SwitchEffects<Id> {
    challenge: bool,
    active: Option<Id>,
    fallbacks: Vec<Id>,
    /// The timer granularity: how much longer than the instant the new
    /// active link path's validation gives up at a fallback keeps.
    granularity: Duration,
}

/// What becomes of the packet that arrived over `link` at a local end the
/// active link path moved away from, as the migration policy said: `false`
/// to drop it.
fn handle_old_local<M, Lo, P>(
    migration: &mut ConnectionMigration<M, Lo, P>,
    link: &LinkId<Lo, P>,
    handling: OldLocalAddressPacketHandling,
) -> bool
where
    LinkId<Lo, P>: Clone,
{
    match handling {
        OldLocalAddressPacketHandling::Drop => false,
        OldLocalAddressPacketHandling::Process => {
            migration.holds_back = Some(link.clone());
            true
        }
        OldLocalAddressPacketHandling::ProcessAndMaySwitchBack => true,
    }
}

// ---- the components ----
