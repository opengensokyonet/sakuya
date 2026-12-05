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
//! when required ([`PathValidationClose`]). The fallback stays until the active link
//! path is known to carry 1200 bytes: an active link path that cannot
//! reverts to it, and the connection closes with NO_VIABLE_PATH when there
//! is none (RFC 9000 §8.2.4, §14). An active link path whose validation
//! fails while a switch waits for another's, with no fallback, keeps the
//! connection until that one concludes (§8.2.4). When the active link
//! path's validation sets the instant it gives up at, the fallback in
//! `Settling` keeps at least until then ([`hold_fallback`]).
//!
//! A switch to a link path whose address is not validated makes a
//! PATH_CHALLENGE due on it and on the link path it took over from (RFC
//! 9000 §9.3, §9.3.3), and so does a switch that waits for the validation of
//! its link path, on the active one; a switch back to a validated address
//! challenges neither.
use crate::role::LinkPathRoleChanged;

use crate::v1::state_choices::StateChoices;
use core::time::Duration;

use sakuya_link::{Link, LinkId};

use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::connection_id::ConnectionId;
use sakuya_wire_v1::transport_parameters::disable_active_migration::DisableActiveMigration;

use super::{
    ConnectionMigration, LinkPathAdmission, LinkPathAdmissionContext, LinkPathFacts,
    LinkPathMigration, MigrationPolicy, OldLocalAddressContext, OldLocalAddressPacketHandling,
    PeerMovedContext, SettlingContext, SwitchRecovery, SwitchTiming,
};
use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    component_event::Happened,
    role::LinkPathRole,
    v1::{
        MigrationPolicyOf,
        amplification::AddressValidation,
        connection_ids::{ConnectionIdsOf, LocalConnectionIdUsedByPeer},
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
pub struct LinkPathState<'a, Lo, P, I> {
    /// Its logical link.
    pub link: &'a LinkId<Lo, P>,
    /// Its role.
    pub role: LinkPathRole<I>,
    /// Whether the address of its logical link is validated.
    pub validation: AddressValidation,
    /// Its probe timeout when it has a recovery layer; `None` without one.
    pub pto: Option<Duration>,
}

impl<Lo, P, I> LinkPathState<'_, Lo, P, I> {
    fn validated(&self) -> bool {
        self.validation == AddressValidation::Validated
    }
}

/// A change of the active link path: to `to`, the former active one taking
/// the role `from` gives it, with the recovery layer `layer` says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Switch<Lo, P, I> {
    /// The logical link of the link path that becomes active.
    pub to: LinkId<Lo, P>,
    /// The logical link of the former active link path and its role from
    /// now on; `None` when there was none.
    pub from: Option<(LinkId<Lo, P>, LinkPathRole<I>)>,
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
    /// fallback and ends (RFC 9000 §9.3.2).
    Revert {
        /// The switch back to the fallback.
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
    /// The active link path's address failed validation with no validated
    /// address left to revert to: the connection closes silently,
    /// discarding its state without sending (RFC 9000 §9.3.2).
    Silently,
    /// The active link path cannot carry 1200 bytes, its address
    /// validated, and no fallback is left: the connection closes with
    /// NO_VIABLE_PATH (RFC 9000 §8.2.4, §14).
    NoViablePath,
}

impl<M, Lo: Clone + PartialEq, P: Clone> ConnectionMigration<M, Lo, P> {
    /// The policy's admission of a link path for a packet from
    /// `cx.link`: `None` to drop the datagram's packets; otherwise the
    /// logical links of the link paths to end first, which are among
    /// `cx.link_paths` and neither the active one nor the fallback.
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
                facts.link == *link
                    && !matches!(facts.role, LinkPathRole::Active)
                    && !facts.fallback
            })
        });
        end.dedup();
        Some(end)
    }

    /// A packet was processed on `arrival`; it is the non-probing packet of
    /// the highest number in its space when `moves`. `active` is the active
    /// link path, unless `arrival` is or none is; `awaits` says whether a
    /// switch to `arrival` already waits for its validation.
    ///
    /// A packet the policy said to process without switching back
    /// ([`OldLocalAddressPacketHandling::Process`])
    /// moves nothing. A link path at another local end than the active
    /// one's waits for its validation, with a new recovery layer, without
    /// asking the policy (RFC 9000 §9.6.2).
    #[allow(clippy::too_many_arguments)]
    pub fn on_processed<I: Copy>(
        &mut self,
        arrival: &LinkPathState<'_, Lo, P, I>,
        awaits: bool,
        active: Option<&LinkPathState<'_, Lo, P, I>>,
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
            || held_back
            || !matches!(
                arrival.role,
                LinkPathRole::Candidate | LinkPathRole::Settling(_)
            )
        {
            return MigrationStep::Stay;
        }
        let recovery = if arrival.validated() {
            // back to a validated address: the change the layer moved by,
            // the other way, if it was from here to the active one
            match (self.moved.take(), active) {
                (Some(moved), Some(active)) if moved.is(arrival.link, active.link) => {
                    SwitchRecovery::Move(moved.reversed())
                }
                _ => SwitchRecovery::New,
            }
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
            if decision.timing == SwitchTiming::AfterValidation {
                return MigrationStep::Await(decision.recovery);
            }
            decision.recovery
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
        validated: &LinkPathState<'_, Lo, P, I>,
        awaiting: Option<SwitchRecovery<Lo, P>>,
        active: Option<&LinkPathState<'_, Lo, P, I>>,
        initial_rtt: Option<Duration>,
        now: I,
        checked_add: impl Fn(I, Duration) -> Option<I>,
    ) -> MigrationStep<Lo, P, I>
    where
        M: MigrationPolicy<Lo, P, I>,
    {
        if matches!(validated.role, LinkPathRole::Active) {
            // the active link path is validated: nothing to revert to
            self.fallback = None;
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

    /// The path validation of `failed` gave up. `active` is the active link
    /// path, unless `failed` is; `fallback` is the fallback, when there is
    /// one.
    pub fn on_validation_failed<I: Copy>(
        &mut self,
        failed: &LinkPathState<'_, Lo, P, I>,
        fallback: Option<&LinkPathState<'_, Lo, P, I>>,
        now: I,
        checked_add: impl Fn(I, Duration) -> Option<I>,
    ) -> FailedValidation<Lo, P, I>
    where
        M: MigrationPolicy<Lo, P, I>,
    {
        if !matches!(failed.role, LinkPathRole::Active) {
            return FailedValidation::End(failed.link.clone());
        }
        let Some(fallback) = fallback else {
            return FailedValidation::NoFallback;
        };
        let recovery = match self.moved.take() {
            Some(moved) if moved.is(fallback.link, failed.link) => {
                SwitchRecovery::Move(moved.reversed())
            }
            _ => SwitchRecovery::New,
        };
        let switch = self.switch(fallback, Some(failed), recovery, None, now, checked_add);
        FailedValidation::Revert {
            switch,
            end: failed.link.clone(),
        }
    }

    /// The switch of the active link path from `from` to `to` with
    /// `recovery`, as the [parent module](super) says; the fallback and the
    /// change the layer moved by follow it.
    fn switch<I: Copy>(
        &mut self,
        to: &LinkPathState<'_, Lo, P, I>,
        from: Option<&LinkPathState<'_, Lo, P, I>>,
        recovery: SwitchRecovery<Lo, P>,
        initial_rtt: Option<Duration>,
        now: I,
        checked_add: impl Fn(I, Duration) -> Option<I>,
    ) -> Switch<Lo, P, I>
    where
        M: MigrationPolicy<Lo, P, I>,
    {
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
            self.fallback = None;
        } else if let Some(from) = from.filter(|from| from.validated()) {
            self.fallback = Some(from.link.clone());
        }
        if let Some(from) = from.filter(|from| from.link.local != to.link.local) {
            self.left_local = Some(from.link.local.clone());
        }
        self.moved = moved;
        let from = from.map(|from| {
            let role = match from.pto {
                Some(pto) if layer != SwitchLayer::Move => {
                    let settling = self.policy.settling_for(&SettlingContext { pto });
                    // an end past what the instant type represents is none:
                    // the link path settles until now
                    LinkPathRole::Settling(checked_add(now, settling).unwrap_or(now))
                }
                _ => LinkPathRole::Candidate,
            };
            (from.link.clone(), role)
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

/// When the fallback, `role`, is `Settling`, it keeps at least until
/// `until`, the instant the path validation of the active link path gives
/// up at, so that a failure still has it to revert to (RFC 9000 §9.3.2).
/// What happened, when the end moved.
#[must_use = "what happened is to be published in the lend"]
pub fn hold_fallback<I: Copy + Ord>(
    role: &mut LinkPathRole<I>,
    until: I,
) -> Option<Happened<LinkPathRoleChanged>> {
    match role {
        LinkPathRole::Settling(end) if *end < until => {
            *end = until;
            Some(Happened::new())
        }
        _ => None,
    }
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
    role: LinkPathRole<InstantOf<T>>,
    since: Option<InstantOf<T>>,
    awaits: bool,
    used: Option<ConnectionId>,
    validation: AddressValidation,
    pto: Option<Duration>,
}

impl<T: StateChoices> Gathered<T> {
    fn state(&self) -> LinkPathState<'_, LocalOf<T>, PeerOf<T>, InstantOf<T>> {
        LinkPathState {
            link: &self.link,
            role: self.role,
            validation: self.validation,
            pto: self.pto,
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
    let fallback = migration.fallback();
    let facts: Vec<_> = gathered
        .iter()
        .map(|each| LinkPathFacts {
            link: each.link.clone(),
            role: each.role,
            since: each.since.unwrap_or(now),
            validation: each.validation,
            fallback: fallback == Some(&each.link),
        })
        .collect();
    let active_used = gathered
        .iter()
        .find(|each| each.role == LinkPathRole::Active)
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
/// fallback once the step is decided.
struct SwitchEffects<Id> {
    challenge: bool,
    active: Option<Id>,
    fallback: Option<Id>,
    /// The timer granularity: how much longer than the instant the new
    /// active link path's validation gives up at the fallback keeps.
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
