//! Which link paths carry the content of any active link path.
//!
//! Content for any active link path (`AnyActiveLinkPath`) goes to one of
//! the active link paths, but not to every one alike. The link paths are
//! sorted into three tiers, and only those of the highest tier that has any
//! carry that content:
//!
//! 1. active, regular ([`LinkPathPreference::Regular`]) and not stalled;
//! 2. active, on standby ([`LinkPathPreference::Standby`]) and not stalled;
//! 3. active.
//!
//! A link path that is stalled ([`DatagramLimits::is_stalled`]) is only in
//! the last tier. A regular link path that merely has no room, because its
//! window is full or pacing holds it, is not stalled: it keeps its tier, and
//! a standby link path does not take its place. A link path that does not
//! carry still plans what the driver's own components have to send on it, as
//! the acknowledgments and the probes of the link path.
//!
//! What a link path's planner learns of its preference and its limits it
//! tells the core when it plans (`RankedLinkPathSendPlanner::tell_standing`);
//! what its role does, and its end, the core learns in place. Each of them
//! can change which link paths carry, and the link paths that begin to carry
//! then must be woken if they wait: those that wait in the zone of the
//! intake here, those that wait with the publisher by marking them, which
//! the sending call that asks the publisher for the change
//! (`SendIntentPublisher::take_plan_change`) takes on; the link paths of
//! the connection that wait are woken by the driver where the core alone is
//! lent, as when a role changes or a link path ends.

use core::sync::atomic::Ordering;

use smallvec::SmallVec;

use super::{
    DatagramLimits, LinkPathPreference, LinkPathRoleKind, RankedLinkPathSendPlanner,
    RankedSendPublisher, RankedSendStrategy, SendStrategyTypes, lock,
};

/// The serials of the link paths that carry, in the order the link paths
/// began.
pub(super) type Carriers = SmallVec<[u64; 4]>;

/// The tier of an active link path, the earlier ones before the later:
/// the link paths of the earliest tier that has any carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Tier {
    /// Regular and not stalled.
    Regular,
    /// On standby and not stalled.
    Standby,
    /// Stalled, whatever its preference.
    Stalled,
}

fn tier<L>(entry: &super::LinkPathEntry<L>) -> Tier {
    if entry.stalled {
        Tier::Stalled
    } else {
        match entry.preference {
            LinkPathPreference::Regular => Tier::Regular,
            LinkPathPreference::Standby => Tier::Standby,
        }
    }
}

impl<I: SendStrategyTypes> RankedSendStrategy<I> {
    /// The link paths that carry the content of `AnyActiveLinkPath` now.
    fn carrying(&self) -> impl Iterator<Item = u64> + '_ {
        let active = || {
            self.link_paths
                .iter()
                .filter(|entry| entry.role == LinkPathRoleKind::Active)
        };
        let best = active().map(tier).min();
        active()
            .filter(move |entry| Some(tier(entry)) == best)
            .map(|entry| entry.serial)
    }

    /// The serials of the link paths that carry now.
    pub(super) fn carrying_serials(&self) -> Carriers {
        self.carrying().collect()
    }

    /// Whether the link path of `serial` carries the content of
    /// `AnyActiveLinkPath` now.
    pub(super) fn carries(&self, serial: u64) -> bool {
        self.carrying().any(|carrier| carrier == serial)
    }

    /// What decides which link paths carry may have changed, from the
    /// carriers `before` to what they are now. Each link path is told
    /// whether it carries, where it waits as well. When the carriers did
    /// change, the datagram room is changed, and the link paths that now
    /// carry and wait are woken, but for the one of `changer`, which plans
    /// next or is the driver's to wake: those that wait in the zone of the
    /// intake, and those that wait with `published`, if it is lent, are
    /// marked.
    pub(super) fn carriers_changed(
        &self,
        before: &[u64],
        published: Option<&mut RankedSendPublisher<I>>,
        changer: u64,
    ) {
        let after = self.carrying_serials();
        for entry in &self.link_paths {
            entry
                .carrying
                .store(after.contains(&entry.serial), Ordering::Release);
        }
        let changed = before != after.as_slice();
        let begins =
            |serial: u64| serial != changer && after.contains(&serial) && !before.contains(&serial);
        let mut woken = Vec::new();
        if let Some(shared) = &self.shared {
            let mut waits = lock(&shared.zone.waits);
            if changed {
                waits.changes = waits.changes.wrapping_add(1);
            }
            for wait in &mut waits.link_paths {
                wait.accepts = after.contains(&wait.serial);
                if changed && begins(wait.serial) {
                    woken.extend(wait.waker.take());
                }
            }
        }
        if let Some(published) = published {
            for wait in &mut published.waits {
                wait.wait.accepts = after.contains(&wait.serial);
                if changed && wait.waiting && begins(wait.serial) {
                    wait.marked = true;
                    published.plan_change = true;
                }
            }
        }
        if changed {
            self.room_watch.changed();
        }
        // woken after the zone is let go
        for waker in woken {
            waker.wake();
        }
    }
}

impl<I: SendStrategyTypes> RankedLinkPathSendPlanner<I> {
    /// The link path plans with `preference` of what the driver gathered
    /// and with the limits it was told: the core is told, and the other
    /// link paths that begin to carry are woken.
    pub(super) fn tell_standing(
        &self,
        core: &mut RankedSendStrategy<I>,
        published: &mut RankedSendPublisher<I>,
        preference: LinkPathPreference,
    ) {
        let stalled = self.limits.as_ref().is_some_and(DatagramLimits::is_stalled);
        let Some(at) = core
            .link_paths
            .iter()
            .position(|entry| entry.serial == self.serial)
        else {
            return;
        };
        let entry = &core.link_paths[at];
        if entry.preference == preference && entry.stalled == stalled {
            return;
        }
        let before = core.carrying_serials();
        let entry = &mut core.link_paths[at];
        entry.preference = preference;
        entry.stalled = stalled;
        core.carriers_changed(&before, Some(published), self.serial);
    }
}
