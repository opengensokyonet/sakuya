//! What a link path does: initial role, active-link tracking, role derivation,
//! and role/expiry change events.

#[cfg(feature = "test-util")]
pub mod driver;
#[cfg(not(feature = "test-util"))]
pub(crate) mod driver;

use nitori_driver::{
    component::{ArgsOf, Build, Component, Part, PartList},
    driver::ExternalAuthority,
    id::Numbered,
    need::{Pos, View},
    react::ReactionPoint,
};
use nitori_hetero::list::List0;

use crate::{
    clock::ConnectionChoices, component_event::ComponentEvent, kind, layer::LinkPath,
    send_strategy::LinkPathRoleKind, share::LogicalPathKeys, start::PartStarts,
};

/// The initial role requested for a newly added link path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkPathInitialRole {
    /// Start as the logical path's active link path.
    Active,
    /// Start as a candidate link path.
    Candidate {
        /// Whether validating this candidate automatically switches the
        /// logical path's active link path to it.
        activate_on_validation: bool,
    },
}

impl LinkPathInitialRole {
    /// Whether this link path starts as the active link path.
    pub fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Whether validating this candidate automatically activates it.
    pub fn activates_on_validation(self) -> bool {
        matches!(
            self,
            Self::Candidate {
                activate_on_validation: true,
            }
        )
    }

    /// The initial role as the send strategy sees it.
    pub fn initial_kind(self) -> LinkPathRoleKind {
        match self {
            Self::Active => LinkPathRoleKind::Active,
            Self::Candidate { .. } => LinkPathRoleKind::Candidate,
        }
    }
}

/// The unique active link path of a logical path's send side, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveLinkPath<Id>(Option<ActiveLink<Id>>);

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveLink<Id> {
    id: Id,
    // The active planner's last observation, shared with other senders.
    supports_minimum: bool,
}

/// Whether the send side has an active link that can carry ordinary packets.
#[doc(hidden)]
pub fn has_usable_active_link<Id>(active: &ActiveLinkPath<Id>) -> bool {
    active.0.as_ref().is_some_and(|link| link.supports_minimum)
}

impl<Id> Default for ActiveLinkPath<Id> {
    fn default() -> Self {
        Self(None)
    }
}

impl<Id> ActiveLinkPath<Id> {
    /// Return true only when ordinary packets must stop on this link.
    pub(crate) fn note_minimum(&mut self, supported: bool) -> bool {
        let Some(link) = &mut self.0 else {
            return false;
        };
        if link.supports_minimum == supported {
            return false;
        }
        link.supports_minimum = supported;
        !supported
    }

    /// The active link path's link identifier, if there is one.
    pub fn link(&self) -> Option<&Id> {
        self.0.as_ref().map(|link| &link.id)
    }

    /// Whether `id` is the current active link path.
    pub fn is_active(&self, id: &Id) -> bool
    where
        Id: PartialEq,
    {
        self.link() == Some(id)
    }

    test_util_pub! {
        /// Set the active link path.
        pub fn set(&mut self, link: Option<Id>) {
            // The new link does not inherit the previous one's limits.
            self.0 = link.map(|id| ActiveLink { id, supports_minimum: true });
        }
    }

    test_util_pub! {
        /// Clear the active link path if it currently names `id`.
        pub fn clear_if(&mut self, id: &Id) -> bool
        where
            Id: PartialEq,
        {
            if self.link() == Some(id) {
                self.0 = None;
                true
            } else {
                false
            }
        }
    }
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct ActiveLinkPath;

    #[derive(nitori_driver::id::Numbered)]
    pub struct ActiveLinkPathChanged;

    #[derive(nitori_driver::id::Numbered)]
    pub struct LinkPathExpiryChanged;
}

impl<Id> Numbered for ActiveLinkPath<Id> {
    type Number = <number::ActiveLinkPath as Numbered>::Number;
}

impl<Id> ExternalAuthority for ActiveLinkPath<Id> {
    type Authority = crate::SakuyaAuth;
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, P> Build<O, L, kind::SendSide<T, P>> for ActiveLinkPath<crate::clock::LinkIdOf<T>>
where
    O: Part<L>,
    L: PartList<L>,
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
    fn build<I: Pos>(
        _: &mut crate::start::InitialSendSideStartOf<T, P>,
        _: &O::Args,
        _: &ArgsOf<L>,
        _: View<'_, List0, I>,
    ) -> Self {
        Self(None)
    }
}

#[nitori_driver::export_needs(export)]
impl<O, L, T, P> Component<O, L, kind::SendSide<T, P>> for ActiveLinkPath<crate::clock::LinkIdOf<T>>
where
    O: Part<L>,
    L: PartList<L>,
    T: ConnectionChoices,
    P: LogicalPathKeys + PartStarts<T, P> + 'static,
{
}

/// The active link path of a logical path changed while the connection was
/// open (via switching or path abandonment).
#[derive(Debug)]
pub struct ActiveLinkPathChanged;

impl ComponentEvent for ActiveLinkPathChanged {
    type Layer = LinkPath;
}

impl Numbered for ActiveLinkPathChanged {
    type Number = <number::ActiveLinkPathChanged as Numbered>::Number;
}

impl ReactionPoint for ActiveLinkPathChanged {
    type Payload<'a> = ();
}

/// A link path's expiry deadline changed (entered settling, extended fallback
/// settling, cleared settling, or entered closing/draining).
#[derive(Debug)]
pub struct LinkPathExpiryChanged;

impl ComponentEvent for LinkPathExpiryChanged {
    type Layer = LinkPath;
}

impl Numbered for LinkPathExpiryChanged {
    type Number = <number::LinkPathExpiryChanged as Numbered>::Number;
}

impl ReactionPoint for LinkPathExpiryChanged {
    type Payload<'a> = ();
}

/// Derive a link path's role purely from structural node presence, the active
/// link path record, and whether the link path has a settling/closing deadline.
pub fn derive_link_path_role<Id: PartialEq>(
    link: &Id,
    active_link: Option<&Id>,
    has_send_side: bool,
    has_recovery: bool,
    has_expiry: bool,
    open_alive: bool,
    before_draining_alive: bool,
) -> LinkPathRoleKind {
    if !before_draining_alive {
        LinkPathRoleKind::Draining
    } else if !open_alive {
        if has_send_side {
            LinkPathRoleKind::Closing
        } else {
            LinkPathRoleKind::Draining
        }
    } else if has_send_side && active_link == Some(link) {
        LinkPathRoleKind::Active
    } else if has_recovery && has_expiry {
        LinkPathRoleKind::Settling
    } else {
        LinkPathRoleKind::Candidate
    }
}
