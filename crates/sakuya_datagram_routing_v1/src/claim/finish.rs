//! What becomes of a datagram that every candidate left
//!
//! Each datagram uses one of two finish policies, chosen by the routing
//! context (see the [module documentation](super#finish-policies)). Under the
//! on-unclaimed policy, the last candidate to decide, when none claimed,
//! passes the reflow copy of the datagram to an [`UnclaimedHandoff`]. The handoff type is fixed per routing domain as
//! [`DatagramDeliverer::Handoff`](super::deliverer::DatagramDeliverer::Handoff),
//! because every candidate of a datagram carries it; a domain that never hands
//! datagrams off uses [`ReleaseUnclaimed`], which cannot be constructed.

/// Takes over a datagram that no candidate claimed.
///
/// The last candidate to decide calls it synchronously, and it may be
/// anywhere downstream: in a connection loop, a cancelled future or a
/// dropped record. It must
/// only move the datagram, with whatever routing context it carries, to an
/// outside capability; the next lookup, preparation or delivery must not run
/// on the current call stack. The signature cannot prove this; it is the
/// contract of the implementation.
///
/// Every `FnOnce(Inner)` is a handoff. The handoff needs no `Send` bound of its
/// own: candidates of a datagram are `Send` exactly when their handoff is, so
/// a routing domain shared between threads uses a `Send` handoff and a domain
/// used on one thread can use any.
pub trait UnclaimedHandoff<Inner> {
    /// Takes over the unclaimed datagram.
    fn hand_off(self, datagram: Inner);

    /// Whether the handoff accepts a reflow copy of a datagram of `len`
    /// bytes. It is asked once, under the on-unclaimed policy, before the
    /// copy is made, so that a handoff that bounds what it holds can
    /// decline and no copy is made. The default accepts every copy.
    ///
    /// It runs while routing may be within an access of its index, as the
    /// preparation of the candidates does: it must not call back into
    /// routing, wait or run other author code.
    ///
    /// When it declines, no copy exists: candidates decide as usual, and if
    /// none claims, [`copy_refused`](Self::copy_refused) is called instead
    /// of [`hand_off`](Self::hand_off).
    fn admit_copy(&mut self, len: usize) -> bool {
        let _ = len;
        true
    }

    /// Takes the place of [`hand_off`](Self::hand_off) when no candidate
    /// claimed the datagram and the handoff declined its copy
    /// ([`admit_copy`](Self::admit_copy)): nothing is left to take over.
    /// The same rules as for `hand_off` apply to where it is called from.
    /// The default does nothing.
    fn copy_refused(self)
    where
        Self: Sized,
    {
        // nothing to take over
    }
}

impl<Inner, Handoff: FnOnce(Inner)> UnclaimedHandoff<Inner> for Handoff {
    fn hand_off(self, datagram: Inner) {
        self(datagram);
    }
}

/// The handoff of a routing domain that releases every unclaimed datagram.
///
/// It has no values: datagrams of such a domain always use the last-takes
/// policy, under which nothing is copied for a handoff.
#[derive(Debug)]
pub enum ReleaseUnclaimed {}

impl<Inner> UnclaimedHandoff<Inner> for ReleaseUnclaimed {
    fn hand_off(self, _datagram: Inner) {
        match self {}
    }
}
