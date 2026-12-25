//! Registering the stateless reset tokens of the peer's connection IDs for
//! detection ([RFC 9000 §10.3.1]).
//!
//! [RFC 9000 §10.3.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-10.3.1

use core::fmt;

use sakuya_datagram_routing_v1::route::reset::StatelessResetTokens;
use sakuya_wire_v1::connection_id::StatelessResetToken;

/// Registers a stateless reset token so that a stateless reset carrying it
/// is detected, for the peer and target of one link path.
///
/// Whoever lends it has already chosen which peer the token applies to and
/// what a detected reset resets; the strategy only hands over the token and
/// keeps what it gets back. Dropping the registration revokes it.
pub trait ResetTokenRegistrar {
    /// Keeps the token registered until it is dropped.
    type Registration;

    /// Registers `token`.
    fn register(&mut self, token: StatelessResetToken) -> Self::Registration;
}

/// What a connection holds to register reset tokens: it makes the
/// [`ResetTokenRegistrar`] of each link path, for the link's peer and the
/// target a detected reset resets.
pub trait ResetTokenRegistry<Peer, Target> {
    /// The registrar of one link path.
    type Registrar: ResetTokenRegistrar;

    /// The registrar of a link path whose link's peer is `peer`, for
    /// resets of `target`.
    fn registrar(&self, peer: &Peer, target: &Target) -> Self::Registrar;

    /// The target `tail`, the last bytes of a datagram from `peer`, resets,
    /// if it is a token registered for that peer. The caller runs it.
    ///
    /// Routing gives a connection the datagrams with a short header of its
    /// connection IDs unchecked; the connection checks one when its first
    /// packet does not open (RFC 9000 §10.3.1). It is compared with every
    /// token of the peer, in constant time for each, so the target can be
    /// another connection's.
    fn target_reset_by(&self, peer: &Peer, tail: &StatelessResetToken) -> Option<Target>;
}

/// Routing's table of tokens, shared with the router that detects resets:
/// each link path's registrar registers in it for its peer.
impl<Peer: Clone, Target: Clone, Tokens: StatelessResetTokens<Peer, Target>>
    ResetTokenRegistry<Peer, Target> for Tokens
{
    type Registrar = PeerGroupedResetTokenRegistrar<Tokens, Peer, Target>;

    fn registrar(&self, peer: &Peer, target: &Target) -> Self::Registrar {
        PeerGroupedResetTokenRegistrar::new(self.clone(), peer.clone(), target.clone())
    }

    fn target_reset_by(&self, peer: &Peer, tail: &StatelessResetToken) -> Option<Target> {
        self.detect_from(tail, peer)
            .map(|target| Target::clone(&target))
    }
}

/// Registers tokens in routing's table of [`StatelessResetTokens`], which
/// groups them by the peer they apply to, for one peer and one target.
///
/// The same token registered twice for one peer through two link paths is
/// two registrations; a detected reset finds the first, and each is revoked
/// on its own.
pub struct PeerGroupedResetTokenRegistrar<Tokens, Peer, Target> {
    tokens: Tokens,
    peer: Peer,
    target: Target,
}

impl<Tokens, Peer, Target> PeerGroupedResetTokenRegistrar<Tokens, Peer, Target> {
    /// Registers in `tokens` for datagrams from `peer`, resetting `target`.
    pub fn new(tokens: Tokens, peer: Peer, target: Target) -> Self {
        Self {
            tokens,
            peer,
            target,
        }
    }
}

impl<Tokens, Peer, Target> ResetTokenRegistrar
    for PeerGroupedResetTokenRegistrar<Tokens, Peer, Target>
where
    Tokens: StatelessResetTokens<Peer, Target>,
    Peer: Clone,
    Target: Clone,
{
    type Registration = Tokens::Registration;

    fn register(&mut self, token: StatelessResetToken) -> Self::Registration {
        self.tokens
            .register(self.peer.clone(), token, self.target.clone())
    }
}

impl<Tokens, Peer, Target> fmt::Debug for PeerGroupedResetTokenRegistrar<Tokens, Peer, Target> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerGroupedResetTokenRegistrar")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
