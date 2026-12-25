//! The author-implemented deliverer

use sakuya_link::{Link, ReceivedDatagram};

use super::candidate::DatagramClaimCandidate;
use super::finish::{ReleaseUnclaimed, UnclaimedHandoff};

/// The capability a route entry offers for every datagram it matches.
///
/// A deliverer is bound to one route entry. For each datagram routed to that
/// entry it receives the datagram, borrowed, and one candidate, and copies
/// the bytes into its receiver's own storage, where the copy with its
/// arrival facts and the candidate makes one record: typically the receive
/// area of a [delivery queue](super::queue). Several deliverers may feed the
/// same receiver; a receiver shared by deliverers never merges their
/// candidates.
///
/// A deliverer only delivers. Whether a datagram belongs to the receiver is
/// mostly for the receiver to judge later, with state the deliverer cannot
/// reach; it then claims or drops the candidate. A deliverer that itself holds
/// all it takes to judge may do so as it delivers: it [takes the
/// decision](DatagramClaimCandidate::take_decision) out of the candidate
/// before it posts and claims after, or copies nothing and drops the
/// candidate. Candidates do not refer back to the deliverer.
///
/// A deliverer whose backend is no longer available copies nothing and drops
/// the candidate. There is no error path for this case.
///
/// The trait requires neither `Send`, `Sync` nor `'static`; thread constraints
/// apply where objects actually cross threads (see the [module
/// documentation](super#thread-constraints)). `Inner` is the owned datagram a
/// handoff takes over, and `L` the link datagrams arrive on.
pub trait DatagramDeliverer<Inner, L: Link> {
    /// What takes over a datagram that every candidate left, in the routing
    /// domain this deliverer serves.
    ///
    /// Every candidate of a datagram carries the handoff of its routing
    /// domain, so all deliverers registered in one domain share this type.
    /// The default, [`ReleaseUnclaimed`], suits every domain that never hands
    /// datagrams off; candidates are `Send` only if the handoff is.
    type Handoff: UnclaimedHandoff<Inner> = ReleaseUnclaimed;

    /// Copies `datagram` into the receiver's storage, with `candidate`.
    ///
    /// Routing calls it on the receive loop that lent the datagram, while
    /// the link's buffer is still borrowed; the borrow ends when this
    /// returns. It is synchronous and must not wait. Delivery completes when
    /// this returns; it does not mean the datagram was processed. A deliverer
    /// that can no longer accept deliveries, or whose storage is full, copies
    /// nothing and drops the candidate.
    ///
    /// A datagram that begins with a short header was not checked for a
    /// stateless reset. The deliverer checks one that no receiver will open,
    /// and the receiver one whose first packet does not open
    /// ([`DatagramRouter::route`](crate::route::router::DatagramRouter::route)).
    fn deliver(
        &self,
        datagram: &ReceivedDatagram<&[u8], L>,
        candidate: DatagramClaimCandidate<Inner, L::Local, Self::Handoff>,
    );
}
