//! The link binding: what a link driver's bind produces, and the two ways
//! it gives links.

use core::future::Future;

use crate::{BindingId, Link};

/// A link binding: the object a transport produces when it binds, and from
/// which links come.
///
/// A binding gives links in one or both of two ways, each a trait of its
/// own: it takes new links as peers appear ([`AcceptingLinkBinding`]), or
/// it sets up a link to a peer when asked ([`ConnectingLinkBinding`]). UDP
/// does both.
///
/// For the same two ends, as long as one link is alive, both ways give that
/// link, as clones of it; a caller that receives the same link from both
/// recognizes them as the same link by [`LinkId`](crate::LinkId).
///
/// A binding, its links and the driver that bound it have lifetimes of
/// their own. Dropping the last binding handle must stop accepting new
/// peers and release the backlog locally, without waiting for I/O or a
/// peer response. It leaves all links already handed out alive, including
/// links also present in the backlog. The transport must keep everything
/// those links need to send and receive. Use [`end`](Self::end) to end them
/// along with the binding.
///
/// # The end of a binding
///
/// A binding ends, and that is a thing of its own, apart from dropping it
/// and from [`accept`](AcceptingLinkBinding::accept) giving an error:
///
/// - It ends because the transport finds it can go on no longer, or
///   because its holder calls [`end`](Self::end). Dropping the binding does
///   not end it, and the links already given go on. An error of `accept`
///   alone does not end it either: it only means no more new links.
/// - When it ends, every link it gave ends, and the reason of each link's
///   end says that its binding ended, except that a link that had already
///   ended alone keeps its own reason: from then on their `recv` and `send`
///   return errors, as for any ended link. After it ends, `accept` and
///   `connect` return errors, and [`Link::connect_beside`] gives `None`.
/// - [`ended`](Self::ended) is how its user learns of it; the driver of a
///   binding has no event of its own for it.
pub trait LinkBinding {
    /// The links this binding gives.
    type Link: Link;
    /// Why a binding ended; the transport defines it. It is `Clone`, so
    /// that every call of [`ended`](Self::ended) gives the same one.
    type EndReason: Clone;
    /// The future of [`ended`](Self::ended); it borrows nothing, not even
    /// the binding.
    type Ended: Future<Output = Self::EndReason>;

    /// The identity of this binding, which every link it gives carries in
    /// its [`LinkId::binding`](crate::LinkId::binding).
    ///
    /// The transport takes it with [`BindingId::new`] when it binds and
    /// keeps it for the binding's life.
    fn id(&self) -> &BindingId;

    /// A future that is ready when the binding has ended, with the reason.
    ///
    /// Called after the end, the future is ready at once and gives the
    /// same reason. It borrows nothing: it may be kept after the binding
    /// is dropped, and then it is ready when the binding ends, if it does.
    fn ended(&self) -> Self::Ended;

    /// Ends the binding, as its holder asks: the end is complete when this
    /// returns, and takes no argument.
    ///
    /// When the binding has ended already, it does nothing: the reason
    /// stays the one that came first, whether the transport's or this
    /// holder's.
    fn end(&self);
}

/// A link binding that takes new links as peers appear.
///
/// Taking a link is not a transport handshake and not the start of a QUIC
/// connection: a link is a channel to a peer, and what arrives on it is
/// examined later.
pub trait AcceptingLinkBinding: LinkBinding {
    /// Why the binding gives no more new links.
    ///
    /// Transient failures are not reported through it: the transport
    /// handles them itself.
    type AcceptError;
    /// The future of one [`accept`](Self::accept): it borrows the binding.
    type Accept<'a>: Future<Output = Result<Self::Link, Self::AcceptError>> + 'a
    where
        Self: 'a;

    /// Take the next new link.
    ///
    /// - `Ok` gives a link the binding produced, as a rule because a
    ///   datagram arrived from a peer with no live link; it may be a link
    ///   that [`ConnectingLinkBinding::connect`] gave too. The datagram that
    ///   made the binding produce it is delivered by a [`recv`](Link::recv)
    ///   of the link, not by `accept`. A link given before any datagram
    ///   arrived, as a session can be, does not keep its first `recv`
    ///   pending forever: a datagram arrives or the link ends, so that its
    ///   user can wait for the first datagram before deciding whether to
    ///   keep the link.
    /// - `Err` means the binding gives no more new links. The links it gave
    ///   keep working.
    ///
    /// While nobody takes new links, the binding holds back the ones not
    /// yet taken up to a bound of its own, and drops datagrams from further
    /// new peers once that bound is reached.
    fn accept(&self) -> Self::Accept<'_>;
}

/// A link binding that sets up a link to a peer when asked.
pub trait ConnectingLinkBinding: LinkBinding {
    /// Where to connect to, in the form the binding chooses: for UDP, for
    /// example, the peer's address.
    type Remote;
    /// Why a link could not be set up. It includes that the binding has
    /// ended: after that, [`connect`](Self::connect) returns an error.
    type ConnectError;
    /// The future of one [`connect`](Self::connect): it borrows the binding.
    type Connect<'a>: Future<Output = Result<Self::Link, Self::ConnectError>> + 'a
    where
        Self: 'a;

    /// Set up a link to `remote`.
    ///
    /// On success, every datagram from that peer on this binding is
    /// delivered by the link given, as long as it is alive; when a link to
    /// it is alive already, that link is given.
    ///
    /// # Errors
    ///
    /// The link could not be set up, for the reason the binding gives.
    fn connect(&self, remote: Self::Remote) -> Self::Connect<'_>;
}
