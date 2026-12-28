//! The link: a channel that keeps message boundaries.

use core::{
    fmt,
    future::Future,
    hash::Hash,
    num::NonZeroUsize,
    ops::{Add, DerefMut},
    time::Duration,
};

use bytes::BytesMut;

use crate::LinkId;

/// The smallest maximum datagram size QUIC allows, in bytes (RFC 9000
/// §14): the default of a link's datagram size conclusion and its floor.
pub const MIN_DATAGRAM_SIZE: usize = 1200;

/// A link: sends and receives whole messages between this side and one
/// peer, one UDP datagram per message.
///
/// A clone is another handle to the same link, with the same [`LinkId`];
/// cloning is cheap, and dropping a clone does not close the link. Dropping
/// every clone closes it, and there is no other way to close it: a
/// transport implementation keeps no clone of a link it has handed out.
/// Each clone has a wait state of its own.
///
/// Two things hold of every link:
///
/// - each datagram it sends goes from its local end to its peer, and each
///   it receives is one that its peer sent to its local end;
/// - while it is alive, the datagrams its peer sends to its local end are
///   delivered by this link alone: the transport does not let another
///   binding take them.
///
/// Besides carrying messages, a link states a few facts about itself, each
/// through its own method because each changes by its own rule: whether it
/// may mark ECN, its datagram size limit and when that limit may have
/// changed, and the datagram size its clones have concluded works.
///
/// A link ends when it can carry no more messages, for example when its
/// socket fails, the session it runs over is closed, or the binding it
/// came from ends ([`LinkBinding::ended`](crate::LinkBinding::ended)),
/// which ends all its links, and the reason of each says so. From then on
/// [`recv`](Self::recv) and [`send`](Self::send) return errors on every
/// clone, and [`ended`](Self::ended) is ready with the reason. Transient
/// failures, such as an ICMP Port Unreachable or a full buffer, do not end a
/// link: the link handles them itself and they never reach its callers.
///
/// The futures of [`send`](Self::send), [`ended`](Self::ended) and
/// [`max_datagram_size_changed`](Self::max_datagram_size_changed) borrow
/// nothing of the link: a caller may keep one while it holds no borrow of
/// the clone it came from. Several futures from one clone wait each on its
/// own, without affecting one another. The future of [`recv`](Self::recv)
/// borrows the clone it came from.
///
/// Payloads are borrowed both ways. A received datagram's payload is lent
/// by the link ([`LentPayload`](Self::LentPayload)) and is used up when it is
/// dropped; a datagram to send is a slice the caller keeps until
/// [`send`](Self::send) is done with it. Whoever keeps bytes longer keeps
/// them in storage of its own, such as the queues of
/// [`record_queue`](crate::record_queue).
pub trait Link: Clone {
    /// Whether the transport can deliver datagrams with any first byte.
    /// Leave false for first-byte multiplexing (RFC 9443).
    /// Like [`id`](Self::id), this is a pure, constant query. It must
    /// agree across clones and must never reenter a connection loan.
    /// Wrappers must opt in explicitly, even when forwarding the inner ID.
    fn allows_any_first_byte(&self) -> bool {
        false
    }

    /// This side's end of a link, chosen by the transport: for UDP, for
    /// example, the local address. It names only the end; the binding the
    /// link came from is in [`LinkId::binding`](crate::LinkId::binding).
    ///
    /// It is not always the link binding's own end: a socket bound to a
    /// wildcard address has several local addresses, and a connection that
    /// moves to the server's preferred address keeps its peer and changes
    /// its local address (RFC 9000 §9.6). Zero-length connection IDs are
    /// looked up by it, since a client that chooses them identifies its
    /// connections by local address and port (RFC 9000 §5.2.1).
    type Local: Clone + Eq + Hash;
    /// The peer's end of a link, chosen by the transport: for UDP, for
    /// example, the peer's address.
    ///
    /// The value is the peer's identity itself, so code that needs more of
    /// it, such as the client's IP address for an address validation token,
    /// states what it needs as bounds where it does so.
    type Peer: Clone + Eq + Hash;
    /// The payload of a received message, lent by the link: a guard that
    /// borrows the link for `'a` and gives the datagram's bytes.
    ///
    /// The datagram leaves the link when [`recv`](Self::recv) gives the
    /// guard, and is used up when the guard is dropped: the link may then
    /// reuse the memory it lent. Since the guard borrows the link, it is
    /// not kept in a queue or a connection; whoever needs the bytes for
    /// longer copies them into storage of its own.
    type LentPayload<'a>: DerefMut<Target = [u8]>
    where
        Self: 'a;
    /// The type of the instants a link reports: when a datagram arrived,
    /// and when the link accepted datagrams to send.
    ///
    /// A connection requires it to be the instant of its clock; that both
    /// read the same clock is for whoever composes them to ensure.
    type Instant: Ord + Copy + Add<Duration, Output = Self::Instant>;
    /// Why the link ended: the error of [`recv`](Self::recv) once the link
    /// has ended, and the output of [`ended`](Self::ended).
    ///
    /// It is not classified: a link reports nothing but its end through
    /// it. It is `Clone` so that every clone can be given the same reason.
    type RecvError: Clone;
    /// The future of one [`recv`](Self::recv): it borrows the clone it came
    /// from, and so does the payload it gives.
    type Recv<'a>: Future<Output = Result<ReceivedDatagram<Self::LentPayload<'a>, Self>, Self::RecvError>>
        + 'a
    where
        Self: 'a;
    /// The future of [`ended`](Self::ended); it borrows nothing.
    type Ended: Future<Output = Self::RecvError>;
    /// Why [`max_datagram_size`](Self::max_datagram_size) cannot be told.
    type MaxDatagramSizeError;
    /// Why the first datagram not yet accepted by [`send`](Self::send) was
    /// given up. It is not classified: the caller handles every error the
    /// same way.
    type SendError;
    /// The future of one [`send`](Self::send): it borrows only the batch.
    type Send<'a>: Future<Output = Result<SendAcceptance<Self::Instant>, Self::SendError>> + 'a;
    /// The future of one
    /// [`max_datagram_size_changed`](Self::max_datagram_size_changed); it
    /// borrows nothing.
    ///
    /// A link that cannot detect a change uses
    /// [`core::future::Pending<()>`], which is never ready.
    type MaxDatagramSizeChanged: Future<Output = ()>;
    /// Why [`connect_beside`](Self::connect_beside) could not give the link
    /// it set out to get. A link that cannot fail to give one, or that
    /// never gives one, uses `!`.
    type ConnectBesideError = !;
    /// The future of one [`connect_beside`](Self::connect_beside); it
    /// borrows nothing of the link.
    ///
    /// A link that has no such way uses [`core::future::Pending`], which
    /// is never ready: it is never made, because `connect_beside` gives
    /// `None`.
    type ConnectBeside: Future<Output = Result<Self, Self::ConnectBesideError>> =
        core::future::Pending<Result<Self, Self::ConnectBesideError>>;

    /// The identity of this link, the same for all its clones.
    fn id(&self) -> &LinkId<Self::Local, Self::Peer>;

    /// Whether this link can write ECN codepoints into the IP headers of
    /// what it sends.
    ///
    /// It may change from `true` to `false`, for example when a platform
    /// reveals that it cannot after a send, and never from `false` to
    /// `true`. A link that cannot set a codepoint sends Not-ECT without
    /// failing.
    fn may_mark_ecn(&self) -> bool;

    /// The largest UDP payload this link can send without fragmenting at
    /// its own layer, as far as it knows locally.
    ///
    /// It is the upper bound of datagram size probing, not a size proven
    /// to reach the peer. It may become smaller or larger. A link never
    /// fragments at the IP layer; a UDP link whose limit is below
    /// [`MIN_DATAGRAM_SIZE`] reports it as it is, and a link that can split
    /// datagrams at its own layer accepts datagrams of at least
    /// [`MIN_DATAGRAM_SIZE`] whatever its limit.
    ///
    /// # Errors
    ///
    /// The limit cannot be told for now, or the link has failed.
    fn max_datagram_size(&self) -> Result<usize, Self::MaxDatagramSizeError>;

    /// Receive the next message that arrived on this link.
    ///
    /// - `Ok` delivers one whole UDP datagram, which certainly arrived on
    ///   this link, with the facts of its arrival: the link in them is a
    ///   clone of this one. A datagram of zero bytes is a message too. The
    ///   contents are not checked: they need not be QUIC packets.
    /// - `Err` means the link has ended. Every later `recv`, on this clone or
    ///   any other, returns `Err` as well. Transient failures are not
    ///   reported: the link retries, backing off if it needs to.
    ///
    /// A link that reads several datagrams at once, as with GRO, still
    /// delivers them one per call. When a link binding produces this link
    /// because a datagram arrived from a new peer, that datagram is
    /// delivered by a `recv` of this link, exactly once.
    ///
    /// The datagram's payload is lent ([`LentPayload`](Self::LentPayload)):
    /// the datagram left the link when it was given, receiving again does
    /// not change it, and it is used up when the payload is dropped.
    ///
    /// A link has one receiver, its datagram dispatcher, which hands what it
    /// receives on to routing; this trait does not say whether several
    /// receives on one link may be pending at once.
    ///
    /// # Cancellation
    ///
    /// Dropping the future before it returns `Ok` loses no datagram the link
    /// had taken or set aside for it, and does not keep a later `recv` from
    /// making progress: a datagram leaves the link only with the payload
    /// that lends it. Not polling it is not dropping it.
    fn recv(&self) -> Self::Recv<'_>;

    /// A future that is ready when the link has ended, with the reason: the
    /// same value as the error [`recv`](Self::recv) returns from then on.
    ///
    /// It lets whoever uses the link without receiving on it, such as a
    /// connection that sends over it, learn of the end and its reason
    /// without waiting for sends to fail. It borrows nothing.
    fn ended(&self) -> Self::Ended;

    /// Hand `batch` to the link to send, in order.
    ///
    /// The future ends when the link has accepted some of the batch, or has
    /// given one up:
    ///
    /// - `Ok` means the first [`count`](SendAcceptance::count) datagrams
    ///   are accepted, at [`at`](SendAcceptance::at); the rest are not, and
    ///   the caller sends them again. Accepted means taken by the link, not
    ///   that they reached the network.
    /// - `Err` means the first of them is given up and the rest are not
    ///   touched: the caller handles the packets in that datagram as lost
    ///   and sends the rest again. Once the link has ended, every `send`
    ///   returns `Err`.
    ///
    /// Dropping the future before it ends leaves the batch neither sent nor
    /// unsent: some of it may have gone out. The caller handles the packets
    /// in it as lost.
    ///
    /// The future borrows the batch and its payloads until it ends: a link
    /// that has to queue them copies them.
    ///
    /// `batch` is not empty.
    fn send<'a>(&self, batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a>;

    /// A future that is ready when the result of
    /// [`max_datagram_size`](Self::max_datagram_size) may have changed
    /// since the future was made.
    ///
    /// It may report a change that did not happen, and never misses one; a
    /// change between `Ok` and an error counts. It carries no value: the
    /// limit is read again with `max_datagram_size`. A caller that watches
    /// the limit makes the next future before it reads the limit, so a
    /// change after the read is reported by that future:
    ///
    /// ```ignore
    /// loop {
    ///     let changed = link.max_datagram_size_changed();
    ///     let limit = link.max_datagram_size();
    ///     // use the limit
    ///     changed.await;
    /// }
    /// ```
    fn max_datagram_size_changed(&self) -> Self::MaxDatagramSizeChanged;

    /// The datagram size the probing over this link has concluded works,
    /// shared by all its clones, never below [`MIN_DATAGRAM_SIZE`].
    ///
    /// By default it is [`MIN_DATAGRAM_SIZE`]: a link that keeps no
    /// conclusion shares none.
    fn datagram_size_conclusion(&self) -> usize {
        MIN_DATAGRAM_SIZE
    }

    /// Probing has proven that datagrams of `size` bytes get through: the
    /// conclusion becomes the larger of it and `size`.
    ///
    /// By default the conclusion is not kept.
    fn record_datagram_size_confirmed(&self, size: usize) {
        let _ = size;
    }

    /// Probing has found that datagrams above `size` bytes are lost: the
    /// conclusion becomes the smaller of it and `size`, and a `size` below
    /// [`MIN_DATAGRAM_SIZE`] counts as [`MIN_DATAGRAM_SIZE`].
    ///
    /// By default the conclusion is not kept.
    fn record_datagram_size_lowered(&self, size: usize) {
        let _ = size;
    }

    /// Gets a link to `peer` from this link's local end: the same
    /// [`Local`](Self::Local), another [`Peer`](Self::Peer). A connection
    /// that moves to the server's preferred address (RFC 9000 §9.6) keeps
    /// its local end and changes its peer, and takes its new link this way.
    ///
    /// - `None` means no link can be got beside this one, and says so at
    ///   once; it is not a failure that is waited for. This is what a link
    ///   that has no such way answers, which is the default; so does a link
    ///   that has ended, whatever the reason, including the end of its
    ///   binding; and so does one that cannot tell what `peer` is for it,
    ///   as when `peer` is of another kind than its own peers.
    /// - `Some` is the future of getting it. It gives a link whose
    ///   [`LinkId::local`] is this link's and whose [`LinkId::peer`] is
    ///   `peer`. For the same two ends, as long as one link is alive, what
    ///   is given is a clone of that link, as with
    ///   [`ConnectingLinkBinding::connect`](crate::ConnectingLinkBinding::connect);
    ///   a caller that receives the same link twice recognizes them as
    ///   the same link by [`LinkId`]. When it is not given, the reason is
    ///   [`ConnectBesideError`](Self::ConnectBesideError).
    ///
    /// The link given belongs to the binding of this link, and ends with it.
    fn connect_beside(&self, peer: Self::Peer) -> Option<Self::ConnectBeside> {
        let _ = peer;
        None
    }
}

/// A datagram handed to [`Link::send`]: its UDP payload, borrowed from the
/// caller, and the ECN marking to set in its IP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutgoingDatagram<'a> {
    /// The UDP payload.
    pub payload: &'a [u8],
    /// The ECN marking. A link that cannot set it sends Not-ECT without
    /// failing (see [`Link::may_mark_ecn`]).
    pub ecn: EcnMarking,
}

/// The ECN marking set on a datagram sent: Not-ECT, ECT(0) or ECT(1)
/// (RFC 9000 §13.4).
///
/// It has no CE: this side never sends CE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EcnMarking {
    /// Not ECN-Capable Transport.
    NotEct,
    /// ECN-Capable Transport, codepoint 0.
    Ect0,
    /// ECN-Capable Transport, codepoint 1.
    Ect1,
}

/// The ECN codepoint read from the IP header of a datagram that arrived:
/// Not-ECT, ECT(0), ECT(1) or CE (RFC 9000 §13.4, RFC 3168 §5).
///
/// Unlike [`EcnMarking`] it has CE: a router on the path sets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EcnCodepoint {
    /// Not ECN-Capable Transport.
    NotEct,
    /// ECN-Capable Transport, codepoint 0.
    Ect0,
    /// ECN-Capable Transport, codepoint 1.
    Ect1,
    /// Congestion Experienced.
    Ce,
}

/// How much of a batch [`Link::send`] accepted, and when.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendAcceptance<I> {
    /// How many datagrams from the start of the batch were accepted.
    pub count: NonZeroUsize,
    /// The instant the link accepted them; the connection records it as
    /// their send time.
    pub at: I,
}

/// The facts of a datagram's arrival: the link it arrived on, when, and the
/// ECN codepoint of its IP header.
///
/// The link reports them as it receives: `link` is a clone of itself, `at`
/// is read from its clock or taken from a receive timestamp, as the link
/// chooses, and `ecn` is what it read from the IP header. Each packet cut
/// out of a datagram keeps a copy of its own.
pub struct ArrivalFacts<L: Link> {
    allows_clear: bool,
    link: L,
    at: L::Instant,
    ecn: Option<EcnCodepoint>,
}

impl<L: Link> ArrivalFacts<L> {
    /// The arrival of a datagram on `link` at `at` with the ECN codepoint
    /// `ecn`.
    ///
    /// `ecn` is `None` when the link cannot read ECN codepoints, and
    /// `Some(EcnCodepoint::NotEct)` when it read one and the datagram was not
    /// marked.
    pub fn new(link: L, at: L::Instant, ecn: Option<EcnCodepoint>) -> Self {
        Self {
            allows_clear: link.allows_any_first_byte(),
            link,
            at,
            ecn,
        }
    }

    /// The receiving link's first-byte capability sampled at arrival.
    pub fn allows_any_first_byte(&self) -> bool {
        self.allows_clear
    }

    /// The link the datagram arrived on.
    pub fn link(&self) -> &L {
        &self.link
    }

    /// When the datagram arrived.
    pub fn at(&self) -> L::Instant {
        self.at
    }

    /// The ECN codepoint of the datagram: `None` when the link cannot read
    /// ECN codepoints, `Some(EcnCodepoint::NotEct)` when it read one and the
    /// datagram was not marked.
    pub fn ecn(&self) -> Option<EcnCodepoint> {
        self.ecn
    }
}

impl<L: Link> Clone for ArrivalFacts<L> {
    fn clone(&self) -> Self {
        Self {
            allows_clear: self.allows_clear,
            link: self.link.clone(),
            at: self.at,
            ecn: self.ecn,
        }
    }
}

impl<L: Link + fmt::Debug> fmt::Debug for ArrivalFacts<L>
where
    L::Instant: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArrivalFacts")
            .field("link", &self.link)
            .field("at", &self.at)
            .field("ecn", &self.ecn)
            .finish()
    }
}

/// One complete UDP datagram as a link received it, with the facts of its
/// arrival.
///
/// As [`Link::recv`] gives it, its payload is the link's
/// [`LentPayload`](Link::LentPayload). It keeps the complete payload and the
/// [`ArrivalFacts`]. The identity of
/// the arrival link, and through it this side's end, are read from the link
/// when needed rather than stored again. It always stands for the whole
/// datagram: a packet cut out of it is not a `ReceivedDatagram`. It is not
/// `Clone`, so each datagram has exactly one original payload to take.
pub struct ReceivedDatagram<Payload, L: Link> {
    payload: Payload,
    arrival: ArrivalFacts<L>,
}

impl<Payload, L: Link> ReceivedDatagram<Payload, L> {
    /// Pairs a received payload with the facts of its arrival.
    pub fn new(payload: Payload, arrival: ArrivalFacts<L>) -> Self {
        Self { payload, arrival }
    }

    /// The complete payload.
    pub fn payload(&self) -> &Payload {
        &self.payload
    }

    /// The facts of the datagram's arrival.
    pub fn arrival(&self) -> &ArrivalFacts<L> {
        &self.arrival
    }

    /// The link the datagram arrived on.
    pub fn link(&self) -> &L {
        self.arrival.link()
    }

    /// Returns the payload and the facts of its arrival.
    pub fn into_parts(self) -> (Payload, ArrivalFacts<L>) {
        (self.payload, self.arrival)
    }
}

/// The bytes of a received datagram are its payload's.
impl<Payload: AsRef<[u8]>, L: Link> AsRef<[u8]> for ReceivedDatagram<Payload, L> {
    fn as_ref(&self) -> &[u8] {
        self.payload.as_ref()
    }
}

impl<Payload: fmt::Debug, L: Link + fmt::Debug> fmt::Debug for ReceivedDatagram<Payload, L>
where
    L::Instant: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceivedDatagram")
            .field("payload", &self.payload)
            .field("arrival", &self.arrival)
            .finish()
    }
}

/// Owned datagram bytes retained for a routing decision or copied from a
/// receive area into an incoming connection's first flight.
// Transitional: connections already process claimed datagrams in place in
// their receive areas; what remains here goes once the reflow keeps its
// copies in storage of its own.
pub type CopiedPayload = BytesMut;

#[cfg(test)]
mod tests;
