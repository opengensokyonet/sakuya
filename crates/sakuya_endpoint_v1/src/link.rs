//! The endpoint's link: the sum of the links of its bindings.
//!
//! An endpoint can have bindings of several transports, each with its own
//! link type. What it hands on, to routing and to connections, is one type
//! for all of them: an [`EndpointLink`], which holds one member link and
//! the member's [`LinkId`] with its two ends injected into the sums of the
//! members' ends. The binding and the identity of the member's `LinkId` are
//! kept, so an `EndpointLink` has the identity of the link it holds.
//!
//! The endpoint keeps one [`LinkCore`] for each `LinkId`, in its set of
//! dispatched links and in the link's receive loop; those do not count as
//! uses. Every `EndpointLink` made from it is a use: the ones connections,
//! incoming and outgoing connections hold, the one each received datagram
//! carries until it is taken or dropped, and the one each response of the
//! reflow driver holds while it is queued or being sent. When no use is
//! left, the endpoint lets the link go: it stops receiving on it as the
//! last clone of the member goes, so the transport closes the link at the
//! same moment.

use core::{
    fmt,
    future::{Future, poll_fn},
    ops::{Deref, DerefMut},
    task::Poll,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use futures_util::task::AtomicWaker;
use sakuya_link::{ArrivalFacts, Link, LinkId, OutgoingDatagram, ReceivedDatagram};
use sakuya_wire::parts::PartsError;

use self::sum::{Arrived, LentBytes, LinkSum};

/// What the endpoint itself keeps of one link: the member and the count of
/// its uses, which this does not add to.
///
/// The dispatched set and the receive loop of the link hold it; whatever
/// leaves the endpoint's own bookkeeping, to routing or to a connection, is
/// an [`EndpointLink`] made from it.
#[doc(hidden)]
pub struct LinkCore<M: LinkSum> {
    member: M,
    shared: Arc<Shared<M::Local, M::Peer>>,
}

/// What a link's core and its uses share: its identity and the count of
/// its uses.
struct Shared<Local, Peer> {
    id: LinkId<Local, Peer>,
    /// How many uses of the link exist: how many [`EndpointLink`]s.
    uses: AtomicUsize,
    /// Woken when the last use is gone.
    unused: AtomicWaker,
}

impl<M: LinkSum> LinkCore<M> {
    /// The core of `member`, a link of one of the bindings injected into
    /// the sum, with no use yet.
    pub(crate) fn from_member(member: M) -> Self {
        let id = member.injected_id();
        Self {
            member,
            shared: Arc::new(Shared {
                id,
                uses: AtomicUsize::new(0),
                unused: AtomicWaker::new(),
            }),
        }
    }

    /// The link's identity.
    pub(crate) fn id(&self) -> &LinkId<M::Local, M::Peer> {
        &self.shared.id
    }

    /// A new use of the link.
    pub(crate) fn endpoint_link(&self) -> EndpointLink<M> {
        self.shared.uses.fetch_add(1, Ordering::AcqRel);
        EndpointLink { core: self.clone() }
    }

    /// How many uses of the link exist.
    ///
    /// It is an observation: uses can be made or dropped right after it is
    /// read.
    pub(crate) fn uses(&self) -> usize {
        self.shared.uses.load(Ordering::Acquire)
    }

    /// Ready when no use of the link is left.
    ///
    /// Being unused is not final: the dispatched set can give out a use
    /// again, which whoever acts on this future checks within its borrow of
    /// the set.
    pub(crate) fn unused(&self) -> impl Future<Output = ()> + '_ {
        poll_fn(|cx| {
            if self.uses() == 0 {
                return Poll::Ready(());
            }
            self.shared.unused.register(cx.waker());
            if self.uses() == 0 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
    }

    /// Receives the next datagram on the member, which arrives on a new use
    /// of the link; its payload is the member's, lent as long as this core
    /// is borrowed.
    pub(crate) async fn recv(
        &self,
    ) -> Result<ReceivedDatagram<LentPayloadSum<M::LentPayload<'_>>, EndpointLink<M>>, M::RecvError>
    {
        let Arrived { payload, at, ecn } = self.member.recv().await?;
        Ok(ReceivedDatagram::new(
            LentPayloadSum(payload),
            ArrivalFacts::new(self.endpoint_link(), at, ecn),
        ))
    }
}

/// Clones share the count without adding to it.
impl<M: LinkSum> Clone for LinkCore<M> {
    fn clone(&self) -> Self {
        Self {
            member: self.member.clone(),
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<M: LinkSum> fmt::Debug for LinkCore<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkCore")
            .field("id", &self.shared.id)
            .field("uses", &self.uses())
            .finish_non_exhaustive()
    }
}

/// The link of an endpoint: one link of one of its bindings, as a value of
/// the sum of their link types.
///
/// `M` is the sum of the bindings' link types, such as `Sum![UdpLink<C>]`
/// for an endpoint with UDP bindings
/// only; two bindings of the same type share one member of the sum. Its
/// [`Local`](Link::Local) and [`Peer`](Link::Peer) are the sums of the
/// members' ends, its errors and futures the sums of theirs, its
/// [`LentPayload`](Link::LentPayload) the sum of theirs
/// ([`LentPayloadSum`]), and its [`Instant`](Link::Instant) that of the
/// members, which must all have the same one.
///
/// Its [`LinkId`] is the member's, with the two ends injected into the
/// sums: it keeps the member's binding and identity, so it equals the
/// identity of no other link. A datagram it receives arrives on a new
/// `EndpointLink` of the same link.
///
/// Each `EndpointLink` is a use of the link, and so is each clone: making
/// one and dropping one add to and take from the link's count of uses, one
/// atomic operation each. The endpoint's own bookkeeping holds none. When
/// the last use is gone, the endpoint stops receiving on the link, unless
/// the link came from accepting and has not received its first datagram
/// yet; the transport closes the link once every clone of the member is
/// gone.
pub struct EndpointLink<M: LinkSum> {
    core: LinkCore<M>,
}

impl<M: LinkSum> EndpointLink<M> {
    /// How many uses of this link exist, this one included.
    #[cfg(test)]
    pub(crate) fn uses(&self) -> usize {
        self.core.uses()
    }
}

impl<M: LinkSum> Clone for EndpointLink<M> {
    fn clone(&self) -> Self {
        self.core.endpoint_link()
    }
}

impl<M: LinkSum> Drop for EndpointLink<M> {
    fn drop(&mut self) {
        if self.core.shared.uses.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.core.shared.unused.wake();
        }
    }
}

impl<M: LinkSum> fmt::Debug for EndpointLink<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointLink")
            .field("id", &self.core.shared.id)
            .finish_non_exhaustive()
    }
}

impl<M: LinkSum> Link for EndpointLink<M> {
    type Local = M::Local;
    type Peer = M::Peer;
    /// The member's payload, in the sum of the members' payloads.
    type LentPayload<'a>
        = LentPayloadSum<M::LentPayload<'a>>
    where
        Self: 'a;
    type Instant = M::Instant;
    /// The member's reason for ending, in the sum of the members'
    /// reasons, wrapped to be one error.
    type RecvError = PartsError<M::RecvError>;
    type Recv<'a>
        = impl Future<Output = Result<ReceivedDatagram<Self::LentPayload<'a>, Self>, Self::RecvError>>
        + 'a
    where
        Self: 'a;
    type Ended = impl Future<Output = Self::RecvError>;
    type MaxDatagramSizeError = M::MaxDatagramSizeError;
    type SendError = M::SendError;
    type Send<'a> = M::Send<'a>;
    type MaxDatagramSizeChanged = M::MaxDatagramSizeChanged;

    fn id(&self) -> &LinkId<M::Local, M::Peer> {
        self.core.id()
    }

    fn may_mark_ecn(&self) -> bool {
        self.core.member.may_mark_ecn()
    }

    fn max_datagram_size(&self) -> Result<usize, M::MaxDatagramSizeError> {
        self.core.member.max_datagram_size()
    }

    fn recv(&self) -> Self::Recv<'_> {
        let recv = self.core.recv();
        async move { recv.await.map_err(PartsError) }
    }

    fn ended(&self) -> Self::Ended {
        let ended = self.core.member.ended();
        async move { PartsError(ended.await) }
    }

    fn send<'a>(&self, batch: &'a [OutgoingDatagram<'a>]) -> M::Send<'a> {
        self.core.member.send(batch)
    }

    fn max_datagram_size_changed(&self) -> M::MaxDatagramSizeChanged {
        self.core.member.max_datagram_size_changed()
    }

    fn datagram_size_conclusion(&self) -> usize {
        self.core.member.datagram_size_conclusion()
    }

    fn record_datagram_size_confirmed(&self, size: usize) {
        self.core.member.record_datagram_size_confirmed(size);
    }

    fn record_datagram_size_lowered(&self, size: usize) {
        self.core.member.record_datagram_size_lowered(size);
    }
}

/// The payload an [`EndpointLink`] lends: the sum `S` of its members'
/// payloads, which dereferences to the bytes of the one it holds.
///
/// Like each member's, it borrows the link it came from, and dropping it
/// gives the datagram back to the member that lent it.
pub struct LentPayloadSum<S>(S);

impl<S: LentBytes> Deref for LentPayloadSum<S> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.0.bytes()
    }
}

impl<S: LentBytes> DerefMut for LentPayloadSum<S> {
    fn deref_mut(&mut self) -> &mut [u8] {
        self.0.bytes_mut()
    }
}

impl<S: LentBytes> fmt::Debug for LentPayloadSum<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("LentPayloadSum").field(&&**self).finish()
    }
}

/// The sums of link types an endpoint link can hold.
pub(crate) mod sum {
    use core::{
        future::Future,
        hash::Hash,
        ops::{Add, DerefMut},
        time::Duration,
    };

    use nitori_hetero::sum::{FullSum, Sum1, Sum7, for_sum_shapes};
    use sakuya_link::{EcnCodepoint, Link, LinkId, OutgoingDatagram, SendAcceptance};

    /// A received datagram without the link it arrived on, which the
    /// link's core puts back as a new use of the link.
    pub struct Arrived<Payload, Instant> {
        pub payload: Payload,
        pub at: Instant,
        pub ecn: Option<EcnCodepoint>,
    }

    impl<Payload, Instant> Arrived<Payload, Instant> {
        /// The datagram a member received, with its payload put into the
        /// sum by `inject`.
        fn of<L: Link<Instant = Instant>, Member>(
            datagram: sakuya_link::ReceivedDatagram<Member, L>,
            inject: impl FnOnce(Member) -> Payload,
        ) -> Self {
            let (payload, arrival) = datagram.into_parts();
            Self {
                payload: inject(payload),
                at: arrival.at(),
                ecn: arrival.ecn(),
            }
        }

        /// The same datagram with its payload put into a larger sum by
        /// `inject`.
        fn injected<Outer>(self, inject: impl FnOnce(Payload) -> Outer) -> Arrived<Outer, Instant> {
            Arrived {
                payload: inject(self.payload),
                at: self.at,
                ecn: self.ecn,
            }
        }
    }

    /// A sum of lent payloads: the bytes of the one it holds.
    pub trait LentBytes {
        /// The bytes of the payload held.
        fn bytes(&self) -> &[u8];
        /// The bytes of the payload held, to change.
        fn bytes_mut(&mut self) -> &mut [u8];
    }

    macro_rules! lent_bytes_segment {
        (empty $empty:path) => {
            impl LentBytes for $empty {
                fn bytes(&self) -> &[u8] {
                    match *self {}
                }

                fn bytes_mut(&mut self) -> &mut [u8] {
                    match *self {}
                }
            }
        };
        (segment $krate:ident::sum::$sum:ident; $r:ident Next; $(($member:ident $value:ident $variant:ident))+) => {
            impl<$($member: DerefMut<Target = [u8]>,)+ $r: LentBytes + FullSum> LentBytes
                for $krate::sum::$sum<$($member,)+ $r>
            {
                fn bytes(&self) -> &[u8] {
                    match self {
                        $(Self::$variant($value) => $value,)+
                        Self::Next(tail) => tail.bytes(),
                    }
                }

                fn bytes_mut(&mut self) -> &mut [u8] {
                    match self {
                        $(Self::$variant($value) => $value,)+
                        Self::Next(tail) => tail.bytes_mut(),
                    }
                }
            }
        };
    }

    for_sum_shapes!(lent_bytes_segment);

    /// A canonical sum of link types:
    /// what [`Link`] asks of a link, with each type the sum of the members'
    /// types, or, for the instant, the members' common one.
    pub trait LinkSum: Clone {
        /// The sum of the members' local ends.
        type Local: Clone + Eq + Hash;
        /// The sum of the members' peers.
        type Peer: Clone + Eq + Hash;
        /// The sum of the members' lent payloads.
        type LentPayload<'a>: LentBytes
        where
            Self: 'a;
        /// The members' instant.
        type Instant: Ord + Copy + Add<Duration, Output = Self::Instant>;
        /// The sum of the members' reasons for ending.
        type RecvError: Clone;
        /// The future of one receive.
        type Recv<'a>: Future<Output = Result<Arrived<Self::LentPayload<'a>, Self::Instant>, Self::RecvError>>
            + 'a
        where
            Self: 'a;
        /// The future of the end.
        type Ended: Future<Output = Self::RecvError>;
        /// The sum of the members' reasons for not telling their limits.
        type MaxDatagramSizeError;
        /// The sum of the members' send errors.
        type SendError;
        /// The future of one send.
        type Send<'a>: Future<Output = Result<SendAcceptance<Self::Instant>, Self::SendError>> + 'a;
        /// The future of a change of the limit.
        type MaxDatagramSizeChanged: Future<Output = ()>;

        /// The member's identity with its ends injected into the sums.
        fn injected_id(&self) -> LinkId<Self::Local, Self::Peer>;
        /// [`Link::may_mark_ecn`] of the member.
        fn may_mark_ecn(&self) -> bool;
        /// [`Link::max_datagram_size`] of the member.
        fn max_datagram_size(&self) -> Result<usize, Self::MaxDatagramSizeError>;
        /// [`Link::recv`] of the member.
        fn recv(&self) -> Self::Recv<'_>;
        /// [`Link::ended`] of the member.
        fn ended(&self) -> Self::Ended;
        /// [`Link::send`] of the member.
        fn send<'a>(&self, batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a>;
        /// [`Link::max_datagram_size_changed`] of the member.
        fn max_datagram_size_changed(&self) -> Self::MaxDatagramSizeChanged;
        /// [`Link::datagram_size_conclusion`] of the member.
        fn datagram_size_conclusion(&self) -> usize;
        /// [`Link::record_datagram_size_confirmed`] of the member.
        fn record_datagram_size_confirmed(&self, size: usize);
        /// [`Link::record_datagram_size_lowered`] of the member.
        fn record_datagram_size_lowered(&self, size: usize);
    }

    /// The sum of one link type: the last member of every sum.
    impl<H: Link> LinkSum for Sum1<H> {
        type Local = Sum1<H::Local>;
        type Peer = Sum1<H::Peer>;
        type LentPayload<'a>
            = Sum1<H::LentPayload<'a>>
        where
            Self: 'a;
        type Instant = H::Instant;
        type RecvError = Sum1<H::RecvError>;
        type Recv<'a>
            = impl Future<Output = Result<Arrived<Self::LentPayload<'a>, H::Instant>, Self::RecvError>>
            + 'a
        where
            Self: 'a;
        type Ended = impl Future<Output = Self::RecvError>;
        type MaxDatagramSizeError = Sum1<H::MaxDatagramSizeError>;
        type SendError = Sum1<H::SendError>;
        type Send<'a> =
            impl Future<Output = Result<SendAcceptance<H::Instant>, Self::SendError>> + 'a;
        type MaxDatagramSizeChanged = H::MaxDatagramSizeChanged;

        fn injected_id(&self) -> LinkId<Self::Local, Self::Peer> {
            only(self).id().clone().map(Sum1::V0, Sum1::V0)
        }

        fn may_mark_ecn(&self) -> bool {
            only(self).may_mark_ecn()
        }

        fn max_datagram_size(&self) -> Result<usize, Self::MaxDatagramSizeError> {
            only(self).max_datagram_size().map_err(Sum1::V0)
        }

        fn recv(&self) -> Self::Recv<'_> {
            let member = only(self);
            async move {
                let datagram = member.recv().await.map_err(Sum1::V0)?;
                Ok(Arrived::of(datagram, Sum1::V0))
            }
        }

        fn ended(&self) -> Self::Ended {
            let ended = only(self).ended();
            async move { Sum1::V0(ended.await) }
        }

        fn send<'a>(&self, batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
            let send = only(self).send(batch);
            async move { send.await.map_err(Sum1::V0) }
        }

        fn max_datagram_size_changed(&self) -> Self::MaxDatagramSizeChanged {
            only(self).max_datagram_size_changed()
        }

        fn datagram_size_conclusion(&self) -> usize {
            only(self).datagram_size_conclusion()
        }

        fn record_datagram_size_confirmed(&self, size: usize) {
            only(self).record_datagram_size_confirmed(size);
        }

        fn record_datagram_size_lowered(&self, size: usize) {
            only(self).record_datagram_size_lowered(size);
        }
    }

    /// The link a sum of one link type holds: the only value it can.
    fn only<H>(sum: &Sum1<H>) -> &H {
        match sum {
            Sum1::V0(member) => member,
            Sum1::Next(nothing) => match *nothing {},
        }
    }

    // A recursive tail has a full, nonempty segment. The outer segment can
    // have any width, including a single member.
    trait MoreLinks: LinkSum + FullSum {}

    impl<A, B, C, D, E, F, G, R: FullSum> MoreLinks for Sum7<A, B, C, D, E, F, G, R> where Self: LinkSum {}

    macro_rules! link_tail {
        ($tail:ident) => {
            match *$tail {}
        };
        ($tail:ident; $rest:ident => $operation:expr) => {{
            let $rest = $tail;
            $operation
        }};
    }

    macro_rules! link_segment_impl {
        ($krate:ident::sum::$sum:ident; $first:ident $($other:ident)*;
         $(($member:ident $variant:ident))+; $($r:ident $rest:ident)?) => {
            impl<$($member,)+ $($r)?> LinkSum for $krate::sum::$sum<$($member,)+ $($r)?>
            where
                $first: Link,
                $($other: Link<Instant = $first::Instant>,)*
                $($r: MoreLinks<
                    Instant = $first::Instant,
                    Local: FullSum,
                    Peer: FullSum,
                    RecvError: FullSum,
                    MaxDatagramSizeError: FullSum,
                    SendError: FullSum,
                >,
                for<'a> <$r as LinkSum>::LentPayload<'a>: FullSum,)?
            {
                type Local = $krate::sum::$sum<$($member::Local,)+ $($r::Local)?>;
                type Peer = $krate::sum::$sum<$($member::Peer,)+ $($r::Peer)?>;
                type LentPayload<'a>
                    = $krate::sum::$sum<$($member::LentPayload<'a>,)+ $(<$r as LinkSum>::LentPayload<'a>)?>
                where
                    Self: 'a;
                type Instant = $first::Instant;
                type RecvError = $krate::sum::$sum<$($member::RecvError,)+ $($r::RecvError)?>;
                type Recv<'a>
                    = impl Future<Output = Result<Arrived<Self::LentPayload<'a>, Self::Instant>, Self::RecvError>> + 'a
                where
                    Self: 'a;
                type Ended = impl Future<Output = Self::RecvError>;
                type MaxDatagramSizeError =
                    $krate::sum::$sum<$($member::MaxDatagramSizeError,)+ $($r::MaxDatagramSizeError)?>;
                type SendError = $krate::sum::$sum<$($member::SendError,)+ $($r::SendError)?>;
                type Send<'a> =
                    impl Future<Output = Result<SendAcceptance<Self::Instant>, Self::SendError>> + 'a;
                type MaxDatagramSizeChanged = impl Future<Output = ()>;

                fn injected_id(&self) -> LinkId<Self::Local, Self::Peer> {
                    match self {
                        $(Self::$variant(link) => link.id().clone().map($krate::sum::$sum::$variant, $krate::sum::$sum::$variant),)+
                        Self::Next(tail) => link_tail!(tail $(; $rest => $rest.injected_id().map($krate::sum::$sum::Next, $krate::sum::$sum::Next))?),
                    }
                }

                fn may_mark_ecn(&self) -> bool {
                    match self {
                        $(Self::$variant(link) => link.may_mark_ecn(),)+
                        Self::Next(tail) => link_tail!(tail $(; $rest => $rest.may_mark_ecn())?),
                    }
                }

                fn max_datagram_size(&self) -> Result<usize, Self::MaxDatagramSizeError> {
                    match self {
                        $(Self::$variant(link) => link.max_datagram_size().map_err($krate::sum::$sum::$variant),)+
                        Self::Next(tail) => link_tail!(tail $(; $rest => $rest.max_datagram_size().map_err($krate::sum::$sum::Next))?),
                    }
                }

                fn recv(&self) -> Self::Recv<'_> {
                    async move {
                        match self {
                            $(Self::$variant(link) => {
                                let datagram = link.recv().await.map_err($krate::sum::$sum::$variant)?;
                                Ok(Arrived::of(datagram, $krate::sum::$sum::$variant))
                            })+
                            Self::Next(tail) => link_tail!(tail $(; $rest => {
                                let arrived = $rest.recv().await.map_err($krate::sum::$sum::Next)?;
                                Ok(arrived.injected($krate::sum::$sum::Next))
                            })?),
                        }
                    }
                }

                fn ended(&self) -> Self::Ended {
                    enum Call<$($member,)+ $($r)?> {
                        $($variant($member),)+
                        $(Tail($r),)?
                    }

                    let ended = match self {
                        $(Self::$variant(link) => Call::$variant(link.ended()),)+
                        Self::Next(tail) => link_tail!(tail $(; $rest => Call::Tail($rest.ended()))?),
                    };
                    async move {
                        match ended {
                            $(Call::$variant(ended) => $krate::sum::$sum::$variant(ended.await),)+
                            $(Call::Tail($rest) => $krate::sum::$sum::Next($rest.await),)?
                        }
                    }
                }

                fn send<'a>(&self, batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
                    enum Call<$($member,)+ $($r)?> {
                        $($variant($member),)+
                        $(Tail($r),)?
                    }

                    let send = match self {
                        $(Self::$variant(link) => Call::$variant(link.send(batch)),)+
                        Self::Next(tail) => link_tail!(tail $(; $rest => Call::Tail($rest.send(batch)))?),
                    };
                    async move {
                        match send {
                            $(Call::$variant(send) => send.await.map_err($krate::sum::$sum::$variant),)+
                            $(Call::Tail($rest) => $rest.await.map_err($krate::sum::$sum::Next),)?
                        }
                    }
                }

                fn max_datagram_size_changed(&self) -> Self::MaxDatagramSizeChanged {
                    enum Call<$($member,)+ $($r)?> {
                        $($variant($member),)+
                        $(Tail($r),)?
                    }

                    let changed = match self {
                        $(Self::$variant(link) => Call::$variant(link.max_datagram_size_changed()),)+
                        Self::Next(tail) => link_tail!(tail $(; $rest => Call::Tail($rest.max_datagram_size_changed()))?),
                    };
                    async move {
                        match changed {
                            $(Call::$variant(changed) => changed.await,)+
                            $(Call::Tail($rest) => $rest.await,)?
                        }
                    }
                }

                fn datagram_size_conclusion(&self) -> usize {
                    match self {
                        $(Self::$variant(link) => link.datagram_size_conclusion(),)+
                        Self::Next(tail) => link_tail!(tail $(; $rest => $rest.datagram_size_conclusion())?),
                    }
                }

                fn record_datagram_size_confirmed(&self, size: usize) {
                    match self {
                        $(Self::$variant(link) => link.record_datagram_size_confirmed(size),)+
                        Self::Next(tail) => link_tail!(tail $(; $rest => $rest.record_datagram_size_confirmed(size))?),
                    }
                }

                fn record_datagram_size_lowered(&self, size: usize) {
                    match self {
                        $(Self::$variant(link) => link.record_datagram_size_lowered(size),)+
                        Self::Next(tail) => link_tail!(tail $(; $rest => $rest.record_datagram_size_lowered(size))?),
                    }
                }
            }
        };
    }

    macro_rules! link_segment {
        (empty $empty:path) => {};
        (segment $krate:ident::sum::Sum1; $r:ident Next; ($first:ident $value:ident $variant:ident)) => {
            link_segment_impl!($krate::sum::Sum1; $first; ($first $variant); $r rest);
        };
        (segment $krate:ident::sum::$sum:ident; $r:ident Next;
         ($first:ident $first_value:ident $first_variant:ident) $(($member:ident $value:ident $variant:ident))+) => {
            link_segment_impl!($krate::sum::$sum; $first $($member)+; ($first $first_variant) $(($member $variant))+;);
            link_segment_impl!($krate::sum::$sum; $first $($member)+; ($first $first_variant) $(($member $variant))+; $r rest);
        };
    }

    for_sum_shapes!(link_segment);
}

#[cfg(test)]
mod tests;
