//! The sums of link types an endpoint link can hold.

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
    /// The received bytes in the link sum's payload type.
    pub payload: Payload,
    /// The instant the datagram arrived.
    pub at: Instant,
    /// The ECN codepoint reported by the receiving link, if any.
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
    /// The sum of the members' reasons for not giving a link beside
    /// theirs.
    type ConnectBesideError;
    /// The future of getting a link beside the member: the link in the
    /// sum.
    type ConnectBeside: Future<Output = Result<Self, Self::ConnectBesideError>>;

    /// The member's identity with its ends injected into the sums.
    fn injected_id(&self) -> LinkId<Self::Local, Self::Peer>;
    /// [`Link::may_mark_ecn`] of the member.
    fn may_mark_ecn(&self) -> bool;
    /// Whether the member accepts any first byte.
    fn allows_any_first_byte(&self) -> bool;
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
    /// [`Link::connect_beside`] of the member, which gives the link in
    /// the sum; `None` too when `peer` is a member of the sum other
    /// than the link's.
    fn connect_beside(&self, peer: Self::Peer) -> Option<Self::ConnectBeside>;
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
    type Send<'a> = impl Future<Output = Result<SendAcceptance<H::Instant>, Self::SendError>> + 'a;
    type MaxDatagramSizeChanged = H::MaxDatagramSizeChanged;
    type ConnectBesideError = Sum1<H::ConnectBesideError>;
    type ConnectBeside = impl Future<Output = Result<Self, Self::ConnectBesideError>>;

    fn injected_id(&self) -> LinkId<Self::Local, Self::Peer> {
        only(self).id().clone().map(Sum1::V0, Sum1::V0)
    }

    fn may_mark_ecn(&self) -> bool {
        only(self).may_mark_ecn()
    }
    /// Whether the member accepts any first byte.
    fn allows_any_first_byte(&self) -> bool {
        only(self).allows_any_first_byte()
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

    fn connect_beside(&self, peer: Self::Peer) -> Option<Self::ConnectBeside> {
        let connect = only(self).connect_beside(only_owned(peer))?;
        Some(async move {
            match connect.await {
                Ok(link) => Ok(Sum1::V0(link)),
                Err(error) => Err(Sum1::V0(error)),
            }
        })
    }
}

/// The link a sum of one link type holds: the only value it can.
fn only<H>(sum: &Sum1<H>) -> &H {
    match sum {
        Sum1::V0(member) => member,
        Sum1::Next(nothing) => match *nothing {},
    }
}

/// The value a sum of one type holds, which is the only one it can.
fn only_owned<H>(sum: Sum1<H>) -> H {
    match sum {
        Sum1::V0(member) => member,
        Sum1::Next(nothing) => match nothing {},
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
                ConnectBesideError: FullSum,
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
            type ConnectBesideError =
                $krate::sum::$sum<$($member::ConnectBesideError,)+ $($r::ConnectBesideError)?>;
            type ConnectBeside = impl Future<Output = Result<Self, Self::ConnectBesideError>>;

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
            /// Whether the member accepts any first byte.
            fn allows_any_first_byte(&self) -> bool {
                match self {
                    $(Self::$variant(link) => link.allows_any_first_byte(),)+
                    Self::Next(tail) => link_tail!(tail $(; $rest => $rest.allows_any_first_byte())?),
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

            fn connect_beside(&self, peer: Self::Peer) -> Option<Self::ConnectBeside> {
                enum Call<$($member,)+ $($r)?> {
                    $($variant($member),)+
                    $(Tail($r),)?
                }

                let connect = match (self, peer) {
                    $((Self::$variant(link), $krate::sum::$sum::$variant(peer)) => {
                        Call::$variant(link.connect_beside(peer)?)
                    })+
                    $((Self::Next($rest), $krate::sum::$sum::Next(peer)) => {
                        Call::Tail($rest.connect_beside(peer)?)
                    })?
                    _ => return None,
                };
                Some(async move {
                    match connect {
                        $(Call::$variant(connect) => match connect.await {
                            Ok(link) => Ok($krate::sum::$sum::$variant(link)),
                            Err(error) => Err($krate::sum::$sum::$variant(error)),
                        },)+
                        $(Call::Tail($rest) => match $rest.await {
                            Ok(link) => Ok($krate::sum::$sum::Next(link)),
                            Err(error) => Err($krate::sum::$sum::Next(error)),
                        },)?
                    }
                })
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
