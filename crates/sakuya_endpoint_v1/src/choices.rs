//! What an endpoint is composed with, and the types of its routing domain
//! that follow from it.

use alloc::sync::Arc;
use core::fmt;

use nitori_hetero::{
    list::{FullList, List0, List1, List2, List3, List4, List5, List6, List7},
    position::{In, Next},
    sum::{FullSum, Sum0, Sum1, Sum2, Sum3, Sum4, Sum5, Sum6, Sum7},
};

use nitori_clock::MonotonicClock;
use nitori_crypto::Random;
use nitori_sync::Synchronization;
use sakuya_connection::v1::{
    input::LogicalPathDatagramReceiver, stateless_reset::StatelessResetSignal,
};
use sakuya_datagram_routing_v1::{
    claim::{
        candidate::DatagramClaimCandidate,
        deliverer::DatagramDeliverer,
        queue::{
            DatagramDelivery, DatagramDeliveryPoster, DatagramDeliveryQueue, PostRefusedError,
        },
    },
    route::{
        acceptance::{ReflowHandoff, UnclaimedWork},
        index::RouteIndex,
        recognizer::{ConnectionIdGenerator, ConnectionIdRecognizer},
    },
};
use sakuya_link::{CopiedPayload, LinkBinding, ReceivedDatagram, byte_quota::ByteCharge};
use sakuya_packet_protection_v1::backend::CryptoBackend;

use crate::{
    binding::shared::BindingShared,
    domain::ReceiveAccounts,
    link::{EndpointLink, sum::LinkSum},
    reflow::UnclaimedWorkPoster,
    synchronization::EndpointSynchronization,
    zero_length::{ZeroLengthLocals, ZeroLengthRegistration},
};

/// What an endpoint is composed with, apart from its two roles.
///
/// A type the host defines implements it, as the choices of a connection
/// are given ([`v1::Choices`](sakuya_connection::v1::Choices)); the values
/// come with the [`EndpointConfig`](crate::config::EndpointConfig).
pub trait EndpointChoices: 'static {
    /// The links of the endpoint's bindings, as a sum such as
    /// `Sum![UdpLink<C>]`.
    type Links: LinkSum;
    /// The types of the endpoint's bindings, as a list such as
    /// `List![UdpBinding<C>]`. A binding is added only when
    /// its type is in the list ([`ListedBinding`]); what the endpoint keeps
    /// of each binding is of these types, not erased, so whether it is
    /// `Send` is checked where the endpoint is composed.
    type Bindings: BindingList;
    /// The clock of the endpoint and its connections, whose instants are
    /// those its links report.
    type Clock: MonotonicClock<Instant = <Self::Links as LinkSum>::Instant> + 'static;
    /// The cryptographic backend that protects packets: the connections'
    /// and that of the packets the endpoint sends without a connection.
    type Crypto: CryptoBackend + Clone + 'static;
    /// The random source of the endpoint: the destination connection IDs a
    /// client chooses, and the reserved versions of Version Negotiation
    /// packets.
    type Random: Random;
    /// The calendar clock that address validation tokens are dated by.
    type WallClock: kasen_handshake::clock::Clock;
    /// What generates the connection IDs of each connection; the endpoint
    /// keeps its configuration and makes one generator for each
    /// connection.
    type ConnectionIds: ConnectionIdGenerator;
    /// What tells the lengths of the destination connection IDs of short
    /// headers, by the encoding the connection ID generator uses.
    type Recognizer: ConnectionIdRecognizer<LocalOf<Self>, PeerOf<Self>>;
    /// How the endpoint's state is synchronized: the family of its tables,
    /// queues, claim lock and state wrappers, such as
    /// [`RefCellEndpointSynchronization`](crate::synchronization::RefCellEndpointSynchronization)
    /// for an endpoint on one thread.
    type Synchronization: EndpointSynchronization;
}

/// The types of an endpoint's bindings, as a canonical heterogeneous list.
pub trait BindingList: sealed::Sealed + 'static {
    /// What the endpoint keeps of one binding of the list, whose links are
    /// in the sum `M` and whose state is synchronized by `Y`: a sum of
    /// the bindings' shared states.
    #[doc(hidden)]
    type Shared<M: LinkSum, Y: EndpointSynchronization>;
}

impl BindingList for List0 {
    type Shared<M: LinkSum, Y: EndpointSynchronization> = Sum0;
}

mod sealed {
    use super::{EndpointSynchronization, FullSum, LinkSum};
    use nitori_hetero::list::List;

    pub trait Sealed {}

    impl<L: List> Sealed for L {}

    pub trait FullBindingList {
        type Shared<M: LinkSum, Y: EndpointSynchronization>: FullSum;
    }
}

/// A binding whose type is in the list `L`, at the index `J`, which is
/// inferred.
pub trait ListedBinding<L: BindingList, J>: LinkBinding + Sized {
    /// What the endpoint keeps of the binding, as one of the list's.
    #[doc(hidden)]
    fn listed<M: LinkSum, Y: EndpointSynchronization>(
        shared: Arc<BindingShared<Self, M, Y>>,
    ) -> L::Shared<M, Y>;
}

use sealed::FullBindingList;

impl FullBindingList for List0 {
    type Shared<M: LinkSum, Y: EndpointSynchronization> = Sum0;
}

trait ListedFullBinding<L: FullBindingList, J>: LinkBinding + Sized {
    fn listed_full<M: LinkSum, Y: EndpointSynchronization>(
        shared: Arc<BindingShared<Self, M, Y>>,
    ) -> L::Shared<M, Y>;
}

impl<B, J, A0, A1, A2, A3, A4, A5, A6, R> ListedFullBinding<List7<A0, A1, A2, A3, A4, A5, A6, R>, J>
    for B
where
    B: ListedBinding<List7<A0, A1, A2, A3, A4, A5, A6, R>, J>,
    A0: LinkBinding + 'static,
    A1: LinkBinding + 'static,
    A2: LinkBinding + 'static,
    A3: LinkBinding + 'static,
    A4: LinkBinding + 'static,
    A5: LinkBinding + 'static,
    A6: LinkBinding + 'static,
    R: FullList + FullBindingList + 'static,
{
    fn listed_full<M: LinkSum, Y: EndpointSynchronization>(
        shared: Arc<BindingShared<Self, M, Y>>,
    ) -> <List7<A0, A1, A2, A3, A4, A5, A6, R> as FullBindingList>::Shared<M, Y> {
        B::listed(shared)
    }
}

macro_rules! listed_slots {
    ($list:ident, $sum:ident; [$($before:ident),*];) => {};
    ($list:ident, $sum:ident; [$($before:ident),*]; ($current:ident, $variant:ident, $index:literal)
     $(($after:ident, $later_variant:ident, $later_index:literal))*) => {
        impl<$($before,)* $current, $($after,)* R>
            ListedBinding<$list<$($before,)* $current, $($after,)* R>, In<$index>> for $current
        where
            $($before: LinkBinding + 'static,)*
            $current: LinkBinding + 'static,
            $($after: LinkBinding + 'static,)*
            R: FullList + FullBindingList + 'static,
        {
            fn listed<M: LinkSum, Y: EndpointSynchronization>(
                shared: Arc<BindingShared<Self, M, Y>>,
            ) -> <$list<$($before,)* $current, $($after,)* R> as BindingList>::Shared<M, Y> {
                $sum::$variant(shared)
            }
        }

        listed_slots!($list, $sum; [$($before,)* $current]; $(($after, $later_variant, $later_index))*);
    };
}

macro_rules! binding_segment {
    ($list:ident, $sum:ident; $(($member:ident, $variant:ident, $index:literal))+) => {
        impl<$($member,)+ R> BindingList for $list<$($member,)+ R>
        where
            $($member: LinkBinding + 'static,)+
            R: FullList + FullBindingList + 'static,
        {
            type Shared<M: LinkSum, Y: EndpointSynchronization> =
                $sum<$(Arc<BindingShared<$member, M, Y>>,)+ R::Shared<M, Y>>;
        }

        impl<B, J, $($member,)+ R> ListedBinding<$list<$($member,)+ R>, Next<J>> for B
        where
            $($member: LinkBinding + 'static,)+
            R: FullList + FullBindingList + 'static,
            B: ListedFullBinding<R, J>,
        {
            fn listed<M: LinkSum, Y: EndpointSynchronization>(
                shared: Arc<BindingShared<Self, M, Y>>,
            ) -> <$list<$($member,)+ R> as BindingList>::Shared<M, Y> {
                $sum::Next(B::listed_full(shared))
            }
        }

        listed_slots!($list, $sum; []; $(($member, $variant, $index))+);
    };
}

binding_segment!(List1, Sum1; (A0, V0, 0));
binding_segment!(List2, Sum2; (A0, V0, 0) (A1, V1, 1));
binding_segment!(List3, Sum3; (A0, V0, 0) (A1, V1, 1) (A2, V2, 2));
binding_segment!(List4, Sum4; (A0, V0, 0) (A1, V1, 1) (A2, V2, 2) (A3, V3, 3));
binding_segment!(List5, Sum5; (A0, V0, 0) (A1, V1, 1) (A2, V2, 2) (A3, V3, 3) (A4, V4, 4));
binding_segment!(List6, Sum6; (A0, V0, 0) (A1, V1, 1) (A2, V2, 2) (A3, V3, 3) (A4, V4, 4) (A5, V5, 5));
binding_segment!(List7, Sum7; (A0, V0, 0) (A1, V1, 1) (A2, V2, 2) (A3, V3, 3) (A4, V4, 4) (A5, V5, 5) (A6, V6, 6));

impl<A0, A1, A2, A3, A4, A5, A6, R> FullBindingList for List7<A0, A1, A2, A3, A4, A5, A6, R>
where
    A0: LinkBinding + 'static,
    A1: LinkBinding + 'static,
    A2: LinkBinding + 'static,
    A3: LinkBinding + 'static,
    A4: LinkBinding + 'static,
    A5: LinkBinding + 'static,
    A6: LinkBinding + 'static,
    R: FullList + FullBindingList + 'static,
{
    type Shared<M: LinkSum, Y: EndpointSynchronization> = <Self as BindingList>::Shared<M, Y>;
}

/// What an endpoint of the choices `E` keeps of one of its bindings: the
/// binding's shared state, as a member of the sum of its binding types.
pub(crate) type SharedBindingOf<E> = <<E as EndpointChoices>::Bindings as BindingList>::Shared<
    <E as EndpointChoices>::Links,
    <E as EndpointChoices>::Synchronization,
>;

/// How the state of an endpoint of the choices `E` is synchronized.
pub type SynchronizationOf<E> = <E as EndpointChoices>::Synchronization;
/// What builds the hashers of the maps of an endpoint of the choices `E`.
pub(crate) type HashBuilderOf<E> = <SynchronizationOf<E> as EndpointSynchronization>::HashBuilder;
/// A wrapper of state of type `T` of an endpoint of the choices `E`.
pub(crate) type SharedStateOf<E, T> = <SynchronizationOf<E> as Synchronization>::SharedState<T>;

/// The link of an endpoint of the choices `E`.
pub type LinkOf<E> = EndpointLink<<E as EndpointChoices>::Links>;
/// This side's end of a link of an endpoint of the choices `E`.
pub type LocalOf<E> = <<E as EndpointChoices>::Links as LinkSum>::Local;
/// The peer's end of a link of an endpoint of the choices `E`.
pub type PeerOf<E> = <<E as EndpointChoices>::Links as LinkSum>::Peer;
/// A datagram an endpoint of the choices `E` receives.
pub type DatagramOf<E> = ReceivedDatagram<CopiedPayload, LinkOf<E>>;
/// A datagram that every candidate left unclaimed, which routing hands to
/// the reflow driver.
pub(crate) type WorkOf<E> = UnclaimedWork<CopiedPayload, LinkOf<E>, ByteCharge>;
/// Where routing hands unclaimed datagrams over.
pub(crate) type ReflowPosterOf<E> = UnclaimedWorkPoster<E>;
/// What takes over a datagram every candidate left, in the routing domain of
/// an endpoint of the choices `E`.
pub type HandoffOf<E> = ReflowHandoff<ReflowPosterOf<E>, LocalOf<E>, ByteCharge>;
/// The candidate routing gives a deliverer of an endpoint of the choices
/// `E`, with each datagram.
pub(crate) type CandidateOf<E> = DatagramClaimCandidate<DatagramOf<E>, LocalOf<E>, HandoffOf<E>>;
/// The view of a datagram in the receive area of a connection of an
/// endpoint of the choices `E`.
pub(crate) type DeliveryViewOf<'a, E> =
    DatagramDelivery<'a, DatagramOf<E>, LinkOf<E>, HandoffOf<E>>;

/// Claims `delivery` and copies it out as a datagram of its own.
///
/// Transitional: the claimed bytes are copied once more into a payload of
/// their own, so that the datagram goes on by value as before; processing
/// it in place in the receive area replaces this copy later in the batch
/// (step 7).
pub(crate) fn claim_copied<E: EndpointChoices>(delivery: DeliveryViewOf<'_, E>) -> DatagramOf<E> {
    let arrival = delivery.arrival().clone();
    let bytes = delivery.claim();
    ReceivedDatagram::new(CopiedPayload::from(&*bytes), arrival)
}

/// The index of the route entries of an endpoint of the choices `E`.
pub(crate) type RouteIndexOf<E> =
    <SynchronizationOf<E> as EndpointSynchronization>::RouteIndex<EndpointDeliverer<E>, LocalOf<E>>;
/// A route entry the endpoint registered for a connection.
pub(crate) type RegistrationOf<E> = <RouteIndexOf<E> as RouteIndex<LocalOf<E>>>::Registration;
/// The table of the peers' stateless reset tokens of an endpoint of the
/// choices `E`, shared by its routing, which detects resets, and its
/// connections, which register the tokens.
pub type ResetTokensOf<E> = <SynchronizationOf<E> as EndpointSynchronization>::StatelessResetTokens<
    PeerOf<E>,
    Arc<StatelessResetSignal>,
>;
/// The receive queue of a connection of an endpoint of the choices `E`.
pub(crate) type ReceiveQueueOf<E> =
    <SynchronizationOf<E> as EndpointSynchronization>::DatagramDeliveryQueue<
        DatagramOf<E>,
        LinkOf<E>,
        HandoffOf<E>,
    >;
/// What posts to the receive queue of a connection of an endpoint of the
/// choices `E`.
pub(crate) type ReceivePosterOf<E> =
    <ReceiveQueueOf<E> as DatagramDeliveryQueue<DatagramOf<E>, LinkOf<E>, HandoffOf<E>>>::Poster;
/// The local ends on which a connection of an endpoint of the choices `E`
/// uses zero-length connection IDs.
pub(crate) type ZeroLengthLocalsOf<E> =
    <SynchronizationOf<E> as EndpointSynchronization>::ZeroLengthLocals<LocalOf<E>>;
/// One connection's hold on a local end for zero-length connection IDs, in
/// an endpoint of the choices `E`.
pub(crate) type ZeroLengthOccupancyOf<E> =
    <ZeroLengthLocalsOf<E> as ZeroLengthLocals<LocalOf<E>>>::Occupancy;

/// The deliverer of every route entry of an endpoint: it copies each
/// datagram, with its candidate, into the receive area of one connection's
/// datagram receiver.
///
/// It holds only a weak poster: once the connection's receiver is gone, or
/// while its receive area is full, nothing is copied and the candidate is
/// dropped where it is posted; a datagram its receive area could not hold is
/// counted in the endpoint's accounts.
#[doc(hidden)]
pub struct EndpointDeliverer<E: EndpointChoices> {
    poster: ReceivePosterOf<E>,
    accounts: Arc<ReceiveAccounts>,
}

impl<E: EndpointChoices> EndpointDeliverer<E> {
    pub(crate) fn new(poster: ReceivePosterOf<E>, accounts: Arc<ReceiveAccounts>) -> Self {
        Self { poster, accounts }
    }
}

impl<E: EndpointChoices> DatagramDeliverer<DatagramOf<E>, LinkOf<E>> for EndpointDeliverer<E> {
    type Handoff = HandoffOf<E>;

    fn deliver(&self, datagram: &ReceivedDatagram<&[u8], LinkOf<E>>, candidate: CandidateOf<E>) {
        // A closed queue has no receiver left to count for, and a refusal
        // of the incoming quota is counted where the quota is.
        if self.poster.post(datagram, candidate) == Err(PostRefusedError::AreaFull) {
            self.accounts.count_receive_area_full();
        }
    }
}

impl<E: EndpointChoices> fmt::Debug for EndpointDeliverer<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointDeliverer")
            .field("closed", &self.poster.is_closed())
            .finish()
    }
}

/// The datagram receiver of a connection of an endpoint of the choices `E`:
/// the [`Receiver`](sakuya_connection::v1::MakerChoices::Receiver) of its
/// connections' choices.
///
/// It is the delivery queue its route entries post to, and it holds some
/// of those entries: the one under the client's first destination
/// connection ID, for a server, and the entry of a zero-length first local
/// connection ID, registered by its local end. They are revoked when the
/// receiver is dropped, with the connection's first logical path. The
/// entries of the connection IDs that are not empty are kept by the
/// connection's local connection ID strategy.
pub struct ConnectionDatagramReceiver<E: EndpointChoices> {
    queue: ReceiveQueueOf<E>,
    initial: Option<RegistrationOf<E>>,
    first_local: Option<FirstLocalRegistration<E>>,
}

/// The route entry of a connection's zero-length first local connection
/// ID, which its local end is registered for.
pub(crate) enum FirstLocalRegistration<E: EndpointChoices> {
    /// The zero-length one of a generator of zero-length connection IDs,
    /// held for the entry to stay registered.
    Issued(RegistrationOf<E>),
    /// The zero-length connection ID, with the occupancy of its local end.
    ZeroLength(ZeroLengthRegistration<RegistrationOf<E>, ZeroLengthOccupancyOf<E>>),
}

impl<E: EndpointChoices> ConnectionDatagramReceiver<E> {
    pub(crate) fn new(queue: ReceiveQueueOf<E>, initial: Option<RegistrationOf<E>>) -> Self {
        Self {
            queue,
            initial,
            first_local: None,
        }
    }

    /// A poster to the receiver's queue, for the deliverer of a new entry.
    pub(crate) fn poster(&self) -> ReceivePosterOf<E> {
        self.queue.poster()
    }

    /// Keeps the entry of the first local connection ID.
    pub(crate) fn keep_first_local(&mut self, registration: FirstLocalRegistration<E>) {
        self.first_local = Some(registration);
    }
}

impl<E: EndpointChoices> LogicalPathDatagramReceiver<LinkOf<E>> for ConnectionDatagramReceiver<E> {
    type Handoff = HandoffOf<E>;
    type Locked<'a>
        =
        <ReceiveQueueOf<E> as DatagramDeliveryQueue<DatagramOf<E>, LinkOf<E>, HandoffOf<E>>>::Locked<
            'a,
        >
    where
        Self: 'a;

    fn lock(&mut self) -> Self::Locked<'_> {
        self.queue.lock()
    }
}

impl<E: EndpointChoices> fmt::Debug for ConnectionDatagramReceiver<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionDatagramReceiver")
            .field("initial", &self.initial.is_some())
            .field("first_local", &self.first_local.is_some())
            .finish()
    }
}
