//! The streams the set gives the application: the operations that open and
//! accept them ([`ApplicationStreams`]), and the handles these give
//! ([`LentStreamSend`], [`LentStreamReceive`]), which keep the entry to the
//! layer and borrow it once for each operation.

mod receive;
mod send;

use core::{
    fmt,
    marker::PhantomData,
    task::{Poll, Waker},
};

use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::send_options::urgency::SendUrgency;
use sakuya_wire_v1::stream_id::{Directionality, StreamId};

pub use self::{receive::LentStreamReceive, send::LentStreamSend};
use super::{
    OwnedStreamSet, SharedEvents, StrategyPublisherForTicket, StreamIntent, StreamWaiter,
    StreamWaiterToken, TryOpenStreamError, WaitSlot, placed,
};
use crate::v1::application_handles::{
    layer_call::{LayerLender, LayerOperation},
    stream::StreamWriter,
    stream_layer::ApplicationStreams,
};

/// Keep notifications outside the entire borrow, including through a
/// custom layer lender and during unwind.
fn with_part<A, Lc, K, Rs: StreamResets, P, E: SharedEvents, R>(
    lender: &A,
    op: impl FnOnce(&mut A::Set, &mut A::Publisher) -> R,
) -> Result<R, sakuya_stream_v1::connection::LayerEndedError<Lc>>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
{
    crate::v1::streams::delivery::within(|scope| {
        let mut notifications = None;
        lender.with(|set, publish| {
            *scope = set.events.scope();
            notifications = Some(set.writers.hold());
            op(set, publish)
        })
    })
}

/// What a handle has the set let go of as it is dropped (`LetGo`).
enum LetGo {
    /// The part: it was the last handle.
    Part,
    /// The wait of the handle, in this slot.
    Wait(WaitSlot),
    Observations {
        progress: Option<WaitSlot>,
        stop: Option<WaitSlot>,
    },
}

/// The writer and the reader of a bidirectional stream.
type BothEnds<A, Ij, Ro> = (
    StreamWriter<LentStreamSend<A, Ij>>,
    LentStreamReceive<A, Ij, Ro>,
);

/// Whatever the strategy, whose publisher takes the stream intents at `Ij`
/// and gives the set's tickets for them.
impl<A, Lc, K, Rs, P, E, Ij, Ro> ApplicationStreams<A, Ij, Ro> for OwnedStreamSet<Lc, K, Rs, P, E>
where
    Ij: 'static,
    Ro: 'static,
    A: LayerLender<Set = Self, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency + 'static,
    E: SharedEvents,
{
    type SendStream = LentStreamSend<A, Ij>;
    type ReceiveStream = LentStreamReceive<A, Ij, Ro>;
    type OpenBi = OpenBi<Ij, Ro>;
    type OpenUni = OpenUni<Ij>;
    type AcceptBi = AcceptBi<Ij, Ro>;
    type AcceptUni = AcceptUni<Ij, Ro>;

    fn open_bi() -> OpenBi<Ij, Ro> {
        OpenBi {
            places: PhantomData,
        }
    }

    fn open_uni() -> OpenUni<Ij> {
        OpenUni {
            places: PhantomData,
        }
    }

    fn accept_bi() -> AcceptBi<Ij, Ro> {
        AcceptBi {
            places: PhantomData,
        }
    }

    fn accept_uni() -> AcceptUni<Ij, Ro> {
        AcceptUni {
            places: PhantomData,
        }
    }

    fn try_open_bi(
        set: &mut Self,
        publish: &mut A::Publisher,
        lender: &A,
    ) -> Result<BothEnds<A, Ij, Ro>, TryOpenStreamError<Lc>> {
        let publish = &mut placed::<_, P, Ij>(publish);
        let prepared = (lender.clone(), lender.clone(), P::default());
        set.open_next(publish, Directionality::Bidirectional, None)
            .map(|id| both_ends(prepared, id))
            .ok_or(TryOpenStreamError::AtLimit)
    }

    fn try_open_uni(
        set: &mut Self,
        publish: &mut A::Publisher,
        lender: &A,
    ) -> Result<StreamWriter<LentStreamSend<A, Ij>>, TryOpenStreamError<Lc>> {
        let publish = &mut placed::<_, P, Ij>(publish);
        let prepared = (lender.clone(), P::default());
        set.open_next(publish, Directionality::Unidirectional, None)
            .map(|id| writer(prepared.0, id, prepared.1))
            .ok_or(TryOpenStreamError::AtLimit)
    }
}

/// The writer of `id`, a stream the set just opened or accepted.
fn writer<A, Lc, K, Rs, P, E, Ij>(
    lender: A,
    id: StreamId,
    parameters: P,
) -> StreamWriter<LentStreamSend<A, Ij>>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency + 'static,
    E: SharedEvents,
{
    StreamWriter::with_parameters(LentStreamSend::new(lender, id), parameters)
}

/// The writer and the reader of `id`, as [`writer`].
fn both_ends<A, Lc, K, Rs, P, E, Ij, Ro>(
    (sending, receiving, parameters): (A, A, P),
    id: StreamId,
) -> BothEnds<A, Ij, Ro>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency + 'static,
    E: SharedEvents,
{
    (
        writer(sending, id, parameters),
        LentStreamReceive::new(receiving, id),
    )
}

/// Opening a bidirectional stream (`OpenBi`).
#[must_use = "the stream operation does nothing unless polled"]
pub struct OpenBi<Ij, Ro> {
    places: PhantomData<fn() -> (Ij, Ro)>,
}

impl<Ij, Ro> fmt::Debug for OpenBi<Ij, Ro> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenBi").finish_non_exhaustive()
    }
}

impl<A, Lc, K, Rs, P, E, Ij, Ro> LayerOperation<A> for OpenBi<Ij, Ro>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency + 'static,
    E: SharedEvents,
{
    const STREAM_EVENTS: bool = E::ENABLED;
    type Output = BothEnds<A, Ij, Ro>;
    type WaitRegistration = StreamWaiterToken;

    fn poll(
        &mut self,
        set: &mut OwnedStreamSet<Lc, K, Rs, P, E>,
        publish: &mut A::Publisher,
        lender: &A,
        wait: &mut Option<StreamWaiterToken>,
        waker: &Waker,
    ) -> Poll<BothEnds<A, Ij, Ro>> {
        let publish = &mut placed::<_, P, Ij>(publish);
        let waiter = StreamWaiter::new(wait, waker);
        let prepared = (lender.clone(), lender.clone(), P::default());
        set.open_next(publish, Directionality::Bidirectional, Some(waiter))
            .map_or(Poll::Pending, |id| Poll::Ready(both_ends(prepared, id)))
    }

    fn cancel_wait(
        set: &mut OwnedStreamSet<Lc, K, Rs, P, E>,
        wait: StreamWaiterToken,
    ) -> Option<Waker> {
        set.withdraw_wait(wait)
    }
}

/// Opening a unidirectional stream (`OpenUni`).
#[must_use = "the stream operation does nothing unless polled"]
pub struct OpenUni<Ij> {
    places: PhantomData<fn() -> Ij>,
}

impl<Ij> fmt::Debug for OpenUni<Ij> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenUni").finish_non_exhaustive()
    }
}

impl<A, Lc, K, Rs, P, E, Ij> LayerOperation<A> for OpenUni<Ij>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency + 'static,
    E: SharedEvents,
{
    const STREAM_EVENTS: bool = E::ENABLED;
    type Output = StreamWriter<LentStreamSend<A, Ij>>;
    type WaitRegistration = StreamWaiterToken;

    fn poll(
        &mut self,
        set: &mut OwnedStreamSet<Lc, K, Rs, P, E>,
        publish: &mut A::Publisher,
        lender: &A,
        wait: &mut Option<StreamWaiterToken>,
        waker: &Waker,
    ) -> Poll<StreamWriter<LentStreamSend<A, Ij>>> {
        let publish = &mut placed::<_, P, Ij>(publish);
        let waiter = StreamWaiter::new(wait, waker);
        let prepared = (lender.clone(), P::default());
        set.open_next(publish, Directionality::Unidirectional, Some(waiter))
            .map_or(Poll::Pending, |id| {
                Poll::Ready(writer(prepared.0, id, prepared.1))
            })
    }

    fn cancel_wait(
        set: &mut OwnedStreamSet<Lc, K, Rs, P, E>,
        wait: StreamWaiterToken,
    ) -> Option<Waker> {
        set.withdraw_wait(wait)
    }
}

/// Accepting the next bidirectional stream the peer opened (`AcceptBi`).
#[must_use = "the stream operation does nothing unless polled"]
pub struct AcceptBi<Ij, Ro> {
    places: PhantomData<fn() -> (Ij, Ro)>,
}

impl<Ij, Ro> fmt::Debug for AcceptBi<Ij, Ro> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptBi").finish_non_exhaustive()
    }
}

impl<A, Lc, K, Rs, P, E, Ij, Ro> LayerOperation<A> for AcceptBi<Ij, Ro>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency + 'static,
    E: SharedEvents,
{
    const STREAM_EVENTS: bool = E::ENABLED;
    type Output = BothEnds<A, Ij, Ro>;
    type WaitRegistration = StreamWaiterToken;

    fn poll(
        &mut self,
        set: &mut OwnedStreamSet<Lc, K, Rs, P, E>,
        _: &mut A::Publisher,
        lender: &A,
        wait: &mut Option<StreamWaiterToken>,
        waker: &Waker,
    ) -> Poll<BothEnds<A, Ij, Ro>> {
        let waiter = StreamWaiter::new(wait, waker);
        let prepared = (lender.clone(), lender.clone(), P::default());
        set.accept_next(Directionality::Bidirectional, waiter)
            .map(|id| {
                let (writer, reader) = both_ends(prepared, id);
                reader.keep_zero_rtt(set);
                (writer, reader)
            })
    }

    fn cancel_wait(
        set: &mut OwnedStreamSet<Lc, K, Rs, P, E>,
        wait: StreamWaiterToken,
    ) -> Option<Waker> {
        set.withdraw_wait(wait)
    }
}

/// Accepting the next unidirectional stream the peer opened (`AcceptUni`).
#[must_use = "the stream operation does nothing unless polled"]
pub struct AcceptUni<Ij, Ro> {
    places: PhantomData<fn() -> (Ij, Ro)>,
}

impl<Ij, Ro> fmt::Debug for AcceptUni<Ij, Ro> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptUni").finish_non_exhaustive()
    }
}

impl<A, Lc, K, Rs, P, E, Ij, Ro> LayerOperation<A> for AcceptUni<Ij, Ro>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency + 'static,
    E: SharedEvents,
{
    const STREAM_EVENTS: bool = E::ENABLED;
    type Output = LentStreamReceive<A, Ij, Ro>;
    type WaitRegistration = StreamWaiterToken;

    fn poll(
        &mut self,
        set: &mut OwnedStreamSet<Lc, K, Rs, P, E>,
        _: &mut A::Publisher,
        lender: &A,
        wait: &mut Option<StreamWaiterToken>,
        waker: &Waker,
    ) -> Poll<LentStreamReceive<A, Ij, Ro>> {
        let waiter = StreamWaiter::new(wait, waker);
        let receiving = lender.clone();
        set.accept_next(Directionality::Unidirectional, waiter)
            .map(|id| {
                let reader = LentStreamReceive::new(receiving, id);
                reader.keep_zero_rtt(set);
                reader
            })
    }

    fn cancel_wait(
        set: &mut OwnedStreamSet<Lc, K, Rs, P, E>,
        wait: StreamWaiterToken,
    ) -> Option<Waker> {
        set.withdraw_wait(wait)
    }
}
