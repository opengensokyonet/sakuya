//! The operations that open and accept the streams of a [`LockedStreamSet`]
//! ([`ApplicationStreams`]). The handles they give stand alone: they keep
//! nothing of the entry to the layer, and nothing they do borrows it.

use alloc::sync::Arc;
use core::{
    fmt,
    marker::PhantomData,
    task::{Poll, Waker},
};

use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::send_options::{destination::AnyActiveLinkPath, urgency::SendUrgency};
use sakuya_wire_v1::stream_id::{Directionality, StreamId};

use super::{
    LockedStreamReceiveShare, LockedStreamSendShare, PreparedHandles, ReaderOf, StreamParts,
    StreamSetShare, WriterOf, expect_part, handles, lock,
};
use crate::{
    send_strategy::{HoldWakes, IntentPublisher},
    v1::{
        application_handles::{
            established_layer::TryOpenStreamError,
            layer_call::{LayerLender, LayerOperation},
            stream_layer::ApplicationStreams,
        },
        events::SharedEvents,
        streams::{StreamWaiter, StreamWaiterToken, locked::LockedStreamSet, send::StreamIntent},
    },
};

/// The writer and the reader of a bidirectional stream.
type BothEnds<Lc, K, H, Rs, P, E, Ro> = (
    WriterOf<Lc, K, Rs, P, H, E>,
    ReaderOf<Lc, K, Rs, P, H, Ro, E>,
);

/// Whatever the strategy, whose intake the set publishes through itself: the
/// publisher lent with it stays unused.
impl<A, Lc, K, H, Rs, P, E, Ij, Ro> ApplicationStreams<A, Ij, Ro>
    for LockedStreamSet<Lc, K, H, Rs, P, E>
where
    Ij: 'static,
    Ro: 'static,
    A: LayerLender<Set = Self, CloseCause = Lc>,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    type SendStream = LockedStreamSendShare<Lc, K, Rs, P, H, E>;
    type ReceiveStream = LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E>;
    type OpenBi = OpenBi<Ro>;
    type OpenUni = OpenUni;
    type AcceptBi = AcceptBi<Ro>;
    type AcceptUni = AcceptUni<Ro>;

    fn open_bi() -> OpenBi<Ro> {
        OpenBi { side: PhantomData }
    }

    fn open_uni() -> OpenUni {
        OpenUni { _private: () }
    }

    fn accept_bi() -> AcceptBi<Ro> {
        AcceptBi { side: PhantomData }
    }

    fn accept_uni() -> AcceptUni<Ro> {
        AcceptUni { side: PhantomData }
    }

    fn try_open_bi(
        set: &mut Self,
        _: &mut A::Publisher,
        _: &A,
    ) -> Result<BothEnds<Lc, K, H, Rs, P, E, Ro>, TryOpenStreamError<Lc>> {
        open(&set.shared, Directionality::Bidirectional, None)
            .map(|(id, parts, abandon)| both_ends(&set.shared, id, parts, abandon))
            .ok_or(TryOpenStreamError::AtLimit)
    }

    fn try_open_uni(
        set: &mut Self,
        _: &mut A::Publisher,
        _: &A,
    ) -> Result<WriterOf<Lc, K, Rs, P, H, E>, TryOpenStreamError<Lc>> {
        open(&set.shared, Directionality::Unidirectional, None)
            .map(|(id, parts, abandon)| writer(&set.shared, id, parts, abandon))
            .ok_or(TryOpenStreamError::AtLimit)
    }
}

/// Open the next stream of `directionality` of this side on the set `shared`,
/// whose layer has not ended, publishing through a clone of its intake;
/// `None` at the limit, where `waiter` waits, if one is given.
#[allow(clippy::type_complexity)] // a stream of four type parameters
fn open<Lc, K, H, Rs, P, E>(
    shared: &StreamSetShare<Lc, K, H, Rs, P, E>,
    directionality: Directionality,
    waiter: Option<StreamWaiter<'_>>,
) -> Option<(StreamId, StreamParts<Lc, K, Rs, P>, PreparedHandles<H, P>)>
where
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    let mut publish = shared.intake.clone();
    let abandon = PreparedHandles::prepare(&shared.intake, directionality, true);
    shared
        .open_in(
            lock(&shared.set),
            directionality,
            &mut publish,
            waiter,
            false,
        )
        .map(|(id, parts)| (id, parts, abandon))
}

/// The writer of the parts `parts` of `id`.
fn writer<Lc, K, H, Rs, P, E>(
    shared: &Arc<StreamSetShare<Lc, K, H, Rs, P, E>>,
    id: StreamId,
    parts: StreamParts<Lc, K, Rs, P>,
    abandon: PreparedHandles<H, P>,
) -> WriterOf<Lc, K, Rs, P, H, E>
where
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    let (writer, _) = handles::<_, _, _, _, _, (), _>(shared, id, parts, abandon);
    expect_part(writer)
}

/// The reader of the parts `parts` of `id`.
fn reader<Lc, K, H, Rs, P, E, Ro>(
    shared: &Arc<StreamSetShare<Lc, K, H, Rs, P, E>>,
    id: StreamId,
    parts: StreamParts<Lc, K, Rs, P>,
    abandon: PreparedHandles<H, P>,
) -> ReaderOf<Lc, K, Rs, P, H, Ro, E>
where
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    let (_, reader) = handles(shared, id, parts, abandon);
    expect_part(reader)
}

/// The writer and the reader of the parts `parts` of `id`.
fn both_ends<Lc, K, H, Rs, P, E, Ro>(
    shared: &Arc<StreamSetShare<Lc, K, H, Rs, P, E>>,
    id: StreamId,
    parts: StreamParts<Lc, K, Rs, P>,
    abandon: PreparedHandles<H, P>,
) -> BothEnds<Lc, K, H, Rs, P, E, Ro>
where
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    let (writer, reader) = handles(shared, id, parts, abandon);
    (expect_part(writer), expect_part(reader))
}

/// Opening a bidirectional stream (`OpenBi`).
#[must_use = "the stream operation does nothing unless polled"]
pub struct OpenBi<Ro> {
    side: PhantomData<fn() -> Ro>,
}

impl<Ro> fmt::Debug for OpenBi<Ro> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenBi").finish_non_exhaustive()
    }
}

impl<A, Lc, K, H, Rs, P, E, Ro> LayerOperation<A> for OpenBi<Ro>
where
    A: LayerLender<Set = LockedStreamSet<Lc, K, H, Rs, P, E>, CloseCause = Lc>,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    const STREAM_EVENTS: bool = E::ENABLED;
    type Output = BothEnds<Lc, K, H, Rs, P, E, Ro>;
    type WaitRegistration = StreamWaiterToken;

    fn poll(
        &mut self,
        set: &mut LockedStreamSet<Lc, K, H, Rs, P, E>,
        _: &mut A::Publisher,
        _: &A,
        wait: &mut Option<StreamWaiterToken>,
        waker: &Waker,
    ) -> Poll<BothEnds<Lc, K, H, Rs, P, E, Ro>> {
        open(
            &set.shared,
            Directionality::Bidirectional,
            Some(StreamWaiter::new(wait, waker)),
        )
        .map_or(Poll::Pending, |(id, parts, abandon)| {
            Poll::Ready(both_ends(&set.shared, id, parts, abandon))
        })
    }

    fn cancel_wait(
        set: &mut LockedStreamSet<Lc, K, H, Rs, P, E>,
        wait: StreamWaiterToken,
    ) -> Option<Waker> {
        set.shared.cancel_wait(wait)
    }
}

/// Opening a unidirectional stream (`OpenUni`).
#[must_use = "the stream operation does nothing unless polled"]
pub struct OpenUni {
    _private: (),
}

impl fmt::Debug for OpenUni {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenUni").finish_non_exhaustive()
    }
}

impl<A, Lc, K, H, Rs, P, E> LayerOperation<A> for OpenUni
where
    A: LayerLender<Set = LockedStreamSet<Lc, K, H, Rs, P, E>, CloseCause = Lc>,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    const STREAM_EVENTS: bool = E::ENABLED;
    type Output = WriterOf<Lc, K, Rs, P, H, E>;
    type WaitRegistration = StreamWaiterToken;

    fn poll(
        &mut self,
        set: &mut LockedStreamSet<Lc, K, H, Rs, P, E>,
        _: &mut A::Publisher,
        _: &A,
        wait: &mut Option<StreamWaiterToken>,
        waker: &Waker,
    ) -> Poll<WriterOf<Lc, K, Rs, P, H, E>> {
        open(
            &set.shared,
            Directionality::Unidirectional,
            Some(StreamWaiter::new(wait, waker)),
        )
        .map_or(Poll::Pending, |(id, parts, abandon)| {
            Poll::Ready(writer(&set.shared, id, parts, abandon))
        })
    }

    fn cancel_wait(
        set: &mut LockedStreamSet<Lc, K, H, Rs, P, E>,
        wait: StreamWaiterToken,
    ) -> Option<Waker> {
        set.shared.cancel_wait(wait)
    }
}

/// Accepting the next bidirectional stream the peer opened (`AcceptBi`).
#[must_use = "the stream operation does nothing unless polled"]
pub struct AcceptBi<Ro> {
    side: PhantomData<fn() -> Ro>,
}

impl<Ro> fmt::Debug for AcceptBi<Ro> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptBi").finish_non_exhaustive()
    }
}

impl<A, Lc, K, H, Rs, P, E, Ro> LayerOperation<A> for AcceptBi<Ro>
where
    A: LayerLender<Set = LockedStreamSet<Lc, K, H, Rs, P, E>, CloseCause = Lc>,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    const STREAM_EVENTS: bool = E::ENABLED;
    type Output = BothEnds<Lc, K, H, Rs, P, E, Ro>;
    type WaitRegistration = StreamWaiterToken;

    fn poll(
        &mut self,
        set: &mut LockedStreamSet<Lc, K, H, Rs, P, E>,
        _: &mut A::Publisher,
        _: &A,
        wait: &mut Option<StreamWaiterToken>,
        waker: &Waker,
    ) -> Poll<BothEnds<Lc, K, H, Rs, P, E, Ro>> {
        let waiter = StreamWaiter::new(wait, waker);
        let direction = Directionality::Bidirectional;
        let abandon = PreparedHandles::prepare(&set.shared.intake, direction, false);
        let state = lock(&set.shared.set);
        set.shared
            .accept_in(state, direction, waiter, false)
            .map(|(id, parts)| both_ends(&set.shared, id, parts, abandon))
    }

    fn cancel_wait(
        set: &mut LockedStreamSet<Lc, K, H, Rs, P, E>,
        wait: StreamWaiterToken,
    ) -> Option<Waker> {
        set.shared.cancel_wait(wait)
    }
}

/// Accepting the next unidirectional stream the peer opened (`AcceptUni`).
#[must_use = "the stream operation does nothing unless polled"]
pub struct AcceptUni<Ro> {
    side: PhantomData<fn() -> Ro>,
}

impl<Ro> fmt::Debug for AcceptUni<Ro> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptUni").finish_non_exhaustive()
    }
}

impl<A, Lc, K, H, Rs, P, E, Ro> LayerOperation<A> for AcceptUni<Ro>
where
    A: LayerLender<Set = LockedStreamSet<Lc, K, H, Rs, P, E>, CloseCause = Lc>,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    const STREAM_EVENTS: bool = E::ENABLED;
    type Output = ReaderOf<Lc, K, Rs, P, H, Ro, E>;
    type WaitRegistration = StreamWaiterToken;

    fn poll(
        &mut self,
        set: &mut LockedStreamSet<Lc, K, H, Rs, P, E>,
        _: &mut A::Publisher,
        _: &A,
        wait: &mut Option<StreamWaiterToken>,
        waker: &Waker,
    ) -> Poll<ReaderOf<Lc, K, Rs, P, H, Ro, E>> {
        let waiter = StreamWaiter::new(wait, waker);
        let direction = Directionality::Unidirectional;
        let abandon = PreparedHandles::prepare(&set.shared.intake, direction, false);
        let state = lock(&set.shared.set);
        set.shared
            .accept_in(state, direction, waiter, false)
            .map(|(id, parts)| reader(&set.shared, id, parts, abandon))
    }

    fn cancel_wait(
        set: &mut LockedStreamSet<Lc, K, H, Rs, P, E>,
        wait: StreamWaiterToken,
    ) -> Option<Waker> {
        set.shared.cancel_wait(wait)
    }
}
