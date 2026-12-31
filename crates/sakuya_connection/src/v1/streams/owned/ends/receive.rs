//! The receiving part of a stream in the application's hands
//! ([`LentStreamReceive`]), and what the set does for it.

use crate::v1::streams::held_ends::ReadWait;
use core::{
    fmt,
    marker::PhantomData,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use bytes::BufMut;
use kasen_handshake::role;
use nitori_io::{ChunkSegment, Read, ReadChunk, ReadSegment};
use nitori_sync::{IntoShared, IsExclusive, LocalShare, SendShare, SyncShare};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::{
    connection::LayerEndedError,
    receive::stop::StopError,
    send_options::{destination::AnyActiveLinkPath, urgency::SendUrgency},
};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{application_error::ApplicationErrorCode, stream_id::StreamId};

use super::{
    super::{
        ChunkOf, IntentPublisher, OwnedStreamSet, PlacedPublisher, ReadErrorOf, SharedEvents,
        StrategyPublisherForTicket, StreamIntent, WaitSlot, held_part_gone, placed,
    },
    LetGo,
};
use crate::v1::application_handles::{
    capabilities::ConnectionCloseCause,
    layer_call::LayerLender,
    stream::{
        AbortReading, PeerReceive, PeerReceiveResult, PeerReceiveTarget, ReadProgress, StopStream,
        StreamIdAccess,
        holder::{ArcCounted, Exclusive, RcCounted, StreamHolder},
    },
};

/// What the holder of a receiving part has the set do, besides reading.
impl<Lc, K, Rs: StreamResets, P, E> OwnedStreamSet<Lc, K, Rs, P, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    pub(in crate::v1::streams::owned) fn stop_through<H>(
        &mut self,
        publish: &mut H,
        id: StreamId,
        code: ApplicationErrorCode,
    ) -> Result<(), StopError<Lc>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        self.change_held_receiving(id, publish, |end, _, _| end.receiver.stop(code))?
    }

    pub(in crate::v1::streams::owned) fn abort_reading_through<H>(
        &mut self,
        publish: &mut H,
        id: StreamId,
        code: ApplicationErrorCode,
    ) where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        // once the driver panicked nothing changes, and nobody is taken out
        let _ = self.change_held_receiving(id, publish, |end, _, readers| {
            end.receiver.abort_reading(code);
            *readers = end.take_readers();
        });
    }

    pub(in crate::v1::streams::owned) fn held_receiver_ref(
        &self,
        id: StreamId,
    ) -> Result<&crate::v1::streams::set_state::ReceivingEnd<Lc, K, Rs, P>, LayerEndedError<Lc>>
    {
        self.panicked()?;
        if let Some(end) = &self.set.end {
            return Err(LayerEndedError::new(end.clone()));
        }
        self.set
            .receivers
            .get(&id)
            .or_else(|| self.set.held_receivers.get(&id))
            .filter(|part| part.held)
            .map(|part| &part.end)
            .ok_or_else(|| held_part_gone(id))
    }

    /// Whether the stream `id`, whose receiving part is held, had data in a
    /// 0-RTT packet.
    pub(in crate::v1::streams::owned) fn held_received_zero_rtt(&self, id: StreamId) -> bool {
        self.set
            .receivers
            .get(&id)
            .or_else(|| self.set.held_receivers.get(&id))
            .is_some_and(|part| part.held && part.end.receiver.received_zero_rtt())
    }
}

/// The reader of a stream of an [`OwnedStreamSet`] (`LentStreamReceive`): it
/// keeps the entry `A` to its layer, and each operation borrows the layer
/// once.
///
/// `Ij` is where the stream intents are in the composition's sum of intents,
/// `Ro` this side's role, and `H` how the part is held: alone, until
/// [`IntoShared`] makes a reader that can be cloned. Dropping the last one
/// gives the reading up, and dropping another withdraws the read that waits
/// through it. Both borrow the layer too: a reader is not dropped while the
/// connection is borrowed (see
/// [`layer_call`](crate::v1::application_handles::layer_call)).
///
/// The entry says how far the shares go: one in an [`Rc`](alloc::rc::Rc)
/// stays on its thread, and so do they.
///
/// ```compile_fail,E0277
/// use std::rc::Rc;
///
/// use nitori_sync::{IntoShared, SendShare};
/// use sakuya_connection::v1::streams::owned::ends::LentStreamReceive;
///
/// fn shares<R, H: IntoShared<R>>() {}
/// shares::<SendShare, LentStreamReceive<Rc<()>, (), ()>>();
/// ```
///
/// ```compile_fail,E0277
/// use std::rc::Rc;
///
/// use nitori_sync::{IntoShared, SyncShare};
/// use sakuya_connection::v1::streams::owned::ends::LentStreamReceive;
///
/// fn shares<R, H: IntoShared<R>>() {}
/// shares::<SyncShare, LentStreamReceive<Rc<()>, (), ()>>();
/// ```
#[must_use = "dropping a reader gives the reading up"]
pub struct LentStreamReceive<A, Ij, Ro, H: StreamHolder = Exclusive> {
    lender: A,
    stream_id: StreamId,
    /// `None` only once it was let go or moved on.
    holder: Option<H>,
    /// Where the set keeps this handle's last pending read.
    read_slot: Option<WaitSlot>,
    peer_slot: Option<WaitSlot>,
    let_go: fn(&A, StreamId, LetGo),
    places: PhantomData<fn() -> (Ij, Ro)>,
}

impl<A, Ij, Ro> LentStreamReceive<A, Ij, Ro> {
    /// The reader of `stream_id`, whose receiving part the set holds for it
    /// from now on.
    pub(super) fn new<Lc, K, Rs, P, E>(lender: A, stream_id: StreamId) -> Self
    where
        A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
        A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
        Rs: StreamResets,
        P: Clone + PartialEq + Default + SendUrgency,
        E: SharedEvents,
    {
        Self {
            lender,
            stream_id,
            holder: Some(Exclusive::default()),
            read_slot: None,
            peer_slot: None,
            // once the layer ended there is nothing to give back to, and
            // nobody waits
            let_go: |lender, id, what| {
                let _ = super::with_part(lender, |set, publish| match what {
                    LetGo::Part => {
                        set.reclaim_reader_through(&mut placed::<_, P, Ij>(publish), id);
                    }
                    LetGo::Wait(slot) => set.withdraw_reader(id, slot),
                    LetGo::Observations { mut progress, .. } => {
                        if let Ok(end) = set.held_receiving(id)
                            && let Some(old) = end.withdraw_peer(&mut progress)
                        {
                            set.writers.release(old)
                        }
                    }
                });
            },
            places: PhantomData,
        }
    }
}

impl<A, Ij, Ro, H: StreamHolder> LentStreamReceive<A, Ij, Ro, H> {
    /// Keep whether the stream had data in a 0-RTT packet, as `set` knows it.
    pub(super) fn keep_zero_rtt<Lc, K, Rs, P, E>(&self, set: &OwnedStreamSet<Lc, K, Rs, P, E>)
    where
        Rs: StreamResets,
        P: Clone + PartialEq + Default + SendUrgency,
        E: SharedEvents,
    {
        note_zero_rtt(&self.holder, set, self.stream_id);
    }
}

/// Keep with `holder`, which holds the receiving part of `id`, whether the
/// stream had data in a 0-RTT packet.
fn note_zero_rtt<H: StreamHolder, Lc, K, Rs, P, E>(
    holder: &Option<H>,
    set: &OwnedStreamSet<Lc, K, Rs, P, E>,
    id: StreamId,
) where
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    if let Some(holder) = holder
        && !holder.zero_rtt()
        && set.held_received_zero_rtt(id)
    {
        holder.note_zero_rtt();
    }
}

/// What the operations of a reader reach.
impl<A, Lc, K, Rs, P, E, Ij, Ro, H: StreamHolder> LentStreamReceive<A, Ij, Ro, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    /// Borrow the layer once for `op`, with the set and its publisher, after
    /// keeping whether the stream had data in a 0-RTT packet.
    fn with_set<R>(
        &self,
        op: impl FnOnce(
            &mut OwnedStreamSet<Lc, K, Rs, P, E>,
            &mut PlacedPublisher<'_, A::Publisher, StreamIntent<P>, Ij>,
            StreamId,
        ) -> R,
    ) -> Result<R, LayerEndedError<Lc>> {
        super::with_part(&self.lender, |set, publish| {
            self.keep_zero_rtt(set);
            op(set, &mut placed::<_, P, Ij>(publish), self.stream_id)
        })
    }

    /// As [`with_set`](Self::with_set) for a read, with the slot it waits in.
    fn with_read_slot<R>(
        &mut self,
        op: impl FnOnce(
            &mut OwnedStreamSet<Lc, K, Rs, P, E>,
            &mut PlacedPublisher<'_, A::Publisher, StreamIntent<P>, Ij>,
            StreamId,
            &mut Option<WaitSlot>,
        ) -> R,
    ) -> Result<R, LayerEndedError<Lc>> {
        let Self {
            lender,
            stream_id,
            holder,
            read_slot,
            ..
        } = self;

        super::with_part(lender, |set, publish| {
            note_zero_rtt(holder, set, *stream_id);
            op(set, &mut placed::<_, P, Ij>(publish), *stream_id, read_slot)
        })
    }
}

/// A server's reader tells whether the stream had data in 0-RTT packets; a
/// client's has no such method:
///
/// ```compile_fail,E0599
/// # use sakuya_connection::v1::streams::owned::ends::LentStreamReceive;
/// # use kasen_handshake::role::Client;
/// # use sakuya_connection::v1::application_handles::stream::holder::StreamHolder;
/// fn ask<A, Ij, H: StreamHolder>(reader: &LentStreamReceive<A, Ij, Client, H>) -> bool {
///     reader.received_zero_rtt()
/// }
/// ```
impl<A, Lc, K, Rs, P, E, Ij, H: StreamHolder> LentStreamReceive<A, Ij, role::Server, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    /// Whether a STREAM frame of the stream arrived in a 0-RTT packet and
    /// was taken: data the client sent in 0-RTT, which an attacker may
    /// replay (RFC 9001 §9.2). Once the layer ended, as an operation on the
    /// stream last found it.
    pub fn received_zero_rtt(&self) -> bool {
        // once the layer ended there is nothing more to learn
        let _ = self.with_set(|_, _, _| ());
        self.holder.as_ref().is_some_and(H::zero_rtt)
    }
}

/// Nothing of it is pinned.
impl<A, Ij, Ro, H: StreamHolder> Unpin for LentStreamReceive<A, Ij, Ro, H> {}

nitori_call::family_receiver!(
    impl [A, Ij, Ro, H: StreamHolder] for LentStreamReceive<A, Ij, Ro, H>
);

impl<A, Ij, Ro> LentStreamReceive<A, Ij, Ro> {
    /// The same handle, held as `H` says.
    fn held_by<H>(mut self) -> LentStreamReceive<A, Ij, Ro, H>
    where
        A: Clone,
        H: StreamHolder + From<Exclusive>,
    {
        LentStreamReceive {
            lender: self.lender.clone(),
            stream_id: self.stream_id,
            holder: self.holder.take().map(H::from),
            read_slot: self.read_slot.take(),
            peer_slot: self.peer_slot.take(),
            let_go: self.let_go,
            places: PhantomData,
        }
    }
}

/// The copies stay on one thread.
impl<A: Clone, Ij, Ro> IntoShared<LocalShare> for LentStreamReceive<A, Ij, Ro> {
    type Shared = LentStreamReceive<A, Ij, Ro, RcCounted>;

    fn into_shared(self) -> Self::Shared {
        self.held_by()
    }
}

/// Each copy has its own clone of the entry, so the entry need not be [`Sync`].
impl<A: Clone + Send, Ij, Ro> IntoShared<SendShare> for LentStreamReceive<A, Ij, Ro> {
    type Shared = LentStreamReceive<A, Ij, Ro, ArcCounted>;

    fn into_shared(self) -> Self::Shared {
        self.held_by()
    }
}

impl<A: Clone + Send + Sync, Ij, Ro> IntoShared<SyncShare> for LentStreamReceive<A, Ij, Ro> {
    type Shared = LentStreamReceive<A, Ij, Ro, ArcCounted>;

    fn into_shared(self) -> Self::Shared {
        self.held_by()
    }
}

/// A clone holds the same part.
impl<A: Clone, Ij, Ro, H: StreamHolder + Clone> Clone for LentStreamReceive<A, Ij, Ro, H> {
    fn clone(&self) -> Self {
        Self {
            lender: self.lender.clone(),
            stream_id: self.stream_id,
            holder: self.holder.clone(),
            read_slot: None,
            peer_slot: None,
            let_go: self.let_go,
            places: PhantomData,
        }
    }
}

impl<A, Ij, Ro, H: StreamHolder> IsExclusive for LentStreamReceive<A, Ij, Ro, H> {
    fn is_exclusive(&self) -> bool {
        self.holder.as_ref().is_some_and(H::is_exclusive)
    }
}

/// A handle dropped withdraws its waits, and the last holder has the set hear
/// that the application no longer holds the receiving part.
impl<A, Ij, Ro, H: StreamHolder> Drop for LentStreamReceive<A, Ij, Ro, H> {
    fn drop(&mut self) {
        let peer = self.peer_slot.take();
        let mut _cleanup = crate::v1::streams::set_state::OnPanic::new(self, |reader| {
            if reader.holder.take().is_some_and(H::let_go) {
                (reader.let_go)(&reader.lender, reader.stream_id, LetGo::Part);
            } else if let Some(slot) = reader.read_slot {
                (reader.let_go)(&reader.lender, reader.stream_id, LetGo::Wait(slot));
            }
        });
        if let Some(slot) = peer {
            let reader = _cleanup.held();
            (reader.let_go)(
                &reader.lender,
                reader.stream_id,
                LetGo::Observations {
                    progress: Some(slot),
                    stop: None,
                },
            );
        }
    }
}

impl<A, Ij, Ro, H: StreamHolder> StreamIdAccess for LentStreamReceive<A, Ij, Ro, H> {
    fn stream_id(&self) -> StreamId {
        self.stream_id
    }
}

impl<A, Ij, Ro, H: StreamHolder> fmt::Debug for LentStreamReceive<A, Ij, Ro, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LentStreamReceive")
            .field("stream_id", &self.stream_id)
            .finish_non_exhaustive()
    }
}

impl<A, Lc, K, Rs, P, E, Ij, Ro, H: StreamHolder> Read for LentStreamReceive<A, Ij, Ro, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    type Error = ReadErrorOf<Lc, Rs>;
    type Metadata = ();

    fn poll_read<'visit, Output: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        destination: &mut Output,
    ) -> Poll<Result<Option<ReadSegment<()>>, Self::Error>>
    where
        Self: 'visit,
    {
        let task = destination
            .has_remaining_mut()
            .then(|| crate::v1::streams::credit::independent(cx.waker()));
        let cx = &mut Context::from_waker(task.as_ref().unwrap_or(Waker::noop()));
        host.get_pin_mut()
            .get_mut()
            .with_read_slot(|set, publish, id, slot| {
                set.poll_read_into_through(publish, id, slot, cx, destination)
            })
            .unwrap_or_else(|ended| Poll::Ready(Err(ended.into())))
            .map_ok(|count| {
                NonZeroUsize::new(count).map(|count| ReadSegment {
                    count,
                    metadata: (),
                })
            })
    }
}

impl<A, Lc, K, Rs, P, E, Ij, Ro, H: StreamHolder> nitori_io::AtEnd
    for LentStreamReceive<A, Ij, Ro, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    type RemainderError = ReadErrorOf<Lc, Rs>;
    fn poll_at_end<'v>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<bool, Self::RemainderError>>
    where
        Self: 'v,
    {
        let this = host.get_pin_mut().get_mut();
        let mut wait = ReadWait::new(crate::v1::streams::credit::independent(cx.waker()));
        this.lender.with(|set, _| {
            note_zero_rtt(&this.holder, set, this.stream_id);
            set.held_receiving(this.stream_id)?.poll_remainder(
                &mut this.read_slot,
                &mut wait,
                |receiver| receiver.at_end(),
            )
        })?
    }
}

impl<A, Lc, K, Rs, P, E, Ij, Ro, H: StreamHolder> nitori_io::ExactLen
    for LentStreamReceive<A, Ij, Ro, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    type Length = u64;
    fn poll_remaining_len<'v>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<u64, Self::RemainderError>>
    where
        Self: 'v,
    {
        let this = host.get_pin_mut().get_mut();
        let mut wait = ReadWait::new(crate::v1::streams::credit::independent(cx.waker()));
        this.lender.with(|set, _| {
            note_zero_rtt(&this.holder, set, this.stream_id);
            set.held_receiving(this.stream_id)?.poll_remainder(
                &mut this.read_slot,
                &mut wait,
                |receiver| receiver.remaining_len(),
            )
        })?
    }
}

/// Blocks as the set keeps them, cut at the maximum.
impl<A, Lc, K, Rs, P, E, Ij, Ro, H: StreamHolder> ReadChunk for LentStreamReceive<A, Ij, Ro, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    type Chunk = ChunkOf;

    fn poll_read_chunk<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<Result<Option<ChunkSegment<Self::Chunk, ()>>, Self::Error>>
    where
        Self: 'visit,
    {
        let task = crate::v1::streams::credit::independent(cx.waker());
        let cx = &mut Context::from_waker(&task);
        host.get_pin_mut()
            .get_mut()
            .with_read_slot(|set, publish, id, slot| {
                set.poll_read_chunk_through(publish, id, slot, cx, maximum)
            })
            .unwrap_or_else(|ended| Poll::Ready(Err(ended.into())))
            .map_ok(|chunk| {
                chunk.map(|chunk| ChunkSegment {
                    chunk,
                    metadata: (),
                })
            })
    }
}
impl<A, Lc, K, Rs, P, E, Ij, Ro, H: StreamHolder> nitori_io::Skip
    for LentStreamReceive<A, Ij, Ro, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    fn poll_skip<'v>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        maximum: usize,
    ) -> Poll<Result<Option<usize>, Self::Error>>
    where
        Self: 'v,
    {
        let Some(maximum) = NonZeroUsize::new(maximum) else {
            let mut nothing: &mut [u8] = &mut [];
            core::task::ready!(<Self as nitori_io::Read>::poll_read(host, cx, &mut nothing))?;
            return Poll::Ready(Ok(Some(0)));
        };
        <Self as nitori_io::ReadChunk>::poll_read_chunk(host, cx, maximum)
            .map_ok(|chunk| chunk.map(|s| bytes::Buf::remaining(&s.chunk)))
    }
}

impl<A: LayerLender, Ij, Ro, H: StreamHolder> ConnectionCloseCause
    for LentStreamReceive<A, Ij, Ro, H>
{
    type CloseCause = A::CloseCause;
}

impl<A, Lc, K, Rs, P, E, Ij, Ro, H: StreamHolder> StopStream for LentStreamReceive<A, Ij, Ro, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    fn stop(&mut self, code: ApplicationErrorCode) -> Result<(), StopError<Lc>> {
        self.with_set(|set, publish, id| set.stop_through(publish, id, code))
            .unwrap_or_else(|ended| Err(ended.into()))
    }
}

impl<A, Lc, K, Rs, P, E, Ij, Ro, H: StreamHolder> AbortReading for LentStreamReceive<A, Ij, Ro, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    fn abort_reading(&mut self, code: ApplicationErrorCode) {
        // once the layer ended there is nothing left to abandon
        let _ = self.with_set(|set, publish, id| set.abort_reading_through(publish, id, code));
    }
}

impl<A, Lc, K, Rs, P, E, Ij, Ro, H: StreamHolder> LentStreamReceive<A, Ij, Ro, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    fn poll_peer_target(
        &mut self,
        cx: &mut Context<'_>,
        target: PeerReceiveTarget,
    ) -> Poll<Result<PeerReceiveResult<<Self as PeerReceive>::Reset>, LayerEndedError<Lc>>> {
        let task = crate::v1::streams::credit::independent(cx.waker());
        let mut old = None;
        let answer = self.lender.with(|set, _| {
            note_zero_rtt(&self.holder, set, self.stream_id);
            set.held_receiving(self.stream_id)?.poll_peer(
                &mut self.peer_slot,
                &task,
                target,
                &mut old,
            )
        })?;
        drop(old);
        answer
    }
}

impl<A, Lc, K, Rs, P, E, Ij, Ro, H: StreamHolder> PeerReceive for LentStreamReceive<A, Ij, Ro, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    type Reset = Rs::Remote;
    crate::v1::application_handles::stream::peer_polls!();
    fn withdraw_peer_wait(&mut self) {
        if let Some(slot) = self.peer_slot.take() {
            (self.let_go)(
                &self.lender,
                self.stream_id,
                LetGo::Observations {
                    progress: Some(slot),
                    stop: None,
                },
            );
        }
    }
    fn accounted_end(&self) -> Result<VarInt, LayerEndedError<Lc>> {
        self.with_set(|set, _, _| set.held_receiver_ref(self.stream_id)?.accounted_end())?
    }
}

impl<A, Lc, K, Rs, P, E, Ij, Ro, H: StreamHolder> ReadProgress for LentStreamReceive<A, Ij, Ro, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    fn delivered_end(&self) -> Result<VarInt, LayerEndedError<Lc>> {
        self.with_set(|set, _, _| {
            set.held_receiver_ref(self.stream_id)?
                .receiver
                .delivered_end()
        })?
    }
    fn reading_ended(&self) -> Result<bool, LayerEndedError<Lc>> {
        self.with_set(|set, _, _| set.held_receiver_ref(self.stream_id)?.reading_ended())?
    }
}
