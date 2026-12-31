//! The sending part of a stream in the application's hands
//! ([`LentStreamSend`]), and what the set does for it.

use core::{
    fmt,
    future::{Future, poll_fn},
    marker::PhantomData,
    num::NonZeroUsize,
    task::{Context, Poll},
};
use sakuya_stream_v1::send::local_reset::LocalResetTarget;

use bytes::{Buf, BytesMut};

use nitori_sync::{IntoShared, IsExclusive, LocalShare, SendShare, SyncShare};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::{
    connection::LayerEndedError,
    send::{
        finish::{CloseError, ResetError},
        write::{FlushError, WriteError, WriteReport},
    },
    send_options::{destination::AnyActiveLinkPath, urgency::SendUrgency},
};

use sakuya_wire_v1::{application_error::ApplicationErrorCode, stream_id::StreamId};

use super::{
    super::{
        IntentPublisher, MarkerOf, OwnedStreamSet, SharedEvents, StrategyPublisherForTicket,
        StreamIntent, WaitSlot, WriteLimitReasonOf, placed,
    },
    LetGo,
};
use crate::v1::application_handles::{
    capabilities::ConnectionCloseCause,
    layer_call::LayerLender,
    stream::{
        CloseStream, LocalSend, ResetStream, SendProgress, SendTarget, StreamIdAccess,
        StreamSendOptions,
        holder::{ArcCounted, Exclusive, RcCounted, StreamHolder},
    },
};
use crate::v1::streams::lending::{LentStorageView, LoanExchange, LoanOf, StorageLender};
use crate::v1::streams::send::SendingEndedError;
use crate::v1::streams::set_state::{Deferred, OnPanic};

/// What the holder of a sending part has the set do, besides writing.
impl<Lc, K, Rs: StreamResets, P, E> OwnedStreamSet<Lc, K, Rs, P, E>
where
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    /// The end moves to the transport when the close ends a stream that
    /// was open; closing again moves nothing.
    pub(in crate::v1::streams::owned) fn close_through<H>(
        &mut self,
        publish: &mut H,
        id: StreamId,
    ) -> Result<(), CloseError<Lc>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        self.change_held_sending(id, publish, |end, events, wakes| {
            end.close_from(events, wakes)
        })?
    }

    pub(in crate::v1::streams::owned) fn reset_through<H>(
        &mut self,
        publish: &mut H,
        id: StreamId,
        code: ApplicationErrorCode,
    ) -> Result<(), ResetError<Lc>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        self.change_held_sending(id, publish, |end, _, wakes| {
            end.end_locally(wakes, |sender| Rs::reset(sender, code))
        })?
    }

    pub(in crate::v1::streams::owned) fn reset_with_through<H>(
        &mut self,
        publish: &mut H,
        id: StreamId,
        request: Rs::ResetRequest,
    ) -> Result<(), Rs::ResetRequestError<Lc>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let support = self.set.peer_reset_support;
        self.change_held_sending(id, publish, |end, _, wakes| {
            end.end_locally(wakes, |sender| Rs::reset_with(sender, support, request))
        })?
    }

    pub(in crate::v1::streams::owned) fn adapt_termination_through<H, R>(
        &mut self,
        publish: &mut H,
        id: StreamId,
        adapt: impl FnOnce(&mut Rs::SendTermination, Rs::PeerSupport) -> R,
    ) -> Result<R, SendingEndedError<Lc>>
    where
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K>,
    {
        let support = self.set.peer_reset_support;
        self.change_held_sending(id, publish, |end, _, _| {
            end.adapt_termination(|policy| adapt(policy, support))
        })?
    }

    /// A view hands its writes over as it is dropped: nothing is held back,
    /// and it is done at once.
    pub(in crate::v1::streams::owned) fn flush_held(
        &mut self,
        id: StreamId,
    ) -> Result<(), FlushError<Lc>> {
        self.held_sending(id)?.sender.flush()
    }
}

/// The share of a stream's sending part in an [`OwnedStreamSet`]
/// (`LentStreamSend`), which a stream writer holds: it keeps the entry `A` to
/// its layer, and each operation borrows the layer once.
///
/// `Ij` is where the stream intents are in the composition's sum of intents,
/// and `H` how the part is held: alone, until [`IntoShared`] makes a share
/// that can be cloned. Dropping the last one gives the stream up, and dropping
/// another withdraws the write that waits through it. Both borrow the layer
/// too: a share is not dropped while the connection is borrowed (see
/// [`layer_call`](crate::v1::application_handles::layer_call)).
///
/// The entry says how far the shares go: one in an [`Rc`](alloc::rc::Rc)
/// stays on its thread, and so do they.
///
/// ```compile_fail,E0277
/// use std::rc::Rc;
///
/// use nitori_sync::{IntoShared, SendShare};
/// use sakuya_connection::v1::streams::owned::ends::LentStreamSend;
///
/// fn shares<R, H: IntoShared<R>>() {}
/// shares::<SendShare, LentStreamSend<Rc<()>, ()>>();
/// ```
///
/// ```compile_fail,E0277
/// use std::rc::Rc;
///
/// use nitori_sync::{IntoShared, SyncShare};
/// use sakuya_connection::v1::streams::owned::ends::LentStreamSend;
///
/// fn shares<R, H: IntoShared<R>>() {}
/// shares::<SyncShare, LentStreamSend<Rc<()>, ()>>();
/// ```
#[must_use = "dropping a stream's sending part gives the stream up"]
pub struct LentStreamSend<A, Ij, H: StreamHolder = Exclusive> {
    lender: A,
    stream_id: StreamId,
    /// `None` only once it was let go or moved on.
    holder: Option<H>,
    /// Where the set keeps this handle's last pending write.
    write_slot: Option<WaitSlot>,
    send_slot: Option<WaitSlot>,
    stop_slot: Option<WaitSlot>,
    let_go: fn(&A, StreamId, LetGo),
    places: PhantomData<fn() -> Ij>,
}

impl<A, Ij> LentStreamSend<A, Ij> {
    /// The share of the sending part of `stream_id`, which the set holds for
    /// it from now on.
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
            write_slot: None,
            send_slot: None,
            stop_slot: None,
            // once the layer ended there is nothing to give back to, and
            // nobody waits
            let_go: |lender, id, what| {
                let _ = super::with_part(lender, |set, publish| match what {
                    LetGo::Part => {
                        set.reclaim_writer_through(&mut placed::<_, P, Ij>(publish), id);
                    }
                    LetGo::Wait(slot) => set.withdraw_writer(id, slot),
                    LetGo::Observations {
                        mut progress,
                        mut stop,
                    } => {
                        if let Ok(end) = set.held_sending(id) {
                            let old = [
                                end.withdraw_send(&mut progress),
                                end.withdraw_stop(&mut stop),
                            ];
                            for task in old.into_iter().flatten() {
                                set.writers.release(task);
                            }
                        }
                    }
                });
            },
            places: PhantomData,
        }
    }
}

/// Nothing of it is pinned.
impl<A, Ij, H: StreamHolder> Unpin for LentStreamSend<A, Ij, H> {}

impl<A, Ij> LentStreamSend<A, Ij> {
    /// The same handle, held as `H` says.
    fn held_by<H>(mut self) -> LentStreamSend<A, Ij, H>
    where
        A: Clone,
        H: StreamHolder + From<Exclusive>,
    {
        LentStreamSend {
            lender: self.lender.clone(),
            stream_id: self.stream_id,
            holder: self.holder.take().map(H::from),
            write_slot: self.write_slot.take(),
            send_slot: self.send_slot.take(),
            stop_slot: self.stop_slot.take(),
            let_go: self.let_go,
            places: PhantomData,
        }
    }
}

/// The copies stay on one thread.
impl<A: Clone, Ij> IntoShared<LocalShare> for LentStreamSend<A, Ij> {
    type Shared = LentStreamSend<A, Ij, RcCounted>;

    fn into_shared(self) -> Self::Shared {
        self.held_by()
    }
}

/// Each copy has its own clone of the entry, so the entry need not be [`Sync`].
impl<A: Clone + Send, Ij> IntoShared<SendShare> for LentStreamSend<A, Ij> {
    type Shared = LentStreamSend<A, Ij, ArcCounted>;

    fn into_shared(self) -> Self::Shared {
        self.held_by()
    }
}

impl<A: Clone + Send + Sync, Ij> IntoShared<SyncShare> for LentStreamSend<A, Ij> {
    type Shared = LentStreamSend<A, Ij, ArcCounted>;

    fn into_shared(self) -> Self::Shared {
        self.held_by()
    }
}

/// A clone holds the same part.
impl<A: Clone, Ij, H: StreamHolder + Clone> Clone for LentStreamSend<A, Ij, H> {
    fn clone(&self) -> Self {
        Self {
            lender: self.lender.clone(),
            stream_id: self.stream_id,
            holder: self.holder.clone(),
            write_slot: None,
            send_slot: None,
            stop_slot: None,
            let_go: self.let_go,
            places: PhantomData,
        }
    }
}

impl<A, Ij, H: StreamHolder> IsExclusive for LentStreamSend<A, Ij, H> {
    fn is_exclusive(&self) -> bool {
        self.holder.as_ref().is_some_and(H::is_exclusive)
    }
}

/// A handle dropped withdraws its waits, and the last holder has the set hear
/// that the application no longer holds the sending part.
impl<A, Ij, H: StreamHolder> Drop for LentStreamSend<A, Ij, H> {
    fn drop(&mut self) {
        let observations = [self.send_slot.take(), self.stop_slot.take()];
        // Withdrawing the other wait can run an executor's destructor.
        // Even on that unwind the holder must return its write turn.
        let mut _cleanup = OnPanic::new(self, |writer| {
            if writer.holder.take().is_some_and(H::let_go) {
                (writer.let_go)(&writer.lender, writer.stream_id, LetGo::Part);
            } else if let Some(slot) = writer.write_slot {
                (writer.let_go)(&writer.lender, writer.stream_id, LetGo::Wait(slot));
            }
        });
        let [progress, stop] = observations;
        if progress.is_some() || stop.is_some() {
            let writer = _cleanup.held();
            (writer.let_go)(
                &writer.lender,
                writer.stream_id,
                LetGo::Observations { progress, stop },
            );
        }
    }
}

impl<A, Ij, H: StreamHolder> StreamIdAccess for LentStreamSend<A, Ij, H> {
    fn stream_id(&self) -> StreamId {
        self.stream_id
    }
}

impl<A, Ij, H: StreamHolder> fmt::Debug for LentStreamSend<A, Ij, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LentStreamSend")
            .field("stream_id", &self.stream_id)
            .finish_non_exhaustive()
    }
}

/// What a part that adds a way to reset streams gives the writer its
/// capability through.
impl<A, Lc, K, Rs, P, E, Ij, H: StreamHolder> LentStreamSend<A, Ij, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    /// Resets the stream as `request` asks, a request of the reset kind
    /// ([`StreamResets::ResetRequest`]), with what the peer's parameters
    /// allow: those of this handshake once they are known.
    ///
    /// # Errors
    ///
    /// As [`StreamResets::reset_with`], and how the layer ended; nothing
    /// changes then.
    pub fn reset_with(
        &mut self,
        request: Rs::ResetRequest,
    ) -> Result<(), Rs::ResetRequestError<Lc>> {
        let id = self.stream_id;
        super::with_part(&self.lender, |set, publish| {
            set.reset_with_through(&mut placed::<_, P, Ij>(publish), id, request)
        })
        .unwrap_or_else(|ended| Err(ended.into()))
    }

    /// Lends the termination policy of the stream to `adapt`, with what the
    /// peer's parameters allow, while the sending part is open. A part whose
    /// reset kind has a policy that can be told more gives the writer that
    /// capability through this.
    ///
    /// `adapt` runs while the stream's lock is held or the connection is
    /// borrowed. It only changes the policy and returns: it neither uses nor
    /// drops a handle of this connection, of a stream, of datagrams or of the
    /// connection itself, which would deadlock or borrow the connection
    /// twice. Replacing the policy loses what the earlier one was told.
    ///
    /// # Errors
    ///
    /// How the sending ended, if it did; `adapt` is not called then.
    pub fn adapt_termination<R>(
        &mut self,
        adapt: impl FnOnce(&mut Rs::SendTermination, Rs::PeerSupport) -> R,
    ) -> Result<R, SendingEndedError<Lc>> {
        let id = self.stream_id;
        super::with_part(&self.lender, |set, publish| {
            set.adapt_termination_through(&mut placed::<_, P, Ij>(publish), id, adapt)
        })
        .unwrap_or_else(|ended| Err(ended.into()))
    }
}

impl<A: LayerLender, Ij, H: StreamHolder> ConnectionCloseCause for LentStreamSend<A, Ij, H> {
    type CloseCause = A::CloseCause;
}

impl<A, Lc, K, Rs, P, E, Ij, H: StreamHolder> CloseStream for LentStreamSend<A, Ij, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency + 'static,
    E: SharedEvents,
{
    type Flush<'a>
        = impl Future<Output = Result<(), FlushError<Lc>>> + 'a
    where
        Self: 'a;

    fn close(&mut self) -> Result<(), CloseError<Lc>> {
        let id = self.stream_id;
        super::with_part(&self.lender, |set, publish| {
            set.close_through(&mut placed::<_, P, Ij>(publish), id)
        })
        .unwrap_or_else(|ended| Err(ended.into()))
    }

    fn flush(&mut self) -> Self::Flush<'_> {
        poll_fn(move |_| {
            let id = self.stream_id;
            Poll::Ready(
                self.lender
                    .with(|set, _| set.flush_held(id))
                    .unwrap_or_else(|ended| Err(ended.into())),
            )
        })
    }
}

impl<A, Lc, K, Rs, P, E, Ij, H: StreamHolder> nitori_io::Flush for LentStreamSend<A, Ij, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency + 'static,
    E: SharedEvents,
{
    type Error = FlushError<Lc>;

    fn poll_flush<'v>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>>
    where
        Self: 'v,
    {
        let writer = host.get_mut().release_for_flush();
        Poll::Ready(
            writer
                .lender
                .with(|set, _| set.flush_held(writer.stream_id))
                .unwrap_or_else(|ended| Err(ended.into())),
        )
    }
}

impl<A, Lc, K, Rs, P, E, Ij, H: StreamHolder> StreamSendOptions for LentStreamSend<A, Ij, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency + 'static,
    E: SharedEvents,
{
    type Parameters = P;
    type Destination = AnyActiveLinkPath;

    crate::v1::application_handles::stream::reuse_default_markers!();
}
impl<A, Lc, K, Rs, P, E, Ij, H: StreamHolder> nitori_call::ReceiverFamily
    for LentStreamSend<A, Ij, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency + 'static,
    E: SharedEvents,
{
    type ReceiverView<'v>
        = LentStorageView<'v, Self>
    where
        Self: 'v;
}
impl<A, Lc, K, Rs, P, E, Ij, H: StreamHolder> nitori_call::Receiver for LentStreamSend<A, Ij, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency + 'static,
    E: SharedEvents,
{
    type Family = Self;
    fn view<'v>(self: core::pin::Pin<&'v mut Self>) -> LentStorageView<'v, Self>
    where
        Self: 'v,
    {
        LentStorageView::new(self.get_mut())
    }
}
impl<A, Lc, K, Rs, P, E, Ij, H: StreamHolder>
    nitori_io::Write<sakuya_stream_v1::send_options::SendOptions<P, AnyActiveLinkPath>>
    for LentStreamSend<A, Ij, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency + 'static,
    E: SharedEvents,
{
    type Error = WriteError<WriteLimitReasonOf<Rs, P>, Lc>;
    type Report = ();
    fn poll_write<'v, B: Buf + ?Sized>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        input: &mut B,
        options: &sakuya_stream_v1::send_options::SendOptions<P, AnyActiveLinkPath>,
    ) -> Poll<
        nitori_io::WriteResult<
            Self,
            sakuya_stream_v1::send_options::SendOptions<P, AnyActiveLinkPath>,
        >,
    >
    where
        Self: 'v,
    {
        host.get_mut()
            .poll_write(cx, input, options)
            .map_ok(|report| {
                NonZeroUsize::new(usize::try_from(report.new_bytes.get()).expect("an input prefix"))
                    .map(|count| nitori_io::WriteSegment { count, report: () })
            })
    }
}

/// The connection is borrowed once for each.
impl<A, Lc, K, Rs, P, E, Ij, H: StreamHolder> StorageLender for LentStreamSend<A, Ij, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency + 'static,
    E: SharedEvents,
{
    type Retry = crate::v1::streams::set_state::Delivery<E>;
    fn poll_lend(
        &mut self,
        cx: &mut Context<'_>,
        loan: &mut LoanExchange<'_, MarkerOf<P>>,
        options: &MarkerOf<P>,
        wanted: NonZeroUsize,
        retry: &mut Option<Self::Retry>,
    ) -> Poll<Result<(), WriteError<WriteLimitReasonOf<Rs, P>, Lc>>> {
        let id = self.stream_id;
        super::with_part(&self.lender, |set, publish| {
            let publish = &mut placed::<_, P, Ij>(publish);
            let slot = &mut self.write_slot;
            let result = set.poll_lend_through(publish, id, slot, cx, loan, options, wanted);
            if loan.deferred.is_some() {
                *retry = set.events.required_drain();
            }
            result
        })
        .unwrap_or_else(|ended| Poll::Ready(Err(ended.into())))
    }

    fn withdraw_write(&mut self) {
        if let Some(slot) = self.write_slot.take() {
            (self.let_go)(&self.lender, self.stream_id, LetGo::Wait(slot));
        }
    }

    fn poll_write_after<B: Buf + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        back: &mut Option<LoanOf<MarkerOf<P>>>,
        options: &MarkerOf<P>,
        _len: usize,
        input: &mut B,
    ) -> Poll<Result<WriteReport, WriteError<WriteLimitReasonOf<Rs, P>, Lc>>> {
        let id = self.stream_id;
        super::with_part(&self.lender, |set, publish| {
            let publish = &mut placed::<_, P, Ij>(publish);
            let slot = &mut self.write_slot;
            set.poll_write_through(publish, id, slot, cx, back, input, options)
        })
        .unwrap_or_else(|ended| Poll::Ready(Err(ended.into())))
    }

    fn finish_exchange(&mut self, deferred: Deferred) {
        let id = self.stream_id;
        drop(deferred);
        let _ = super::with_part(&self.lender, |set, _| set.finish_exchange(id));
    }

    fn give_back(&mut self, loan: &mut Option<LoanOf<MarkerOf<P>>>, options: &MarkerOf<P>) {
        let id = self.stream_id;
        // once the layer ended, nothing takes it back
        let _ = super::with_part(&self.lender, |set, publish| {
            let publish = &mut placed::<_, P, Ij>(publish);
            set.give_loan_back_through(publish, id, loan, options)
        });
    }
}

/// The connection is borrowed to lend and again to take the loan back, not
/// while `fill` runs: it may use the connection.
impl<A, Lc, K, Rs, P, E, Ij, H: StreamHolder>
    nitori_io::WriteLent<sakuya_stream_v1::send_options::SendOptions<P, AnyActiveLinkPath>>
    for LentStreamSend<A, Ij, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency + 'static,
    E: SharedEvents,
{
    type Buffer<'l> = &'l mut BytesMut;
    fn poll_write_lent<'v, Value, Abort, Fill>(
        host: core::pin::Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: Fill,
    ) -> Poll<
        nitori_io::WriteLentResult<
            Self,
            sakuya_stream_v1::send_options::SendOptions<P, AnyActiveLinkPath>,
            Value,
            Abort,
        >,
    >
    where
        Self: 'v,
        Fill: for<'l> FnOnce(
            &mut nitori_io::LentBuffer<Self::Buffer<'l>>,
        ) -> Result<
            nitori_io::Filled<
                Value,
                sakuya_stream_v1::send_options::SendOptions<P, AnyActiveLinkPath>,
            >,
            Abort,
        >,
    {
        host.get_mut()
            .poll_write_lent(cx, wanted, fill)
            .map_ok(Some)
    }
}

impl<A, Lc, K, Rs, P, E, Ij, H: StreamHolder> ResetStream for LentStreamSend<A, Ij, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    fn reset(&mut self, code: ApplicationErrorCode) -> Result<(), ResetError<Lc>> {
        let id = self.stream_id;
        super::with_part(&self.lender, |set, publish| {
            set.reset_through(&mut placed::<_, P, Ij>(publish), id, code)
        })
        .unwrap_or_else(|ended| Err(ended.into()))
    }
}

impl<A, Lc, K, Rs, P, E, Ij, H: StreamHolder> LentStreamSend<A, Ij, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    fn poll_send_target(
        &mut self,
        cx: &mut Context<'_>,
        target: SendTarget,
    ) -> Poll<Result<SendProgress<<Self as LocalSend>::Reset>, LayerEndedError<Lc>>> {
        let task = crate::v1::streams::credit::independent(cx.waker());
        let mut old = None;
        let answer = self.lender.with(|set, _| {
            set.held_sending(self.stream_id)?.poll_send(
                &mut self.send_slot,
                &task,
                target,
                &mut old,
            )
        })?;
        drop(old);
        answer
    }
}

impl<A, Lc, K, Rs, P, E, Ij, H: StreamHolder> LocalSend for LentStreamSend<A, Ij, H>
where
    A: LayerLender<Set = OwnedStreamSet<Lc, K, Rs, P, E>, CloseCause = Lc>,
    A::Publisher: StrategyPublisherForTicket<StreamIntent<P>, Ij, K>,
    Rs: StreamResets,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents,
{
    type Reset = <Rs::Local as LocalResetTarget>::Confirmed;
    crate::v1::application_handles::stream::send_polls!();
    fn poll_stopped(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<ApplicationErrorCode>, LayerEndedError<Lc>>> {
        let task = crate::v1::streams::credit::independent(cx.waker());
        let mut old = None;
        let answer = self.lender.with(|set, _| {
            set.held_sending(self.stream_id)?
                .poll_stopped(&mut self.stop_slot, &task, &mut old)
        })?;
        drop(old);
        answer
    }
    fn withdraw_send_wait(&mut self) {
        if let Some(slot) = self.send_slot.take() {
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
    fn withdraw_stop_wait(&mut self) {
        if let Some(slot) = self.stop_slot.take() {
            (self.let_go)(
                &self.lender,
                self.stream_id,
                LetGo::Observations {
                    progress: None,
                    stop: Some(slot),
                },
            );
        }
    }
}
