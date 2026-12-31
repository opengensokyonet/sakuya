use super::*;
use crate::v1::streams::held_ends::ReadWait;

impl<Lc, K, Rs: StreamResets, P, H, E, C> LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    /// What its operations reach.
    pub(in crate::v1::streams::locked) fn access(&self) -> SendingAccess<'_, Lc, K, Rs, P, H, E> {
        self.shared.sending_access(&self.part)
    }

    /// Resets the stream as `request` asks, a request of the reset kind
    /// ([`StreamResets::ResetRequest`]), with what the peer's parameters
    /// allow: those of this handshake once they are known. A part that
    /// adds the request gives the writer its capability through this.
    ///
    /// # Errors
    ///
    /// As [`StreamResets::reset_with`], and the end the driver marked once
    /// it panicked; nothing changes then.
    pub fn reset_with(
        &mut self,
        request: Rs::ResetRequest,
    ) -> Result<(), Rs::ResetRequestError<Lc>> {
        self.access().reset_with(request)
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
        self.access().adapt_termination(adapt)
    }
}

/// A handle dropped withdraws its waits, and the last holder gives the stream
/// up.
impl<Lc, K, Rs: StreamResets, P, H, E, C> Drop for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    /// After a driver panic, only this handle's waits are withdrawn.
    fn drop(&mut self) {
        let (mut send, mut stop) = (self.send_slot.take(), self.stop_slot.take());
        // Withdrawing the other wait can run an executor's destructor.
        // Even on that unwind the holder must return its write turn.
        let mut _cleanup = OnPanic::new(self, |writer| {
            if writer.holder.take().is_some_and(C::let_go) {
                SendingAccess {
                    part: &writer.part,
                    shared: &writer.shared,
                    publish: Publisher::Prepared(
                        writer.abandon.take().expect("live writer has a publisher"),
                    ),
                }
                .give_up(&mut writer.write_slot);
            } else if let Some(slot) = writer.write_slot {
                writer.shared.withdraw_writer(&writer.part, slot);
            }
        });
        let writer = _cleanup.held();
        if send.is_some() || stop.is_some() {
            let old = {
                let mut end = writer.part.lock();
                [end.withdraw_send(&mut send), end.withdraw_stop(&mut stop)]
            };
            for task in old.into_iter().flatten() {
                writer.shared.writers.release(task);
            }
        }
    }
}

impl<Lc, K, Rs: StreamResets, P, H, E, C> ConnectionCloseCause
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type CloseCause = Lc;
}

/// The sending part's operations, under its lock; see the
/// [module documentation](super).
impl<Lc, K, Rs: StreamResets, P, H, E, C> CloseStream
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type Flush<'a>
        = impl Future<Output = Result<(), FlushError<Lc>>> + 'a
    where
        Self: 'a;

    /// The end moves to the transport when the close ends a stream that
    /// was open; closing again moves nothing.
    fn close(&mut self) -> Result<(), CloseError<Lc>> {
        self.access().close()
    }

    /// A view hands its writes over as it is dropped: nothing is held back,
    /// and it is done at once.
    fn flush(&mut self) -> Self::Flush<'_> {
        future::ready(self.access().flush())
    }
}

impl<Lc, K, Rs: StreamResets, P, H, E, C> nitori_io::Flush
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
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
        Poll::Ready(writer.access().flush())
    }
}

impl<Lc, K, Rs: StreamResets, P, H, E, C> StreamSendOptions
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type Parameters = P;
    type Destination = AnyActiveLinkPath;

    crate::v1::application_handles::stream::reuse_default_markers!();
}

impl<Lc, K, Rs: StreamResets, P, H, E, C> nitori_call::ReceiverFamily
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type ReceiverView<'v>
        = LentStorageView<'v, Self>
    where
        Self: 'v;
}
impl<Lc, K, Rs: StreamResets, P, H, E, C> nitori_call::Receiver
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type Family = Self;
    fn view<'v>(self: core::pin::Pin<&'v mut Self>) -> LentStorageView<'v, Self>
    where
        Self: 'v,
    {
        LentStorageView::new(self.get_mut())
    }
}
impl<Lc, K, Rs: StreamResets, P, H, E, C>
    nitori_io::Write<sakuya_stream_v1::send_options::SendOptions<P, AnyActiveLinkPath>>
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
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

/// The part's lock is taken once for each, unless it has to wait.
impl<Lc, K, Rs: StreamResets, P, H, E, C> StorageLender
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type Return = H;
    fn prepare_return(&self) -> Option<H> {
        Some(self.shared.intake.clone())
    }
    fn finish_return(
        &mut self,
        loan: &mut Option<LoanOf<MarkerOf<P>>>,
        options: &MarkerOf<P>,
        publish: Option<H>,
    ) {
        SendingAccess {
            shared: &self.shared,
            part: &self.part,
            publish: Publisher::Prepared(publish.expect("prepared before lending")),
        }
        .give_loan_back(loan, options);
    }
    fn poll_lend(
        &mut self,
        cx: &mut Context<'_>,
        loan: &mut LoanExchange<'_, MarkerOf<P>>,
        options: &MarkerOf<P>,
        wanted: NonZeroUsize,
        _retry: &mut Option<Self::Retry>,
    ) -> Poll<Result<(), WriteError<WriteLimitReasonOf<Rs, P>, Lc>>> {
        self.shared
            .write_access(&self.part, &mut self.write_slot)
            .poll_lend(&mut self.write_slot, cx, loan, options, wanted)
    }

    fn withdraw_write(&mut self) {
        if let Some(slot) = self.write_slot.take() {
            self.shared.withdraw_writer(&self.part, slot);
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
        self.shared
            .write_access(&self.part, &mut self.write_slot)
            .poll_write_after(&mut self.write_slot, cx, back, options, input)
    }

    fn finish_exchange(&mut self, deferred: Deferred) {
        self.access().finish_exchange(deferred);
    }

    fn give_back(&mut self, loan: &mut Option<LoanOf<MarkerOf<P>>>, options: &MarkerOf<P>) {
        self.access().give_loan_back(loan, options);
    }
}

/// The sending part lends without its lock: `fill` may use the stream and its
/// connection.
impl<Lc, K, Rs: StreamResets, P, H, E, C>
    nitori_io::WriteLent<sakuya_stream_v1::send_options::SendOptions<P, AnyActiveLinkPath>>
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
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

impl<Lc, K, Rs: StreamResets, P, H, E, C> ResetStream
    for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn reset(&mut self, code: ApplicationErrorCode) -> Result<(), ResetError<Lc>> {
        self.access().reset(code)
    }
}

impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    /// What its operations reach.
    pub(super) fn access(&self) -> ReceivingAccess<'_, Lc, K, Rs, P, H, E> {
        self.shared.receiving_access(&self.part, self.stream_id)
    }
}

/// A handle dropped withdraws its waits, and the last holder gives the reading
/// up.
impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> Drop
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    /// After a driver panic, only this handle's waits are withdrawn.
    fn drop(&mut self) {
        let peer = self.peer_slot.take();
        let mut _cleanup = crate::v1::streams::set_state::OnPanic::new(self, |reader| {
            if reader.holder.take().is_some_and(C::let_go) {
                ReceivingAccess {
                    part: &reader.part,
                    shared: &reader.shared,
                    stream_id: reader.stream_id,
                    publish: Publisher::Prepared(
                        reader.abandon.take().expect("live reader has a publisher"),
                    ),
                }
                .give_up(&mut reader.read_slot);
            } else if let Some(slot) = reader.read_slot {
                reader.shared.withdraw_reader(&reader.part, slot);
            }
        });
        if let Some(slot) = peer {
            let reader = _cleanup.held();
            let old = reader.part.lock().withdraw_peer(&mut Some(slot));
            if let Some(old) = old {
                reader.shared.writers.release(old);
            }
        }
    }
}

impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> ConnectionCloseCause
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type CloseCause = Lc;
}

/// The receiving part's STOP, under its lock.
impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> StopStream
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn stop(&mut self, code: ApplicationErrorCode) -> Result<(), StopError<Lc>> {
        self.access().stop(code)
    }
}

impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> AbortReading
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn abort_reading(&mut self, code: ApplicationErrorCode) {
        self.access().abort_reading(code);
    }
}

impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn poll_peer_target(
        &mut self,
        cx: &mut Context<'_>,
        target: PeerReceiveTarget,
    ) -> Poll<Result<PeerReceiveResult<<Self as PeerReceive>::Reset>, LayerEndedError<Lc>>> {
        self.shared
            .receiving_access(&self.part, self.stream_id)
            .poll_peer(&mut self.peer_slot, cx, target)
    }
}

impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> PeerReceive
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type Reset = Rs::Remote;
    crate::v1::application_handles::stream::peer_polls!();
    fn withdraw_peer_wait(&mut self) {
        self.shared
            .receiving_access(&self.part, self.stream_id)
            .withdraw_peer_wait(&mut self.peer_slot)
    }
    fn accounted_end(&self) -> Result<VarInt, LayerEndedError<Lc>> {
        self.shared
            .receiving_access(&self.part, self.stream_id)
            .accounted_end()
    }
}

impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> ReadProgress
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn delivered_end(&self) -> Result<VarInt, LayerEndedError<Lc>> {
        self.shared
            .receiving_access(&self.part, self.stream_id)
            .delivered_end()
    }
    fn reading_ended(&self) -> Result<bool, LayerEndedError<Lc>> {
        self.shared
            .receiving_access(&self.part, self.stream_id)
            .reading_ended()
    }
}
impl<Lc, K, Rs: StreamResets, P, H, E, C> LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    fn poll_send_target(
        &mut self,
        cx: &mut Context<'_>,
        target: SendTarget,
    ) -> Poll<Result<SendProgress<<Self as LocalSend>::Reset>, LayerEndedError<Lc>>> {
        self.shared
            .sending_access(&self.part)
            .poll_send(&mut self.send_slot, cx, target)
    }
}

impl<Lc, K, Rs: StreamResets, P, H, E, C> LocalSend for LockedStreamSendShare<Lc, K, Rs, P, H, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type Reset = <Rs::Local as LocalResetTarget>::Confirmed;
    crate::v1::application_handles::stream::send_polls!();
    fn poll_stopped(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<ApplicationErrorCode>, LayerEndedError<Lc>>> {
        self.shared
            .sending_access(&self.part)
            .poll_stopped(&mut self.stop_slot, cx)
    }
    fn withdraw_send_wait(&mut self) {
        self.shared
            .sending_access(&self.part)
            .withdraw_send_wait(&mut self.send_slot)
    }
    fn withdraw_stop_wait(&mut self) {
        self.shared
            .sending_access(&self.part)
            .withdraw_stop_wait(&mut self.stop_slot)
    }
}

nitori_call::family_receiver!(
    impl [
        Lc,
        K,
        Rs: StreamResets,
        P: Clone + PartialEq + Default + SendUrgency,
        H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
        Ro,
        E: SharedEvents,
        C: StreamHolder
    ] for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
);

/// A reader of the locked set reads its receiving part.
impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> Read
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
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
        let share = host.get_pin_mut().get_mut();
        share
            .shared
            .receiving_access(&share.part, share.stream_id)
            .poll_read_into(&mut share.read_slot, cx, destination)
            .map_ok(|count| {
                NonZeroUsize::new(count).map(|count| ReadSegment {
                    count,
                    metadata: (),
                })
            })
    }
}

impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> nitori_io::AtEnd
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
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
        let mut wait = ReadWait::new(this.shared.writers.terminal_task(cx.waker()));
        this.shared
            .receiving_access(&this.part, this.stream_id)
            .poll_remainder(&mut this.read_slot, &mut wait, |receiver| receiver.at_end())
    }
}

impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> nitori_io::ExactLen
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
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
        let mut wait = ReadWait::new(this.shared.writers.terminal_task(cx.waker()));
        this.shared
            .receiving_access(&this.part, this.stream_id)
            .poll_remainder(&mut this.read_slot, &mut wait, |receiver| {
                receiver.remaining_len()
            })
    }
}

/// A reader of the locked set reads blocks of its receiving part, cut at
/// the maximum.
impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> ReadChunk
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    type Chunk = ChunkOf;

    fn poll_read_chunk<'visit>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<Result<Option<ChunkSegment<ChunkOf, ()>>, Self::Error>>
    where
        Self: 'visit,
    {
        let share = host.get_pin_mut().get_mut();
        share
            .shared
            .receiving_access(&share.part, share.stream_id)
            .poll_read_chunk(&mut share.read_slot, cx, maximum)
            .map_ok(|chunk| {
                chunk.map(|chunk| ChunkSegment {
                    chunk,
                    metadata: (),
                })
            })
    }
}
impl<Lc, K, Rs: StreamResets, P, H, Ro, E, C> nitori_io::Skip
    for LockedStreamReceiveShare<Lc, K, Rs, P, H, Ro, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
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

/// A server's reader tells whether the stream had data in 0-RTT packets,
/// which may be replayed (RFC 9001 §9.2); a client receives none
/// (RFC 9001 §5.6), and its reader has no such method:
///
/// ```compile_fail,E0599
/// # use sakuya_connection::v1::{
/// #     streams::locked::application::LockedStreamReceiveShare,
/// # };
/// # use kasen_handshake::role::Client;
/// fn ask<Lc, K, Rs, P, H>(
///     reader: &LockedStreamReceiveShare<Lc, K, Rs, P, H, Client>,
/// ) -> bool
/// where
///     Rs: sakuya_stream_sets::resets::StreamResets,
///     P: Clone + PartialEq + Default + sakuya_stream_v1::send_options::urgency::SendUrgency,
///     H: sakuya_connection::send_strategy::IntentPublisher<
///             sakuya_connection::v1::streams::send::StreamIntent<P>,
///             sakuya_connection::send_strategy::AnyActiveLinkPath,
///             Ticket = K,
///         > + sakuya_connection::send_strategy::HoldWakes
///         + Clone,
/// {
///     reader.received_zero_rtt()
/// }
/// ```
impl<Lc, K, Rs: StreamResets, P, H, E, C>
    LockedStreamReceiveShare<Lc, K, Rs, P, H, role::Server, E, C>
where
    P: Clone + PartialEq + Default + SendUrgency,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    E: SharedEvents,
    C: StreamHolder,
{
    /// Whether a STREAM frame of the stream arrived in a 0-RTT packet and
    /// was taken: data the client sent in 0-RTT, which an attacker may
    /// replay (RFC 9001 §9.2). It is marked by the packet's encryption
    /// level, whenever the frame arrives, and stays once marked; data the
    /// client sent again in 1-RTT packets is not marked. A server that
    /// takes no 0-RTT data receives none there, so it is `false` for every
    /// stream.
    pub fn received_zero_rtt(&self) -> bool {
        self.access().received_zero_rtt()
    }
}
