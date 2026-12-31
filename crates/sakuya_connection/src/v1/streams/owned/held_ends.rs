//! What the set does for holders that reach it through its owner outside
//! the connection ([`HeldEnds`]).

use crate::v1::application_handles::stream::{
    PeerReceiveResult, PeerReceiveTarget, SendProgress, SendTarget,
};
use core::{
    num::NonZeroUsize,
    task::{Context, Poll, Waker},
};
use sakuya_stream_v1::send::local_reset::LocalResetTarget;

use bytes::{Buf, BufMut, Bytes};
use sakuya_stream_sets::resets::StreamResets;
use sakuya_stream_v1::{
    connection::LayerEndedError,
    connection_send_credit::AtomicConnectionCreditReservation,
    receive::stop::StopError,
    send::{
        finish::{CloseError, ResetError},
        write::{FlushError, WriteError, WriteReport},
    },
    send_buffer::{StreamSendBuffer, offset_map::OffsetMapStreamSendBuffer},
    send_options::{destination::AnyActiveLinkPath, urgency::SendUrgency},
};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    stream_id::{Directionality, StreamId},
};

use super::{OwnedStreamSet, placed};
use crate::{
    send_strategy::PublishOutcome,
    v1::{
        application_handles::established_layer::TryOpenStreamError,
        events::SharedEvents,
        send_planning::{
            HostSendStrategyTypes, PublishedTicketOf, StrategyPublisherForTicket,
            StrategyPublisherOf,
        },
        streams::{
            StreamWaiter, StreamWaiterToken,
            held_ends::{HeldEnds, ReadWait},
            lending::{LoanExchange, LoanOf},
            send::StreamIntent,
            set_state::{
                ChunkOf, Deferred, MarkerOf, ReadErrorOf, ReceiveTerminationReasonOf, WaitSlot,
                WriteLimitReasonOf,
            },
        },
    },
};

/// Each operation is the one the set's handles use, published through the
/// strategy's publisher, placed for the stream intents at `Ij`.
impl<Lc, I, Rs: StreamResets, P, E> HeldEnds<Lc, I, Rs>
    for OwnedStreamSet<Lc, PublishedTicketOf<I, StreamIntent<P>>, Rs, P, E>
where
    I: HostSendStrategyTypes,
    StrategyPublisherOf<I>: PublishOutcome<StreamIntent<P>, AnyActiveLinkPath>,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents + 'static,
    OffsetMapStreamSendBuffer<Bytes, AtomicConnectionCreditReservation, MarkerOf<P>>:
        StreamSendBuffer<Bytes, AtomicConnectionCreditReservation, MarkerOf<P>>,
{
    type WriteLimitReason = WriteLimitReasonOf<Rs, P>;
    type ReceiveTerminationReason = ReceiveTerminationReasonOf<Rs>;
    type Chunk = ChunkOf;

    fn use_writer_queue(
        &mut self,
        queue: crate::shared::writer_wakes::Queue,
        events: crate::v1::streams::delivery::Queue<Self::Events>,
    ) {
        self.writers = queue;
        self.events.batches = events;
    }

    fn open_held<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        directionality: Directionality,
        waiter: Option<StreamWaiter<'_>>,
    ) -> Result<StreamId, TryOpenStreamError<Lc>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.open_held_through(&mut placed::<_, P, Ij>(publish), directionality, waiter)
    }

    fn cancel_wait(&mut self, wait: StreamWaiterToken) -> Option<Waker> {
        if self.panic_end.is_some() {
            return None;
        }
        self.withdraw_wait(wait)
    }

    fn poll_accept_held(
        &mut self,
        directionality: Directionality,
        waiter: StreamWaiter<'_>,
    ) -> Poll<Result<StreamId, LayerEndedError<Lc>>> {
        self.poll_accept_now(directionality, waiter)
    }

    fn reclaim_writer<Ij, Kp>(&mut self, publish: &mut StrategyPublisherOf<I>, id: StreamId)
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.reclaim_writer_through(&mut placed::<_, P, Ij>(publish), id);
    }

    fn reclaim_reader<Ij, Kp>(&mut self, publish: &mut StrategyPublisherOf<I>, id: StreamId)
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.reclaim_reader_through(&mut placed::<_, P, Ij>(publish), id);
    }

    fn withdraw_write(&mut self, id: StreamId) {
        self.withdraw_writer(id, WaitSlot::BORROWED);
    }

    fn poll_write<Ij, Kp, B: Buf + ?Sized>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        id: StreamId,
        cx: &mut Context<'_>,
        back: &mut Option<LoanOf<MarkerOf<P>>>,
        input: &mut B,
        options: &MarkerOf<P>,
    ) -> Poll<Result<WriteReport, WriteError<WriteLimitReasonOf<Rs, P>, Lc>>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        let publish = &mut placed::<_, P, Ij>(publish);
        let slot = &mut Some(WaitSlot::BORROWED);
        self.poll_write_through(publish, id, slot, cx, back, input, options)
    }

    fn poll_lend<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        id: StreamId,
        cx: &mut Context<'_>,
        loan: &mut LoanExchange<'_, MarkerOf<P>>,
        options: &MarkerOf<P>,
        wanted: NonZeroUsize,
    ) -> Poll<Result<(), WriteError<WriteLimitReasonOf<Rs, P>, Lc>>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        let publish = &mut placed::<_, P, Ij>(publish);
        let slot = &mut Some(WaitSlot::BORROWED);
        self.poll_lend_through(publish, id, slot, cx, loan, options, wanted)
    }

    fn finish_exchange(&mut self, id: StreamId, deferred: Deferred) {
        drop(deferred);
        self.finish_exchange(id);
    }

    fn give_loan_back<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        id: StreamId,
        loan: &mut Option<LoanOf<MarkerOf<P>>>,
        options: &MarkerOf<P>,
    ) where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        let publish = &mut placed::<_, P, Ij>(publish);
        self.give_loan_back_through(publish, id, loan, options);
    }

    fn close<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        id: StreamId,
    ) -> Result<(), CloseError<Lc>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.close_through(&mut placed::<_, P, Ij>(publish), id)
    }

    fn reset<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        id: StreamId,
        code: ApplicationErrorCode,
    ) -> Result<(), ResetError<Lc>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.reset_through(&mut placed::<_, P, Ij>(publish), id, code)
    }

    fn flush(&mut self, id: StreamId) -> Result<(), FlushError<Lc>> {
        self.flush_held(id)
    }

    fn poll_send(
        &mut self,
        id: StreamId,
        cx: &mut Context<'_>,
        target: SendTarget,
    ) -> Poll<Result<SendProgress<<Rs::Local as LocalResetTarget>::Confirmed>, LayerEndedError<Lc>>>
    {
        let task = self.writers.terminal_task(cx.waker());
        let mut old = None;
        let answer = self.held_sending(id)?.poll_send(
            &mut Some(WaitSlot::BORROWED),
            &task,
            target,
            &mut old,
        );
        if let Some(old) = old {
            self.writers.release(old);
        }
        answer
    }
    fn poll_stopped(
        &mut self,
        id: StreamId,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<ApplicationErrorCode>, LayerEndedError<Lc>>> {
        let task = self.writers.terminal_task(cx.waker());
        let mut old = None;
        let answer =
            self.held_sending(id)?
                .poll_stopped(&mut Some(WaitSlot::BORROWED), &task, &mut old);
        if let Some(old) = old {
            self.writers.release(old);
        }
        answer
    }
    fn withdraw_send_wait(&mut self, id: StreamId) {
        if let Ok(end) = self.held_sending(id)
            && let Some(old) = end.withdraw_send(&mut Some(WaitSlot::BORROWED))
        {
            self.writers.release(old);
        }
    }
    fn withdraw_stop_wait(&mut self, id: StreamId) {
        if let Ok(end) = self.held_sending(id)
            && let Some(old) = end.withdraw_stop(&mut Some(WaitSlot::BORROWED))
        {
            self.writers.release(old);
        }
    }
    fn poll_peer(
        &mut self,
        id: StreamId,
        cx: &mut Context<'_>,
        target: PeerReceiveTarget,
    ) -> Poll<Result<PeerReceiveResult<Rs::Remote>, LayerEndedError<Lc>>> {
        let task = self.writers.terminal_task(cx.waker());
        let mut old = None;
        let answer = self.held_receiving(id)?.poll_peer(
            &mut Some(WaitSlot::BORROWED),
            &task,
            target,
            &mut old,
        );
        if let Some(old) = old {
            self.writers.release(old);
        }
        answer
    }
    fn withdraw_peer_wait(&mut self, id: StreamId) {
        if let Ok(end) = self.held_receiving(id)
            && let Some(old) = end.withdraw_peer(&mut Some(WaitSlot::BORROWED))
        {
            self.writers.release(old);
        }
    }
    fn accounted_end(&self, id: StreamId) -> Result<VarInt, LayerEndedError<Lc>> {
        self.held_receiver_ref(id)?.accounted_end()
    }
    fn delivered_end(&self, id: StreamId) -> Result<VarInt, LayerEndedError<Lc>> {
        self.held_receiver_ref(id)?.receiver.delivered_end()
    }
    fn reading_ended(&self, id: StreamId) -> Result<bool, LayerEndedError<Lc>> {
        self.held_receiver_ref(id)?.reading_ended()
    }

    fn poll_at_end(
        &mut self,
        id: StreamId,
        wait: &mut ReadWait,
    ) -> Poll<Result<bool, ReadErrorOf<Lc, Rs>>> {
        self.held_receiving(id)?
            .poll_remainder(&mut Some(WaitSlot::BORROWED), wait, |receiver| {
                receiver.at_end()
            })
    }

    fn poll_remaining_len(
        &mut self,
        id: StreamId,
        wait: &mut ReadWait,
    ) -> Poll<Result<u64, ReadErrorOf<Lc, Rs>>> {
        self.held_receiving(id)?
            .poll_remainder(&mut Some(WaitSlot::BORROWED), wait, |receiver| {
                receiver.remaining_len()
            })
    }

    fn poll_read_into<Ij, Kp, O: BufMut + ?Sized>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        id: StreamId,
        cx: &mut Context<'_>,
        destination: &mut O,
    ) -> Poll<Result<usize, ReadErrorOf<Lc, Rs>>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        let publish = &mut placed::<_, P, Ij>(publish);
        let slot = &mut Some(WaitSlot::BORROWED);
        self.poll_read_into_through(publish, id, slot, cx, destination)
    }

    fn poll_read_chunk<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        id: StreamId,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<Result<Option<ChunkOf>, ReadErrorOf<Lc, Rs>>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        let publish = &mut placed::<_, P, Ij>(publish);
        let slot = &mut Some(WaitSlot::BORROWED);
        self.poll_read_chunk_through(publish, id, slot, cx, maximum)
    }

    fn stop<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        id: StreamId,
        code: ApplicationErrorCode,
    ) -> Result<(), StopError<Lc>>
    where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.stop_through(&mut placed::<_, P, Ij>(publish), id, code)
    }

    fn abort_reading<Ij, Kp>(
        &mut self,
        publish: &mut StrategyPublisherOf<I>,
        id: StreamId,
        code: ApplicationErrorCode,
    ) where
        StrategyPublisherOf<I>: StrategyPublisherForTicket<StreamIntent<P>, Ij, Kp>,
    {
        self.abort_reading_through(&mut placed::<_, P, Ij>(publish), id, code);
    }

    fn received_zero_rtt(&self, id: StreamId) -> bool {
        self.held_received_zero_rtt(id)
    }
}
