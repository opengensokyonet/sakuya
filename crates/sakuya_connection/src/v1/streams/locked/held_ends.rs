//! What the set does for holders that reach it through its owner outside
//! the connection ([`HeldEnds`]).

use core::{
    num::NonZeroUsize,
    task::{Context, Poll, Waker},
};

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
    waker_registration::WakerRegistration,
};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{
    application_error::ApplicationErrorCode,
    stream_id::{Directionality, StreamId},
};

use super::{LockedStreamSet, application::OpenRefused};
use crate::{
    send_strategy::{HoldWakes, IntentPublisher, IntentTicketWithdraw},
    v1::{
        application_handles::{
            established_layer::TryOpenStreamError,
            stream::{AllAcknowledgedError, RemoteTermination},
        },
        events::SharedEvents,
        send_planning::{HostSendStrategyTypes, StrategyPublisherOf},
        streams::{
            StreamWaiter, StreamWaiterToken,
            held_ends::HeldEnds,
            held_part_gone,
            lending::{LoanExchange, LoanOf},
            send::StreamIntent,
            set_state::{
                ChunkOf, Deferred, MarkerOf, ReadErrorOf, ReceiveTerminationReasonOf, WaitSlot,
                WriteLimitReasonOf,
            },
        },
    },
};

/// A part is found by its ID, while it is held: in its table, or in the
/// table of the held parts once the stream was reclaimed. Everything is
/// published through the set's intake, `H`; the strategy's publisher stays
/// as it is.
impl<Lc, K, H, I, Rs: StreamResets, P, E> HeldEnds<Lc, I, Rs>
    for LockedStreamSet<Lc, K, H, Rs, P, E>
where
    I: HostSendStrategyTypes,
    K: IntentTicketWithdraw,
    H: IntentPublisher<StreamIntent<P>, AnyActiveLinkPath, Ticket = K> + HoldWakes + Clone,
    P: Clone + PartialEq + Default + SendUrgency,
    E: SharedEvents + 'static,
    OffsetMapStreamSendBuffer<Bytes, AtomicConnectionCreditReservation, MarkerOf<P>>:
        StreamSendBuffer<Bytes, AtomicConnectionCreditReservation, MarkerOf<P>>,
{
    type WriteLimitReason = WriteLimitReasonOf<Rs, P>;
    type ReceiveTerminationReason = ReceiveTerminationReasonOf<Rs>;
    type Chunk = ChunkOf;

    fn use_writer_queue(&mut self, queue: crate::shared::writer_wakes::Queue) {
        self.use_writer_queue(queue);
    }

    fn open_held<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        directionality: Directionality,
        waiter: Option<StreamWaiter<'_>>,
    ) -> Result<StreamId, TryOpenStreamError<Lc>> {
        let publish = &mut self.intake;
        match self
            .shared
            .open_local(directionality, publish, waiter, true)
        {
            Ok((id, _)) => Ok(id),
            Err(OpenRefused::AtLimit) => Err(TryOpenStreamError::AtLimit),
            Err(OpenRefused::Ended(end)) => Err(LayerEndedError::new(end).into()),
        }
    }

    fn cancel_wait(&mut self, wait: StreamWaiterToken) -> Option<Waker> {
        self.shared.cancel_wait(wait)
    }

    fn poll_accept_held(
        &mut self,
        directionality: Directionality,
        waiter: StreamWaiter<'_>,
    ) -> Poll<Result<StreamId, LayerEndedError<Lc>>> {
        self.shared
            .poll_accept(directionality, waiter, true)
            .map(|accepted| match accepted {
                Ok((id, _)) => Ok(id),
                Err(end) => Err(LayerEndedError::new(end)),
            })
    }

    fn reclaim_writer<Ij, Kp>(&mut self, _: &mut StrategyPublisherOf<I>, id: StreamId) {
        if let Some(part) = self.shared.held_sender_of(id, true) {
            self.shared.abandon_writer(&part, &mut self.intake);
        }
    }

    fn reclaim_reader<Ij, Kp>(&mut self, _: &mut StrategyPublisherOf<I>, id: StreamId) {
        if let Some(part) = self.shared.held_receiver_of(id, true) {
            self.shared.abandon_reader(&part, id, &mut self.intake);
        }
    }

    fn withdraw_write(&mut self, id: StreamId) {
        if let Some(part) = self.shared.held_sending(id) {
            self.shared.withdraw_writer(&part, WaitSlot::BORROWED);
        }
    }

    fn poll_write<Ij, Kp, B: Buf + ?Sized>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        id: StreamId,
        cx: &mut Context<'_>,
        back: &mut Option<LoanOf<MarkerOf<P>>>,
        input: &mut B,
        options: &MarkerOf<P>,
    ) -> Poll<Result<WriteReport, WriteError<WriteLimitReasonOf<Rs, P>, Lc>>> {
        match self.shared.held_sending(id) {
            Some(part) => self
                .shared
                .write_access(&part, &mut Some(WaitSlot::BORROWED))
                .poll_write_after(&mut Some(WaitSlot::BORROWED), cx, back, options, input),
            None => Poll::Ready(Err(held_part_gone(id).into())),
        }
    }

    fn poll_lend<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        id: StreamId,
        cx: &mut Context<'_>,
        loan: &mut LoanExchange<'_, MarkerOf<P>>,
        options: &MarkerOf<P>,
        wanted: NonZeroUsize,
    ) -> Poll<Result<(), WriteError<WriteLimitReasonOf<Rs, P>, Lc>>> {
        match self.shared.held_sending(id) {
            Some(part) => self
                .shared
                .write_access(&part, &mut Some(WaitSlot::BORROWED))
                .poll_lend(&mut Some(WaitSlot::BORROWED), cx, loan, options, wanted),
            None => Poll::Ready(Err(held_part_gone(id).into())),
        }
    }

    fn finish_exchange(&mut self, id: StreamId, deferred: Deferred) {
        if let Some(part) = self.shared.held_sending(id) {
            self.shared.sending_access(&part).finish_exchange(deferred);
        }
    }

    fn give_loan_back<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        id: StreamId,
        loan: &mut Option<LoanOf<MarkerOf<P>>>,
        options: &MarkerOf<P>,
    ) {
        if let Some(part) = self.shared.held_sending(id) {
            if self.shared.panic_end().is_some() {
                return;
            }
            let _hold = (!std::thread::panicking()).then(|| super::hold_publication(&self.intake));
            let end = part.lock();
            if self.shared.panic_end().is_none() {
                self.shared.change_sending_end(
                    &part,
                    end,
                    id,
                    &mut self.intake,
                    crate::v1::events::EventInitiator::Local,
                    |end, _, _, wakes| {
                        end.give_loan_back(
                            &self.shared.events,
                            loan.take().expect("one loan"),
                            options,
                            wakes,
                        )
                    },
                );
            }
        }
    }

    fn close<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        id: StreamId,
    ) -> Result<(), CloseError<Lc>> {
        match self.shared.held_sending(id) {
            Some(part) => self.shared.sending_access(&part).close(),
            None => Err(held_part_gone(id).into()),
        }
    }

    fn reset<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        id: StreamId,
        code: ApplicationErrorCode,
    ) -> Result<(), ResetError<Lc>> {
        match self.shared.held_sending(id) {
            Some(part) => self.shared.sending_access(&part).reset(code),
            None => Err(held_part_gone(id).into()),
        }
    }

    fn flush(&mut self, id: StreamId) -> Result<(), FlushError<Lc>> {
        match self.shared.held_sending(id) {
            Some(part) => self.shared.sending_access(&part).flush(),
            None => Err(held_part_gone(id).into()),
        }
    }

    fn poll_all_acknowledged(
        &mut self,
        id: StreamId,
        registration: &mut Option<WakerRegistration>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), AllAcknowledgedError<Lc>>> {
        drop(registration.take());
        match self.shared.held_sending(id) {
            Some(part) => self
                .shared
                .sending_access(&part)
                .poll_all_acknowledged(registration, cx),
            None => Poll::Ready(Err(held_part_gone(id).into())),
        }
    }

    fn poll_local_final_size(
        &mut self,
        id: StreamId,
        cx: &mut Context<'_>,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>> {
        match self.shared.held_sending(id) {
            Some(part) => self
                .shared
                .sending_access(&part)
                .poll_borrowed_local_final_size(cx),
            None => Poll::Ready(Err(held_part_gone(id))),
        }
    }

    fn poll_remote_final_size(
        &mut self,
        id: StreamId,
        cx: &mut Context<'_>,
        known: Option<RemoteTermination>,
    ) -> Poll<Result<RemoteTermination, LayerEndedError<Lc>>> {
        match self.shared.held_receiving(id) {
            Some(part) => self
                .shared
                .receiving_access(&part, id)
                .poll_borrowed_remote_final_size(cx, known),
            None => Poll::Ready(Err(held_part_gone(id))),
        }
    }

    fn accounted_end(&self, id: StreamId) -> Result<VarInt, LayerEndedError<Lc>> {
        match self.shared.held_receiving(id) {
            Some(part) => self.shared.receiving_access(&part, id).accounted_end(),
            None => Err(held_part_gone(id)),
        }
    }

    fn poll_accounted_beyond(
        &mut self,
        id: StreamId,
        cx: &mut Context<'_>,
        offset: VarInt,
    ) -> Poll<Result<VarInt, LayerEndedError<Lc>>> {
        match self.shared.held_receiving(id) {
            Some(part) => self
                .shared
                .receiving_access(&part, id)
                .poll_borrowed_accounted_beyond(cx, offset),
            None => Poll::Ready(Err(held_part_gone(id))),
        }
    }

    fn poll_read_into<Ij, Kp, O: BufMut + ?Sized>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        id: StreamId,
        cx: &mut Context<'_>,
        destination: &mut O,
    ) -> Poll<Result<usize, ReadErrorOf<Lc, Rs>>> {
        match self.shared.held_receiving(id) {
            Some(part) => self.shared.receiving_access(&part, id).poll_read_into(
                &mut Some(WaitSlot::BORROWED),
                cx,
                destination,
            ),
            None => Poll::Ready(Err(held_part_gone(id).into())),
        }
    }

    fn poll_read_chunk<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        id: StreamId,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<Result<Option<ChunkOf>, ReadErrorOf<Lc, Rs>>> {
        match self.shared.held_receiving(id) {
            Some(part) => self.shared.receiving_access(&part, id).poll_read_chunk(
                &mut Some(WaitSlot::BORROWED),
                cx,
                maximum,
            ),
            None => Poll::Ready(Err(held_part_gone(id).into())),
        }
    }

    fn stop<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        id: StreamId,
        code: ApplicationErrorCode,
    ) -> Result<(), StopError<Lc>> {
        match self.shared.held_receiving(id) {
            Some(part) => self.shared.receiving_access(&part, id).stop(code),
            None => Err(held_part_gone(id).into()),
        }
    }

    fn abort_reading<Ij, Kp>(
        &mut self,
        _: &mut StrategyPublisherOf<I>,
        id: StreamId,
        code: ApplicationErrorCode,
    ) {
        if let Some(part) = self.shared.held_receiving(id) {
            self.shared.receiving_access(&part, id).abort_reading(code);
        }
    }

    fn received_zero_rtt(&self, id: StreamId) -> bool {
        self.shared
            .held_receiving(id)
            .is_some_and(|part| self.shared.receiving_access(&part, id).received_zero_rtt())
    }
}
