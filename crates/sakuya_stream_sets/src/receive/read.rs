//! The synchronous core of the stream reader: read results and their
//! priorities.
//!
//! Both ways of reading — copying into a [`BufMut`] with
//! [`StreamReceiver::read_into`] and taking whole blocks with
//! [`StreamReceiver::read_chunk`], at most a given number of bytes each — share one read position and one terminal
//! result. A read returns, in this order of priority:
//!
//! 1. [`ReadError::Unavailable`] once the reader was dropped;
//! 2. [`ReadError::LayerEnded`], once the connection closed;
//! 3. the committed terminal result (end of stream or a terminal error,
//!    [`ReadError::Abandoned`] among them);
//! 4. [`ReadOutcome::Wait`], while the stream waits for the connection to
//!    close after a frame violated the protocol: the read does not complete,
//!    exactly as if no new data had arrived, and nothing wakes the reader;
//! 5. the result of a buffer destruction that already took effect;
//! 6. no progress, for an empty target ([`read_into`] only);
//! 7. the contiguous data that can be delivered now, without waiting to fill
//!    the target;
//! 8. end of stream or a terminal error, judged from the final size, the
//!    local limits and the reset facts: a reset is returned once delivery has
//!    reached the end of the prefix the peer still owes;
//! 9. otherwise, [`ReadOutcome::Wait`].
//!
//! A call that delivers data never also reports the end; the next call does.
//! The call that delivers the end of the stream or a terminal error destroys
//! the receive buffer, and repeated reads return the same result, unless the
//! connection closes later.
//! An empty target never commits a result, so a read that cannot take a byte
//! does not end a stream that late data could still complete.
//!
//! [`StreamReceiver::reset_received`] tells of the peer's reset ahead of the
//! data that a read would still deliver, and commits nothing.
//!
//! [`read_into`]: StreamReceiver::read_into
use super::{Boundary, BufferPhase, Committed, Destruction, Reading, StreamReceiver};
use bytes::BufMut;
use core::{num::NonZeroUsize, task::Poll};
use sakuya_stream_v1::receive::flow_control::ReceiveFlowControlPolicy;
use sakuya_stream_v1::receive::flow_control::ReceiveFlowEvent;
use sakuya_stream_v1::receive::read::{ReadError, ReadOutcome, ReaderDroppedError};
use sakuya_stream_v1::receive::remote_reset::RemoteResetFacts;
use sakuya_stream_v1::receive::termination::ReceiveTerminationPolicy;
use sakuya_stream_v1::receive::termination::ResetPresentation;
use sakuya_stream_v1::receive::termination::TerminationEvent;
use sakuya_stream_v1::receive::{
    composition::ReceiveComposition, termination::FollowingTermination,
};
use sakuya_stream_v1::receive_buffer::{StreamReceiveBuffer, offset_add};
use sakuya_var_int::VarInt;

/// A read result known without looking at the data.
#[derive(Clone, Copy)]
enum Settled {
    /// The end of stream, committed by an earlier read.
    End,
    /// The read does not complete: the stream waits for the connection to
    /// close.
    Wait,
}

impl Settled {
    fn outcome<T>(self) -> ReadOutcome<T> {
        match self {
            Self::End => ReadOutcome::End,
            Self::Wait => ReadOutcome::Wait,
        }
    }
}

/// The result a read settles on without consulting the buffer, if any.
type SettledRead<R, Lc, F> = Option<Result<Settled, ReadError<R, Lc, F>>>;

/// How reading ends at a read position without data: with the normal end of
/// the stream or a terminal error. `None` while more may come.
type ReadingEnd<R, Lc, F> = Option<Result<(), ReadError<R, Lc, F>>>;

/// Poll result of [`StreamReceiver::at_end`].
pub type ReadAtEndPoll<R, Lc, F> = Poll<Result<bool, ReadError<R, Lc, F>>>;

impl<C, Lc, F> StreamReceiver<C, Lc, F>
where
    C: StreamReceiveBuffer + ReceiveFlowControlPolicy + ReceiveTerminationPolicy<F>,
    F: RemoteResetFacts,
{
    /// Reads the next block of contiguous data, at most `maximum` bytes.
    ///
    /// A block longer than `maximum` is cut: the first `maximum` bytes are
    /// delivered and the rest stays in the receive buffer, still undelivered.
    ///
    /// # Errors
    ///
    /// Returns the terminal error of the stream, or
    /// [`ReadError::Unavailable`] after
    /// [`reader_dropped`](Self::reader_dropped); see the [module
    /// documentation](self) for priorities.
    pub fn read_chunk(
        &mut self,
        maximum: NonZeroUsize,
    ) -> Result<ReadOutcome<C::Chunk>, ReadError<C::Reason, Lc, F>> {
        if let Some(settled) = self.settled_read() {
            return settled.map(Settled::outcome);
        }
        // An end past the largest offset bounds nothing the delivery limit
        // does not already bound.
        let maximum_end =
            offset_add(self.parts.delivered_end(), maximum.get()).unwrap_or(VarInt::MAX);
        match self
            .parts
            .read_chunk(self.delivery.limit().min(maximum_end))
        {
            Some(chunk) => {
                self.notify_flow(ReceiveFlowEvent::Delivered);
                Ok(ReadOutcome::Data(chunk))
            }
            None => self.end_or_wait(),
        }
    }

    /// Copies contiguous data into `target`, as much as fits and is
    /// available, and returns the number of bytes copied.
    ///
    /// # Errors
    ///
    /// As [`read_chunk`](Self::read_chunk).
    pub fn read_into<T: BufMut + ?Sized>(
        &mut self,
        target: &mut T,
    ) -> Result<ReadOutcome<NonZeroUsize>, ReadError<C::Reason, Lc, F>> {
        if let Some(settled) = self.settled_read() {
            return settled.map(Settled::outcome);
        }
        if target.remaining_mut() == 0 {
            return Ok(ReadOutcome::NoProgress);
        }
        let limit = self.delivery.limit();
        match NonZeroUsize::new(self.parts.read_into(limit, target)) {
            Some(copied) => {
                self.notify_flow(ReceiveFlowEvent::Delivered);
                Ok(ReadOutcome::Data(copied))
            }
            None => self.end_or_wait(),
        }
    }

    /// Preview a nonempty read without consuming bytes or committing its result.
    /// Returns `false` for contiguous readable data and `true` for normal EOF.
    /// A gap or a pending layer failure leaves the answer pending. The caller
    /// arranges notification when the receiver changes.
    ///
    /// # Errors
    ///
    /// Returns the error a nonempty read would report at this cursor.
    pub fn at_end(&self) -> ReadAtEndPoll<C::Reason, Lc, F> {
        if let Some(settled) = self.settled() {
            return match settled? {
                Settled::End => Poll::Ready(Ok(true)),
                Settled::Wait => Poll::Pending,
            };
        }
        if let Some(error) = self.policy_destruction() {
            return Poll::Ready(Err(error));
        }
        if self.parts.delivered_end() < self.parts.contiguous_end().min(self.delivery.limit()) {
            return Poll::Ready(Ok(false));
        }
        match self.judge_end() {
            Some(end) => Poll::Ready(end.map(|()| true)),
            None => Poll::Pending,
        }
    }

    /// A delivery-based preview. For protocol waits independent of read
    /// position and local errors, use [`observe_peer`](Self::observe_peer).
    ///
    /// The peer's reset, or the failure that ended reading, without reading:
    /// it takes no data, and commits no result, so that the reads after it
    /// return what they would have returned. `None` while neither came.
    ///
    /// - The reset counts once every byte the peer still owes after it
    ///   ([`owed_end`](RemoteResetFacts::owed_end)) was delivered, whether or
    ///   not a read could deliver more. It is [`ReadError::Reset`], whose
    ///   `complete` tells whether every byte was delivered by now.
    /// - A reset does not count where the receive termination policy has it
    ///   suppressed ([`ResetPresentation::Suppress`]) and every byte arrived:
    ///   the reads end with the normal end of the stream.
    /// - A normal end of the stream is neither, before and after a read
    ///   returned it. Abandoning reading after EOF leaves that result intact.
    /// - Otherwise it is the error a read made now would return: the reader
    ///   was dropped, the layer ended, reading was abandoned, or a local limit
    ///   ended the delivery.
    ///
    /// It tells what holds now. With a receive termination policy that
    /// suppresses resets or limits the delivery, what arrives later, or a
    /// limit below the data that arrived, can have the reads end otherwise.
    pub fn reset_received(&self) -> Option<ReadError<C::Reason, Lc, F>> {
        if let Some(settled) = self.settled() {
            return settled.err();
        }
        if let Some(error) = self.policy_destruction() {
            return Some(error);
        }
        let error = self.judge_end()?.err()?;
        // the judgment is for a read position without data: with data there,
        // a read goes on, and some of the errors may never come
        let goes_on = match &error {
            ReadError::Reset { .. } => {
                self.fully_received() && self.reset_presentation == ResetPresentation::Suppress
            }
            ReadError::AcceptanceLimitReached { .. } => {
                self.parts.delivered_end() < self.received_end
            }
            _ => false,
        };
        (!goes_on).then_some(error)
    }

    /// The result of the first five priorities.
    fn settled_read(&mut self) -> SettledRead<C::Reason, Lc, F> {
        self.settled().or_else(|| {
            let error = self.policy_destruction()?;
            Some(Err(self.commit_error(error)))
        })
    }

    /// The result of the first four priorities.
    fn settled(&self) -> SettledRead<C::Reason, Lc, F> {
        if self.is_reader_dropped() {
            return Some(Err(ReadError::Unavailable {
                source: ReaderDroppedError,
            }));
        }
        if let Some(closed) = self.closed() {
            return Some(Err(ReadError::LayerEnded {
                source: closed.clone(),
            }));
        }
        match &self.reading {
            Reading::Committed(Committed::End) => return Some(Ok(Settled::End)),
            Reading::Committed(Committed::Error(error)) => return Some(Err(error.clone())),
            Reading::Open | Reading::ReaderDropped { .. } => {}
        }
        // A result judged now would be a new one, and the connection is
        // about to close for the violation.
        self.is_violated().then_some(Ok(Settled::Wait))
    }

    /// The error of an open reader whose receive buffer the receive
    /// termination policy destroyed.
    fn policy_destruction(&self) -> Option<ReadError<C::Reason, Lc, F>> {
        match &self.buffer {
            BufferPhase::Destroyed(Destruction::Policy(applied)) => {
                Some(ReadError::BufferDestroyed {
                    reason: applied.reason.clone(),
                    trigger: applied.trigger,
                    remote: self.remote_reset(),
                })
            }
            // invariant: the mechanism destroys the buffer only together with
            // dropping the reader or committing a result, both handled above,
            // so an open reader never meets a forced destruction.
            BufferPhase::Destroyed(Destruction::Forced) | BufferPhase::Live => None,
        }
    }

    /// Commits the end of the stream or the terminal error that is due once no
    /// data can be delivered, if one is.
    fn end_or_wait<T>(&mut self) -> Result<ReadOutcome<T>, ReadError<C::Reason, Lc, F>> {
        match self.judge_end() {
            Some(Ok(())) => {
                self.reading = Reading::Committed(Committed::End);
                self.destroy_buffer(Destruction::Forced);
                self.notify_termination(TerminationEvent::ReadResultCommitted);
                Ok(ReadOutcome::End)
            }
            Some(Err(error)) => Err(self.commit_error(error)),
            None => Ok(ReadOutcome::Wait),
        }
    }

    /// Judges end of stream and gaps at the read position, for a stream that
    /// can deliver no data there.
    fn judge_end(&self) -> ReadingEnd<C::Reason, Lc, F> {
        let delivered = self.parts.delivered_end();
        let remote = self.remote_reset();
        if self.parts.final_size() == Some(delivered) {
            return Some(match remote {
                Some(reset) if self.reset_presentation == ResetPresentation::Report => {
                    Err(ReadError::Reset {
                        reset,
                        complete: true,
                    })
                }
                _ => Ok(()),
            });
        }
        if let Boundary::Fixed { limit, applied } = &self.delivery
            && delivered >= *limit
        {
            return Some(Err(ReadError::DeliveryLimitReached {
                reason: applied.reason.clone(),
                trigger: applied.trigger,
                remote,
            }));
        }
        if let Some(reset) = remote
            && delivered >= reset.owed_end()
        {
            return Some(Err(ReadError::Reset {
                reset,
                complete: false,
            }));
        }
        // The gap at the read position can no longer be filled.
        if let Boundary::Fixed { limit, applied } = &self.acceptance
            && delivered >= *limit
        {
            return Some(Err(ReadError::AcceptanceLimitReached {
                reason: applied.reason.clone(),
                trigger: applied.trigger,
                remote,
            }));
        }
        None
    }

    /// Commits a terminal error and destroys the receive buffer in the same
    /// operation.
    pub(super) fn commit_error(
        &mut self,
        error: ReadError<C::Reason, Lc, F>,
    ) -> ReadError<C::Reason, Lc, F> {
        self.reading = Reading::Committed(Committed::Error(error.clone()));
        self.destroy_buffer(Destruction::Forced);
        self.notify_termination(TerminationEvent::ReadResultCommitted);
        error
    }
}

impl<B, A, Lc, F> StreamReceiver<ReceiveComposition<B, A, FollowingTermination>, Lc, F>
where
    B: StreamReceiveBuffer,
    A: ReceiveFlowControlPolicy,
    F: RemoteResetFacts,
{
    /// Bytes from the read cursor to normal EOF, including gaps. This policy
    /// never truncates delivery and always reports resets. The answer stays
    /// pending until the final size is known or a failure intervenes. The
    /// caller arranges notification when the receiver changes.
    ///
    /// # Errors
    ///
    /// Reports a reset even if a prefix can still be read, or the failure
    /// that prevents further reads. An already committed EOF stays at zero.
    pub fn remaining_len(&self) -> Poll<Result<u64, ReadError<!, Lc, F>>> {
        if let Some(settled) = self.settled() {
            return match settled? {
                Settled::End => Poll::Ready(Ok(0)),
                Settled::Wait => Poll::Pending,
            };
        }
        let delivered = self.parts.delivered_end();
        if let Some(reset) = self.remote_reset() {
            return Poll::Ready(Err(ReadError::Reset {
                reset,
                complete: delivered == reset.final_size(),
            }));
        }
        let Some(size) = self.parts.final_size() else {
            return Poll::Pending;
        };
        // The validated final size covers every delivered byte.
        Poll::Ready(Ok(size.get() - delivered.get()))
    }
}
