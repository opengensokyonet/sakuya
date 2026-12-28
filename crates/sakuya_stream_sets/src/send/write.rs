//! Writing to a stream sender and flushing it.
//!
//! [`StreamSender::write`] is the synchronous core of a write attempt. It
//! takes the prefix of the caller's [`Buf`] that it can accept and leaves the
//! rest with the caller, and copies the marker it is given, the send
//! parameters and destination of the write, onto that prefix. In order, an
//! attempt
//!
//! 1. checks the connection, the end state, empty input, the write limit and
//!    the room left below the largest stream offset, and caps the attempt by
//!    them and by the peer's stream limit;
//! 2. asks the flow-control policy for an admission guard at the current
//!    written end;
//! 3. reserves at most the granted amount of connection credit;
//! 4. without any credit, abandons the guard, consumes nothing and reports
//!    that it has to wait;
//! 5. otherwise takes exactly the reserved amount from the input
//!    ([`TakePrefix`]), appends it with its reservation and a copy of the
//!    marker to the send buffer and settles the guard with that amount;
//! 6. reports the appended amount.
//!
//! Once input is consumed, nothing turns the attempt into an error. A
//! successful write hands the data and its reliable delivery to the
//! transport; it does not mean the data was sent or acknowledged.
//!
//! No asynchronous interface is provided here; [`WriteOutcome::Wait`] tells
//! the caller to retry once the cause may have changed.
use super::{CommittedEnd, StreamSender, WriteLimit};
use bytes::Buf;
use sakuya_stream_v1::connection_send_credit::{
    ConnectionCreditReservation, ConnectionSendFlowController,
};
use sakuya_stream_v1::send::flow_control::{
    AdmissionGuard, GrantAboveCeilingError, SendFlowControlPolicy, WriteAttempt,
};
use sakuya_stream_v1::send::local_reset::LocalResetTarget;
use sakuya_stream_v1::send::termination::{SendTerminationEvent, SendTerminationPolicy};
use sakuya_stream_v1::send::write::{
    FlushError, WriteError, WriteOutcome, WriteReport, WriteWait, write_error,
};
use sakuya_stream_v1::send_buffer::covered_bytes::{CoveredBytes, TakePrefix};
use sakuya_stream_v1::send_buffer::{SendMarker, StreamSendBuffer};
use sakuya_var_int::VarInt;
use snafu::{Report, ResultExt, Snafu, ensure};

impl<C, K, Lc, T, B, M> StreamSender<C, K, Lc, T, B, M>
where
    T: LocalResetTarget,
    K: ConnectionSendFlowController,
    M: SendMarker,
    C: StreamSendBuffer<B, K::Reservation, M> + SendFlowControlPolicy<T> + SendTerminationPolicy<T>,
{
    /// Makes one write attempt with `source`: hands the prefix that admission
    /// and connection credit allow to the send buffer, with a copy of
    /// `marker`, and advances `source` past it.
    ///
    /// The marker stays with the data: changing the options of later writes
    /// leaves it as it was written.
    ///
    /// Empty input succeeds with zero bytes while the stream accepts writes;
    /// it asks for no admission and produces no event. An attempt that would
    /// cross the write limit end takes the part below it and succeeds; the
    /// next attempt fails.
    ///
    /// # Errors
    ///
    /// Checked in this order: [`WriteError::LayerEnded`],
    /// [`WriteError::Reset`], [`WriteError::Closed`], and for non-empty input
    /// [`WriteError::WriteLimitReached`] and
    /// [`WriteError::StreamSizeExhausted`].
    ///
    /// # Panics
    ///
    /// If the flow-control policy returns a guard that it did not build from
    /// this attempt, which violates the
    /// [policy contract](SendFlowControlPolicy#contract).
    pub fn write<S: Buf + ?Sized>(
        &mut self,
        mut source: &mut S,
        marker: &M,
    ) -> Result<WriteOutcome, WriteError<C::WriteLimitReason, Lc>>
    where
        B: Buf + TakePrefix,
        M: Clone,
    {
        self.check_open()?;
        if !source.has_remaining() {
            return Ok(WriteOutcome::Written(WriteReport::new(VarInt::ZERO)));
        }
        let requested = VarInt::try_from(source.remaining()).unwrap_or(VarInt::MAX);
        let offset = self.written_end();
        let (mut admission, reservation) = match self.admit(requested)? {
            Ok(Admitted {
                admission,
                reservation,
            }) => (admission, reservation),
            Err(wait) => return Ok(WriteOutcome::Wait(wait)),
        };
        let used = reservation.amount();
        let appended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // invariant: `used <= granted <= ceiling <= requested`, and `requested`
            // is the input length unless that exceeds `VarInt::MAX`, so `used`
            // bytes of input exist and their count is a `usize`.
            let length = usize::try_from(used.get())
                .map_or(source.remaining(), |length| length.min(source.remaining()));
            let bytes = B::take_prefix(&mut source, length);
            let data = match CoveredBytes::new(bytes, reservation, marker.clone()) {
                Ok(data) => data,
                // invariant: `length` equals the reservation's amount `used`, a
                // `VarInt`, by the bound above.
                Err(error) => {
                    unreachable!("consumed input does not match its reservation: {error}")
                }
            };
            match admission.sender.composition.append(data) {
                Ok(()) => {}
                // invariant: input is open, so no reset was applied and no final
                // size was exposed; the ceiling keeps the written end within
                // `VarInt::MAX`. A send buffer that still refuses the data breaks
                // the `StreamSendBuffer` contract.
                Err(error) => unreachable!("an open send buffer refused admitted data: {error}"),
            }
        }));
        let end = admission.sender.written_end();
        if end == offset
            && let Err(payload) = appended
        {
            std::panic::resume_unwind(payload);
        }
        let context = admission.sender.flow_context();
        let guard = admission.take();
        drop(admission);
        self.composition.on_admission_used(guard, used, &context);
        self.dispatch_termination(SendTerminationEvent::DataAppended {
            appended_range: offset..end,
        });
        if let Err(payload) = appended {
            std::panic::resume_unwind(payload);
        }
        Ok(WriteOutcome::Written(WriteReport::new(used)))
    }

    /// Checks that the stream takes new writes: the layer has not ended, no
    /// end is committed and the stream was not closed.
    pub(super) fn check_open(&self) -> Result<(), WriteError<C::WriteLimitReason, Lc>> {
        self.check_connection_open()?;
        match self.end.committed() {
            Some(CommittedEnd::Reset { error, .. }) => Err(error.into()),
            Some(CommittedEnd::Closed { .. }) => write_error::ClosedSnafu.fail(),
            None if !matches!(self.end, super::EndPhase::Open) => write_error::ClosedSnafu.fail(),
            None => Ok(()),
        }
    }

    /// Asks for admission and connection credit for `requested` bytes, at
    /// least one, at the written end of an open stream: what was admitted, or
    /// what to wait for. What is lent already counts as used
    /// ([`lend`](Self::lend)).
    #[allow(clippy::type_complexity)] // admitted, waiting or failed
    pub(super) fn admit(
        &mut self,
        requested: VarInt,
    ) -> Result<
        Result<Admitted<'_, Self, K::Reservation>, WriteWait>,
        WriteError<C::WriteLimitReason, Lc>,
    > {
        let offset = self.written_end();
        let write_limit_remaining = match self.write_limit() {
            Some(WriteLimit { end, reason }) => {
                let remaining = end.saturating_sub(offset);
                ensure!(
                    remaining > VarInt::ZERO,
                    write_error::WriteLimitReachedSnafu {
                        write_limit_end: *end,
                        reason: reason.clone(),
                    }
                );
                Some(remaining.saturating_sub(self.lent))
            }
            None => None,
        };
        let size_remaining = VarInt::MAX.saturating_sub(offset);
        ensure!(
            size_remaining > VarInt::ZERO,
            write_error::StreamSizeExhaustedSnafu
        );
        let peer_remaining = self.peer_stream_limit.saturating_sub(offset);
        let stream_available = peer_remaining.saturating_sub(self.lent);
        // What fits the peer's limit once the loans gave back what they do
        // not use is not blocked by it: it waits, or takes what is not lent.
        let requested = if requested <= peer_remaining {
            requested.min(stream_available)
        } else {
            requested
        };
        if requested == VarInt::ZERO {
            return Ok(Err(WriteWait::StreamCredit));
        }
        let ceiling = write_limit_remaining
            .map_or(requested, |remaining| remaining.min(requested))
            .min(stream_available)
            .min(size_remaining.saturating_sub(self.lent));
        let attempt = WriteAttempt::new(
            requested,
            stream_available,
            write_limit_remaining,
            self.connection.available(),
            ceiling,
        );

        let context = self.flow_context();
        let Some(guard) = self.composition.admit_write(&attempt, &context) else {
            return Ok(Err(if ceiling == VarInt::ZERO {
                WriteWait::StreamCredit
            } else {
                WriteWait::Admission
            }));
        };
        if let Err(violation) = check_grant(&guard, &attempt) {
            panic!("{}", Report::from_error(violation));
        }

        let granted = guard.granted();
        let admission = Admission {
            sender: self,
            guard: Some(guard),
            abandon: |sender, guard| {
                let context = sender.flow_context();
                sender.composition.on_admission_abandoned(guard, &context);
            },
        };
        let Some(reservation) = admission
            .sender
            .connection
            .reserve_up_to(admission.sender.stream_id, granted)
        else {
            return Ok(Err(WriteWait::ConnectionCredit));
        };
        Ok(Ok(Admitted {
            admission,
            reservation,
        }))
    }

    /// Flushes the stream sender.
    ///
    /// Data is handed over by each successful write, so nothing is pending:
    /// flushing does not wait for credit, packetisation, sending or
    /// acknowledgement. It succeeds after a close.
    ///
    /// # Errors
    ///
    /// [`FlushError::LayerEnded`], then [`FlushError::Reset`] once a
    /// reset is in effect, even if nothing remains to deliver.
    pub fn flush(&self) -> Result<(), FlushError<Lc>> {
        self.check_connection_open()?;
        if let Some(CommittedEnd::Reset { error, .. }) = self.end.committed() {
            return Err(error.into());
        }
        Ok(())
    }
}

/// What a write was admitted (`Admitted`): the guard of the flow-control
/// policy and the connection credit, at most what the guard grants.
pub(super) struct Admitted<'a, S, R> {
    pub(super) admission: Admission<'a, S>,
    pub(super) reservation: R,
}

/// Own the grant through reservation, storage preparation and append.
pub(super) struct Admission<'a, S> {
    pub(super) sender: &'a mut S,
    guard: Option<AdmissionGuard>,
    abandon: fn(&mut S, AdmissionGuard),
}

impl<S> Admission<'_, S> {
    pub(super) fn take(&mut self) -> AdmissionGuard {
        self.guard.take().expect("admission transferred once")
    }
}

impl<S> Drop for Admission<'_, S> {
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            let abandon = || (self.abandon)(self.sender, guard);
            if std::thread::panicking() {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(abandon));
            } else {
                abandon();
            }
        }
    }
}

/// A guard that the flow-control policy did not build from the attempt it
/// was asked about.
#[derive(Debug, Snafu)]
#[snafu(module(grant_violation))]
enum GrantViolationError {
    #[snafu(display("flow-control policy granted admission for another attempt"))]
    ForeignAttempt,
    /// The guard exceeds the attempt's ceiling.
    #[snafu(display("flow-control policy granted admission above the ceiling"))]
    Ceiling { source: GrantAboveCeilingError },
}

/// Checks the [policy contract](SendFlowControlPolicy#contract) for a guard
/// returned for `attempt`.
fn check_grant(guard: &AdmissionGuard, attempt: &WriteAttempt) -> Result<(), GrantViolationError> {
    ensure!(
        guard.belongs_to(attempt),
        grant_violation::ForeignAttemptSnafu
    );
    // A guard never grants zero bytes: `AdmissionGuard::new` rejects that.
    GrantAboveCeilingError::check(guard.granted(), attempt.ceiling)
        .context(grant_violation::CeilingSnafu)?;
    Ok(())
}
