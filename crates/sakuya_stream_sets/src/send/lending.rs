//! Writing into storage the stream sender lends.
//!
//! A write into lent storage is a write ([`write`](super::write)) cut in two,
//! so that whoever produces the data puts it where the send buffer keeps it:
//!
//! 1. [`StreamSender::lend`] checks and admits as a write does, takes the
//!    connection credit, and gives a [`StreamLoan`]: the storage, and how many
//!    bytes may be put there;
//! 2. the storage is filled, without the stream sender;
//! 3. [`StreamSender::append_loan`] appends what was put there and gives the
//!    rest of the credit back; [`StreamSender::take_back_loan`] gives back all
//!    of it.
//!
//! What fills the storage is the application's code, which may read another
//! stream of the same connection. The stream sender is not borrowed then, so
//! that whoever shares it can let go of its lock. Until the loan is given back,
//! what it may append counts as used for other writes: the peer's limits hold
//! whatever is written in between, and the data is placed where the stream has
//! come to when it is appended. A close in between waits for it: the stream
//! ends where it is once the last loan is back
//! ([`StreamSender::is_closing`]).
use super::write::Admitted;
use super::{EndPhase, StreamSender};
use bytes::{Buf, Bytes};
use core::num::NonZeroUsize;
use sakuya_stream_v1::connection_send_credit::{
    ConnectionCreditReservation, ConnectionSendFlowController,
};
use sakuya_stream_v1::send::flow_control::{AdmissionGuard, SendFlowControlPolicy};
use sakuya_stream_v1::send::local_reset::LocalResetTarget;
use sakuya_stream_v1::send::termination::{SendTerminationEvent, SendTerminationPolicy};
use sakuya_stream_v1::send::write::{WriteError, WriteReport, WriteWait};
use sakuya_stream_v1::send_buffer::SendMarker;
use sakuya_stream_v1::send_buffer::covered_bytes::CoveredBytes;
use sakuya_stream_v1::send_buffer::lending::{LendingSendBuffer, LentStorage as _};
use sakuya_stream_v1::{
    send::composition::SendComposition,
    send_buffer::offset_map::{LentBlocks, OffsetMapStreamSendBuffer},
    send_options::{SendOptions, destination::AnyActiveLinkPath, urgency::SendUrgency},
};
use sakuya_var_int::VarInt;

/// Storage a stream sender lent for the writes of one view, or for one write,
/// with the credit for what may be put there.
///
/// It is given back to the stream sender it came from, with
/// [`append_loan`](StreamSender::append_loan) or
/// [`take_back_loan`](StreamSender::take_back_loan). One that is dropped
/// instead gives back its connection credit only: the stream goes on counting
/// its bytes as used, and a close goes on waiting for it.
#[derive(Debug)]
#[must_use = "a loan is given back to its stream sender"]
pub struct StreamLoan<S, R> {
    owner: std::sync::Arc<()>,
    storage: S,
    granted: NonZeroUsize,
    guard: AdmissionGuard,
    /// Credit for `granted` bytes.
    reservation: R,
    /// What the stream counts as lent for it.
    lent: VarInt,
}

impl<S, R> StreamLoan<S, R> {
    /// The most bytes that may be put into the storage.
    pub fn granted(&self) -> NonZeroUsize {
        self.granted
    }

    /// The storage, with what was put there.
    pub fn storage(&self) -> &S {
        &self.storage
    }

    /// The storage, to put bytes into: it has room for
    /// [`granted`](Self::granted).
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }
}

/// Why returning storage did not append a write.
#[derive(Debug, snafu::Snafu)]
pub enum LoanReturnError<L> {
    /// Return this loan to the sender which issued it.
    #[snafu(display("loan belongs to another sender"))]
    WrongSender {
        /// The original storage and credit, still outstanding.
        loan: Box<L>,
    },
    /// The sender took its storage back without committing data.
    #[snafu(display("loan returned without a write"))]
    NotKept,
}

type ReturnResult<T, S, R> = Result<T, LoanReturnError<StreamLoan<S, R>>>;

/// The outcome of [`StreamSender::lend`] that did not fail.
#[derive(Debug)]
pub enum LendOutcome<L> {
    /// Storage was lent.
    Lent(L),
    /// Nothing was lent; the attempt has to be repeated once the cause may
    /// have changed.
    Wait(WriteWait),
}

impl<C, K, Lc, T, B, M> StreamSender<C, K, Lc, T, B, M>
where
    T: LocalResetTarget,
    K: ConnectionSendFlowController,
    M: SendMarker,
    C: LendingSendBuffer<B, K::Reservation, M>
        + SendFlowControlPolicy<T>
        + SendTerminationPolicy<T>,
{
    /// Lends storage for at least one and at most `wanted` bytes, as far as
    /// admission and connection credit allow.
    ///
    /// # Errors
    ///
    /// As [`write`](Self::write) for non-empty input.
    ///
    /// # Panics
    ///
    /// As [`write`](Self::write).
    #[allow(clippy::type_complexity)] // the loan written out
    pub fn lend(
        &mut self,
        wanted: NonZeroUsize,
    ) -> Result<
        LendOutcome<StreamLoan<C::Storage, K::Reservation>>,
        WriteError<C::WriteLimitReason, Lc>,
    > {
        self.check_open()?;
        let wanted_bytes = VarInt::try_from(wanted.get()).unwrap_or(VarInt::MAX);
        // `wanted` is no data that waits: the peer's limit blocks the stream
        // only once it leaves no room at all.
        let requested = match self.peer_stream_limit.saturating_sub(self.written_end()) {
            VarInt::ZERO => wanted_bytes,
            remaining => wanted_bytes.min(remaining),
        };
        let Admitted {
            mut admission,
            mut reservation,
        } = match self.admit(requested)? {
            Ok(admitted) => admitted,
            Err(wait) => return Ok(LendOutcome::Wait(wait)),
        };
        // invariant: the reservation is of at least one byte and at most
        // `wanted`, and the storage has room for at least one. What counts
        // is the room it has.
        let reserved = usize::try_from(reservation.amount().get())
            .map_or(wanted.get(), |reserved| reserved.min(wanted.get()));
        let reserved = NonZeroUsize::new(reserved).unwrap_or(NonZeroUsize::MIN);
        let sender = &mut *admission.sender;
        let storage = sender.composition.lend(reserved);
        let granted =
            NonZeroUsize::new(reserved.get().min(storage.room())).unwrap_or(NonZeroUsize::MIN);
        if granted < reserved {
            reservation = first_of(reservation, granted.get());
        }
        let lent = reservation.amount();
        let owner = sender.loan_owner.get_or_insert_default().clone();
        sender.composition.on_admission_lent(granted.get());
        sender.lent = sender.lent.checked_add(lent).expect("loan within credit");
        Ok(LendOutcome::Lent(StreamLoan {
            owner,
            storage,
            granted,
            guard: admission.take(),
            reservation,
            lent,
        }))
    }

    /// Appends what was put into the storage of `loan` with a copy of
    /// `marker`, and gives the rest of its credit back.
    ///
    /// Returns [`LoanReturnError::NotKept`], and keeps nothing, if nothing was put there or more
    /// than was granted, if the stream was reset or its layer ended, or if
    /// a previous view return lost reported bytes. Otherwise the prior
    /// grant still counts: a stream that was closed meanwhile takes what was put there,
    /// and if this was the last loan, that commits the close
    /// ([`is_closing`](Self::is_closing)); so does one whose write limit
    /// narrowed meanwhile, also past the limit.
    ///
    /// # Errors
    /// A foreign loan comes back intact in [`LoanReturnError::WrongSender`].
    pub fn append_loan(
        &mut self,
        loan: StreamLoan<C::Storage, K::Reservation>,
        marker: &M,
    ) -> ReturnResult<WriteReport, C::Storage, K::Reservation>
    where
        M: Clone,
    {
        self.append_using(
            loan,
            || marker.clone(),
            |composition, data| composition.append_lent(data),
            None,
        )
    }

    #[allow(clippy::type_complexity)]
    fn append_using(
        &mut self,
        loan: StreamLoan<C::Storage, K::Reservation>,
        marker: impl FnOnce() -> M,
        append: impl FnOnce(
            &mut C,
            CoveredBytes<C::Storage, K::Reservation, M>,
        ) -> Result<
            (),
            sakuya_stream_v1::send_buffer::AppendError<C::Storage, K::Reservation, M>,
        >,
        failed: Option<fn(&mut Self)>,
    ) -> ReturnResult<WriteReport, C::Storage, K::Reservation> {
        let loan = self.check_loan(loan)?;
        if matches!(self.end, EndPhase::Damaged) {
            self.return_unused(loan);
            return Err(LoanReturnError::NotKept);
        }
        let put = loan.storage.remaining();
        let offset = self.written_end();
        let end = VarInt::try_from(put)
            .ok()
            .and_then(|put| offset.checked_add(put));
        let fits = put > 0 && put <= loan.granted.get() && end.is_some();
        if !fits || self.is_connection_closed() || self.end.committed().is_some() {
            self.return_unused(loan);
            return Err(LoanReturnError::NotKept);
        }
        let granted = loan.granted.get();
        let StreamLoan {
            storage,
            guard,
            reservation,
            lent,
            ..
        } = loan;
        self.returning_loan(lent, failed.is_none(), |sender, may_close| {
            let used = VarInt::try_from(put).expect("checked loan size");
            let appended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                sender.composition.on_admission_resumed(granted);
                let reservation = first_of(reservation, put);
                let data = match CoveredBytes::new(storage, reservation, marker()) {
                    Ok(data) => data,
                    // invariant: the reservation was cut at the length of the data.
                    Err(error) => {
                        unreachable!("lent storage does not match its reservation: {error}")
                    }
                };
                match append(&mut sender.composition, data) {
                    Ok(()) => {}
                    // invariant: no end is committed, and the data was checked above. A send
                    // buffer that still refuses the data breaks the
                    // `LendingSendBuffer` contract.
                    Err(error) => {
                        unreachable!("an open send buffer refused admitted data: {error}")
                    }
                }
            }));
            if sender.written_end() == offset
                && let Err(payload) = appended
            {
                if failed.is_some() {
                    sender.end = EndPhase::Damaged;
                }
                let context = sender.flow_context();
                // Preserve the append failure even if either recovery callback fails.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    sender.composition.on_admission_abandoned(guard, &context);
                }));
                if let Some(failed) = failed {
                    let _ =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| failed(sender)));
                }
                std::panic::resume_unwind(payload);
            }
            *may_close = true;
            let end = sender.written_end();
            let context = sender.flow_context();
            sender.composition.on_admission_used(guard, used, &context);
            sender.dispatch_termination(SendTerminationEvent::DataAppended {
                appended_range: offset..end,
            });
            // A temporary marker can unwind after all bytes were stored.
            if let Err(payload) = appended {
                std::panic::resume_unwind(payload);
            }
            Ok(WriteReport::new(used))
        })
    }

    /// Takes `loan` back without keeping what was put into its storage, and
    /// gives all of its credit back. If a close waited for it as the last
    /// loan, this commits the close ([`is_closing`](Self::is_closing)).
    ///
    /// # Errors
    /// A foreign loan comes back intact in [`LoanReturnError::WrongSender`].
    pub fn take_back_loan(
        &mut self,
        loan: StreamLoan<C::Storage, K::Reservation>,
    ) -> ReturnResult<(), C::Storage, K::Reservation> {
        let loan = self.check_loan(loan)?;
        self.return_unused(loan);
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    fn check_loan(
        &self,
        loan: StreamLoan<C::Storage, K::Reservation>,
    ) -> ReturnResult<StreamLoan<C::Storage, K::Reservation>, C::Storage, K::Reservation> {
        if self
            .loan_owner
            .as_ref()
            .is_some_and(|owner| std::sync::Arc::ptr_eq(owner, &loan.owner))
        {
            Ok(loan)
        } else {
            Err(LoanReturnError::WrongSender {
                loan: Box::new(loan),
            })
        }
    }

    fn return_unused(&mut self, loan: StreamLoan<C::Storage, K::Reservation>) {
        let granted = loan.granted.get();
        let StreamLoan {
            storage,
            guard,
            reservation,
            lent,
            ..
        } = loan;
        self.returning_loan(lent, true, |sender, _| {
            sender.composition.on_admission_resumed(granted);
            drop(reservation);
            sender.composition.take_back(storage);
            let context = sender.flow_context();
            sender.composition.on_admission_abandoned(guard, &context);
        });
    }

    /// Once the last loan leaves the count there may be no further return
    /// to finish a pending close. A reported write must reach the buffer
    /// before its return can commit a FIN, even if recovery itself fails.
    fn returning_loan<R>(
        &mut self,
        lent: VarInt,
        may_close: bool,
        apply: impl FnOnce(&mut Self, &mut bool) -> R,
    ) -> R {
        struct Returning<'a, S> {
            sender: &'a mut S,
            close: fn(&mut S, bool),
            notify: bool,
            may_close: bool,
        }

        impl<S> Drop for Returning<'_, S> {
            fn drop(&mut self) {
                if self.may_close {
                    (self.close)(self.sender, self.notify);
                }
            }
        }

        self.lent = self.lent.checked_sub(lent).expect("outstanding loan");
        let mut returning = Returning {
            sender: self,
            close: Self::close_once_returned,
            notify: false,
            may_close,
        };
        let result = apply(returning.sender, &mut returning.may_close);
        returning.notify = true;
        result
    }
}

/// The first `len` bytes of `reservation`, which covers at least as many; the
/// rest is given back.
fn first_of<R: ConnectionCreditReservation>(mut reservation: R, len: usize) -> R {
    match reservation.split_to(len) {
        Ok(first) => first,
        // invariant: the callers checked that it covers `len` bytes.
        Err(error) => unreachable!("a loan's credit is below its data: {error}"),
    }
}

type Options<P> = SendOptions<P, AnyActiveLinkPath>;

impl<K, Lc, T, P, F, H>
    StreamSender<
        SendComposition<OffsetMapStreamSendBuffer<Bytes, K::Reservation, Options<P>>, F, H>,
        K,
        Lc,
        T,
        Bytes,
        Options<P>,
    >
where
    K: ConnectionSendFlowController,
    T: LocalResetTarget,
    P: SendUrgency + Clone + PartialEq,
    F: SendFlowControlPolicy<T>,
    H: SendTerminationPolicy<T>,
{
    /// Append a view's loan with the marker copies prepared before filling.
    /// A pre-commit failure abandons the reported write through the
    /// termination policy, even when a close is waiting for the return.
    /// If no reset is installed, new writes and loans fail as closed,
    /// outstanding loans return [`LoanReturnError::NotKept`] on append,
    /// and no FIN is possible. Reset explicitly or end the layer.
    ///
    /// # Errors
    /// As for [`Self::append_loan`].
    pub fn append_view_loan(
        &mut self,
        loan: StreamLoan<LentBlocks, K::Reservation>,
        marker: ViewMarker<'_, Options<P>>,
    ) -> ReturnResult<WriteReport, LentBlocks, K::Reservation> {
        let (primary, spare) = match marker {
            ViewMarker::Prepared(markers) => {
                (std::borrow::Cow::Owned(markers.primary), markers.spare)
            }
            ViewMarker::Borrowed(marker) => (std::borrow::Cow::Borrowed(marker), None),
        };
        self.append_using(
            loan,
            || primary.into_owned(),
            |composition, data| composition.buffer.append_lent_with_spare(data, spare),
            Some(|sender| sender.dispatch_termination(SendTerminationEvent::WriterAbandoned)),
        )
    }
}

/// The sole source of options for the bytes in a returned view.
pub enum ViewMarker<'a, M> {
    /// Options supplied by the fill.
    Borrowed(&'a M),
    /// Copies made before the fill consumed input.
    Prepared(LoanMarkers<M>),
}

/// Marker copies for a loan. The second is needed only when a previously
/// allocated block and the next one can both receive data.
pub struct LoanMarkers<M> {
    primary: M,
    spare: Option<M>,
}

impl<M: Clone> LoanMarkers<M> {
    /// Prepare the markers before consuming any application input.
    pub fn prepare<R>(loan: &StreamLoan<LentBlocks, R>, marker: &M) -> Self {
        let room = loan.storage().block_room();
        Self {
            primary: marker.clone(),
            spare: (room > 0 && room < loan.granted().get()).then(|| marker.clone()),
        }
    }
}
