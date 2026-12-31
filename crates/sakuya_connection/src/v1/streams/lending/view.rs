//! The writes of one poll in storage a sending part lent
//! ([`LentStorageView`]).
//!
//! The first short write takes a loan of the room in the sending part's block,
//! with the next block if that is little, and those after it put their bytes
//! behind each other there; the part is reached again only to take the next
//! loan, to hand over a write that does not fit, and once at the end. What was
//! put into a loan is given back at once, and what is given back goes through
//! one place, [`StorageLender`], whatever happened to the stream.

use core::{
    num::NonZeroUsize,
    task::{Context, Poll},
};

use bytes::{Buf, Bytes, BytesMut};
use nitori_io::{LentBuffer, LentOutcome, LentSegment};
use sakuya_stream_v1::{
    connection_send_credit::AtomicConnectionCreditReservation,
    send::write::WriteReport,
    send_buffer::{
        lending::LentStorage as _,
        offset_map::{LentBlocks, OffsetMapStreamSendBuffer},
    },
    send_options::{SendOptions, destination::AnyActiveLinkPath, urgency::Urgency},
};
use sakuya_var_int::VarInt;

use super::{Deferred, LoanExchange, LoanOf, RawLoan};
use crate::v1::application_handles::stream::StreamSendOptions;

/// The send buffer that lends, whose sizes do not depend on its marker.
type SendBuffer = OffsetMapStreamSendBuffer<
    Bytes,
    AtomicConnectionCreditReservation,
    SendOptions<Urgency, AnyActiveLinkPath>,
>;

/// The most a send buffer lends at once.
const LARGEST_LOAN: NonZeroUsize =
    NonZeroUsize::new(SendBuffer::LARGEST_LOAN).expect("a loan holds something");

/// With so much room left in a block it is lent alone: the largest loan is a
/// block behind one byte less.
const LEAST_ROOM: usize = SendBuffer::LARGEST_LOAN - SendBuffer::LARGEST_BLOCK + 1;

/// The longest write that takes a loan when there is no room for it: a new
/// block, however small, has room for as much. A longer write is handed over
/// as it is: a loan costs as much as the copy saves, and may not fit it either.
const LONGEST_LENT_FOR: usize = 1024;

type OptionsOf<L> =
    SendOptions<<L as StreamSendOptions>::Parameters, <L as StreamSendOptions>::Destination>;

type ErrorOf<L> = <L as nitori_io::Write<OptionsOf<L>>>::Error;

/// A share of a sending part that lends storage which goes on being filled
/// after the call. Each operation reaches the part once: a loan taken before is
/// given back first, what was put into it appended with `options`.
///
/// The writers of the stream sets of this crate implement it; it is not named
/// outside the crate.
pub trait StorageLender:
    for<'l> nitori_io::WriteLent<OptionsOf<Self>, Report = (), Buffer<'l> = &'l mut BytesMut>
    + StreamSendOptions<
        Parameters: Clone + PartialEq + Default,
        Destination: Clone + PartialEq + Default,
    >
{
    /// Drains events transferred at layer end, after the borrow is gone.
    type Retry = ();
    /// Publisher retained independently of the next operation.
    type Return = ();
    /// Prepare once before any storage is handed to the view.
    fn prepare_return(&self) -> Option<Self::Return> {
        None
    }
    /// Settle a loan even if normal publisher preparation failed.
    fn finish_return(
        &mut self,
        loan: &mut Option<LoanOf<OptionsOf<Self>>>,
        options: &OptionsOf<Self>,
        _: Option<Self::Return>,
    ) {
        self.give_back(loan, options);
    }

    /// Withdraw the previous write when even inspecting new input unwinds.
    fn withdraw_write(&mut self);

    /// Lends storage for at most `wanted` bytes into `loan`, waiting as a
    /// write does. What is in it is given back first; it is empty when nothing
    /// is lent.
    fn poll_lend(
        &mut self,
        cx: &mut Context<'_>,
        loan: &mut LoanExchange<'_, OptionsOf<Self>>,
        options: &OptionsOf<Self>,
        wanted: NonZeroUsize,
        _retry: &mut Option<Self::Retry>,
    ) -> Poll<Result<(), ErrorOf<Self>>>;

    /// Writes from `input`, waiting as [`nitori_io::Write::poll_write`] does; what
    /// is taken goes into the send buffer at once, as it is. Use the
    /// already checked `len` for empty writes until the part guards input.
    fn poll_write_after<B: Buf + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        back: &mut Option<LoanOf<OptionsOf<Self>>>,
        options: &OptionsOf<Self>,
        len: usize,
        input: &mut B,
    ) -> Poll<Result<WriteReport, ErrorOf<Self>>>;

    /// Deliver the previous loan's events after this write.
    fn finish_exchange(&mut self, deferred: Deferred);

    /// Only gives `loan` back. Once the layer ended, nothing takes it.
    fn give_back(&mut self, loan: &mut Option<LoanOf<OptionsOf<Self>>>, options: &OptionsOf<Self>);
}

/// The writes of one poll through the share `L` of a sending part
/// (`LentStorageView`), which go into storage the part lent: the
/// [`WriteView`](nitori_call::ReceiverFamily::ReceiverView) of the stream sets of this crate.
///
/// Leaked instead of dropped, it gives back nothing: what was written through
/// it is lost, the connection does not get its credit back, and a close of the
/// stream waits until a reset or the end of the layer.
pub struct LentStorageView<'v, L: StorageLender> {
    fallback: Option<L::Return>,
    lender: &'v mut L,
    // A loan carries its own options until those exact bytes are returned.
    pending: Option<MarkedLoan<OptionsOf<L>>>,
}

struct MarkedLoan<M> {
    loan: LoanOf<M>,
    options: M,
}

impl<'v, L: StorageLender> LentStorageView<'v, L> {
    /// Takes nothing yet.
    pub(in crate::v1::streams) fn new(lender: &'v mut L) -> Self {
        Self {
            lender,
            fallback: None,
            pending: None,
        }
    }

    pub(in crate::v1::streams) fn poll_write<B: Buf + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        input: &mut B,
        options: &OptionsOf<L>,
    ) -> Poll<Result<WriteReport, ErrorOf<L>>> {
        if self.pending.as_ref().is_some_and(|p| p.options != *options) {
            self.release();
        }

        let inspecting = crate::v1::streams::set_state::OnPanic::new(
            &mut *self.lender,
            StorageLender::withdraw_write,
        );
        let len = input.remaining();
        inspecting.disarm();
        if let Some(MarkedLoan { loan, .. }) = &mut self.pending
            && len <= room_of(&loan.raw)
        {
            return Poll::Ready(Ok(copy(&mut loan.raw, input, len)));
        }
        // the part lends the same room again while so much of it is left
        let same_again = |loan: &RawLoan| (LEAST_ROOM..len).contains(&loan.storage().room());
        if (1..=LONGEST_LENT_FOR).contains(&len)
            && !self
                .pending
                .as_ref()
                .is_some_and(|p| same_again(&p.loan.raw))
        {
            return self.with_loan(
                cx,
                || options.clone(),
                |view, cx| {
                    let loan = view.prepare_markers();
                    if len <= room_of(loan) {
                        return Poll::Ready(Ok(copy(loan, input, len)));
                    }
                    view.write_after(cx, options, len, input)
                },
            );
        }
        self.write_after(cx, options, len, input)
    }

    fn write_after<B: Buf + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        options: &OptionsOf<L>,
        len: usize,
        input: &mut B,
    ) -> Poll<Result<WriteReport, ErrorOf<L>>> {
        if self.pending.is_none() {
            return self
                .lender
                .poll_write_after(cx, &mut None, options, len, input);
        }
        self.handover(|lender, loan, old| lender.poll_write_after(cx, loan, old, len, input))
    }

    // Only the sending end takes the loan. If borrowing the publisher or
    // holding wakes panics, the view still owns both the bytes and marker.
    fn handover<R>(
        &mut self,
        apply: impl FnOnce(&mut L, &mut Option<LoanOf<OptionsOf<L>>>, &OptionsOf<L>) -> R,
    ) -> R {
        let MarkedLoan { loan, options } = self.pending.take().expect("pending loan");
        let mut guard = crate::v1::streams::set_state::OnPanic::new(
            (Some(loan), options),
            |(loan, options): (Option<LoanOf<OptionsOf<L>>>, OptionsOf<L>)| {
                self.pending = loan.map(|loan| MarkedLoan { loan, options });
            },
        );
        let (slot, marker) = guard.held();
        let result = apply(self.lender, slot, marker);
        guard.disarm();
        result
    }

    /// Run the rest of a write outside the lender, then release the
    /// previous loan's events even if the write had to wait or failed.
    fn with_loan<R>(
        &mut self,
        cx: &mut Context<'_>,
        marker: impl FnOnce() -> OptionsOf<L>,
        write: impl FnOnce(&mut Self, &mut Context<'_>) -> Poll<Result<R, ErrorOf<L>>>,
    ) -> Poll<Result<R, ErrorOf<L>>> {
        let (loan, options) = match self.pending.take() {
            Some(pending) => (Some(pending.loan), pending.options),
            None => {
                let mut preparing = crate::v1::streams::set_state::OnPanic::new(
                    &mut *self.lender,
                    StorageLender::withdraw_write,
                );
                let options = marker();
                if self.fallback.is_none() {
                    self.fallback = preparing.held().prepare_return();
                }
                preparing.disarm();
                (None, options)
            }
        };
        // poll_lend may unwind after installing a replacement. Restore
        // whichever loan it left, including the original if it never ran.
        let mut restore = crate::v1::streams::set_state::OnPanic::new(
            (loan, options),
            |(loan, options): (Option<LoanOf<OptionsOf<L>>>, OptionsOf<L>)| {
                self.pending = loan.map(|loan| MarkedLoan { loan, options });
            },
        );
        let (loan, options) = restore.held();
        let mut exchange = LoanExchange {
            loan,
            deferred: None,
        };
        let mut retry = None;
        let lent = self
            .lender
            .poll_lend(cx, &mut exchange, options, LARGEST_LOAN, &mut retry);
        let deferred = exchange.deferred;
        drop(restore);
        // Cross the fill's unwind boundary before releasing a transferred
        // batch. A layer that ended during fill cannot be borrowed again.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match lent {
            // On unwind the marker releases the old move, but the view
            // still owns its replacement. A surviving view can return it
            // normally, including publishing a close that waited for it.
            Poll::Ready(Ok(())) => write(self, cx),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }));
        let result = match result {
            Ok(result) => result,
            Err(payload) => {
                drop(deferred);
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(retry)));
                std::panic::resume_unwind(payload);
            }
        };
        if let Some(deferred) = deferred {
            self.lender.finish_exchange(deferred);
        }
        result
    }

    fn prepare_markers(&mut self) -> &mut RawLoan {
        let pending = self.pending.as_mut().expect("storage was lent");
        let loan = &mut pending.loan;
        loan.markers.get_or_insert_with(|| {
            sakuya_stream_sets::send::lending::LoanMarkers::prepare(&loan.raw, &pending.options)
        });
        &mut loan.raw
    }

    #[allow(clippy::type_complexity)] // the write's result
    pub(in crate::v1::streams) fn poll_write_lent<T, A>(
        &mut self,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: impl for<'l> FnOnce(
            &mut LentBuffer<&'l mut BytesMut>,
        ) -> Result<nitori_io::Filled<T, OptionsOf<L>>, A>,
    ) -> Poll<Result<LentOutcome<(), T, A>, ErrorOf<L>>> {
        // The options only arrive with the fill. Return the previous bytes
        // under their own marker before asking for fresh storage.
        // poll_lend returns the old loan first, keeping its events behind
        // the exchange barrier until the fill has completed.
        self.with_loan(cx, OptionsOf::<L>::default, |view, _| {
            let loan = &mut view.pending.as_mut().expect("storage was lent").loan.raw;
            let mut marker = None;
            let outcome = fill_loan(loan, wanted, |buffer| {
                fill(buffer).map(|filled| {
                    marker = Some(filled.options);
                    filled.value
                })
            });
            if let (LentOutcome::Kept(_), Some(options)) = (&outcome, marker) {
                view.pending.as_mut().expect("storage was lent").options = options;
            }
            Poll::Ready(Ok(outcome))
        })
    }

    pub(crate) fn fill_default<T, A>(
        &mut self,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        options: &OptionsOf<L>,
        same: bool,
        fill: impl for<'l> FnOnce(
            &mut LentBuffer<&'l mut BytesMut>,
        ) -> Result<nitori_io::Filled<T, ()>, A>,
    ) -> Poll<Result<LentOutcome<(), T, A>, ErrorOf<L>>> {
        if !same && self.pending.as_ref().is_some_and(|p| p.options != *options) {
            self.release();
        }
        let fill =
            |loan: &mut RawLoan| fill_loan(loan, wanted, |buffer| fill(buffer).map(|f| f.value));
        if let Some(p) = &mut self.pending
            && room_of(&p.loan.raw) > 0
        {
            return Poll::Ready(Ok(fill(self.prepare_markers())));
        }
        self.with_loan(
            cx,
            || options.clone(),
            |view, _| Poll::Ready(Ok(fill(view.prepare_markers()))),
        )
    }

    // A flush can happen in the very visit that filled this loan.
    // Publish those bytes with their original marker before checking the end.
    pub(in crate::v1::streams) fn release_for_flush(&mut self) -> &mut L {
        self.release();
        self.lender
    }

    fn release(&mut self) {
        if self.pending.is_some() {
            self.handover(StorageLender::give_back);
        }
    }
}

impl<L: StorageLender> Unpin for LentStorageView<'_, L> {}

/// Hands over what was written, and gives the rest back.
impl<L: StorageLender> Drop for LentStorageView<'_, L> {
    fn drop(&mut self) {
        let finish = |view: &mut Self| {
            if let Some(MarkedLoan { loan, options }) = view.pending.take() {
                view.lender
                    .finish_return(&mut Some(loan), &options, view.fallback.take());
            }
        };
        // Use only the prepared publisher once unwinding starts. Preserve
        // the original failure if publication itself also unwinds.
        let settle = |view: &mut Self| {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| finish(view)));
        };
        if std::thread::panicking() {
            settle(self);
        } else {
            let mut returning = crate::v1::streams::set_state::OnPanic::new(self, settle);
            returning.held().release();
            returning.disarm();
        }
    }
}

/// How many bytes may still be put into `loan`.
fn room_of(loan: &RawLoan) -> usize {
    let storage = loan.storage();
    // a fill that panicked took the room behind the data with it
    let granted = loan.granted().get().saturating_sub(storage.remaining());
    granted.min(storage.room())
}

/// Copies the next `len` bytes of `input`, for which `loan` has room, behind
/// what it holds. When `input` panics, nothing of this is kept.
fn copy<B: Buf + ?Sized>(loan: &mut RawLoan, input: &mut B, len: usize) -> WriteReport {
    let storage = loan.storage_mut();
    let start = storage.remaining();
    let mut unkept = Unkept { storage, start };
    let mut left = len;
    while left > 0 {
        let chunk = input.chunk();
        let count = chunk.len().min(left);
        assert!(count > 0, "an input with bytes remaining has a chunk");
        unkept.storage.put_slice(&chunk[..count]);
        input.advance(count);
        left -= count;
    }
    unkept.start = unkept.storage.remaining();
    // invariant: a loan is no longer than two blocks.
    WriteReport::new(VarInt::try_from(len).expect("a loan is short"))
}

/// Cuts the storage back to `start` when it is dropped.
struct Unkept<'a> {
    storage: &'a mut LentBlocks,
    start: usize,
}

impl Drop for Unkept<'_> {
    fn drop(&mut self) {
        self.storage.truncate(self.start);
    }
}

/// Has `fill` put at most `granted` bytes behind what `storage` holds, which
/// it does not see: whatever it does to its buffer, the data before stays.
fn fill_behind<T, A>(
    storage: &mut BytesMut,
    granted: NonZeroUsize,
    fill: impl for<'l> FnOnce(&mut LentBuffer<&'l mut BytesMut>) -> Result<T, A>,
) -> LentOutcome<(), T, A> {
    let mut behind = storage.split_off(storage.len());
    // invariant: the callers checked that there is room for `granted`.
    let mut buffer = LentBuffer::new(&mut behind, granted).expect("the grant fits the storage");
    let filled = fill(&mut buffer);
    let count = NonZeroUsize::new(behind.len()).filter(|count| *count <= granted);
    let kept = filled.is_ok().then_some(count).flatten();
    if kept.is_none() {
        behind.clear();
    }
    storage.unsplit(behind);
    match (filled, kept) {
        (Ok(value), Some(count)) => LentOutcome::Kept(LentSegment {
            count,
            report: (),
            value,
        }),
        (Ok(value), None) => LentOutcome::NotKept(value),
        (Err(gave_up), _) => LentOutcome::GaveUp(gave_up),
    }
}

fn fill_loan<T, A>(
    loan: &mut RawLoan,
    wanted: NonZeroUsize,
    fill: impl for<'l> FnOnce(&mut LentBuffer<&'l mut BytesMut>) -> Result<T, A>,
) -> LentOutcome<(), T, A> {
    // invariant: what was just lent has the room it was granted.
    let room = NonZeroUsize::new(room_of(loan)).unwrap_or(loan.granted());
    let storage = loan.storage_mut();
    // the rest of one block at a time: the next write goes on in the next
    if storage.block_room() == 0 {
        storage.move_on();
    }
    // invariant: there is room, so there is some in this block or the next.
    let block = NonZeroUsize::new(storage.block_room()).unwrap_or(room);
    let granted = room.min(block).min(wanted);
    fill_behind(storage.block_mut(), granted, fill)
}
