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
    send::write::{WriteError, WriteReport},
    send_buffer::{
        lending::LentStorage as _,
        offset_map::{LentBlocks, OffsetMapStreamSendBuffer},
    },
    send_options::{SendOptions, destination::AnyActiveLinkPath, urgency::Urgency},
};
use sakuya_var_int::VarInt;

use super::super::set_state::OnPanic;
use super::{Deferred, LoanExchange, LoanOf};
use crate::v1::application_handles::{capabilities::ConnectionCloseCause, stream::StreamWrite};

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

type OptionsOf<L> = SendOptions<<L as StreamWrite>::Parameters, <L as StreamWrite>::Destination>;

type ErrorOf<L> =
    WriteError<<L as StreamWrite>::WriteLimitReason, <L as ConnectionCloseCause>::CloseCause>;

/// A share of a sending part that lends storage which goes on being filled
/// after the call. Each operation reaches the part once: a loan taken before is
/// given back first, what was put into it appended with `options`.
///
/// The writers of the stream sets of this crate implement it; it is not named
/// outside the crate.
pub trait StorageLender: StreamWrite {
    /// Lends storage for at most `wanted` bytes into `loan`, waiting as a
    /// write does. What is in it is given back first; it is empty when nothing
    /// is lent.
    fn poll_lend(
        &mut self,
        cx: &mut Context<'_>,
        loan: &mut LoanExchange<'_>,
        options: &OptionsOf<Self>,
        wanted: NonZeroUsize,
    ) -> Poll<Result<(), ErrorOf<Self>>>;

    /// Writes from `input`, waiting as [`StreamWrite::poll_write`] does; what
    /// is taken goes into the send buffer at once, as it is.
    fn poll_write_after<B: Buf + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        back: Option<LoanOf>,
        options: &OptionsOf<Self>,
        input: &mut B,
    ) -> Poll<Result<WriteReport, ErrorOf<Self>>>;

    /// Deliver the previous loan's events after this write.
    fn finish_exchange(&mut self, deferred: Deferred);

    /// Only gives `loan` back. Once the layer ended, nothing takes it.
    fn give_back(&mut self, loan: LoanOf, options: &OptionsOf<Self>);
}

/// The writes of one poll through the share `L` of a sending part
/// (`LentStorageView`), which go into storage the part lent: the
/// [`WriteView`](StreamWrite::WriteView) of the stream sets of this crate.
///
/// Leaked instead of dropped, it gives back nothing: what was written through
/// it is lost, the connection does not get its credit back, and a close of the
/// stream waits until a reset or the end of the layer.
pub struct LentStorageView<'v, L: StorageLender> {
    lender: &'v mut L,
    options: &'v OptionsOf<L>,
    /// What the writes of the view fill. It holds only what they kept, so
    /// that it can be given back at any time.
    loan: Option<LoanOf>,
}

impl<'v, L: StorageLender> LentStorageView<'v, L> {
    /// Takes nothing yet.
    pub(in crate::v1::streams) fn new(lender: &'v mut L, options: &'v OptionsOf<L>) -> Self {
        Self {
            lender,
            options,
            loan: None,
        }
    }

    /// See [`StreamWrite::poll_write`].
    pub(in crate::v1::streams) fn poll_write<B: Buf + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        input: &mut B,
    ) -> Poll<Result<WriteReport, ErrorOf<L>>> {
        let len = input.remaining();
        if let Some(loan) = &mut self.loan
            && len <= room_of(loan)
        {
            return Poll::Ready(Ok(copy(loan, input, len)));
        }
        // the part lends the same room again while so much of it is left
        let same_again = |loan: &LoanOf| (LEAST_ROOM..len).contains(&loan.storage().room());
        if (1..=LONGEST_LENT_FOR).contains(&len) && !self.loan.as_ref().is_some_and(same_again) {
            return self.with_loan(cx, |view, cx| {
                let loan = view.lent();
                if len <= room_of(loan) {
                    return Poll::Ready(Ok(copy(loan, input, len)));
                }
                view.lender
                    .poll_write_after(cx, view.loan.take(), view.options, input)
            });
        }
        let back = self.loan.take();
        self.lender.poll_write_after(cx, back, self.options, input)
    }

    /// Run the rest of a write outside the lender, then release the
    /// previous loan's events even if the write had to wait or failed.
    fn with_loan<R>(
        &mut self,
        cx: &mut Context<'_>,
        write: impl FnOnce(&mut Self, &mut Context<'_>) -> Poll<Result<R, ErrorOf<L>>>,
    ) -> Poll<Result<R, ErrorOf<L>>> {
        let mut exchange = LoanExchange {
            loan: &mut self.loan,
            deferred: None,
        };
        let lent = self
            .lender
            .poll_lend(cx, &mut exchange, self.options, LARGEST_LOAN);
        let deferred = exchange.deferred;
        let result = match lent {
            Poll::Ready(Ok(())) if deferred.is_some() => {
                // If the fill unwinds, return the replacement while the
                // previous move is still deferred. Drop might otherwise
                // give it to the receiver during the same panic.
                let mut view = OnPanic::new(&mut *self, |view| view.give_back());
                let result = write(view.held(), cx);
                view.disarm();
                result
            }
            Poll::Ready(Ok(())) => write(self, cx),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        };
        if let Some(deferred) = deferred {
            self.lender.finish_exchange(deferred);
        }
        result
    }

    fn give_back(&mut self) {
        if let Some(loan) = self.loan.take() {
            self.lender.give_back(loan, self.options);
        }
    }

    fn lent(&mut self) -> &mut LoanOf {
        // invariant: a successful loan is in the view.
        self.loan.as_mut().expect("storage was lent")
    }

    /// See [`StreamWriteLent::poll_write_lent`].
    ///
    /// [`StreamWriteLent::poll_write_lent`]: crate::v1::application_handles::stream::lending::StreamWriteLent::poll_write_lent
    #[allow(clippy::type_complexity)] // the write's result
    pub(in crate::v1::streams) fn poll_write_lent<T, A>(
        &mut self,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: impl for<'l> FnOnce(&mut LentBuffer<&'l mut BytesMut>) -> Result<T, A>,
    ) -> Poll<Result<LentOutcome<(), T, A>, ErrorOf<L>>> {
        let write = |loan: &mut LoanOf| {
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
            Poll::Ready(Ok(fill_behind(storage.block_mut(), granted, fill)))
        };
        match &mut self.loan {
            Some(loan) if room_of(loan) > 0 => write(loan),
            _ => self.with_loan(cx, |view, _| write(view.lent())),
        }
    }
}

/// Hands over what was written, and gives the rest back.
impl<L: StorageLender> Drop for LentStorageView<'_, L> {
    fn drop(&mut self) {
        self.give_back();
    }
}

/// How many bytes may still be put into `loan`.
fn room_of(loan: &LoanOf) -> usize {
    let storage = loan.storage();
    // a fill that panicked took the room behind the data with it
    let granted = loan.granted().get().saturating_sub(storage.remaining());
    granted.min(storage.room())
}

/// Copies the next `len` bytes of `input`, for which `loan` has room, behind
/// what it holds. When `input` panics, nothing of this is kept.
fn copy<B: Buf + ?Sized>(loan: &mut LoanOf, input: &mut B, len: usize) -> WriteReport {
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
