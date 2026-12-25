//! The writes of one poll in storage a sending part lent
//! ([`LentStorageView`]).
//!
//! The first write takes a loan of the room in the sending part's block, and
//! those after it put their bytes behind each other there; the part is
//! reached again only to take the next loan and once at the end. What was
//! put into a loan is given back as one piece, and what is given back goes
//! through one place, [`StorageLender`], whatever happened to the stream.

use core::{
    num::NonZeroUsize,
    task::{Context, Poll, ready},
};

use bytes::{Buf, Bytes, BytesMut};
use nitori_io::{LentBuffer, LentOutcome, LentSegment};
use sakuya_stream_v1::{
    connection_send_credit::AtomicConnectionCreditReservation,
    send::write::{WriteError, WriteReport},
    send_buffer::offset_map::OffsetMapStreamSendBuffer,
    send_options::{SendOptions, destination::AnyActiveLinkPath, urgency::Urgency},
};
use sakuya_var_int::VarInt;

use super::LoanOf;
use crate::v1::application_handles::{capabilities::ConnectionCloseCause, stream::StreamWrite};

/// The most a block of a send buffer holds, whatever its marker: no loan has
/// more room.
const LARGEST_LOAN: NonZeroUsize = NonZeroUsize::new(
    OffsetMapStreamSendBuffer::<
        Bytes,
        AtomicConnectionCreditReservation,
        SendOptions<Urgency, AnyActiveLinkPath>,
    >::LARGEST_BLOCK,
)
.expect("a block holds something");

/// The longest write that takes a loan when the one at hand has no room for
/// it. The smallest block has room for as much. A longer write is handed over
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
        loan: &mut Option<LoanOf>,
        options: &OptionsOf<Self>,
        wanted: NonZeroUsize,
    ) -> Poll<Result<(), ErrorOf<Self>>>;

    /// Writes from `input` as [`StreamWrite::poll_write_with`] does.
    fn poll_write_after<B: Buf + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        back: Option<LoanOf>,
        options: &OptionsOf<Self>,
        input: &mut B,
    ) -> Poll<Result<WriteReport, ErrorOf<Self>>>;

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

    /// See [`StreamWrite::poll_write_view`].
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
        if (1..=LONGEST_LENT_FOR).contains(&len) {
            let loan = ready!(self.poll_lend(cx))?;
            if len <= room_of(loan) {
                return Poll::Ready(Ok(copy(loan, input, len)));
            }
        }
        let back = self.loan.take();
        self.lender.poll_write_after(cx, back, self.options, input)
    }

    /// Takes the next loan, the one before given back.
    fn poll_lend(&mut self, cx: &mut Context<'_>) -> Poll<Result<&mut LoanOf, ErrorOf<L>>> {
        ready!(
            self.lender
                .poll_lend(cx, &mut self.loan, self.options, LARGEST_LOAN)
        )?;
        // invariant: what was lent is in `loan`.
        Poll::Ready(Ok(self.loan.as_mut().expect("storage was lent")))
    }

    /// See [`StreamWriteLent::poll_write_lent_view`].
    ///
    /// [`StreamWriteLent::poll_write_lent_view`]: crate::v1::application_handles::stream::lending::StreamWriteLent::poll_write_lent_view
    #[allow(clippy::type_complexity)] // the write's result
    pub(in crate::v1::streams) fn poll_write_lent<T, A>(
        &mut self,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: impl for<'l> FnOnce(&mut LentBuffer<&'l mut BytesMut>) -> Result<T, A>,
    ) -> Poll<Result<LentOutcome<(), T, A>, ErrorOf<L>>> {
        let room = self.loan.as_mut().map_or(0, room_of);
        if let Some(loan) = &mut self.loan
            && let Some(room) = NonZeroUsize::new(room)
        {
            return Poll::Ready(Ok(fill_behind(loan.storage_mut(), room.min(wanted), fill)));
        }
        let loan = ready!(self.poll_lend(cx))?;
        let granted = loan.granted().min(wanted);
        Poll::Ready(Ok(fill_behind(loan.storage_mut(), granted, fill)))
    }
}

/// Hands over what was written, and gives the rest back.
impl<L: StorageLender> Drop for LentStorageView<'_, L> {
    fn drop(&mut self) {
        if let Some(loan) = self.loan.take() {
            self.lender.give_back(loan, self.options);
        }
    }
}

/// How many bytes may still be put into `loan` where it is.
fn room_of(loan: &mut LoanOf) -> usize {
    let granted = loan.granted().get();
    let storage = loan.storage_mut();
    // a fill that panicked took the room behind the data with it
    let free = storage.capacity() - storage.len();
    granted.saturating_sub(storage.len()).min(free)
}

/// Copies the next `len` bytes of `input`, for which `loan` has room, behind
/// what it holds. When `input` panics, nothing of this is kept.
fn copy<B: Buf + ?Sized>(loan: &mut LoanOf, input: &mut B, len: usize) -> WriteReport {
    let storage = loan.storage_mut();
    let start = storage.len();
    let mut unkept = Unkept { storage, start };
    let mut left = len;
    while left > 0 {
        let chunk = input.chunk();
        let count = chunk.len().min(left);
        assert!(count > 0, "an input with bytes remaining has a chunk");
        unkept.storage.extend_from_slice(&chunk[..count]);
        input.advance(count);
        left -= count;
    }
    unkept.start = unkept.storage.len();
    // invariant: a loan is no longer than a block.
    WriteReport::new(VarInt::try_from(len).expect("a loan is short"))
}

/// Cuts the storage back to `start` when it is dropped.
struct Unkept<'a> {
    storage: &'a mut BytesMut,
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
