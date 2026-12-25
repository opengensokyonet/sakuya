//! Filling the storage a sending part lent, with nothing of the stream set
//! locked or borrowed: for one write ([`fill_loan`]), or for the writes of one
//! poll ([`LentStorageView`]).

use core::num::NonZeroUsize;

use bytes::{Buf as _, BytesMut};
use nitori_io::{LentBuffer, LentOutcome, LentSegment};
use sakuya_stream_sets::send::lending::StreamLoan;
use sakuya_stream_v1::{
    connection_send_credit::AtomicConnectionCreditReservation, send::write::WriteReport,
    send_buffer::offset_map::LentBlocks,
};

mod view;

pub use view::{LentStorageView, StorageLender};

/// What a sending part of the default set lends.
pub(super) type LoanOf = StreamLoan<LentBlocks, AtomicConnectionCreditReservation>;

/// What becomes of a loan.
pub(super) enum LoanEnd {
    /// What was put into it is appended.
    Append,
    /// It is taken back, and nothing of it is kept.
    TakeBack,
}

/// Has `fill` put bytes into `loan` and gives the loan back with `settle`,
/// which says what the stream appended. The loan is given back once, also
/// when `fill` panics.
pub(super) fn fill_loan<T, A>(
    loan: LoanOf,
    fill: impl for<'l> FnOnce(&mut LentBuffer<&'l mut BytesMut>) -> Result<T, A>,
    settle: impl FnMut(LoanOf, LoanEnd) -> Option<WriteReport>,
) -> LentOutcome<(), T, A> {
    let mut granted = loan.granted();
    let mut out = OutLoan {
        loan: Some(loan),
        settle,
    };
    let filled = match &mut out.loan {
        Some(loan) => {
            // one block of the two there may be: the fill gets one piece
            let block = loan.storage_mut().block_for(granted.get());
            // invariant: a loan has a block with room.
            granted = granted.min(NonZeroUsize::new(block.capacity()).unwrap_or(granted));
            let mut buffer = LentBuffer::new(block, granted).expect("the grant fits the storage");
            let filled = fill(&mut buffer);
            // The loan may be of more than its block, which was all that was
            // offered.
            (filled, loan.storage().remaining() <= granted.get())
        }
        None => unreachable!("the loan was put in above"),
    };
    match filled {
        (Ok(value), within) => {
            let end = if within {
                LoanEnd::Append
            } else {
                LoanEnd::TakeBack
            };
            let count = out
                .give_back(end)
                .and_then(|report| usize::try_from(report.new_bytes.get()).ok())
                .and_then(NonZeroUsize::new);
            match count {
                Some(count) => LentOutcome::Kept(LentSegment {
                    count,
                    report: (),
                    value,
                }),
                None => LentOutcome::NotKept(value),
            }
        }
        (Err(gave_up), _) => {
            out.give_back(LoanEnd::TakeBack);
            LentOutcome::GaveUp(gave_up)
        }
    }
}

/// A loan that is out, taken back when this is dropped, as a panic of the
/// fill unwinds.
struct OutLoan<S: FnMut(LoanOf, LoanEnd) -> Option<WriteReport>> {
    loan: Option<LoanOf>,
    settle: S,
}

impl<S: FnMut(LoanOf, LoanEnd) -> Option<WriteReport>> OutLoan<S> {
    /// Gives the loan back, unless it was given back before.
    fn give_back(&mut self, end: LoanEnd) -> Option<WriteReport> {
        let loan = self.loan.take()?;
        (self.settle)(loan, end)
    }
}

impl<S: FnMut(LoanOf, LoanEnd) -> Option<WriteReport>> Drop for OutLoan<S> {
    fn drop(&mut self) {
        self.give_back(LoanEnd::TakeBack);
    }
}
