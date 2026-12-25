//! Filling the storage a sending part lent, with nothing of the stream set
//! locked or borrowed: for one write ([`fill_loan`]), or for the writes of one
//! poll ([`LentStorageView`]).

use core::num::NonZeroUsize;

use bytes::BytesMut;
use nitori_io::{LentBuffer, LentOutcome, LentSegment};
use sakuya_stream_sets::send::lending::StreamLoan;
use sakuya_stream_v1::{
    connection_send_credit::AtomicConnectionCreditReservation, send::write::WriteReport,
};

mod view;

pub use view::{LentStorageView, StorageLender};

/// What a sending part of the default set lends.
pub(super) type LoanOf = StreamLoan<BytesMut, AtomicConnectionCreditReservation>;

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
    let granted = loan.granted();
    let mut out = OutLoan {
        loan: Some(loan),
        settle,
    };
    let filled = match &mut out.loan {
        Some(loan) => {
            // invariant: a loan's storage has room for what it grants.
            let mut buffer =
                LentBuffer::new(loan.storage_mut(), granted).expect("the grant fits the storage");
            fill(&mut buffer)
        }
        None => unreachable!("the loan was put in above"),
    };
    match filled {
        Ok(value) => {
            let count = out
                .give_back(LoanEnd::Append)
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
        Err(gave_up) => {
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
