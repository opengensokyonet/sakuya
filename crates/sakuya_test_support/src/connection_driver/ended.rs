use core::cell::RefCell;

use nitori_driver::{driver::Lend, nitori_hetero::List};
use sakuya_connection::{
    connection_driver::ConnectionDriver,
    kind,
    v1::{
        CloseCauseOf,
        application_handles::{
            connection::{ConnectionAccess, ConnectionHandle, ConnectionHandleRemainsOf},
            entry::{ConnectionEnded, ConnectionLoan},
        },
    },
};
use sakuya_stream_v1::connection::CloseReason;

/// A connection driver a test holds itself, borrowed for one entry
/// (`BorrowedConnection`).
pub(super) struct BorrowedConnection<'c, 'd, D>(pub(super) &'c RefCell<&'d mut D>);

impl<D> Clone for BorrowedConnection<'_, '_, D> {
    fn clone(&self) -> Self {
        Self(self.0)
    }
}

impl<D> nitori_sync::MutState for BorrowedConnection<'_, '_, D> {
    type State = D;

    fn with_mut<R>(&mut self, op: impl FnOnce(&mut Self::State) -> R) -> R {
        nitori_sync::SharedState::with(self, op)
    }
}

impl<D> nitori_sync::SharedState for BorrowedConnection<'_, '_, D> {
    fn with<R>(&self, op: impl FnOnce(&mut D) -> R) -> R {
        op(&mut self.0.borrow_mut())
    }
}

/// How the connection of `driver` ended, and what its handle's state kept,
/// read through the connection's entry by `read` once its tree ended;
/// `None` while the tree runs.
pub fn once_ended<C, R>(
    driver: &mut ConnectionDriver<C>,
    read: impl for<'a> FnOnce(
        ConnectionEnded<
            CloseCauseOf<C::Choices, C::Protocol>,
            &'a ConnectionHandleRemainsOf<C::Choices, C::Protocol>,
        >,
    ) -> R,
) -> Option<R>
where
    C: ConnectionAccess,
    C::Driver: Lend<kind::Connection<C::Choices, C::Protocol>, List![]>,
{
    let cell = RefCell::new(driver);
    ConnectionHandle::new(BorrowedConnection(&cell))
        .lend_connection::<List![], ConnectionHandleRemainsOf<C::Choices, C::Protocol>, _>(|loan| {
            match loan {
                ConnectionLoan::Live(_) => None,
                ConnectionLoan::Ended(ended) => Some(read(ended)),
            }
        })
}

/// The reason the connection of `driver` closed for, read through the
/// connection's entry once its tree ended; `None` while the tree runs.
pub fn closed<C>(
    driver: &mut ConnectionDriver<C>,
) -> Option<CloseReason<CloseCauseOf<C::Choices, C::Protocol>>>
where
    C: ConnectionAccess,
    C::Driver: Lend<kind::Connection<C::Choices, C::Protocol>, List![]>,
{
    once_ended(driver, |ended| ended.reason)
}
