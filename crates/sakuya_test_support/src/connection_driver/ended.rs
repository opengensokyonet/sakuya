use nitori_driver::{driver::Lend, nitori_hetero::List};
use sakuya_connection::{
    connection_driver::{Connection, ConnectionDriver, ConnectionEntry, ConnectionState},
    kind,
    v1::{
        CloseCauseOf,
        application_handles::{
            connection::{ConnectionAccess, ConnectionHandleRemainsOf},
            entry::ConnectionEnded,
        },
    },
};
use sakuya_stream_v1::connection::CloseReason;

/// A test operation on a driver or its underlying state.
pub trait Access<C: ConnectionAccess> {
    /// Borrow the connection once.
    fn visit<R>(&mut self, op: impl FnOnce(&mut ConnectionEntry<'_, '_, '_, C>) -> R) -> R;
}
impl<C: ConnectionAccess> Access<C> for Connection<C> {
    fn visit<R>(&mut self, op: impl FnOnce(&mut ConnectionEntry<'_, '_, '_, C>) -> R) -> R {
        self.with_driver(op)
    }
}
impl<C: ConnectionAccess, S: ConnectionState<Composition = C>> Access<C> for ConnectionDriver<S> {
    fn visit<R>(&mut self, op: impl FnOnce(&mut ConnectionEntry<'_, '_, '_, C>) -> R) -> R {
        self.with_driver(op)
    }
}
impl<C: ConnectionAccess> Access<C> for ConnectionEntry<'_, '_, '_, C> {
    fn visit<R>(&mut self, op: impl FnOnce(&mut ConnectionEntry<'_, '_, '_, C>) -> R) -> R {
        op(self)
    }
}
impl<C: ConnectionAccess + sakuya_connection::v1::handshake::HandshakeConnection> Access<C>
    for crate::driving::Direct<C>
{
    fn visit<R>(&mut self, op: impl FnOnce(&mut ConnectionEntry<'_, '_, '_, C>) -> R) -> R {
        self.with_driver(op)
    }
}
/// How the connection of `driver` ended, and what its handle's state kept,
/// read through the connection's entry by `read` once its tree ended;
/// `None` while the tree runs.
pub fn once_ended<C, R>(
    driver: &mut impl Access<C>,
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
    driver.visit(|entry| entry.test_ended(read))
}

/// The reason the connection of `driver` closed for, read through the
/// connection's entry once its tree ended; `None` while the tree runs.
pub fn closed<C>(
    driver: &mut impl Access<C>,
) -> Option<CloseReason<CloseCauseOf<C::Choices, C::Protocol>>>
where
    C: ConnectionAccess,
    C::Driver: Lend<kind::Connection<C::Choices, C::Protocol>, List![]>,
{
    once_ended(driver, |ended| ended.reason)
}
