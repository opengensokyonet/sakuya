use super::ended::Access;
use nitori_driver::{need::Cap, structure::KeyAddress};
use sakuya_connection::v1::{
    ApplicationErrorOf,
    application_handles::{atomic_caps::RecordCloseCap, connection::ConnectionAccess},
};
/// Ask the connection of `driver` to close with `error`, as the
/// application's connection handle does: the reason is written at once,
/// and the rest of the close goes on in the driver's next poll.
pub fn close<C>(driver: &mut impl Access<C>, error: ApplicationErrorOf<C::Choices>)
where
    C: ConnectionAccess,
{
    driver.visit(|entry| {
        let _ = entry.lend::<_, Cap<RecordCloseCap<C::Choices, C::Protocol>>, _>(
            &KeyAddress::here(),
            |mut close| close.close(error),
        );
    });
}
