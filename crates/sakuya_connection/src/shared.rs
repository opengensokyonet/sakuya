//! Application handles borrow the connection from caller-chosen storage.
//! All driver cleanup is released outside that borrow.
pub mod loans;
pub(crate) mod writer_wakes;
pub use crate::connection_driver::ConnectionState;
use crate::connection_driver::{Cleanup, ConnectionEntry};
pub use nitori_sync::SharedState;
pub use writer_wakes::DeferredWakes;

pub(crate) fn borrow<S: SharedState + ConnectionState, R>(
    state: &S,
    op: impl FnOnce(&mut ConnectionEntry<'_, '_, '_, S::Composition>) -> R,
) -> R {
    Cleanup::run(|deferred| {
        let result = state.with(|connection| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                connection.transact(deferred, op)
            }))
        });
        result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// A stream operation may have returned handles that borrow again in Drop.
/// If its deferred wake fails, publish the failure before returning those
/// handles to the caller. Never unwind through the storage wrapper.
pub(crate) fn try_borrow_layer<S: SharedState + ConnectionState, R>(
    state: &S,
    op: impl FnOnce(&mut ConnectionEntry<'_, '_, '_, S::Composition>) -> R,
) -> std::thread::Result<R> {
    use crate::v1::streams::delivery;
    delivery::within(|scope| {
        let mut deferred = Cleanup::default();
        let result = state.with(|connection| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                connection.transact(&mut deferred, op)
            }))
        });
        *scope = deferred.effects.take();
        let outcome = match result {
            Ok(out) => match deferred.release_layer() {
                Ok(()) => Ok(out),
                Err(panic) => {
                    // Only the original notification panic crosses this transaction.
                    // The host publishes Panicked and schedules its unwind wake.
                    Err(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        borrow(state, |_| std::panic::resume_unwind(panic));
                    }))
                    .expect_err("publishing the notification panic resumes the same payload"))
                }
            },
            Err(panic) => {
                drop(nitori_sync::unwinding::catch(|| drop(deferred)));
                Err(panic)
            }
        };
        // An error returned as a value still commits ordinary events.
        // A failing observer cannot replace the notification failure.
        if outcome.is_err()
            && let Some(scope) = scope.take()
        {
            drop(nitori_sync::unwinding::catch(|| scope.finish(false)));
        }
        outcome
    })
}
