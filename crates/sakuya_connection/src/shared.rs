//! Application handles borrow the connection from caller-chosen storage.
//! All driver cleanup is released outside that borrow.
pub(crate) mod writer_wakes;
pub use crate::connection_driver::ConnectionState;
use crate::connection_driver::{Cleanup, ConnectionComposition, ConnectionEntry};
pub use nitori_sync::SharedState;
pub use writer_wakes::DeferredWakes;

pub(crate) fn borrow<S: SharedState + ConnectionState, R>(
    state: &S,
    op: impl FnOnce(&mut ConnectionEntry<'_, '_, '_, S::Composition>) -> R,
) -> R {
    borrow_with(state, op, drop)
}

/// A stream operation may have returned handles that borrow again in Drop.
/// If its deferred wake fails, publish the failure before returning those
/// handles to the caller. Never unwind through the storage wrapper.
pub(crate) fn try_borrow_layer<S: SharedState + ConnectionState, R>(
    state: &S,
    op: impl FnOnce(&mut ConnectionEntry<'_, '_, '_, S::Composition>) -> R,
) -> std::thread::Result<R> {
    use crate::v1::streams::delivery;
    let _links = crate::protocol::LinkLoan::enter();
    delivery::within(delivery::connection_scope::<S::Composition>(), || {
        let mut deferred = Cleanup::default();
        let result = state.with(|connection| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                connection.transact(&mut deferred, op)
            }))
        });
        match result {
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
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(deferred)));
                Err(panic)
            }
        }
    })
}

fn borrow_with<S: SharedState + ConnectionState, R>(
    state: &S,
    op: impl FnOnce(&mut ConnectionEntry<'_, '_, '_, S::Composition>) -> R,
    release: impl FnOnce(Cleanup<<S::Composition as ConnectionComposition>::Driver>),
) -> R {
    use crate::v1::streams::delivery;
    let _links = crate::protocol::LinkLoan::enter();
    delivery::within(delivery::connection_scope::<S::Composition>(), || {
        let mut deferred = Cleanup::default();
        let result = state.with(|connection| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                connection.transact(&mut deferred, op)
            }))
        });
        match result {
            Ok(out) => {
                release(deferred);
                out
            }
            Err(panic) => {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(deferred)));
                std::panic::resume_unwind(panic)
            }
        }
    })
}
