//! The task that owns the transport may hold it directly or through a
//! shared driver. Either way the borrow ends before the application waits.

use crate::{
    connection_driver::{ConnectionComposition, ConnectionDriver, Discarded, EndedNodesOf},
    shared::{SharedConnection, SharedConnectionDriver, borrow},
};

/// Hands ended nodes from `discarded` to `ended` when the driver borrow ends,
/// also when the operation unwinds, so they do not drop while the caller's
/// application slot is still borrowed. The caller holds the connection's
/// writer queue across the slot borrow, so dropping this inner batch cannot
/// release writer notifications there, even on unwind.
struct TakeEnded<'a, C: ConnectionComposition> {
    discarded: Discarded<C>,
    ended: &'a mut EndedNodesOf<C>,
}

impl<C: ConnectionComposition> Drop for TakeEnded<'_, C> {
    fn drop(&mut self) {
        self.discarded.take_ended(self.ended);
    }
}

mod sealed {
    pub trait Owner {}
}

/// A direct or shared driver that can be moved across a layer boundary.
pub trait DriverOwner: sealed::Owner {
    /// The protocol composition that stays fixed through each handoff.
    type Composition: ConnectionComposition;
    /// Borrow this driver's connection for the duration of one operation.
    fn with_driver<O>(
        &mut self,
        op: impl FnOnce(&mut ConnectionDriver<Self::Composition>) -> O,
    ) -> O;
    /// As [`with_driver`](Self::with_driver), with the nodes that ended
    /// meanwhile added to `ended`, for a caller that borrows this owner too.
    /// A tree given up before its root ended is ended here, with the
    /// connection let go: the application's components hear the end from it,
    /// and are read right after. After a panic through an entry of the tree's
    /// own driver it is dropped here instead.
    #[doc(hidden)]
    fn with_driver_keeping<O>(
        &mut self,
        ended: &mut EndedNodesOf<Self::Composition>,
        op: impl FnOnce(&mut ConnectionDriver<Self::Composition>) -> O,
    ) -> O;
}

impl<C: ConnectionComposition> sealed::Owner for ConnectionDriver<C> {}
impl<C: ConnectionComposition> DriverOwner for ConnectionDriver<C> {
    type Composition = C;
    fn with_driver<O>(&mut self, op: impl FnOnce(&mut ConnectionDriver<C>) -> O) -> O {
        self.with_loan(op)
    }
    fn with_driver_keeping<O>(
        &mut self,
        ended: &mut EndedNodesOf<C>,
        op: impl FnOnce(&mut ConnectionDriver<C>) -> O,
    ) -> O {
        let _links = crate::protocol::LinkLoan::enter();
        crate::v1::streams::delivery::within(
            crate::v1::streams::delivery::connection_scope::<C>(),
            || {
                let mut take = TakeEnded {
                    discarded: Discarded::default(),
                    ended,
                };
                self.deferring(&mut take.discarded, op)
            },
        )
    }
}

impl<S: SharedConnection> sealed::Owner for SharedConnectionDriver<S> {}
impl<S: SharedConnection> DriverOwner for SharedConnectionDriver<S> {
    type Composition = S::Composition;
    fn with_driver<O>(&mut self, op: impl FnOnce(&mut ConnectionDriver<S::Composition>) -> O) -> O {
        borrow(self.connection(), op)
    }
    fn with_driver_keeping<O>(
        &mut self,
        ended: &mut EndedNodesOf<S::Composition>,
        op: impl FnOnce(&mut ConnectionDriver<S::Composition>) -> O,
    ) -> O {
        let _links = crate::protocol::LinkLoan::enter();
        crate::v1::streams::delivery::within(
            crate::v1::streams::delivery::connection_scope::<S::Composition>(),
            || {
                // Lock order: callers inside an `ApplicationSlot` borrow already hold
                // that slot when entering here and borrow `SharedConnection` second
                // (`ApplicationSlot` -> `SharedConnection`). `ConnectionDriver` never
                // borrows `ApplicationSlot`.
                let mut take = TakeEnded {
                    discarded: Discarded::default(),
                    ended,
                };
                self.connection()
                    .with(|driver| driver.deferring(&mut take.discarded, op))
            },
        )
    }
}
