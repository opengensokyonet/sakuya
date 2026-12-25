//! Recognize when a logical path was marked as reset.

use core::task::Waker;

use crate::v1::connection_ids::reset_token_driver::PathResetSignal;

/// The reset signal watched by one logical path's receiving call.
#[doc(hidden)]
pub struct ResetSignal<'a, R> {
    pub signal: &'a PathResetSignal<R>,
}

impl<R> ResetSignal<'_, R> {
    /// Deliver the reset indication without constructing a routed datagram.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn mark_received(self) {
        use sakuya_datagram_routing_v1::route::reset::StatelessResetTarget as _;
        self.signal.signal.stateless_reset_received();
    }

    /// Register the receiving call's waker and check whether a reset was marked.
    pub fn received(self, waker: &Waker) -> bool {
        self.signal.signal.register(waker);
        self.signal.signal.received()
    }
}
