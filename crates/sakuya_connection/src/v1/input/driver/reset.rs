//! Recognize when the routing layer marked a logical path as reset.

use core::task::Waker;

use crate::v1::connection_ids::reset_token_driver::PathResetSignal;

/// The reset signal watched by one logical path's receiving call.
#[doc(hidden)]
pub struct ResetSignal<'a> {
    pub signal: &'a PathResetSignal,
}

impl ResetSignal<'_> {
    /// Deliver the reset indication without constructing a routed datagram.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn mark_received(self) {
        use sakuya_datagram_routing_v1::route::reset::StatelessResetTarget as _;
        self.signal.0.stateless_reset_received();
    }

    /// Register the receiving call's waker and check whether routing marked a reset.
    pub fn received(self, waker: &Waker) -> bool {
        self.signal.0.register(waker);
        self.signal.0.received()
    }
}
