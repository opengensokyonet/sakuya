//! Receiving a stateless reset ([RFC 9000 §10.3]).
//!
//! A stateless reset is recognized by the tokens of the peer's connection IDs
//! this side used; the target a token was registered for is the
//! [`StatelessResetSignal`] of the logical path the connection ID belongs to.
//! Routing checks a datagram before it looks for a connection, except one with
//! a short header of a connection's, which that connection checks when the
//! first packet does not open (RFC 9000 §10.3.1), and what delivers to the
//! connection when it did not take the datagram. As a datagram is compared with
//! every token of the peer, the target can be another connection's. Whoever
//! checks only marks the signal and wakes whoever waits on it; it does not
//! touch the state of the connection reset.
//! The logical path's receiving call waits on it, and once it is marked
//! drains the connection ([`input`](super::input)).
//!
//! [RFC 9000 §10.3]: https://www.rfc-editor.org/rfc/rfc9000.html#section-10.3

use core::{
    sync::atomic::{AtomicBool, Ordering},
    task::Waker,
};

use futures_util::task::AtomicWaker;
use sakuya_datagram_routing_v1::route::reset::StatelessResetTarget;

/// The mark that a stateless reset was received for a logical path, shared
/// between the logical path's node and whoever checks datagrams for one.
#[derive(Debug, Default)]
pub struct StatelessResetSignal {
    received: AtomicBool,
    waker: AtomicWaker,
}

impl StatelessResetSignal {
    /// No reset received yet, and nothing waiting.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a stateless reset was received.
    pub fn received(&self) -> bool {
        self.received.load(Ordering::Acquire)
    }

    /// Wake `waker` when a stateless reset is received; it replaces the
    /// waker registered before.
    pub fn register(&self, waker: &Waker) {
        self.waker.register(waker);
    }
}

/// Marks the signal and wakes what waits on it.
impl StatelessResetTarget for StatelessResetSignal {
    fn stateless_reset_received(&self) {
        self.received.store(true, Ordering::Release);
        self.waker.wake();
    }
}
