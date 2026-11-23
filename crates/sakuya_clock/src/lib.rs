//! Checked addition for instants: the `CheckedAdd` trait.
//!
//! This crate is transitional. The clock itself is `nitori_clock`'s
//! `MonotonicClock`, which checks addition on the clock; what remains here
//! is [`CheckedAdd`], which the connection's code still bounds its instants
//! by. The crate goes when the connection moves to the nitori driver.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use core::time::Duration;

/// Addition that tells when the result cannot be represented, as the
/// `checked_add` of the standard library's time types.
pub trait CheckedAdd<Rhs = Duration>: Sized {
    /// `self` plus `rhs`, or `None` when the sum cannot be represented.
    fn checked_add(self, rhs: Rhs) -> Option<Self>;
}

impl CheckedAdd<Duration> for std::time::Instant {
    fn checked_add(self, rhs: Duration) -> Option<Self> {
        std::time::Instant::checked_add(&self, rhs)
    }
}

impl CheckedAdd<Duration> for Duration {
    fn checked_add(self, rhs: Duration) -> Option<Self> {
        Duration::checked_add(self, rhs)
    }
}
