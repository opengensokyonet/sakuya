//! Address validation and the anti-amplification limit of a logical link.
//!
//! Both are kept per logical link, in the connection's entry for it: every
//! link path over the same logical link shares them, whichever logical path
//! it belongs to.

use core::{num::NonZeroU8, task::Waker};

use snafu::{Snafu, ensure};

use crate::waker_identity::wakes_same_task;

#[cfg(not(feature = "test-util"))]
pub(super) mod driver;
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub mod driver;

/// Whether the address of a logical link is validated (RFC 9000 §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressValidation {
    /// Not validated: what this side sends is limited by
    /// [`AntiAmplification`].
    NotValidated,
    /// Validated, or exempt: a client's own address, or a link that arrives
    /// validated.
    Validated,
}

/// How many times the bytes received from an address not yet validated
/// may be sent to it: 1, 2 or 3, by default 3.
///
/// RFC 9000 §8 and §8.1 cap it at three; a smaller factor is only more
/// cautious. It applies during the handshake and during migration alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, nitori_driver::id::Numbered)]
pub struct AntiAmplificationFactor(NonZeroU8);

impl AntiAmplificationFactor {
    /// The largest factor RFC 9000 allows, and the default.
    pub const MAX: Self = Self(NonZeroU8::new(3).unwrap());

    /// The factor `factor`.
    ///
    /// # Errors
    ///
    /// `factor` is 0 or more than 3.
    pub fn new(factor: u8) -> Result<Self, AntiAmplificationFactorError> {
        ensure!(
            (1..=Self::MAX.get()).contains(&factor),
            AntiAmplificationFactorSnafu { factor }
        );
        // invariant: checked above to be at least 1
        Ok(Self(
            NonZeroU8::new(factor).expect("checked to be at least 1"),
        ))
    }

    /// The factor as a number.
    pub fn get(self) -> u8 {
        self.0.get()
    }
}

impl Default for AntiAmplificationFactor {
    fn default() -> Self {
        Self::MAX
    }
}

/// An anti-amplification factor outside 1 to 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(display("anti-amplification factor {factor} is not 1, 2 or 3"))]
pub struct AntiAmplificationFactorError {
    /// The factor given.
    pub factor: u8,
}

/// The bytes this side may still send to an address not yet validated:
/// what was prepaid to it, plus the bytes received from it times the
/// factor, less what was sent to it.
///
/// The prepayment is `0` unless a link path over the logical link was asked
/// for one, which lets this side send first, before anything arrives. It
/// counts whole datagrams, before packet protection is removed: a
/// datagram whose packets are all dropped counts too (RFC 9000 §8.1). A
/// link path whose datagrams the limit holds back waits on it, and is woken
/// when the credit grows.
#[derive(Debug, nitori_driver::id::Numbered)]
pub struct AntiAmplification {
    factor: AntiAmplificationFactor,
    prepayment: u64,
    received: u64,
    sent: u64,
    waiters: Vec<Waker>,
}

impl AntiAmplification {
    pub(super) fn with_received(factor: AntiAmplificationFactor, received: usize) -> Self {
        let mut limit = Self::new(factor);
        limit.received(received);
        limit
    }

    /// No bytes received or sent yet.
    pub fn new(factor: AntiAmplificationFactor) -> Self {
        Self {
            factor,
            prepayment: 0,
            received: 0,
            sent: 0,
            waiters: Vec::new(),
        }
    }

    /// The bytes that may still be sent, or `None` when the address is
    /// validated and nothing limits them.
    pub fn credit(&self, validation: AddressValidation) -> Option<u64> {
        match validation {
            AddressValidation::Validated => None,
            AddressValidation::NotValidated => Some(
                self.received
                    .saturating_mul(u64::from(self.factor.get()))
                    .saturating_add(self.prepayment)
                    .saturating_sub(self.sent),
            ),
        }
    }

    /// A datagram of `bytes` bytes arrived over the logical link: the
    /// credit grows, and what waits on it is woken.
    pub fn received(&mut self, bytes: usize) {
        self.received = self.received.saturating_add(bytes as u64);
        for waker in self.waiters.drain(..) {
            waker.wake();
        }
    }

    /// `bytes` more were prepaid to the address, which this side may send
    /// before anything more arrives from it: the credit grows, and what
    /// waits on it is woken.
    pub fn add_prepayment(&mut self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.prepayment = self.prepayment.saturating_add(bytes);
        for waker in self.waiters.drain(..) {
            waker.wake();
        }
    }

    /// The address was validated: nothing limits what is sent any more, and
    /// what waits on the limit is woken.
    pub fn validated(&mut self) {
        for waker in self.waiters.drain(..) {
            waker.wake();
        }
    }

    /// Datagrams of `bytes` bytes in all were sent over the logical link.
    pub fn sent(&mut self, bytes: usize) {
        self.sent = self.sent.saturating_add(bytes as u64);
    }

    /// Wake `waker` when the credit next grows.
    pub fn wait(&mut self, waker: &Waker) {
        if !self.waiters.iter().any(|w| wakes_same_task(w, waker)) {
            self.waiters.push(waker.clone());
        }
    }
}

/// The anti-amplification prepayment a link path was asked for that the
/// entry of its logical link has yet to take, in the link path's node: the
/// entry was already there, so the prepayment did not start it. It is
/// added to the entry's [`AntiAmplification`] when the link path starts,
/// and is `0` from then on.
#[derive(Debug, Default, nitori_driver::id::Numbered)]
pub struct PendingPrepayment(u64);

impl PendingPrepayment {
    /// `bytes` to add to the entry's credit.
    pub fn new(bytes: u64) -> Self {
        Self(bytes)
    }

    /// The bytes to add, leaving none.
    pub fn take(&mut self) -> u64 {
        core::mem::take(&mut self.0)
    }
}

#[cfg(test)]
mod tests;
