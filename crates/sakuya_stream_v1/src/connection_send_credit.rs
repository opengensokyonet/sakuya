//! Connection-level send credit: the connection send flow controller
//! ([`ConnectionSendFlowController`]) and the connection credit reservations
//! ([`ConnectionCreditReservation`]) it grants, as traits, and their
//! implementation over shared atomic counters
//! ([`AtomicConnectionSendFlowController`],
//! [`AtomicConnectionCreditReservation`]).
//!
//! The peer grants one cumulative limit `L` for the stream data of all
//! streams on a connection (`initial_max_data`, then `MAX_DATA`, [RFC 9000
//! §4.1]). The controller divides the credit below that limit into two
//! amounts:
//!
//! - `R`, the reserved amount: credit taken by writes whose data has never
//!   been exposed to the peer. A reservation can still be released.
//! - `C`, the committed amount: credit whose usage may already be observed by
//!   the peer. It is never returned, also after the stream that used it is
//!   gone.
//!
//! The credit that new writes can reserve is `available = L − R − C`.
//! Reserving moves credit from `available` into `R`; committing moves it from
//! `R` into `C` without touching `available`; releasing moves it from `R` back
//! into `available`.
//!
//! The controller is shared: its methods take `&self`, and the traits only
//! state that; how an implementation synchronises, and how a dropped
//! reservation returns its credit, is the implementation's. A reservation is
//! a linear handle that only its controller grants and that keeps the shared
//! state of that controller, so the ledger changes only through the
//! controller's own reservations. It cannot be cloned, splitting it conserves
//! its amount, and it consumes itself to commit or release. Dropping a
//! reservation that was not committed is the same as releasing it; whoever
//! owns a reservation must therefore also own the right to expose the data it
//! covers.
//!
//! When to send `DATA_BLOCKED` is [`data_blocked`]'s.
//!
//! [RFC 9000 §4.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-4.1
use crate::waker_registration::{WaitPlace, WakerRegistration, WakerRegistry};
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::task::Waker;
use nitori_bytes::{SplitTo, SplitToError};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::stream_id::StreamId;
use snafu::{Snafu, ensure};
use std::sync::Arc;

pub mod data_blocked;

/// The connection send flow controller: the connection-wide limit on stream
/// data that the peer grants, the uncommitted reservations taken against it,
/// and the cumulative committed usage.
///
/// One controller exists per connection and is shared by the send direction
/// of every stream, so its methods take `&self`.
pub trait ConnectionSendFlowController {
    /// The reservation this controller grants; it commits and releases itself
    /// against this controller.
    type Reservation: ConnectionCreditReservation;

    /// The registration of a waker waiting for credit
    /// ([`register_credit_waker`](Self::register_credit_waker)); dropping it
    /// withdraws the waker.
    type WaitRegistration;

    /// The cumulative limit `L` the peer has granted.
    fn limit(&self) -> VarInt;

    /// The credit new writes can reserve: `L − R − C`.
    fn available(&self) -> VarInt;

    /// Wakes `waker` once credit may have become available: the limit grew,
    /// or a reservation gave credit back.
    ///
    /// A write that found no credit registers before it looks at
    /// [`available`](Self::available) again, so that credit given back in
    /// between is not missed. Each registration wakes once.
    ///
    /// The waker is kept until then, or until the returned registration is
    /// dropped. Whoever stops waiting drops it: the peer decides when credit
    /// comes, so a waker left behind may stay for as long as the connection.
    #[must_use = "dropping the registration withdraws the waker"]
    fn register_credit_waker(&self, waker: &Waker) -> Self::WaitRegistration;

    /// Reserves as much connection credit for `stream_id` as is available, up
    /// to `amount`.
    ///
    /// Returns `None` if no credit is available or `amount` is zero; the
    /// returned reservation's amount is never zero.
    fn reserve_up_to(&self, stream_id: StreamId, amount: VarInt) -> Option<Self::Reservation>;

    /// Applies a `MAX_DATA` value: the limit becomes the larger of the
    /// current limit and `maximum`.
    ///
    /// A value that is equal to or below the current limit is ignored
    /// ([RFC 9000 §4.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.1)).
    /// A larger one wakes the writes waiting for connection credit
    /// ([`register_credit_waker`](Self::register_credit_waker)).
    fn on_max_data(&self, maximum: VarInt);
}

/// A connection credit reservation (`connection_credit_reservation`):
/// uncommitted connection credit owned by the data of one stream.
///
/// The handle is linear: it cannot be cloned, splitting
/// ([`SplitTo::split_to`]) and [`absorb`](Self::absorb) conserve the total
/// amount, and
/// [`commit`](Self::commit) or [`release`](Self::release) consume it.
/// Dropping a reservation that was not committed has the effect of
/// [`release`](Self::release): the amount it still owns becomes available to
/// other writes at once. Moving the handle, for example into a send buffer
/// together with the data it covers, is not a cancellation.
///
/// Splitting follows nitori_bytes's [`SplitTo`], counting the amount in bytes of
/// stream data: [`split_to(at)`](SplitTo::split_to) moves `at` of the amount
/// into a new reservation for the same stream and fails with
/// [`SplitToError`], changing nothing, if `at`
/// exceeds the amount. The data a reservation covers is split the same way,
/// so both halves stay covered.
pub trait ConnectionCreditReservation: SplitTo {
    /// The uncommitted amount the handle owns.
    fn amount(&self) -> VarInt;

    /// Commits the whole reservation at the first exposure of the usage it
    /// covers: its amount moves from `R` to `C`. Returns the committed
    /// amount.
    ///
    /// To commit part of a reservation, split that part off first with
    /// [`split_to`](SplitTo::split_to).
    fn commit(self) -> VarInt;

    /// Releases the whole reservation: its amount leaves `R` and becomes
    /// available. Returns the released amount.
    ///
    /// Release only usage that has never been exposed and never will be.
    fn release(self) -> VarInt;

    /// Merges `other` into this reservation.
    ///
    /// # Errors
    ///
    /// [`AbsorbError`] if `other` belongs to another controller or another
    /// stream; the error hands `other` back and nothing changes.
    fn absorb(&mut self, other: Self) -> Result<(), AbsorbError<Self>>;
}

/// The counters `L`, `R` and `C`, shared by a controller and all of its
/// reservations so that dropping a reservation can return its credit.
///
/// The ledger keeps `R + C` as one counter, `used`, beside `C`: a
/// reservation takes credit with one compare-and-swap on `used` against
/// `L`, a commit moves credit from `R` to `C` by raising `C` alone, and a
/// release lowers `used`. Whether credit can be taken depends on `used` and
/// `L` only, and `L` only grows, so a compare-and-swap that finds `used`
/// unchanged never takes too much, even if `used` changed and came back in
/// between. (Keeping `R` and `C` apart and swapping on `R` alone let a
/// commit and a reservation of the same amount restore `R` while `C` grew,
/// and a racing reservation took credit already committed.) Every access is
/// sequentially consistent; `R` is read as `C` first, then `used`, so a
/// racing reader may see too much reserved but never a negative amount.
struct Ledger {
    limit: AtomicU64,
    /// `R + C`.
    used: AtomicU64,
    committed: AtomicU64,
    /// The wakers of the writes waiting for credit.
    credit_wakers: WakerRegistry,
    release_wakes: ReleaseWakes,
}

/// When a reservation that gives credit back wakes the writes waiting for
/// credit (`ReleaseWakes`).
enum ReleaseWakes {
    /// As it gives the credit back.
    AtRelease,
    /// Once the controller settles them
    /// ([`AtomicConnectionSendFlowController::settle_release_wakes`]);
    /// whether credit was given back since it last did.
    Deferred(AtomicBool),
}

impl Ledger {
    fn limit(&self) -> VarInt {
        // invariant: the counter only holds values stored from a `VarInt`.
        VarInt::new(self.limit.load(Ordering::SeqCst)).unwrap_or(VarInt::MAX)
    }

    fn reserved(&self) -> VarInt {
        // `C` only grows and stays within `used` (a commit moves credit that
        // `used` already counts), so `used` read after `C` is at least `C`.
        let committed = self.committed.load(Ordering::SeqCst);
        let used = self.used.load(Ordering::SeqCst);
        // invariant: `used <= L`, a `VarInt`, so the difference is one too.
        VarInt::new(used.saturating_sub(committed)).unwrap_or(VarInt::MAX)
    }

    fn committed(&self) -> VarInt {
        // invariant: committed credit is counted in `used`, and `used <= L`.
        VarInt::new(self.committed.load(Ordering::SeqCst)).unwrap_or(VarInt::MAX)
    }

    fn available(&self) -> VarInt {
        // `used <= L` holds because reserving checks it and the limit only
        // grows, so `L` read after `used` is at least `used`.
        let used = self.used.load(Ordering::SeqCst);
        // invariant: the difference is at most `L`, a `VarInt`.
        VarInt::new(self.limit.load(Ordering::SeqCst).saturating_sub(used)).unwrap_or(VarInt::MAX)
    }

    /// Reserves `min(max_amount, available)`, which is zero if nothing can
    /// be reserved, and returns the reserved amount.
    fn reserve_up_to(&self, max_amount: VarInt) -> VarInt {
        let reserved = self
            .reserve_with(|available| Ok(max_amount.get().min(available)))
            .unwrap_or(0);
        // invariant: `reserved <= max_amount`, a `VarInt`.
        VarInt::new(reserved).unwrap_or(VarInt::MAX)
    }

    /// Reserves exactly `amount`, or nothing and returns the available
    /// credit if `amount` exceeds it.
    fn reserve_exact(&self, amount: VarInt) -> Result<(), VarInt> {
        self.reserve_with(|available| {
            if amount.get() <= available {
                Ok(amount.get())
            } else {
                Err(available)
            }
        })
        .map(|_| ())
        // invariant: the available credit is at most `L`, a `VarInt`.
        .map_err(|available| VarInt::new(available).unwrap_or(VarInt::MAX))
    }

    /// Reserves the amount `choose` picks from the available credit in one
    /// step, so a concurrent reservation never sees credit this one hands
    /// back. `choose` returning `Err` reserves nothing.
    fn reserve_with(&self, choose: impl Fn(u64) -> Result<u64, u64>) -> Result<u64, u64> {
        loop {
            let used = self.used.load(Ordering::SeqCst);
            let limit = self.limit.load(Ordering::SeqCst);
            let available = limit.saturating_sub(used);
            let amount = choose(available)?;
            if amount == 0 {
                return Ok(0);
            }
            if self
                .used
                .compare_exchange(used, used + amount, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return Ok(amount);
            }
        }
    }

    /// Moves `amount` from `R` to `C`; `used` stays.
    fn commit(&self, amount: VarInt) {
        self.committed.fetch_add(amount.get(), Ordering::SeqCst);
    }

    fn remove_reserved(&self, amount: VarInt) {
        let previous = self.used.fetch_sub(amount.get(), Ordering::SeqCst);
        debug_assert!(previous >= amount.get(), "reserved credit underflow");
    }

    /// Gives `amount` of reserved credit back, and wakes the writes waiting
    /// for credit, or leaves that to be settled.
    fn give_back(&self, amount: VarInt) {
        self.remove_reserved(amount);
        if amount > VarInt::ZERO {
            match &self.release_wakes {
                ReleaseWakes::AtRelease => self.credit_wakers.wake_all(),
                // after the credit is back, so that whoever settles this
                // wakes a write that can take it
                ReleaseWakes::Deferred(released) => released.store(true, Ordering::SeqCst),
            }
        }
    }
}

/// The connection send flow controller over shared atomic counters.
///
/// One controller exists per connection; the send direction of each stream
/// holds it in an [`Arc`]. Reservations keep the counters alive and return
/// their credit through them when dropped, without access to the controller.
pub struct AtomicConnectionSendFlowController {
    ledger: Arc<Ledger>,
}

impl AtomicConnectionSendFlowController {
    #[cfg(feature = "test-util")]
    /// Exhaust credit wait IDs for this instance and its clones in tests.
    /// Existing waits are unchanged. Every new registration will panic.
    pub fn exhaust_registrations(&self) {
        self.ledger.credit_wakers.exhaust_registrations();
    }

    /// Creates a controller whose limit is the peer's `initial_max_data`
    /// transport parameter, with nothing reserved or committed. A reservation
    /// that gives credit back wakes the writes waiting for credit at once.
    pub fn new(initial_limit: VarInt) -> Self {
        Self::with_release_wakes(initial_limit, ReleaseWakes::AtRelease)
    }

    /// Creates a controller like [`new`](Self::new), except that a
    /// reservation that gives credit back wakes nobody: it leaves that to the
    /// next [`settle_release_wakes`](Self::settle_release_wakes).
    ///
    /// For an owner whose reservations end under a lock that a woken write
    /// takes. It settles once it let the lock go, after everything that may
    /// have released or dropped a reservation; until then a write waiting for
    /// credit stays asleep, although the credit is
    /// [`available`](ConnectionSendFlowController::available). A larger limit
    /// still wakes at once
    /// ([`on_max_data`](ConnectionSendFlowController::on_max_data)).
    pub fn with_deferred_release_wakes(initial_limit: VarInt) -> Self {
        Self::with_release_wakes(
            initial_limit,
            ReleaseWakes::Deferred(AtomicBool::new(false)),
        )
    }

    fn with_release_wakes(initial_limit: VarInt, release_wakes: ReleaseWakes) -> Self {
        Self {
            ledger: Arc::new(Ledger {
                limit: AtomicU64::new(initial_limit.get()),
                used: AtomicU64::new(0),
                committed: AtomicU64::new(0),
                credit_wakers: WakerRegistry::default(),
                release_wakes,
            }),
        }
    }

    /// Wakes the writes waiting for credit if reservations gave credit back
    /// since the last call without waking them
    /// ([`with_deferred_release_wakes`](Self::with_deferred_release_wakes)).
    /// Does nothing on a controller whose reservations wake them themselves.
    pub fn settle_release_wakes(&self) {
        if let ReleaseWakes::Deferred(released) = &self.ledger.release_wakes
            && released.swap(false, Ordering::SeqCst)
        {
            self.ledger.credit_wakers.wake_all();
        }
    }

    /// Registers `waker` as
    /// [`register_credit_waker`](ConnectionSendFlowController::register_credit_waker)
    /// does, at `place`, which an earlier registration with this controller
    /// had: a write that was woken and found no credit keeps its place.
    #[must_use = "dropping the registration withdraws the waker"]
    pub fn register_credit_waker_at(&self, waker: &Waker, place: WaitPlace) -> WakerRegistration {
        self.ledger.credit_wakers.register_at(waker, place)
    }

    /// The cumulative limit `L` the peer has granted.
    pub fn limit(&self) -> VarInt {
        self.ledger.limit()
    }

    /// The uncommitted reserved amount `R`, summed over all streams.
    ///
    /// Reservations dropped since the last call are already deducted.
    pub fn reserved(&self) -> VarInt {
        self.ledger.reserved()
    }

    /// The cumulative committed amount `C`, including that of streams that no
    /// longer exist.
    pub fn committed(&self) -> VarInt {
        self.ledger.committed()
    }

    /// Reserves exactly `amount` of connection credit for `stream_id`.
    ///
    /// # Errors
    ///
    /// [`InsufficientConnectionCreditError`] if `amount` exceeds
    /// [`available`](ConnectionSendFlowController::available); nothing is
    /// reserved then.
    pub fn reserve(
        &self,
        stream_id: StreamId,
        amount: VarInt,
    ) -> Result<AtomicConnectionCreditReservation, InsufficientConnectionCreditError> {
        if let Err(available) = self.ledger.reserve_exact(amount) {
            return InsufficientConnectionCreditSnafu {
                requested: amount,
                available,
            }
            .fail();
        }
        Ok(self.reservation(stream_id, amount))
    }

    fn reservation(
        &self,
        stream_id: StreamId,
        amount: VarInt,
    ) -> AtomicConnectionCreditReservation {
        AtomicConnectionCreditReservation {
            stream_id,
            amount,
            ledger: Arc::clone(&self.ledger),
        }
    }
}

impl ConnectionSendFlowController for AtomicConnectionSendFlowController {
    type Reservation = AtomicConnectionCreditReservation;
    type WaitRegistration = WakerRegistration;

    fn limit(&self) -> VarInt {
        self.ledger.limit()
    }

    fn available(&self) -> VarInt {
        self.ledger.available()
    }

    fn register_credit_waker(&self, waker: &Waker) -> WakerRegistration {
        self.ledger.credit_wakers.register(waker)
    }

    fn reserve_up_to(&self, stream_id: StreamId, amount: VarInt) -> Option<Self::Reservation> {
        let reserved = self.ledger.reserve_up_to(amount);
        (reserved > VarInt::ZERO).then(|| self.reservation(stream_id, reserved))
    }

    fn on_max_data(&self, maximum: VarInt) {
        let previous = self.ledger.limit.fetch_max(maximum.get(), Ordering::SeqCst);
        if maximum.get() > previous {
            self.ledger.credit_wakers.wake_all();
        }
    }
}

impl fmt::Debug for AtomicConnectionSendFlowController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtomicConnectionSendFlowController")
            .field("limit", &self.limit())
            .field("reserved", &self.reserved())
            .field("committed", &self.committed())
            .finish()
    }
}

/// A connection credit reservation granted by an
/// [`AtomicConnectionSendFlowController`].
///
/// Dropping it without committing releases the amount it still owns.
#[must_use = "dropping the reservation releases unused connection credit"]
pub struct AtomicConnectionCreditReservation {
    stream_id: StreamId,
    amount: VarInt,
    ledger: Arc<Ledger>,
}

impl AtomicConnectionCreditReservation {
    /// The stream the reservation was taken for.
    pub fn stream_id(&self) -> StreamId {
        self.stream_id
    }

    fn take_amount(&mut self) -> VarInt {
        core::mem::replace(&mut self.amount, VarInt::ZERO)
    }
}

impl ConnectionCreditReservation for AtomicConnectionCreditReservation {
    fn amount(&self) -> VarInt {
        self.amount
    }

    fn commit(mut self) -> VarInt {
        let amount = self.take_amount();
        self.ledger.commit(amount);
        amount
    }

    fn release(mut self) -> VarInt {
        let amount = self.take_amount();
        self.ledger.give_back(amount);
        amount
    }

    fn absorb(&mut self, mut other: Self) -> Result<(), AbsorbError<Self>> {
        ensure!(
            Arc::ptr_eq(&self.ledger, &other.ledger),
            absorb_error::ForeignControllerSnafu { other }
        );
        ensure!(
            self.stream_id == other.stream_id,
            absorb_error::DifferentStreamSnafu {
                stream_id: self.stream_id,
                other_stream_id: other.stream_id,
                other,
            }
        );
        let amount = other.take_amount();
        // invariant: both amounts are parts of the same controller's `R`,
        // which never exceeds its `VarInt` limit.
        self.amount = self.amount.saturating_add(amount);
        Ok(())
    }
}

/// The amount is converted at this boundary: `at` counts bytes of stream
/// data as a `usize`, the amount is a [`VarInt`].
impl SplitTo for AtomicConnectionCreditReservation {
    fn split_to(&mut self, at: usize) -> Result<Self, SplitToError> {
        // An amount that a `usize` cannot hold, possible only where `usize`
        // is narrower than 62 bits, is larger than every `at`. Comparing
        // with `usize::MAX` instead accepts exactly the same `at`, and the
        // substitute never appears in an error: no `at` exceeds it.
        let owned = usize::try_from(self.amount.get()).unwrap_or(usize::MAX);
        SplitToError::check(at, owned)?;
        // invariant: `at <= owned <= amount`, a `VarInt`.
        let at = VarInt::try_from(at).unwrap_or(self.amount);
        self.amount = self.amount.saturating_sub(at);
        Ok(Self {
            stream_id: self.stream_id,
            amount: at,
            ledger: Arc::clone(&self.ledger),
        })
    }
}

impl Drop for AtomicConnectionCreditReservation {
    /// Releases the amount the handle still owns.
    fn drop(&mut self) {
        if self.amount > VarInt::ZERO {
            self.ledger.give_back(self.amount);
        }
    }
}

impl fmt::Debug for AtomicConnectionCreditReservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtomicConnectionCreditReservation")
            .field("stream_id", &self.stream_id)
            .field("amount", &self.amount)
            .finish_non_exhaustive()
    }
}

/// [`AtomicConnectionSendFlowController::reserve`] asked for more than the
/// available connection credit.
///
/// ```compile_fail,E0616
/// use sakuya_stream_v1::connection_send_credit::InsufficientConnectionCreditError;
/// fn inspect(error: &InsufficientConnectionCreditError) {
///     let _ = error.requested;
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display(
    "{requested} bytes of connection credit requested, but only {available} are available"
))]
pub struct InsufficientConnectionCreditError {
    requested: VarInt,
    available: VarInt,
}

impl InsufficientConnectionCreditError {
    /// The amount of connection credit requested.
    #[must_use]
    pub const fn requested(&self) -> VarInt {
        self.requested
    }

    /// The connection credit available when the request failed.
    #[must_use]
    pub const fn available(&self) -> VarInt {
        self.available
    }
}

/// Failures of [`ConnectionCreditReservation::absorb`]; each hands the
/// rejected reservation `R` back.
#[derive(Debug, Snafu)]
#[snafu(module(absorb_error), visibility(pub(crate)))]
pub enum AbsorbError<R> {
    /// The reservations belong to different controllers.
    #[snafu(display("connection credit reservations of different controllers cannot merge"))]
    ForeignController {
        /// The rejected reservation.
        other: R,
    },
    /// The reservations belong to different streams.
    #[snafu(display(
        "connection credit reservation of stream {other_stream_id} cannot merge into one of stream {stream_id}"
    ))]
    DifferentStream {
        /// The stream of the reservation absorbing.
        stream_id: StreamId,
        /// The stream of the rejected reservation.
        other_stream_id: StreamId,
        /// The rejected reservation.
        other: R,
    },
}

impl<R> AbsorbError<R> {
    /// The rejected reservation, unchanged.
    pub fn into_other(self) -> R {
        match self {
            Self::ForeignController { other } | Self::DifferentStream { other, .. } => other,
        }
    }
}

#[cfg(test)]
mod tests;
