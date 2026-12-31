//! Admission to the send buffers of one connection.

use super::{
    AdmissionGuard, FullCeilingAdmission, LocalResetTarget, SendFlowContext, SendFlowControlPolicy,
    StreamCreditEvent, WriteAttempt,
};
use crate::sync::AtomicUsize;
use crate::waker_registration::{WaitPlace, WakerRegistration, WakerRegistry};
use core::fmt;
use core::num::NonZeroUsize;
use core::sync::atomic::Ordering;
use core::task::Waker;
use sakuya_var_int::VarInt;
use std::sync::Arc;

/// Connection-wide shared byte budget for unacknowledged local send buffers.
///
/// What is kept is counted as it takes memory: each piece of data kept, one
/// for each write until sending splits it, or one for the small writes into
/// lent storage that wait together, takes its bytes and
/// [`PIECE_OVERHEAD`](Self::PIECE_OVERHEAD) more, so that a peer that grants
/// credit byte by byte cannot have a connection hold far more than its
/// ceiling.
///
/// Splitting what is kept adds pieces past the ceiling: writes wait
/// meanwhile, and each packet that carries the data, sent again or not,
/// splits off one piece at most. So a peer that has the data declared lost
/// over and over gets a packet of this side for each piece, within the
/// congestion window. A packet that the link refuses splits off
/// a piece as well and is not sent; refused packets carry the lowest data
/// again and again, so the pieces stop growing once a full batch of packets
/// has no more to split.
///
/// Lent storage may reach into a second block. What is put across the two is
/// two pieces, and only one overhead was waited for: the second goes past the
/// ceiling as well, once for each such loan.
///
/// Multiple streams of one connection share a single `SharedSendBufferBudget`
/// via [`BudgetedSendAdmission`] so that buffered, unacknowledged stream data
/// across all streams stays within an optional local memory ceiling
/// (`limit`). When `limit` is `None`, no local ceiling is enforced and writes
/// are bounded only by the peer's flow-control limits.
///
/// A budget made with a ceiling keeps one for its whole life, but the
/// ceiling itself may change while it runs ([`set_limit`](Self::set_limit)):
/// a higher one wakes a waiting writer, and a lower one than what is
/// already reserved makes writers wait until acknowledged bytes come back,
/// without taking back what is buffered.
///
/// # Who is woken
///
/// Writers that wait are woken one at a time, in the order of their places, as
/// most often there is room for one:
///
/// - When room comes back, one is woken
///   ([`wake_for_released`](Self::wake_for_released)).
/// - When the writer woken last comes back, whether it wrote, waits again or
///   gave up, it has the next one woken if there still is room
///   ([`wake_next`](Self::wake_next)).
/// - A writer that was woken may never come back, as the application may drop a
///   write and keep the stream. The next room that comes back wakes another
///   without waiting for it.
/// - That room comes back at all is certain while data is kept: it is
///   acknowledged or dropped in the end. Lent storage comes back when the
///   application gives it back, which may be never. So once nothing but lent
///   storage is counted, all are woken.
#[derive(Clone)]
pub struct SharedSendBufferBudget {
    inner: Arc<SharedSendBufferBudgetInner>,
}

struct SharedSendBufferBudgetInner {
    /// The ceiling in bytes, never zero; `None` for a budget made without
    /// one, which stays without one.
    limit: Option<AtomicUsize>,
    used: AtomicUsize,
    // Already retained data can split after admission. If the new charge
    // does not fit, stop granting until that stream reconciles or leaves.
    overflowing: AtomicUsize,
    /// How many of the bytes of `used` are of lent storage.
    lent: AtomicUsize,
    /// The wakers of the writes waiting for room.
    wakers: WakerRegistry,
}

impl fmt::Debug for SharedSendBufferBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSendBufferBudget")
            .field("limit", &self.limit())
            .field("used", &self.used())
            .field("lent", &self.lent())
            .finish()
    }
}

impl SharedSendBufferBudget {
    #[cfg(feature = "test-util")]
    /// Exhaust budget wait IDs for this instance and its clones in tests.
    /// Existing waits are unchanged. Every new registration will panic.
    pub fn exhaust_registrations(&self) {
        self.inner.wakers.exhaust_registrations();
    }

    /// What a piece of data kept in a send buffer counts beside its bytes:
    /// 150. With 64 one-byte pieces or more in an
    /// [`OffsetMapStreamSendBuffer`](crate::send_buffer::offset_map::OffsetMapStreamSendBuffer)
    /// of [`Bytes`](bytes::Bytes), a piece that waits to be sent was measured
    /// to take 115 to 195 bytes of heap on a 64-bit target, and one of those
    /// that sparse acknowledgements leave over up to 386.
    pub const PIECE_OVERHEAD: usize = 150;

    /// Creates a shared send buffer budget with the optional local ceiling
    /// `limit`.
    pub fn new(limit: Option<NonZeroUsize>) -> Self {
        Self {
            inner: Arc::new(SharedSendBufferBudgetInner {
                limit: limit.map(|cap| AtomicUsize::new(cap.get())),
                used: AtomicUsize::new(0),
                overflowing: AtomicUsize::new(0),
                lent: AtomicUsize::new(0),
                wakers: WakerRegistry::default(),
            }),
        }
    }

    /// The current local ceiling in bytes, or `None` when unbounded.
    pub fn limit(&self) -> Option<NonZeroUsize> {
        self.cap().and_then(NonZeroUsize::new)
    }

    /// Replaces the local ceiling with `limit`, waking waiting writers as
    /// [`wake_for_released`](Self::wake_for_released) does when it is higher
    /// than the one it replaces. A lower ceiling than the bytes already
    /// reserved takes nothing back: writers wait until the reserved bytes fall
    /// under it as they are released.
    ///
    /// A budget made without a ceiling stays without one; the call changes
    /// nothing there.
    pub fn set_limit(&self, limit: NonZeroUsize) {
        let Some(cap) = &self.inner.limit else {
            return;
        };
        // The connection calls this after every ACK; skipping the write when
        // the ceiling is unchanged keeps writers on other threads from losing
        // their cached copy of it.
        if cap.load(Ordering::SeqCst) == limit.get() {
            return;
        }
        let previous = cap.swap(limit.get(), Ordering::SeqCst);
        if limit.get() > previous {
            self.wake_for_released();
        }
    }

    /// The current ceiling as stored, or `None` when unbounded.
    fn cap(&self) -> Option<usize> {
        self.inner
            .limit
            .as_ref()
            .map(|cap| cap.load(Ordering::SeqCst))
    }

    /// Bytes currently reserved against the budget across all streams.
    pub fn used(&self) -> usize {
        self.inner.used.load(Ordering::SeqCst)
    }

    /// How many of the bytes reserved are of lent storage.
    fn lent(&self) -> usize {
        self.inner.lent.load(Ordering::SeqCst)
    }

    /// Counts `bytes` of what is reserved as lent storage: whether nothing
    /// else is reserved, so that whoever waits is to be woken.
    fn lend(&self, bytes: usize) -> bool {
        self.inner
            .lent
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |lent| {
                lent.checked_add(bytes)
            })
            .expect("lent send budget exhausted");
        // Whoever released the last data either sees what is lent above, or
        // is seen here: both change `used`, one after the other.
        let used = self.inner.used.fetch_add(0, Ordering::SeqCst);
        used <= self.lent()
    }

    /// Counts `bytes` as lent storage no more.
    fn end_loan(&self, bytes: usize) {
        self.inner.lent.fetch_sub(bytes, Ordering::SeqCst);
    }

    /// Remaining bytes available under the budget, or `None` when unbounded;
    /// a write takes [`PIECE_OVERHEAD`](Self::PIECE_OVERHEAD) of them beside
    /// its data.
    pub fn available(&self) -> Option<usize> {
        self.cap().map(|cap| {
            if self.overflowing() {
                0
            } else {
                cap.saturating_sub(self.used())
            }
        })
    }

    fn overflowing(&self) -> bool {
        self.inner.overflowing.load(Ordering::SeqCst) != 0
    }

    /// Whether a write of at least one byte can currently be reserved under
    /// the budget.
    pub fn has_room(&self) -> bool {
        self.cap()
            .is_none_or(|cap| !self.overflowing() && Self::room_for_write(cap, self.used()) > 0)
    }

    /// The bytes of data one more write may have under the ceiling `cap` with
    /// `used` bytes reserved: what is left beside the write's
    /// [`PIECE_OVERHEAD`](Self::PIECE_OVERHEAD). With nothing reserved it is
    /// the whole ceiling, so that writes go on under a ceiling of any size.
    fn room_for_write(cap: usize, used: usize) -> usize {
        if used == 0 {
            cap.min(usize::MAX - Self::PIECE_OVERHEAD)
        } else {
            cap.saturating_sub(used)
                .saturating_sub(Self::PIECE_OVERHEAD)
        }
    }

    /// Atomically reserves a write of up to `wanted` bytes of data, returning
    /// the bytes of data granted (which may be `0` when the budget is full,
    /// and nothing is reserved then).
    ///
    /// A write granted reserves [`PIECE_OVERHEAD`](Self::PIECE_OVERHEAD) bytes
    /// beside its data, all of which are to be given back with
    /// [`release`](Self::release). While nothing is reserved, the data alone
    /// is held to the ceiling, which the overhead may then exceed.
    ///
    /// When `limit` is `None`, returns `wanted` immediately without accounting
    /// against `used`.
    pub fn reserve_up_to(&self, wanted: VarInt) -> VarInt {
        let Some(cap) = &self.inner.limit else {
            return wanted;
        };
        let wanted_usize = usize::try_from(wanted.get()).unwrap_or(usize::MAX);
        if wanted_usize == 0 {
            return VarInt::ZERO;
        }
        loop {
            let cap = cap.load(Ordering::SeqCst);
            let used = self.inner.used.load(Ordering::SeqCst);
            let grant = wanted_usize.min(Self::room_for_write(cap, used));
            if grant == 0 || self.overflowing() {
                return VarInt::ZERO;
            }
            let Some(total) = Self::reserved_for(grant).and_then(|n| used.checked_add(n)) else {
                return VarInt::ZERO;
            };
            if self
                .inner
                .used
                .compare_exchange(used, total, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                // invariant: `grant <= wanted_usize <= wanted.get()`, so it fits in `VarInt`.
                return VarInt::try_from(u64::try_from(grant).unwrap_or(u64::MAX))
                    .unwrap_or(VarInt::MAX);
            }
        }
    }

    /// What a write of `data` bytes reserves: nothing without data.
    fn reserved_for(data: usize) -> Option<usize> {
        if data == 0 {
            Some(0)
        } else {
            data.checked_add(Self::PIECE_OVERHEAD)
        }
    }

    /// Reserves `bytes` more, past the ceiling if need be: data already kept
    /// was split into more pieces.
    fn reserve_kept(&self, bytes: usize) -> bool {
        bytes == 0
            || self
                .inner
                .used
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |used| {
                    used.checked_add(bytes)
                })
                .is_ok()
    }

    /// Returns `bytes` to the budget and wakes waiting writers as
    /// [`wake_for_released`](Self::wake_for_released) does.
    pub fn release(&self, bytes: usize) {
        if self.release_without_wake(bytes) {
            self.wake_for_released();
        }
    }

    /// Returns `bytes` to the budget without waking registered writers.
    ///
    /// Returns `true` if `bytes > 0` were actually returned to a bounded
    /// budget, in which case the caller should invoke
    /// [`wake_for_released`](Self::wake_for_released) after dropping any
    /// external locks.
    pub fn release_without_wake(&self, bytes: usize) -> bool {
        if self.inner.limit.is_none() || bytes == 0 {
            return false;
        }
        let previous = self.inner.used.fetch_sub(bytes, Ordering::SeqCst);
        debug_assert!(previous >= bytes, "send buffer budget underflow");
        true
    }

    /// Registers `waker` to be woken once, when there is room and its turn has
    /// come ([who is woken](Self#who-is-woken)), or the layer ends.
    ///
    /// The waker is kept until then, or until the returned registration is
    /// dropped; whoever stops waiting drops it. Whoever drops one that may have
    /// been woken calls [`wake_next`](Self::wake_next) afterwards.
    #[must_use = "dropping the registration withdraws the waker"]
    pub fn register_waker(&self, waker: &Waker) -> WakerRegistration {
        self.inner.wakers.register(waker)
    }

    /// Registers `waker` as [`register_waker`](Self::register_waker) does, at
    /// `place`, which an earlier registration with this budget had: a write
    /// that was woken and found no room keeps its place.
    #[must_use = "dropping the registration withdraws the waker"]
    pub fn register_waker_at(&self, waker: &Waker, place: WaitPlace) -> WakerRegistration {
        self.inner.wakers.register_at(waker, place)
    }

    /// Wakes the writer whose turn it is, if there is room; every waiting
    /// writer if nothing but lent storage is reserved
    /// ([who is woken](Self#who-is-woken)).
    ///
    /// For whoever released bytes without waking
    /// ([`release_without_wake`](Self::release_without_wake)), once it holds no
    /// lock that a woken writer takes.
    pub fn wake_for_released(&self) {
        if !self.has_room() {
            return;
        }
        if self.used() <= self.lent() {
            self.wake_all();
        } else {
            self.inner.wakers.wake_another();
        }
    }

    /// Wakes the writer whose turn it is, if there is room, unless the one woken
    /// last has yet to come back ([who is woken](Self#who-is-woken)).
    ///
    /// For whoever dropped a registration that may have been woken, once it
    /// holds no lock that a woken writer takes.
    pub fn wake_next(&self) {
        if self.has_room() {
            self.inner.wakers.wake_next();
        }
    }

    /// Wakes all writers waiting on the budget, outside the internal waker
    /// lock, whether or not there is room: for the end of the layer, after
    /// which they get nothing more.
    pub fn wake_all(&self) {
        self.inner.wakers.wake_all();
    }
}

/// Flow-control policy that composes [`FullCeilingAdmission`] with a
/// connection-wide [`SharedSendBufferBudget`].
///
/// - Preserves the `STREAM_DATA_BLOCKED` signal state machine of
///   [`FullCeilingAdmission`], without ever emitting `STREAM_DATA_BLOCKED`
///   merely because the local send buffer budget is exhausted.
/// - Reserves local buffer budget before admitting writes and immediately
///   returns unused or abandoned grants.
/// - Reconciles `charged` bytes with what the stream's send buffer keeps
///   via [`sync_retained_bytes`](Self::sync_retained_bytes) (or
///   [`sync_retained_bytes_without_wake`](Self::sync_retained_bytes_without_wake)),
///   and releases any remaining budget on [`Drop`] so no budget can leak.
#[derive(Debug)]
#[must_use = "dropping the policy releases its remaining buffer budget"]
pub struct BudgetedSendAdmission {
    inner: FullCeilingAdmission,
    budget: SharedSendBufferBudget,
    charged: usize,
    pending_grant: usize,
    /// How much of `charged` is of lent storage.
    lent: usize,
    pending_wake: bool,
    overflowing: bool,
}

impl BudgetedSendAdmission {
    /// Creates a policy backed by `budget`.
    pub fn new(budget: SharedSendBufferBudget) -> Self {
        Self {
            inner: FullCeilingAdmission::new(),
            budget,
            charged: 0,
            pending_grant: 0,
            lent: 0,
            pending_wake: false,
            overflowing: false,
        }
    }

    /// The shared connection-wide budget this stream charges against.
    pub fn budget(&self) -> &SharedSendBufferBudget {
        &self.budget
    }

    /// Bytes currently charged to the shared budget for what this stream's
    /// send buffer keeps, the overhead of its pieces included, and for what it
    /// lent.
    pub fn charged(&self) -> usize {
        self.charged
    }

    /// Bytes currently reserved for an in-flight admission guard not yet
    /// settled, the overhead of its piece included.
    pub fn pending_grant(&self) -> usize {
        self.pending_grant
    }

    /// Reconciles `charged` with `retained`, what the send buffer keeps now,
    /// and wakes waiting writers if any bytes were released; see
    /// [`sync_retained_bytes_without_wake`](Self::sync_retained_bytes_without_wake).
    pub fn sync_retained_bytes(&mut self, retained: usize) -> usize {
        let released = self.sync_retained_bytes_without_wake(retained);
        if self.take_pending_wake() || released > 0 {
            self.budget.wake_for_released();
        }
        released
    }

    /// Reconciles `charged` with `retained`, what the send buffer keeps now:
    /// its bytes and [`SharedSendBufferBudget::PIECE_OVERHEAD`] for each of
    /// its pieces. What is lent ([`lend_admission`](Self::lend_admission))
    /// stays charged beside it. Releases what is charged beyond both to the
    /// shared budget without waking waiters. When they are more than is
    /// charged, as sending split pieces, charges the rest, past the ceiling if
    /// need be.
    ///
    /// It is called between writes: what an admission still holds then is of
    /// a write that panicked, as its input may, and is released too. One used
    /// after all is charged again then, past the ceiling if need be.
    ///
    /// Returns by how many bytes what this stream holds of the budget fell, 0
    /// if it rose; callers holding external locks should invoke
    /// [`SharedSendBufferBudget::wake_for_released`] after dropping them when
    /// this returns a non-zero count or [`Self::take_pending_wake`] reports a wake.
    pub fn sync_retained_bytes_without_wake(&mut self, retained: usize) -> usize {
        self.sync_retained_charge(|| Some(retained))
    }

    /// Reconcile a checked charge without waking. Unbounded streams skip
    /// the calculation. An unrepresentable post-split charge blocks new
    /// reservations until a later reconciliation can account for it.
    pub fn sync_retained_charge(&mut self, charge: impl FnOnce() -> Option<usize>) -> usize {
        if self.budget.limit().is_none() {
            return 0;
        }
        let Some(retained) = charge().and_then(|n| n.checked_add(self.lent)) else {
            self.block_overflow();
            return 0;
        };
        // Both amounts are disjoint parts of the shared reservation.
        let held = self.charged + self.pending_grant;
        let released = held.saturating_sub(retained);
        if released > 0 {
            self.budget.release_without_wake(released);
        } else if !self.budget.reserve_kept(retained - held) {
            self.block_overflow();
            return 0;
        }
        self.charged = retained;
        self.pending_grant = 0;
        if self.clear_overflow() {
            self.pending_wake = true;
        }
        released
    }

    fn block_overflow(&mut self) {
        if !self.overflowing {
            self.budget.inner.overflowing.fetch_add(1, Ordering::SeqCst);
            self.overflowing = true;
        }
    }

    fn clear_overflow(&mut self) -> bool {
        core::mem::take(&mut self.overflowing)
            && self.budget.inner.overflowing.fetch_sub(1, Ordering::SeqCst) == 1
    }

    /// Counts `bytes` of the admission not yet settled as lent storage: it
    /// stays open while the application fills the storage, and reconciling
    /// ([`sync_retained_bytes_without_wake`](Self::sync_retained_bytes_without_wake))
    /// does not release it. If nothing else is reserved by any stream, whoever
    /// waits is to be woken ([`take_pending_wake`](Self::take_pending_wake)):
    /// nothing but the application brings room back then.
    pub fn lend_admission(&mut self, bytes: usize) {
        let bytes = bytes.min(self.pending_grant);
        if bytes == 0 {
            return;
        }
        let charged = self
            .charged
            .checked_add(bytes)
            .expect("grant already reserved");
        let lent = self.lent.checked_add(bytes).expect("loan already charged");
        let wake = self.budget.lend(bytes);
        self.pending_grant -= bytes;
        self.charged = charged;
        self.lent = lent;
        if wake {
            self.pending_wake = true;
        }
    }

    /// Counts `bytes` of what is lent
    /// ([`lend_admission`](Self::lend_admission)) as those of an admission not
    /// yet settled again, which is settled next.
    pub fn resume_admission(&mut self, bytes: usize) {
        let bytes = bytes.min(self.lent);
        if bytes == 0 {
            return;
        }
        let pending = self
            .pending_grant
            .checked_add(bytes)
            .expect("pending budget fits");
        self.budget.end_loan(bytes);
        self.lent -= bytes;
        self.charged -= bytes;
        self.pending_grant = pending;
    }

    /// Returns whether whoever waits for the budget is to be woken since the
    /// last check, as bytes were released without waking or nothing but lent
    /// storage is reserved, clearing the flag.
    ///
    /// Callers holding external locks should invoke
    /// [`SharedSendBufferBudget::wake_for_released`] after dropping them when
    /// this returns `true`.
    pub fn take_pending_wake(&mut self) -> bool {
        core::mem::take(&mut self.pending_wake)
    }

    fn release_without_wake(&mut self, bytes: usize) {
        if self.budget.release_without_wake(bytes) {
            self.pending_wake = true;
        }
    }
}

impl Drop for BudgetedSendAdmission {
    fn drop(&mut self) {
        if self.lent > 0 {
            self.budget.end_loan(core::mem::take(&mut self.lent));
        }
        let remaining = self
            .charged
            .checked_add(self.pending_grant)
            .expect("held budget fits");
        self.charged = 0;
        self.pending_grant = 0;
        let last = self.clear_overflow();
        if remaining > 0 {
            self.budget.release(remaining);
        } else if last {
            self.budget.wake_for_released();
        }
    }
}

impl<T: LocalResetTarget> SendFlowControlPolicy<T> for BudgetedSendAdmission {
    fn admit_write(
        &mut self,
        attempt: &WriteAttempt,
        context: &SendFlowContext<T>,
    ) -> Option<AdmissionGuard> {
        if self.pending_grant > 0 {
            let stale = core::mem::take(&mut self.pending_grant);
            self.release_without_wake(stale);
        }
        if attempt.ceiling == VarInt::ZERO {
            return self.inner.admit_write(attempt, context);
        }
        let granted = self.budget.reserve_up_to(attempt.ceiling);
        if granted == VarInt::ZERO {
            return None;
        }
        let reserved = if self.budget.limit().is_some() {
            SharedSendBufferBudget::reserved_for(
                usize::try_from(granted.get()).expect("bounded grant fits"),
            )
            .expect("grant includes overhead")
        } else {
            0
        };
        let guard = if granted == attempt.ceiling {
            let Some(guard) = self.inner.admit_write(attempt, context) else {
                self.release_without_wake(reserved);
                return None;
            };
            guard
        } else {
            let Ok(guard) = AdmissionGuard::new(attempt, granted) else {
                self.release_without_wake(reserved);
                return None;
            };
            guard
        };
        if self.budget.limit().is_some() {
            self.pending_grant = reserved;
        }
        Some(guard)
    }

    fn on_admission_lent(&mut self, granted: usize) {
        if self.budget.limit().is_some() {
            self.lend_admission(
                SharedSendBufferBudget::reserved_for(granted).expect("reserved grant"),
            );
            let unused = core::mem::take(&mut self.pending_grant);
            self.release_without_wake(unused);
        }
    }

    fn on_admission_resumed(&mut self, granted: usize) {
        if self.budget.limit().is_some() {
            let stale = core::mem::take(&mut self.pending_grant);
            self.release_without_wake(stale);
            self.resume_admission(
                SharedSendBufferBudget::reserved_for(granted).expect("reserved grant"),
            );
        }
    }

    fn on_admission_used(
        &mut self,
        guard: AdmissionGuard,
        used: VarInt,
        context: &SendFlowContext<T>,
    ) {
        if self.budget.limit().is_some() {
            let used_usize = usize::try_from(used.get()).unwrap_or(usize::MAX);
            let pending = self.pending_grant;
            let charge = SharedSendBufferBudget::reserved_for(used_usize).expect("reserved grant");
            let charged = self
                .charged
                .checked_add(charge)
                .expect("charged budget fits");
            if let Some(unused) = pending.checked_sub(charge) {
                self.release_without_wake(unused);
            } else {
                // reconciled since it was admitted, which gave back what it
                // held; the data is kept nevertheless
                if !self.budget.reserve_kept(charge - pending) {
                    self.block_overflow();
                    self.inner.on_admission_used(guard, used, context);
                    return;
                }
            }
            self.charged = charged;
            self.pending_grant = 0;
        } else {
            self.pending_grant = 0;
        }
        self.inner.on_admission_used(guard, used, context);
    }

    fn on_admission_abandoned(&mut self, guard: AdmissionGuard, context: &SendFlowContext<T>) {
        let pending = core::mem::take(&mut self.pending_grant);
        if pending > 0 {
            self.release_without_wake(pending);
        }
        self.inner.on_admission_abandoned(guard, context);
    }

    fn on_flow_event(&mut self, event: StreamCreditEvent, context: &SendFlowContext<T>) {
        self.inner.on_flow_event(event, context);
    }

    fn wants_stream_data_blocked(&self, context: &SendFlowContext<T>) -> bool {
        self.inner.wants_stream_data_blocked(context)
    }
}

#[test]
fn first_unrepresentable_piece_is_rejected() {
    let largest = usize::MAX - SharedSendBufferBudget::PIECE_OVERHEAD;
    assert_eq!(
        SharedSendBufferBudget::reserved_for(largest),
        Some(usize::MAX)
    );
    assert_eq!(SharedSendBufferBudget::reserved_for(largest + 1), None);
}

#[test]
fn maximum_first_grant_agrees_with_room() {
    let room = SharedSendBufferBudget::room_for_write(usize::MAX, 0);
    assert_eq!(room, usize::MAX - SharedSendBufferBudget::PIECE_OVERHEAD);
    assert_eq!(SharedSendBufferBudget::reserved_for(room), Some(usize::MAX));
    let budget = SharedSendBufferBudget::new(NonZeroUsize::new(usize::MAX));
    assert!(budget.has_room());
    let grant = budget.reserve_up_to(VarInt::MAX);
    assert_eq!(grant.get(), VarInt::MAX.get().min(room as u64));
    assert_ne!(grant, VarInt::ZERO);
    budget.release(budget.used());
}

#[test]
fn unbounded_skips_charge_and_overflow_blocks_until_reconciled() {
    let mut free = BudgetedSendAdmission::new(SharedSendBufferBudget::new(None));
    assert_eq!(free.sync_retained_charge(|| panic!("unbounded")), 0);
    let budget = SharedSendBufferBudget::new(NonZeroUsize::new(usize::MAX));
    let mut policy = BudgetedSendAdmission::new(budget.clone());
    for _ in 0..2 {
        policy.sync_retained_charge(|| {
            usize::MAX.checked_add(SharedSendBufferBudget::PIECE_OVERHEAD)
        });
        assert!(!budget.has_room());
        assert_eq!(budget.reserve_up_to(VarInt::MAX), VarInt::ZERO);
        assert_eq!(budget.used(), 0);
    }
    policy.sync_retained_bytes_without_wake(1);
    assert!(policy.take_pending_wake());
    assert!(budget.has_room());
}

#[test]
fn clearing_last_overflow_wakes_another_stream_without_release() {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::Wake,
    };
    #[derive(Default)]
    struct Task(AtomicUsize);
    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let budget = SharedSendBufferBudget::new(NonZeroUsize::new(usize::MAX));
    let mut a = BudgetedSendAdmission::new(budget.clone());
    let mut b = BudgetedSendAdmission::new(budget.clone());
    a.sync_retained_bytes(usize::MAX - 1);
    b.sync_retained_bytes(1);
    b.sync_retained_bytes(2);
    let c = Arc::new(Task::default());
    let _waiting = budget.register_waker(&Waker::from(c.clone()));
    a.sync_retained_bytes(0);
    assert!(!budget.has_room());
    assert_eq!(c.0.load(Ordering::SeqCst), 0);
    assert_eq!(b.sync_retained_bytes(2), 0);
    assert!(budget.has_room());
    assert_eq!(c.0.load(Ordering::SeqCst), 1);
    assert!(!b.take_pending_wake());
}
