//! The stream send flow-control policy ([`SendFlowControlPolicy`]): write
//! admission and the `STREAM_DATA_BLOCKED` signal intent of one stream.
//!
//! One policy instance makes both decisions because they need the same
//! observations: the offset of a write attempt, its demand, the peer's stream
//! limit, the write limit end, a snapshot of the available connection credit
//! and what happened to earlier admissions.
//!
//! Admission is granted per write attempt as an [`AdmissionGuard`]. The guard
//! does not borrow the policy, so the stream sender can append to the send
//! buffer while the guard is outstanding; it hands the guard back with the
//! amount actually used, or as abandoned when no connection credit could be
//! reserved. A grant never carries over to a later attempt.
//!
//! The signal intent is the policy's own state: events update it and the send
//! mechanism queries it at a sending opportunity
//! ([`SendFlowControlPolicy::wants_stream_data_blocked`]). The frame's limit
//! is always the current peer stream limit.
use super::local_reset::{LocalReset, LocalResetTarget};
use super::{EndSource, SendEndState, SendTerminalState};
use core::fmt;
use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::Waker;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::stream_id::StreamId;
use snafu::{ResultExt, Snafu, ensure};
use std::sync::{Arc, Mutex, PoisonError};

/// The stream send flow-control policy (`SendFlowControlPolicy`).
///
/// The policy chooses how admission and signalling are used; it cannot
/// change limits or the ledgers of the stream or the connection.
///
/// # Contract
///
/// A guard returned from [`admit_write`](Self::admit_write) must have been
/// built from the attempt passed in, so that it grants at most that
/// attempt's ceiling at that attempt's offset. The stream sender checks this
/// before it consumes any input and panics on a guard that violates it: that
/// is a defect of the policy, not an error of the write.
pub trait SendFlowControlPolicy<T: LocalResetTarget = LocalReset> {
    /// Decides the admission of one write attempt.
    ///
    /// Returns a guard for at most [`WriteAttempt::ceiling`] bytes, or `None`
    /// to admit nothing this time. The policy is consulted also when the
    /// ceiling is zero because the stream limit is exhausted, so that it
    /// learns of the blockage; it must return `None` then.
    ///
    /// A grant is an upper bound: the connection credit actually reserved may
    /// be smaller, which is no violation.
    fn admit_write(
        &mut self,
        attempt: &WriteAttempt,
        context: &SendFlowContext<T>,
    ) -> Option<AdmissionGuard>;

    /// Takes back a guard whose attempt appended `used` bytes, with
    /// `0 < used <= guard.granted()`, at `guard.offset()`.
    ///
    /// The appended range is `guard.offset()..guard.offset() + used`; no
    /// separate append event follows.
    fn on_admission_used(
        &mut self,
        guard: AdmissionGuard,
        used: VarInt,
        context: &SendFlowContext<T>,
    );

    /// Takes back a guard whose attempt appended nothing because no
    /// connection credit was available.
    fn on_admission_abandoned(&mut self, guard: AdmissionGuard, context: &SendFlowContext<T>);

    /// Observes an event; the policy may update its signal intent.
    ///
    /// Events cannot produce admission for a later attempt.
    fn on_flow_event(&mut self, event: StreamCreditEvent, context: &SendFlowContext<T>);

    /// Whether a `STREAM_DATA_BLOCKED` frame should be sent now.
    ///
    /// Querying neither consumes the intent nor counts as sending.
    fn wants_stream_data_blocked(&self, context: &SendFlowContext<T>) -> bool;
}

/// The admission granted to one write attempt.
///
/// Neither clonable nor reusable: the stream sender hands it back to the
/// policy exactly once, with the amount used or as abandoned. It owns no
/// connection credit; that is reserved separately afterwards.
#[derive(Debug, PartialEq, Eq)]
pub struct AdmissionGuard {
    offset: VarInt,
    granted: VarInt,
}

impl AdmissionGuard {
    /// Grants `granted` bytes to `attempt`.
    ///
    /// # Errors
    ///
    /// [`AdmissionGrantError::Zero`] if `granted` is zero, then
    /// [`AdmissionGrantError::AboveCeiling`] if it exceeds
    /// `attempt.ceiling`.
    pub fn new(attempt: &WriteAttempt, granted: VarInt) -> Result<Self, AdmissionGrantError> {
        ensure!(granted > VarInt::ZERO, admission_grant_error::ZeroSnafu);
        GrantAboveCeilingError::check(granted, attempt.ceiling)
            .context(admission_grant_error::AboveCeilingSnafu)?;
        Ok(Self {
            offset: attempt.offset,
            granted,
        })
    }

    /// The offset the attempt appends at.
    pub fn offset(&self) -> VarInt {
        self.offset
    }

    /// The most the attempt may append.
    pub fn granted(&self) -> VarInt {
        self.granted
    }
}

/// [`AdmissionGuard::new`] was asked for a grant outside `1..=ceiling`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(admission_grant_error), visibility(pub(crate)))]
pub enum AdmissionGrantError {
    /// The grant is zero; a policy that admits nothing returns `None`
    /// instead of granting zero bytes.
    #[snafu(display("a grant of zero bytes is no admission"))]
    Zero,
    /// The grant exceeds the attempt's ceiling.
    #[snafu(display("the grant exceeds the attempt's ceiling"))]
    AboveCeiling {
        /// The rejected grant and the ceiling.
        source: GrantAboveCeilingError,
    },
}

/// A grant exceeds the ceiling of the attempt it was made for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("a grant of {granted} bytes exceeds the ceiling {ceiling}"))]
pub struct GrantAboveCeilingError {
    granted: VarInt,
    ceiling: VarInt,
}

impl GrantAboveCeilingError {
    /// Checks that `granted` does not exceed `ceiling`.
    ///
    /// # Errors
    ///
    /// [`GrantAboveCeilingError`] if `granted` exceeds `ceiling`.
    pub fn check(granted: VarInt, ceiling: VarInt) -> Result<(), Self> {
        ensure!(
            granted <= ceiling,
            GrantAboveCeilingSnafu { granted, ceiling }
        );
        Ok(())
    }

    /// The rejected grant, which exceeds [`ceiling`](Self::ceiling).
    pub const fn granted(self) -> VarInt {
        self.granted
    }

    /// The attempt's ceiling.
    pub const fn ceiling(self) -> VarInt {
        self.ceiling
    }
}

/// One write attempt, as presented to [`SendFlowControlPolicy::admit_write`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct WriteAttempt {
    /// The offset the attempt appends at: the current written end.
    pub offset: VarInt,
    /// The bytes the caller's input offers, saturated at [`VarInt::MAX`].
    pub requested: VarInt,
    /// The room below the peer's stream limit.
    pub stream_available: VarInt,
    /// The room below the write limit end, if one is set.
    pub write_limit_remaining: Option<VarInt>,
    /// A snapshot of the available connection credit.
    pub connection_available: VarInt,
    /// The most a grant may cover: the smallest of `requested`,
    /// `stream_available` and `write_limit_remaining`, and never past
    /// [`VarInt::MAX`]. Connection credit is not part of it; it bounds the
    /// reservation instead.
    pub ceiling: VarInt,
}

impl WriteAttempt {
    /// A write attempt with the given facts, as the stream sender presents it.
    pub fn new(
        offset: VarInt,
        requested: VarInt,
        stream_available: VarInt,
        write_limit_remaining: Option<VarInt>,
        connection_available: VarInt,
        ceiling: VarInt,
    ) -> Self {
        Self {
            offset,
            requested,
            stream_available,
            write_limit_remaining,
            connection_available,
            ceiling,
        }
    }

    /// Whether the peer's stream limit, rather than the input or the write
    /// limit, is what keeps the attempt from taking its whole input.
    pub fn is_stream_limited(&self) -> bool {
        let wanted = self
            .write_limit_remaining
            .map_or(self.requested, |remaining| remaining.min(self.requested));
        self.stream_available < wanted
    }
}

/// The stream facts a flow-control policy reads when deciding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SendFlowContext<T: LocalResetTarget = LocalReset> {
    /// The stream's ID.
    pub stream_id: StreamId,
    /// The written end.
    pub written_end: VarInt,
    /// The exposure end.
    pub exposure_end: VarInt,
    /// The peer's stream limit in effect.
    pub peer_stream_limit: VarInt,
    /// The write limit end, if set.
    pub write_limit_end: Option<VarInt>,
    /// The end state.
    pub end_state: SendEndState<T>,
    /// The terminal state, once reached.
    pub terminal_state: Option<SendTerminalState>,
}

impl<T: LocalResetTarget> SendFlowContext<T> {
    /// A flow context with the given facts, as the stream sender presents it.
    pub fn new(
        stream_id: StreamId,
        written_end: VarInt,
        exposure_end: VarInt,
        peer_stream_limit: VarInt,
        write_limit_end: Option<VarInt>,
        end_state: SendEndState<T>,
        terminal_state: Option<SendTerminalState>,
    ) -> Self {
        Self {
            stream_id,
            written_end,
            exposure_end,
            peer_stream_limit,
            write_limit_end,
            end_state,
            terminal_state,
        }
    }
}

/// Events of one stream that a flow-control policy observes
/// (`StreamCreditEvent`).
///
/// Each describes a change already in effect; the context passed along shows
/// the state after it. Appends are not repeated as events: the guard's
/// settlement reports them. The set of events is provisional and may grow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamCreditEvent {
    /// The exposure end grew.
    FirstExposed {
        /// The new exposure end.
        exposure_end: VarInt,
    },
    /// The peer's stream limit grew.
    PeerStreamLimitIncreased {
        /// The limit before.
        previous_limit: VarInt,
        /// The limit now.
        current_limit: VarInt,
    },
    /// A `STREAM_DATA_BLOCKED` frame was sent.
    StreamBlockedSignalSent {
        /// The limit the frame carried.
        stream_data_limit: VarInt,
    },
    /// A `STREAM_DATA_BLOCKED` frame was declared lost.
    StreamBlockedSignalLost {
        /// The limit the lost frame carried.
        stream_data_limit: VarInt,
    },
    /// A `STREAM_DATA_BLOCKED` frame was acknowledged.
    StreamBlockedSignalAcknowledged {
        /// The limit the acknowledged frame carried.
        stream_data_limit: VarInt,
    },
    /// The write limit end narrowed.
    WriteLimitNarrowed {
        /// The new write limit end.
        write_limit_end: VarInt,
    },
    /// A close or reset was committed.
    EndCommitted {
        /// Who committed it.
        source: EndSource,
    },
}

/// A flow-control policy that admits the whole ceiling of each attempt.
///
/// - Admits all the room the attempt's hard constraints leave; it does not
///   balance streams against each other.
/// - Wants `STREAM_DATA_BLOCKED` only when an attempt is actually limited by
///   the peer's stream limit. Once a frame carrying the current limit is sent
///   it does not want another for that limit, unless that frame is lost while
///   the limit holds ([RFC 9000 §13.3]); a growth of the limit clears the
///   intent.
///
/// [RFC 9000 §13.3]: https://www.rfc-editor.org/rfc/rfc9000.html#section-13.3
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FullCeilingAdmission {
    wants_signal: bool,
    signalled_limit: Option<VarInt>,
}

impl FullCeilingAdmission {
    /// Creates the policy with no signal intent.
    pub fn new() -> Self {
        Self::default()
    }
}

impl<T: LocalResetTarget> SendFlowControlPolicy<T> for FullCeilingAdmission {
    fn admit_write(
        &mut self,
        attempt: &WriteAttempt,
        context: &SendFlowContext<T>,
    ) -> Option<AdmissionGuard> {
        if attempt.is_stream_limited() && self.signalled_limit != Some(context.peer_stream_limit) {
            self.wants_signal = true;
        }
        AdmissionGuard::new(attempt, attempt.ceiling).ok()
    }

    fn on_admission_used(&mut self, _: AdmissionGuard, _: VarInt, _: &SendFlowContext<T>) {}

    fn on_admission_abandoned(&mut self, _: AdmissionGuard, _: &SendFlowContext<T>) {}

    fn on_flow_event(&mut self, event: StreamCreditEvent, context: &SendFlowContext<T>) {
        match event {
            StreamCreditEvent::PeerStreamLimitIncreased { .. } => self.wants_signal = false,
            StreamCreditEvent::StreamBlockedSignalSent { stream_data_limit } => {
                self.signalled_limit = Some(stream_data_limit);
                if stream_data_limit == context.peer_stream_limit {
                    self.wants_signal = false;
                }
            }
            StreamCreditEvent::StreamBlockedSignalLost { stream_data_limit }
                if self.signalled_limit == Some(stream_data_limit)
                    && stream_data_limit == context.peer_stream_limit =>
            {
                self.wants_signal = true;
            }
            _ => {}
        }
    }

    fn wants_stream_data_blocked(&self, _: &SendFlowContext<T>) -> bool {
        self.wants_signal
    }
}

/// Connection-wide shared byte budget for unacknowledged local send buffers.
///
/// Multiple streams of one connection share a single `SharedSendBufferBudget`
/// via [`BudgetedSendAdmission`] so that buffered, unacknowledged stream data
/// across all streams stays within an optional local memory ceiling
/// (`limit`). When `limit` is `None`, no local ceiling is enforced and writes
/// are bounded only by the peer's flow-control limits.
#[derive(Clone)]
pub struct SharedSendBufferBudget {
    inner: Arc<SharedSendBufferBudgetInner>,
}

struct SharedSendBufferBudgetInner {
    limit: Option<NonZeroUsize>,
    used: AtomicUsize,
    wakers: Mutex<Vec<Waker>>,
}

impl fmt::Debug for SharedSendBufferBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSendBufferBudget")
            .field("limit", &self.inner.limit)
            .field("used", &self.used())
            .finish()
    }
}

impl SharedSendBufferBudget {
    /// Creates a shared send buffer budget with the optional local ceiling
    /// `limit`.
    pub fn new(limit: Option<NonZeroUsize>) -> Self {
        Self {
            inner: Arc::new(SharedSendBufferBudgetInner {
                limit,
                used: AtomicUsize::new(0),
                wakers: Mutex::new(Vec::new()),
            }),
        }
    }

    /// The configured local ceiling in bytes, or `None` when unbounded.
    pub fn limit(&self) -> Option<NonZeroUsize> {
        self.inner.limit
    }

    /// Bytes currently reserved against the budget across all streams.
    pub fn used(&self) -> usize {
        self.inner.used.load(Ordering::SeqCst)
    }

    /// Remaining bytes available under the budget, or `None` when unbounded.
    pub fn available(&self) -> Option<usize> {
        self.inner
            .limit
            .map(|cap| cap.get().saturating_sub(self.used()))
    }

    /// Whether at least one byte can currently be reserved under the budget.
    pub fn has_room(&self) -> bool {
        match self.inner.limit {
            None => true,
            Some(cap) => self.inner.used.load(Ordering::SeqCst) < cap.get(),
        }
    }

    /// Atomically reserves up to `wanted` bytes from the budget, returning the
    /// granted byte count (which may be `0` when the budget is full).
    ///
    /// When `limit` is `None`, returns `wanted` immediately without accounting
    /// against `used`.
    pub fn reserve_up_to(&self, wanted: VarInt) -> VarInt {
        let Some(cap) = self.inner.limit else {
            return wanted;
        };
        let wanted_usize = usize::try_from(wanted.get()).unwrap_or(usize::MAX);
        if wanted_usize == 0 {
            return VarInt::ZERO;
        }
        let cap = cap.get();
        loop {
            let used = self.inner.used.load(Ordering::SeqCst);
            let available = cap.saturating_sub(used);
            let grant = wanted_usize.min(available);
            if grant == 0 {
                return VarInt::ZERO;
            }
            if self
                .inner
                .used
                .compare_exchange(used, used + grant, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                // invariant: `grant <= wanted_usize <= wanted.get()`, so it fits in `VarInt`.
                return VarInt::try_from(u64::try_from(grant).unwrap_or(u64::MAX))
                    .unwrap_or(VarInt::MAX);
            }
        }
    }

    /// Returns `bytes` to the budget and wakes all registered writers outside
    /// the internal waker lock.
    pub fn release(&self, bytes: usize) {
        if self.release_without_wake(bytes) {
            self.wake_all();
        }
    }

    /// Returns `bytes` to the budget without waking registered writers.
    ///
    /// Returns `true` if `bytes > 0` were actually returned to a bounded
    /// budget, in which case the caller should invoke [`wake_all`](Self::wake_all)
    /// after dropping any external locks.
    pub fn release_without_wake(&self, bytes: usize) -> bool {
        if self.inner.limit.is_none() || bytes == 0 {
            return false;
        }
        let previous = self.inner.used.fetch_sub(bytes, Ordering::SeqCst);
        debug_assert!(previous >= bytes, "send buffer budget underflow");
        true
    }

    /// Registers `waker` to be woken when budget room is released or the layer
    /// ends; deduplicates wakers that wake the same task.
    pub fn register_waker(&self, waker: &Waker) {
        let mut wakers = self
            .inner
            .wakers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !wakers.iter().any(|kept| kept.will_wake(waker)) {
            wakers.push(waker.clone());
        }
    }

    /// Wakes all writers waiting on the budget, outside the internal waker
    /// lock.
    pub fn wake_all(&self) {
        let wakers = core::mem::take(
            &mut *self
                .inner
                .wakers
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        for waker in wakers {
            waker.wake();
        }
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
/// - Reconciles `charged` bytes with the stream send buffer's retained bytes
///   via [`sync_retained_bytes`](Self::sync_retained_bytes) (or
///   [`sync_retained_bytes_without_wake`](Self::sync_retained_bytes_without_wake)),
///   and releases any remaining budget on [`Drop`] so no budget can leak.
#[derive(Debug)]
pub struct BudgetedSendAdmission {
    inner: FullCeilingAdmission,
    budget: SharedSendBufferBudget,
    charged: usize,
    pending_grant: usize,
    pending_wake: bool,
}

impl BudgetedSendAdmission {
    /// Creates a policy backed by `budget`.
    pub fn new(budget: SharedSendBufferBudget) -> Self {
        Self {
            inner: FullCeilingAdmission::new(),
            budget,
            charged: 0,
            pending_grant: 0,
            pending_wake: false,
        }
    }

    /// The shared connection-wide budget this stream charges against.
    pub fn budget(&self) -> &SharedSendBufferBudget {
        &self.budget
    }

    /// Bytes currently charged to the shared budget by this stream's retained
    /// buffer.
    pub fn charged(&self) -> usize {
        self.charged
    }

    /// Bytes currently reserved for an in-flight admission guard not yet
    /// settled.
    pub fn pending_grant(&self) -> usize {
        self.pending_grant
    }

    /// Reconciles `charged` with the send buffer's current `retained` bytes,
    /// releasing `charged - retained` to the shared budget and waking waiting
    /// writers if any bytes were released.
    pub fn sync_retained_bytes(&mut self, retained: usize) -> usize {
        let released = self.sync_retained_bytes_without_wake(retained);
        if released > 0 {
            self.budget.wake_all();
        }
        released
    }

    /// Reconciles `charged` with the send buffer's current `retained` bytes,
    /// releasing `charged - retained` to the shared budget without waking
    /// waiters.
    ///
    /// Returns the number of bytes released; callers holding external locks
    /// should invoke [`SharedSendBufferBudget::wake_all`] after dropping them
    /// when this returns a non-zero count.
    pub fn sync_retained_bytes_without_wake(&mut self, retained: usize) -> usize {
        if self.budget.limit().is_none() {
            self.charged = 0;
            return 0;
        }
        if retained < self.charged {
            let released = self.charged - retained;
            self.charged = retained;
            self.budget.release_without_wake(released);
            released
        } else {
            0
        }
    }

    /// Returns whether budget bytes were released without waking waiters since
    /// the last check, clearing the flag.
    ///
    /// Callers holding external locks should invoke
    /// [`SharedSendBufferBudget::wake_all`] after dropping them when this
    /// returns `true`.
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
        let remaining = self.charged.saturating_add(self.pending_grant);
        self.charged = 0;
        self.pending_grant = 0;
        if remaining > 0 {
            self.budget.release(remaining);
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
        let guard = if granted == attempt.ceiling {
            let Some(guard) = self.inner.admit_write(attempt, context) else {
                let granted_usize = usize::try_from(granted.get()).unwrap_or(usize::MAX);
                self.release_without_wake(granted_usize);
                return None;
            };
            guard
        } else {
            let Ok(guard) = AdmissionGuard::new(attempt, granted) else {
                let granted_usize = usize::try_from(granted.get()).unwrap_or(usize::MAX);
                self.release_without_wake(granted_usize);
                return None;
            };
            guard
        };
        if self.budget.limit().is_some() {
            self.pending_grant = usize::try_from(guard.granted().get()).unwrap_or(usize::MAX);
        }
        Some(guard)
    }

    fn on_admission_used(
        &mut self,
        guard: AdmissionGuard,
        used: VarInt,
        context: &SendFlowContext<T>,
    ) {
        if self.budget.limit().is_some() {
            let used_usize = usize::try_from(used.get()).unwrap_or(usize::MAX);
            let pending = core::mem::take(&mut self.pending_grant);
            self.charged = self.charged.saturating_add(used_usize);
            let unused = pending.saturating_sub(used_usize);
            if unused > 0 {
                self.release_without_wake(unused);
            }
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
