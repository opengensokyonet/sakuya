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
use crate::waker_registration::{WakerRegistration, WakerRegistry};
use core::fmt;
use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::Waker;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::stream_id::StreamId;
use snafu::{ResultExt, Snafu, ensure};
use std::sync::Arc;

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
            StreamCreditEvent::PeerStreamLimitIncreased { .. }
            | StreamCreditEvent::EndCommitted { .. } => self.wants_signal = false,
            StreamCreditEvent::StreamBlockedSignalSent { stream_data_limit } => {
                self.signalled_limit = Some(stream_data_limit);
                if stream_data_limit == context.peer_stream_limit {
                    self.wants_signal = false;
                }
            }
            StreamCreditEvent::StreamBlockedSignalLost { stream_data_limit }
                if matches!(context.end_state, SendEndState::Open)
                    && self.signalled_limit == Some(stream_data_limit)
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
/// a higher one wakes the waiting writers, and a lower one than what is
/// already reserved makes writers wait until acknowledged bytes come back,
/// without taking back what is buffered.
#[derive(Clone)]
pub struct SharedSendBufferBudget {
    inner: Arc<SharedSendBufferBudgetInner>,
}

struct SharedSendBufferBudgetInner {
    /// The ceiling in bytes, never zero; `None` for a budget made without
    /// one, which stays without one.
    limit: Option<AtomicUsize>,
    used: AtomicUsize,
    /// The wakers of the writes waiting for room.
    wakers: WakerRegistry,
}

impl fmt::Debug for SharedSendBufferBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSendBufferBudget")
            .field("limit", &self.limit())
            .field("used", &self.used())
            .finish()
    }
}

impl SharedSendBufferBudget {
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
                wakers: WakerRegistry::default(),
            }),
        }
    }

    /// The current local ceiling in bytes, or `None` when unbounded.
    pub fn limit(&self) -> Option<NonZeroUsize> {
        self.cap().and_then(NonZeroUsize::new)
    }

    /// Replaces the local ceiling with `limit`, waking every waiting writer
    /// when it is higher than the one it replaces. A lower ceiling than the
    /// bytes already reserved takes nothing back: writers wait until the
    /// reserved bytes fall under it as they are released.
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
            self.wake_all();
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

    /// Remaining bytes available under the budget, or `None` when unbounded;
    /// a write takes [`PIECE_OVERHEAD`](Self::PIECE_OVERHEAD) of them beside
    /// its data.
    pub fn available(&self) -> Option<usize> {
        self.cap().map(|cap| cap.saturating_sub(self.used()))
    }

    /// Whether a write of at least one byte can currently be reserved under
    /// the budget.
    pub fn has_room(&self) -> bool {
        self.cap()
            .is_none_or(|cap| Self::room_for_write(cap, self.used()) > 0)
    }

    /// The bytes of data one more write may have under the ceiling `cap` with
    /// `used` bytes reserved: what is left beside the write's
    /// [`PIECE_OVERHEAD`](Self::PIECE_OVERHEAD). With nothing reserved it is
    /// the whole ceiling, so that writes go on under a ceiling of any size.
    fn room_for_write(cap: usize, used: usize) -> usize {
        if used == 0 {
            cap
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
            if grant == 0 {
                return VarInt::ZERO;
            }
            if self
                .inner
                .used
                .compare_exchange(
                    used,
                    used.saturating_add(Self::reserved_for(grant)),
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_ok()
            {
                // invariant: `grant <= wanted_usize <= wanted.get()`, so it fits in `VarInt`.
                return VarInt::try_from(u64::try_from(grant).unwrap_or(u64::MAX))
                    .unwrap_or(VarInt::MAX);
            }
        }
    }

    /// What a write of `data` bytes reserves: nothing without data.
    fn reserved_for(data: usize) -> usize {
        if data == 0 {
            0
        } else {
            data.saturating_add(Self::PIECE_OVERHEAD)
        }
    }

    /// Reserves `bytes` more, past the ceiling if need be: data already kept
    /// was split into more pieces.
    fn reserve_kept(&self, bytes: usize) {
        if self.inner.limit.is_some() {
            self.inner.used.fetch_add(bytes, Ordering::SeqCst);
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

    /// Registers `waker` to be woken once, when budget room is released, the
    /// ceiling rises or the layer ends.
    ///
    /// The waker is kept until then, or until the returned registration is
    /// dropped; whoever stops waiting drops it.
    #[must_use = "dropping the registration withdraws the waker"]
    pub fn register_waker(&self, waker: &Waker) -> WakerRegistration {
        self.inner.wakers.register(waker)
    }

    /// Wakes all writers waiting on the budget, outside the internal waker
    /// lock.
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

    /// Bytes currently charged to the shared budget for what this stream's
    /// send buffer keeps, the overhead of its pieces included.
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
        if released > 0 {
            self.budget.wake_all();
        }
        released
    }

    /// Reconciles `charged` with `retained`, what the send buffer keeps now:
    /// its bytes and [`SharedSendBufferBudget::PIECE_OVERHEAD`] for each of
    /// its pieces. Releases what is charged beyond it to the shared budget
    /// without waking waiters. When it is more than is charged, as sending
    /// split pieces, charges the rest, past the ceiling if need be.
    ///
    /// It is called between writes: what an admission still holds then is of
    /// a write that panicked, as its input may, and is released too. One used
    /// after all is charged again then, past the ceiling if need be.
    ///
    /// Returns by how many bytes what this stream holds of the budget fell, 0
    /// if it rose; callers holding external locks should invoke [`SharedSendBufferBudget::wake_all`] after dropping them
    /// when this returns a non-zero count.
    pub fn sync_retained_bytes_without_wake(&mut self, retained: usize) -> usize {
        if self.budget.limit().is_none() {
            self.charged = 0;
            self.pending_grant = 0;
            return 0;
        }
        let held = self
            .charged
            .saturating_add(core::mem::take(&mut self.pending_grant));
        self.charged = retained;
        let released = held.saturating_sub(retained);
        if released > 0 {
            self.budget.release_without_wake(released);
        } else {
            self.budget.reserve_kept(retained - held);
        }
        released
    }

    /// Counts `bytes` of what is charged as those of an admission not yet
    /// settled, which is settled next. Reconciling
    /// ([`sync_retained_bytes_without_wake`](Self::sync_retained_bytes_without_wake))
    /// releases what an admission holds; one that stays open meanwhile, as
    /// while lent storage is filled, is counted with what the send buffer
    /// keeps instead, and taken out again here.
    pub fn resume_admission(&mut self, bytes: usize) {
        let bytes = bytes.min(self.charged);
        self.charged -= bytes;
        self.pending_grant = self.pending_grant.saturating_add(bytes);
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
        let reserved = SharedSendBufferBudget::reserved_for(
            usize::try_from(granted.get()).unwrap_or(usize::MAX),
        );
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

    fn on_admission_used(
        &mut self,
        guard: AdmissionGuard,
        used: VarInt,
        context: &SendFlowContext<T>,
    ) {
        if self.budget.limit().is_some() {
            let used_usize = usize::try_from(used.get()).unwrap_or(usize::MAX);
            let pending = core::mem::take(&mut self.pending_grant);
            let charge = SharedSendBufferBudget::reserved_for(used_usize);
            self.charged = self.charged.saturating_add(charge);
            if let Some(unused) = pending.checked_sub(charge) {
                self.release_without_wake(unused);
            } else {
                // reconciled since it was admitted, which gave back what it
                // held; the data is kept nevertheless
                self.budget.reserve_kept(charge - pending);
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
