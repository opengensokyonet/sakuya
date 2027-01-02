//! The connection receive flow controller: connection-wide accounting of the
//! stream data the peer has sent.
//!
//! [RFC 9000 §4.1] limits the sum of all streams' flow-control usage to the
//! connection limit this endpoint has advertised (`initial_max_data`, then
//! `MAX_DATA`). Each stream's usage is its accounted end, the highest end
//! offset or final size it has received; the stream receive component reports
//! how much its accounted end grew, and this controller adds that to the
//! connection's usage. Receiving beyond the advertised limit is a protocol
//! error of the peer, not back-pressure to wait out.
//!
//! The controller also works out when to advertise a higher limit with
//! `MAX_DATA`: a fixed window `W`, the limit sent as `initial_max_data`,
//! slides with the released progress, the same way
//! [`SlidingWindowAdvertisement`] slides a stream's window with delivery. A
//! peer that reports being blocked at the limit in effect is given whatever
//! is released at once, without waiting for half a window: data kept unread
//! on other streams could otherwise hold the released progress below that
//! for as long as the application waits for the stream that is blocked. This
//! is the default rule, and there is no policy to replace it with.
//!
//! [`SlidingWindowAdvertisement`]: crate::receive::flow_control::SlidingWindowAdvertisement
//!
//! [RFC 9000 §4.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-4.1
use crate::receive::flow_control::sliding_window_target;
use sakuya_var_int::VarInt;
use snafu::{Snafu, ensure};

/// Connection-wide receive accounting: the advertised limit, the cumulative
/// usage of all streams and the cumulative released progress.
///
/// When to raise the limit follows a fixed window `W`, the initial limit:
/// [`advertisement`](Self::advertisement) gives the limit to send in
/// `MAX_DATA`, and [`raise_limit`](Self::raise_limit) records it once it may
/// be visible. Sending the frame is not part of this type. A `DATA_BLOCKED`
/// of the peer goes to [`record_peer_blocked`](Self::record_peer_blocked).
///
/// Because `W` is fixed to the `initial_limit` given at construction, if
/// `initial_limit` is zero (for example, when `initial_max_data` is configured
/// as `0` or omitted), [`advertisement`](Self::advertisement) always returns
/// `None` and cannot expand the connection limit from release progress on its
/// own; the application/composition must raise the limit separately or use a
/// different policy.
///
/// - `limit` is the highest connection limit that may have become visible to
///   the peer. It only grows.
/// - `used` is the sum of the accounted ends of all streams of the
///   connection. Reading or discarding data does not lower it, and closed
///   streams keep their contribution.
/// - `released` is cumulative progress of data that no longer needs to be
///   held for the application, input to a window-growth policy. It is not
///   memory that was freed and is never subtracted from `used`.
/// - `peer_blocked` is whether the peer reported being blocked at `limit`,
///   the one in effect; raising the limit clears it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionReceiveFlowController {
    limit: VarInt,
    used: VarInt,
    released: VarInt,
    window: VarInt,
    peer_blocked: bool,
}

impl ConnectionReceiveFlowController {
    /// Creates the controller with the connection limit this endpoint sent as
    /// `initial_max_data`, which is also the fixed window `W` of
    /// [`advertisement`](Self::advertisement).
    ///
    /// If `initial_limit` is `VarInt::ZERO`, `W` is also `0` and
    /// [`advertisement`](Self::advertisement) will never advertise a higher
    /// `MAX_DATA` limit from release progress alone.
    pub fn new(initial_limit: VarInt) -> Self {
        Self {
            limit: initial_limit,
            used: VarInt::ZERO,
            released: VarInt::ZERO,
            window: initial_limit,
            peer_blocked: false,
        }
    }

    /// The highest connection limit that may be visible to the peer.
    pub fn limit(&self) -> VarInt {
        self.limit
    }

    /// The cumulative usage of all streams.
    pub fn used(&self) -> VarInt {
        self.used
    }

    /// The cumulative released progress.
    pub fn released(&self) -> VarInt {
        self.released
    }

    /// The window `W` that [`advertisement`](Self::advertisement) slides.
    pub fn window(&self) -> VarInt {
        self.window
    }

    /// The connection limit to advertise in `MAX_DATA` now, if any.
    ///
    /// The target is the released progress plus `W`, an absolute limit; it is
    /// returned once it lies at least `W / 2` (rounded down) above the
    /// limit that may be visible to the peer, or above it at all when it is
    /// the largest offset, 2^62 - 1, or while the peer is
    /// [blocked](Self::record_peer_blocked) at that limit. Querying
    /// changes nothing: once a `MAX_DATA` carrying it may be visible, record
    /// it with [`raise_limit`](Self::raise_limit), which withdraws it.
    pub fn advertisement(&self) -> Option<VarInt> {
        if self.peer_blocked {
            let target = self.released.saturating_add(self.window);
            return (target > self.limit).then_some(target);
        }
        sliding_window_target(self.released, self.limit, self.window)
    }

    /// Records that `limit` may have become visible to the peer.
    ///
    /// The limit takes the larger of the old value and `limit`; returns
    /// whether it grew. When it did, the peer no longer counts as
    /// [blocked](Self::record_peer_blocked).
    pub fn raise_limit(&mut self, limit: VarInt) -> bool {
        let grew = limit > self.limit;
        self.limit = self.limit.max(limit);
        self.peer_blocked &= !grew;
        grew
    }

    /// Records that the peer sent `DATA_BLOCKED` at `limit`.
    ///
    /// At the [`limit`](Self::limit) in effect, the peer counts as blocked
    /// until [`raise_limit`](Self::raise_limit) raises it, and
    /// [`advertisement`](Self::advertisement) gives any higher target, now
    /// or once more is released. A report at any other limit changes
    /// nothing: at a lower one it was sent before the peer saw the limit in
    /// effect. So each report brings about at most one higher limit.
    pub fn record_peer_blocked(&mut self, limit: VarInt) {
        self.peer_blocked |= limit == self.limit;
    }

    /// Adds `increase` to the usage.
    ///
    /// # Errors
    ///
    /// Fails, without changing the usage, if the new usage would exceed the
    /// limit; the peer has then violated connection-level flow control
    /// (`FLOW_CONTROL_ERROR`).
    pub fn record_usage(&mut self, increase: VarInt) -> Result<(), RecordUsageError> {
        let used = self.used.checked_add(increase);
        let error = RecordUsageSnafu {
            used: self.used,
            increase,
            limit: self.limit,
        };
        let used = used.ok_or_else(|| error.build())?;
        ensure!(used <= self.limit, error);
        self.used = used;
        Ok(())
    }

    /// Adds `increase` to the released progress.
    ///
    /// # Errors
    ///
    /// Fails, without changing the released progress, if it would exceed the
    /// usage: a stream can release only what it has accounted.
    pub fn record_release(&mut self, increase: VarInt) -> Result<(), RecordReleaseError> {
        let released = self
            .released
            .checked_add(increase)
            .filter(|released| *released <= self.used);
        let Some(released) = released else {
            return RecordReleaseSnafu {
                released: self.released,
                increase,
                used: self.used,
            }
            .fail();
        };
        self.released = released;
        Ok(())
    }
}

/// [`ConnectionReceiveFlowController::record_usage`] would exceed the
/// advertised connection limit.
///
/// ```compile_fail,E0616
/// use sakuya_stream_v1::connection_receive_flow::RecordUsageError;
/// fn inspect(error: &RecordUsageError) {
///     let _ = error.used;
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display(
    "stream data of the connection would reach {used} + {increase}, beyond the advertised limit {limit}"
))]
pub struct RecordUsageError {
    used: VarInt,
    increase: VarInt,
    limit: VarInt,
}

impl RecordUsageError {
    /// The connection usage before the rejected increase.
    #[must_use]
    pub const fn used(&self) -> VarInt {
        self.used
    }

    /// The rejected increase in usage.
    #[must_use]
    pub const fn increase(&self) -> VarInt {
        self.increase
    }

    /// The advertised connection limit.
    #[must_use]
    pub const fn limit(&self) -> VarInt {
        self.limit
    }
}

/// [`ConnectionReceiveFlowController::record_release`] would release more
/// than the connection has used.
///
/// ```compile_fail,E0616
/// use sakuya_stream_v1::connection_receive_flow::RecordReleaseError;
/// fn inspect(error: &RecordReleaseError) {
///     let _ = error.released;
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display(
    "released progress would reach {released} + {increase}, beyond the connection usage {used}"
))]
pub struct RecordReleaseError {
    released: VarInt,
    increase: VarInt,
    used: VarInt,
}

impl RecordReleaseError {
    /// The released progress before the rejected increase.
    #[must_use]
    pub const fn released(&self) -> VarInt {
        self.released
    }

    /// The rejected increase in released progress.
    #[must_use]
    pub const fn increase(&self) -> VarInt {
        self.increase
    }

    /// The connection usage at the time of the request.
    #[must_use]
    pub const fn used(&self) -> VarInt {
        self.used
    }
}

#[cfg(test)]
mod tests;
