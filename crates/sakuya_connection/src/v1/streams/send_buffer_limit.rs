//! How many bytes a stream set keeps written and not yet acknowledged on the
//! sending side, across all its streams ([`SendBufferLimit`]).

use core::num::NonZeroUsize;

use sakuya_stream_v1::send::flow_control::SharedSendBufferBudget;
use snafu::{Snafu, ensure};

/// The bytes a stream set may hold on the sending side, written and not yet
/// acknowledged, across all its streams, for a write to be taken. Each piece
/// of data kept counts [`SharedSendBufferBudget::PIECE_OVERHEAD`] bytes beside
/// its data, for the memory it takes. The writes copied into the send buffer's
/// own storage that wait together are one piece, a long write that is not
/// copied is one of its own, and sending may split them. A writer that would go past the limit waits until
/// acknowledged bytes come back; while the set keeps nothing at all, a write
/// is taken however low the limit is. The peer's flow control limits the
/// writes as well, whichever is lower.
///
/// Splitting what is kept can take the count past the limit, and writes wait
/// until it is below again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendBufferLimit {
    /// No limit of this side's own: only the peer's flow control limits the
    /// writes, and the set keeps no account of the bytes.
    Unbounded,
    /// A fixed number of bytes.
    Fixed(NonZeroUsize),
    /// A multiple of the bytes of stream data the send strategy lets be in
    /// flight, as the connection hands it over with each ACK (by default
    /// the sum of the congestion windows of the active link paths), kept
    /// between a floor and a ceiling ([`CongestionScaledSendBufferLimit`]).
    CongestionScaled(CongestionScaledSendBufferLimit),
}

impl Default for SendBufferLimit {
    /// [`CongestionScaled`](Self::CongestionScaled) with its defaults.
    fn default() -> Self {
        Self::CongestionScaled(CongestionScaledSendBufferLimit::default())
    }
}

impl SendBufferLimit {
    /// The budget a stream set is made with: a congestion-scaled one starts
    /// at its floor, as no window is known yet.
    pub(super) fn budget(self) -> SharedSendBufferBudget {
        SharedSendBufferBudget::new(match self {
            Self::Unbounded => None,
            Self::Fixed(limit) => Some(limit),
            Self::CongestionScaled(scaled) => Some(scaled.limit_for(0)),
        })
    }

    /// Sets the ceiling of `budget` from `congestion_window` when the limit
    /// is congestion-scaled; any other limit leaves it as it is.
    pub(super) fn follow_congestion_window(
        self,
        budget: &SharedSendBufferBudget,
        congestion_window: usize,
    ) {
        if let Self::CongestionScaled(scaled) = self {
            budget.set_limit(scaled.limit_for(congestion_window));
        }
    }
}

/// A send buffer limit that follows the congestion window: `multiplier`
/// times the window, at least `floor` and at most `ceiling` bytes.
///
/// The default multiplier and floor follow how Linux sizes the send buffer
/// of a TCP socket, twice the larger of its congestion window and its
/// initial window: twice the window, and no less than 32 KiB, twice the
/// 14 720 bytes RFC 9002 §7.2 limits the initial window to (unless two
/// maximum-size datagrams are larger) rounded up to a power of two. The
/// default ceiling of 64 MiB is a memory bound of its own, not taken from
/// Linux.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CongestionScaledSendBufferLimit {
    multiplier: NonZeroUsize,
    floor: NonZeroUsize,
    ceiling: NonZeroUsize,
}

impl CongestionScaledSendBufferLimit {
    /// The default multiplier of the congestion window: 2.
    pub const DEFAULT_MULTIPLIER: NonZeroUsize = NonZeroUsize::new(2).expect("2 is non-zero");

    /// The default floor: 32 KiB, twice the 14 720 bytes RFC 9002 §7.2
    /// limits the initial congestion window to (unless two maximum-size
    /// datagrams are larger), rounded up to a power of two.
    pub const DEFAULT_FLOOR: NonZeroUsize =
        NonZeroUsize::new(32 * 1024).expect("32 KiB is non-zero");

    /// The default ceiling: 64 MiB.
    pub const DEFAULT_CEILING: NonZeroUsize =
        NonZeroUsize::new(64 * 1024 * 1024).expect("64 MiB is non-zero");

    /// `multiplier` times the congestion window, kept between `floor` and
    /// `ceiling` bytes.
    ///
    /// # Errors
    ///
    /// [`FloorAboveCeilingError`] if `floor` is above `ceiling`.
    pub fn new(
        multiplier: NonZeroUsize,
        floor: NonZeroUsize,
        ceiling: NonZeroUsize,
    ) -> Result<Self, FloorAboveCeilingError> {
        ensure!(floor <= ceiling, FloorAboveCeilingSnafu { floor, ceiling });
        Ok(Self {
            multiplier,
            floor,
            ceiling,
        })
    }

    /// What the congestion window is multiplied by.
    pub fn multiplier(&self) -> NonZeroUsize {
        self.multiplier
    }

    /// The fewest bytes the limit allows.
    pub fn floor(&self) -> NonZeroUsize {
        self.floor
    }

    /// The most bytes the limit allows.
    pub fn ceiling(&self) -> NonZeroUsize {
        self.ceiling
    }

    /// The limit for a congestion window of `congestion_window` bytes: the
    /// window times the multiplier, saturating, kept between the floor and
    /// the ceiling.
    pub fn limit_for(&self, congestion_window: usize) -> NonZeroUsize {
        let scaled = self.multiplier.get().saturating_mul(congestion_window);
        NonZeroUsize::new(scaled)
            .map_or(self.floor, |scaled| scaled.max(self.floor))
            .min(self.ceiling)
    }
}

// `Default` builds the limit without `new`, so its check is made here.
const _: () = assert!(
    CongestionScaledSendBufferLimit::DEFAULT_FLOOR.get()
        <= CongestionScaledSendBufferLimit::DEFAULT_CEILING.get()
);

impl Default for CongestionScaledSendBufferLimit {
    /// [`DEFAULT_MULTIPLIER`](Self::DEFAULT_MULTIPLIER),
    /// [`DEFAULT_FLOOR`](Self::DEFAULT_FLOOR) and
    /// [`DEFAULT_CEILING`](Self::DEFAULT_CEILING).
    fn default() -> Self {
        Self {
            multiplier: Self::DEFAULT_MULTIPLIER,
            floor: Self::DEFAULT_FLOOR,
            ceiling: Self::DEFAULT_CEILING,
        }
    }
}

/// A congestion-scaled send buffer limit whose floor is above its ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(display("send buffer floor of {floor} bytes is above the ceiling of {ceiling} bytes"))]
pub struct FloorAboveCeilingError {
    floor: NonZeroUsize,
    ceiling: NonZeroUsize,
}

impl FloorAboveCeilingError {
    /// The floor given, above the ceiling.
    pub fn floor(&self) -> NonZeroUsize {
        self.floor
    }

    /// The ceiling given.
    pub fn ceiling(&self) -> NonZeroUsize {
        self.ceiling
    }
}

#[cfg(test)]
mod tests;
