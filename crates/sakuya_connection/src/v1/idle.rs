//! The idle timeout of a connection (RFC 9000 §10.1).

pub(super) mod driver;

#[doc(hidden)]
pub use driver::{IdleDeadlineChanged, RefreshIdleTimeout, poll_idle_timeout};

use core::time::Duration;

/// When the connection ends silently for having been idle.
///
/// Each side advertises a maximum idle timeout, or none. The timeout in
/// effect is the smaller of the two when both advertise one, the one
/// advertised when only one does, and none when neither does; before the
/// peer's is known, this side's own. It is never shorter than three probe
/// timeouts, so that several probes can expire before the connection
/// ends. Successfully processing a peer packet restarts the timer at its
/// arrival time. The first ack-eliciting send after that, or the first
/// such send before any receive, also restarts it. A server that read the
/// first flight before starting inherits the latest arrival time of the
/// Initial packets it successfully processed. Until the first such receive
/// or send there is no deadline.
///
/// `I` is the instant of the connection's clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdleTimeout<I> {
    local: Option<Duration>,
    peer: Option<Duration>,
    probe_timeout: Duration,
    restarted_at: Option<I>,
    sent_since_received: bool,
    armed: Option<I>,
}

impl<I: Ord + Copy> IdleTimeout<I> {
    /// This side advertises `local` (`None`, or zero, for no idle timeout);
    /// the timer has not started.
    pub fn new(local: Option<Duration>) -> Self {
        Self {
            local: local.filter(|timeout| !timeout.is_zero()),
            peer: None,
            probe_timeout: Duration::ZERO,
            restarted_at: None,
            sent_since_received: false,
            armed: None,
        }
    }

    /// This side's maximum idle timeout is now `local`, as it was sent:
    /// `None`, or zero, for none.
    pub fn set_local(&mut self, local: Option<Duration>) {
        self.local = local.filter(|timeout| !timeout.is_zero());
    }

    /// This side's advertised maximum idle timeout, `None` for none.
    pub fn local(&self) -> Option<Duration> {
        self.local
    }

    /// The peer's advertised maximum idle timeout, `None` for none or not
    /// known yet.
    pub fn peer(&self) -> Option<Duration> {
        self.peer
    }

    /// The peer's advertised maximum idle timeout is known: `None`, or
    /// zero, when it advertised none.
    pub fn set_peer(&mut self, peer: Option<Duration>) {
        self.peer = peer.filter(|timeout| !timeout.is_zero());
    }

    /// The current probe timeout is `pto`: the timeout in effect is at
    /// least three times it.
    pub fn set_probe_timeout(&mut self, pto: Duration) {
        self.probe_timeout = pto;
    }

    /// The current probe timeout, zero before one is set.
    pub fn probe_timeout(&self) -> Duration {
        self.probe_timeout
    }

    /// The timeout in effect, or `None` when neither side advertises one.
    pub fn timeout(&self) -> Option<Duration> {
        let advertised = match (self.local, self.peer) {
            (Some(local), Some(peer)) => local.min(peer),
            (Some(timeout), None) | (None, Some(timeout)) => timeout,
            (None, None) => return None,
        };
        Some(advertised.max(self.probe_timeout.saturating_mul(3)))
    }

    /// The instant the connection ends for having been idle, if it can.
    pub fn deadline(&self, checked_add: impl Fn(I, Duration) -> Option<I>) -> Option<I> {
        checked_add(self.restarted_at?, self.timeout()?)
    }

    /// A packet from the peer that arrived at `now` was processed.
    ///
    /// A packet can be processed after one that arrived later, for example
    /// when it waited for its keys; the timer only moves forward, so a
    /// restart later than `now` stays, and so does whether an ack-eliciting
    /// packet was sent since it.
    ///
    /// Returns whether the timer must be rearmed, as for
    /// [`ack_eliciting_sent`](Self::ack_eliciting_sent).
    #[must_use = "the idle timer must be rearmed when this returns true"]
    pub fn packet_processed(&mut self, now: I) -> bool {
        if self.restarted_at.is_some_and(|restarted| restarted > now) {
            return false;
        }
        self.restarted_at = Some(now);
        self.sent_since_received = false;
        self.armed.is_none()
    }

    /// An ack-eliciting packet was sent at `now`.
    ///
    /// As with [`packet_processed`](Self::packet_processed), the timer only
    /// moves forward: a send accepted earlier than the last restart is
    /// ignored and does not mark a send since that restart.
    ///
    /// Returns whether the timer must be rearmed: when it is not armed. A
    /// restart that moves the deadline later leaves an armed timer as it is;
    /// it fires early and is rearmed then.
    #[must_use = "the idle timer must be rearmed when this returns true"]
    pub fn ack_eliciting_sent(&mut self, now: I) -> bool {
        if self.sent_since_received || self.restarted_at.is_some_and(|restarted| restarted > now) {
            return false;
        }
        self.restarted_at = Some(now);
        self.sent_since_received = true;
        self.armed.is_none()
    }
}
