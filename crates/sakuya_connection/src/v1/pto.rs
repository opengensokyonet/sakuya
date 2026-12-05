//! The probe timeout of a link path (RFC 9002 §6.2).
//!
//! The component keeps the backoff count only; its deadline is computed
//! when it is read, from the link path's RTT estimate, its loss detection
//! state and the facts of the connection. What to send when it expires is
//! the lent [`PtoPolicy`](sakuya_recovery_v1::pto::PtoPolicy)'s choice.

pub(super) mod driver;

use core::{ops::Add, time::Duration};

use sakuya_recovery_v1::{
    loss_detection::LossDetectionState,
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaceSet, PacketNumberSpaces},
    pto::probe_timeout,
    rtt::RttEstimate,
};

use crate::clock::CheckedAdd;

use super::confirmation::HandshakeConfirmation;

/// The probe timeout of a link path (RFC 9002 §6.2): how many times it
/// expired since the last acknowledgment that acknowledged something new,
/// when it last expired, and since when a client probes with nothing
/// ack-eliciting outstanding.
///
/// The deadline is computed from it when it is read. Only an `Active` link
/// path sets one; a link path whose loss detection waits on the time
/// threshold in any space sets none (§6.2.1), nor does one whose address
/// the anti-amplification limit holds back (§6.2.2.1). The backoff has no
/// upper bound; the duration saturates.
///
/// A timeout counts from the later of the last ack-eliciting packet sent in
/// its space and the last expiry, so that a deadline is never in the past
/// after one expires: once a probe is sent, its send time is the later one,
/// as in Appendix A.9.
///
/// A client whose peer has not acknowledged any of its Handshake packets,
/// before the handshake is confirmed, keeps a probe timeout even with
/// nothing ack-eliciting outstanding (§6.2.2.1, MUST): it counts from when
/// that started, in the Handshake space once there are Handshake keys and
/// in the Initial space before (Appendix A.8).
///
/// `I` is the instant of the connection's clock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProbeTimeout<I> {
    backoff: u32,
    expired_at: Option<I>,
    anti_deadlock_since: Option<I>,
    armed: Option<driver::ArmedProbeTimeout<I>>,
    path_changed: bool,
}

impl<I: Ord + Copy + Add<Duration, Output = I> + CheckedAdd<Duration>> ProbeTimeout<I> {
    /// Not expired yet.
    pub const fn new() -> Self {
        Self {
            backoff: 0,
            expired_at: None,
            anti_deadlock_since: None,
            armed: None,
            path_changed: false,
        }
    }

    /// How many times it expired without a new acknowledgment.
    pub const fn backoff(&self) -> u32 {
        self.backoff
    }

    /// When it last expired, `None` before it did.
    pub const fn expired_at(&self) -> Option<I> {
        self.expired_at
    }

    /// Since when a client probes with nothing ack-eliciting outstanding,
    /// `None` while it does not.
    pub const fn anti_deadlock_since(&self) -> Option<I> {
        self.anti_deadlock_since
    }

    /// It expired at `now`: the backoff grows by one (RFC 9002 §6.2.1,
    /// MUST).
    pub fn expired(&mut self, now: I) {
        self.backoff = self.backoff.saturating_add(1);
        self.expired_at = Some(now);
    }

    /// An ACK frame newly acknowledged packets of the link path: the backoff
    /// is reset (RFC 9002 §6.2.1, Appendix A.7), and the next timeout counts
    /// from the last ack-eliciting packet sent in its space, not from the
    /// last expiry, as Appendix A.8 sets the timer.
    pub fn reset_backoff(&mut self) {
        self.backoff = 0;
        self.expired_at = None;
    }

    /// The client probes with nothing ack-eliciting outstanding since
    /// `since`, or, with `None`, no longer does.
    pub fn set_anti_deadlock_since(&mut self, since: Option<I>) {
        self.anti_deadlock_since = since;
    }

    /// When a timeout counts from whose last ack-eliciting packet was sent
    /// at `sent_at`.
    fn counts_from(&self, sent_at: I) -> I {
        self.expired_at.map_or(sent_at, |at| at.max(sent_at))
    }

    #[allow(clippy::too_many_arguments)]
    fn earliest_with<S, Ls>(
        &self,
        spaces: &PacketNumberSpaces<LossDetectionState<I, S, Ls>>,
        rtt: &RttEstimate,
        granularity: Duration,
        peer_max_ack_delay: Duration,
        confirmation: HandshakeConfirmation,
        anti_deadlock_space: PacketNumberSpaceKind,
        checked_add: impl Fn(I, Duration) -> Option<I>,
    ) -> Option<(I, PacketNumberSpaceKind)> {
        // A loss time takes precedence over the PTO in every space.
        if spaces
            .iter()
            .any(|(_, detection)| detection.loss_time().is_some())
        {
            return None;
        }
        let duration =
            |space| probe_timeout(rtt, granularity, space, peer_max_ack_delay, self.backoff);
        if let Some(since) = self.anti_deadlock_since {
            let space = anti_deadlock_space;
            return Some((
                checked_add(self.counts_from(since), duration(space))?,
                space,
            ));
        }
        spaces
            .iter()
            .filter(|(space, _)| {
                *space != PacketNumberSpaceKind::ApplicationData
                    || confirmation == HandshakeConfirmation::Confirmed
            })
            .filter(|(_, detection)| detection.has_ack_eliciting_outstanding())
            .filter_map(|(space, detection)| {
                let sent_at = detection.last_ack_eliciting_sent_at()?;
                Some((
                    checked_add(self.counts_from(sent_at), duration(space))?,
                    space,
                ))
            })
            .min_by_key(|(at, _)| *at)
    }
}

/// The spaces with ack-eliciting packets outstanding on the link path.
fn in_flight_spaces<I, S, Ls>(
    spaces: &PacketNumberSpaces<LossDetectionState<I, S, Ls>>,
) -> PacketNumberSpaceSet
where
    I: Ord + Copy + Add<Duration, Output = I>,
{
    spaces
        .iter()
        .filter(|(_, detection)| detection.has_ack_eliciting_outstanding())
        .map(|(space, _)| space)
        .collect()
}
