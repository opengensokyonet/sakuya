//! The probe timeout of a link path (RFC 9002 §6.2).
//!
//! The component keeps the backoff count only; its deadline is computed
//! when it is read, from the link path's RTT estimate, its loss detection
//! state and the facts of the connection. What to send when it expires is
//! the lent [`PtoPolicy`](sakuya_recovery_v1::pto::PtoPolicy)'s choice.

pub(super) mod driver;

use core::{ops::Add, time::Duration};

use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_packet_protection_v1::backend::AEAD_TAG_LEN;
use sakuya_recovery_v1::{
    loss_detection::LossDetectionState,
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaceSet, PacketNumberSpaces},
    pto::probe_timeout,
    rtt::RttEstimate,
};
use sakuya_var_int::{VarInt, VarIntWidth};
use sakuya_wire_v1::header::SAMPLE_DISTANCE;

use super::confirmation::HandshakeConfirmation;

/// The probe timeout of a link path (RFC 9002 §6.2): how many times it
/// expired since the last acknowledgment that acknowledged something new,
/// when it last expired, and since when a client probes with nothing
/// ack-eliciting outstanding in the handshake.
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
/// nothing ack-eliciting outstanding in the Initial and Handshake spaces
/// (§6.2.2.1, MUST), as 0-RTT packets set none: it counts from when that
/// started, in the Handshake space once there are Handshake keys and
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
    // A deferred refresh can run before the handshake node is removed.
    confirmation_pending: bool,
}

impl<I: Ord + Copy + Add<Duration, Output = I>> ProbeTimeout<I> {
    /// Not expired yet.
    pub const fn new() -> Self {
        Self {
            backoff: 0,
            expired_at: None,
            anti_deadlock_since: None,
            armed: None,
            path_changed: false,
            confirmation_pending: false,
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

    /// Since when a client probes with nothing ack-eliciting outstanding in
    /// the Initial and Handshake spaces, `None` while it does not.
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

    /// The client probes with nothing ack-eliciting outstanding in the
    /// Initial and Handshake spaces since `since`, or, with `None`, no
    /// longer does.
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

/// Minimum datagram length (in bytes) required to send an ack-eliciting probe
/// packet in `space`, matching the packet-overhead rules of the sending path
/// (RFC 9000 §14.1, §17.2, §17.3; RFC 9001 §5.4.2; RFC 9002 §6.2.2.1).
pub(super) fn minimum_probe_datagram_size(
    space: PacketNumberSpaceKind,
    dcid_len: usize,
    scid_len: usize,
    credit: u64,
) -> usize {
    const VERSION_LEN: usize = 4;
    const PING_LEN: usize = 1;
    match space {
        PacketNumberSpaceKind::Initial => MIN_DATAGRAM_SIZE,
        PacketNumberSpaceKind::Handshake => {
            let length_width =
                VarIntWidth::shortest(VarInt::try_from(credit).unwrap_or(VarInt::MAX))
                    .encoded_len();
            1 + VERSION_LEN
                + 1
                + dcid_len
                + 1
                + scid_len
                + length_width
                + SAMPLE_DISTANCE
                + AEAD_TAG_LEN
                + PING_LEN
        }
        PacketNumberSpaceKind::ApplicationData => {
            1 + dcid_len + SAMPLE_DISTANCE + AEAD_TAG_LEN + PING_LEN
        }
    }
}

/// Whether `credit` bytes of anti-amplification budget can fit a probe
/// datagram for every space that may be probed on a PTO expiry.
///
/// The ranked sending plan visits spaces in order (Initial before Handshake
/// before Application Data) and stops packing as soon as the leading intent
/// does not fit, so a later space cannot be sent on its own while an earlier
/// in-flight space exceeds `credit`.
pub(super) fn credit_fits_probe(
    credit: u64,
    anti_deadlock: bool,
    anti_deadlock_space: PacketNumberSpaceKind,
    in_flight_spaces: PacketNumberSpaceSet,
    confirmation: HandshakeConfirmation,
    dcid_len: usize,
    scid_len: usize,
) -> bool {
    let fits =
        |space| credit >= minimum_probe_datagram_size(space, dcid_len, scid_len, credit) as u64;
    if anti_deadlock {
        return fits(anti_deadlock_space);
    }
    in_flight_spaces
        .iter()
        .filter(|space| {
            *space != PacketNumberSpaceKind::ApplicationData
                || confirmation == HandshakeConfirmation::Confirmed
        })
        .all(fits)
}

#[cfg(test)]
mod tests {
    use sakuya_recovery_v1::loss_detection::InFlightCharge;
    use sakuya_wire_v1::packet_number::PacketNumber;

    use super::*;

    fn record_sent(
        detection: &mut LossDetectionState<Duration, (), ()>,
        number: u64,
        at: Duration,
    ) {
        detection.accept(
            PacketNumber::new(number).unwrap(),
            at,
            true,
            false,
            Some(InFlightCharge {
                bytes: 1200,
                app_limited: false,
                path_challenge_past_window: false,
                sent_state: (),
            }),
        );
    }

    fn ms(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    #[test]
    fn earliest_probe_timeout_picks_the_earlier_space_and_waits_for_confirmation_on_application_data()
     {
        let pto = ProbeTimeout::new();
        let rtt = RttEstimate::initial(ms(333));
        let granularity = ms(1);
        let peer_max_ack_delay = ms(25);
        // Initial RTT 333 ms gives smoothed=333, rttvar=166.5 -> 4*rttvar=666 -> PTO=999 ms
        // for Initial and Handshake, and +25 ms = 1024 ms for ApplicationData.
        let handshake_pto = ms(999);
        let app_pto = ms(1024);

        let earliest = |spaces: &PacketNumberSpaces<LossDetectionState<Duration, (), ()>>,
                        confirmation| {
            pto.earliest_with(
                spaces,
                &rtt,
                granularity,
                peer_max_ack_delay,
                confirmation,
                PacketNumberSpaceKind::Initial,
                Duration::checked_add,
            )
        };

        // Initial sent earlier than Handshake; ApplicationData is earlier still but ignored
        // before handshake confirmation (RFC 9002 §6.2.1).
        let mut initial_first = PacketNumberSpaces {
            initial: Some(LossDetectionState::new()),
            handshake: Some(LossDetectionState::new()),
            application_data: LossDetectionState::new(),
        };
        record_sent(initial_first.initial.as_mut().unwrap(), 0, ms(10));
        record_sent(initial_first.handshake.as_mut().unwrap(), 0, ms(40));
        record_sent(&mut initial_first.application_data, 0, ms(5));
        assert_eq!(
            earliest(&initial_first, HandshakeConfirmation::NotConfirmed),
            Some((ms(10) + handshake_pto, PacketNumberSpaceKind::Initial))
        );

        // Handshake sent earlier than Initial: Handshake wins.
        let mut handshake_first = PacketNumberSpaces {
            initial: Some(LossDetectionState::new()),
            handshake: Some(LossDetectionState::new()),
            application_data: LossDetectionState::new(),
        };
        record_sent(handshake_first.initial.as_mut().unwrap(), 0, ms(50));
        record_sent(handshake_first.handshake.as_mut().unwrap(), 0, ms(20));
        record_sent(&mut handshake_first.application_data, 0, ms(5));
        assert_eq!(
            earliest(&handshake_first, HandshakeConfirmation::NotConfirmed),
            Some((ms(20) + handshake_pto, PacketNumberSpaceKind::Handshake))
        );

        // Once confirmed, ApplicationData participates with peer_max_ack_delay included.
        assert_eq!(
            earliest(&handshake_first, HandshakeConfirmation::Confirmed),
            Some((ms(20) + handshake_pto, PacketNumberSpaceKind::Handshake))
        );
        handshake_first.initial = None;
        handshake_first.handshake = None;
        assert_eq!(
            earliest(&handshake_first, HandshakeConfirmation::Confirmed),
            Some((ms(5) + app_pto, PacketNumberSpaceKind::ApplicationData))
        );
    }
}
