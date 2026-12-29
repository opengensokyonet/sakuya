//! BBRv3 ([draft-ietf-ccwg-bbr-07]).
//!
//! BBR builds a model of the path from delivery rate samples (§4.1) and
//! RTT samples: the maximum bandwidth `max_bw`, the minimum RTT `min_rtt`,
//! the degree of ACK aggregation, and bounds on the data in flight learned
//! from losses. Its pacing rate, send quantum and congestion window follow
//! that model and the state it is in (§5.6): [`Startup`] doubles the
//! sending rate each round until the bandwidth stops growing or losses are
//! too high, [`Drain`] empties the queue Startup built, the four ProbeBW
//! states ([`ProbeBwDown`], [`ProbeBwCruise`], [`ProbeBwRefill`],
//! [`ProbeBwUp`]) cycle through sending slower than, as fast as and faster
//! than the path delivers, and [`ProbeRtt`] holds the data in flight low
//! to measure the minimum RTT again when it has not been refreshed for
//! 10 s.
//!
//! [`Bbr`] is its own pacer: it implements [`Pacer`] with its pacing rate
//! and ignores the window and RTT of [`PacingInput`]. Its bucket holds what
//! the pacing rate sends in two timer granularities, as
//! [`TokenBucketPacer`](crate::pacing::TokenBucketPacer)'s does, not the
//! send quantum: the draft's send quantum bounds one aggregate of a pacer
//! that releases at any instant, and this one releases at most once per
//! timer granularity.
//!
//! # The events of the trait
//!
//! - [`on_packet_sealed`](CongestionController::on_packet_sealed) is
//!   OnTransmit (HandleRestartFromIdle, §5.4) and OnPacketSent (§4.1.2.2);
//!   a packet sealed while the link path was limited by the application
//!   first marks the bubble of §4.1.2.4 (MarkConnectionAppLimited). The
//!   packet's [`BbrDeliverySnapshot`] is its per-packet state.
//! - [`on_lost`](CongestionController::on_lost) is HandleLostPacket for
//!   each packet (§5.5.10.2); the first loss after the end of a loss
//!   recovery starts one (§5.6.4.4).
//! - [`on_acked`](CongestionController::on_acked) is UpdateRateSample for
//!   each packet and UpdateOnACK (§5.2.3). The recovery ends when a packet
//!   sent after it started is acknowledged, as in RFC 9002 §7.3.2.
//! - [`on_spurious_loss`](CongestionController::on_spurious_loss) counts
//!   the bytes as delivered (§2.2, SHOULD), and once every packet of the
//!   latest loss episode turned out to have arrived it undoes that episode
//!   (HandleSpuriousLossDetection, §5.5.11).
//! - [`on_ce`](CongestionController::on_ce) treats CE marks as congestion
//!   (§3.7, MUST): each mark counts as a lost maximum datagram in the loss
//!   signals of the round, up to the datagrams in flight. The episode it
//!   falls in can no longer be undone.
//! - [`on_persistent_congestion`](CongestionController::on_persistent_congestion)
//!   is the retransmission timeout of §5.6.4.4: it saves the window and
//!   takes it to the minimum window (RFC 9002 §7.6.2, MUST), and the loss
//!   recovery starts again; the next ACK raises the window to `MinPipeCwnd`
//!   (§5.6.4.6), and the end of the recovery restores the saved window.
//!
//! Volumes are in bytes, with the maximum datagram size as `C.SMSS`; rates
//! are in bytes per second. The random choices of ProbeBW come from a
//! deterministic generator seeded by [`BbrConfig`].
//!
//! [draft-ietf-ccwg-bbr-07]: https://datatracker.ietf.org/doc/html/draft-ietf-ccwg-bbr-07
//! [`Startup`]: BbrState::Startup
//! [`Drain`]: BbrState::Drain
//! [`ProbeBwDown`]: BbrState::ProbeBwDown
//! [`ProbeBwCruise`]: BbrState::ProbeBwCruise
//! [`ProbeBwRefill`]: BbrState::ProbeBwRefill
//! [`ProbeBwUp`]: BbrState::ProbeBwUp
//! [`ProbeRtt`]: BbrState::ProbeRtt
use super::{
    CongestionContext, CongestionController, CongestionWindowConfig, InFlightPacket, RemovedPacket,
    SealedPacket, SpuriouslyLostPacket,
    delivery_rate::{DeliveryRateSampler, DeliverySnapshot, RateSample, RateSampleBuilder, volume},
};
use crate::{
    checked_duration_since,
    ecn::{EcnContext, EcnPolicy, ect0_testing_marking},
    pacing::{Pacer, PacingInput},
    pto::PtoPolicy,
};
use core::{
    num::{NonZeroU64, NonZeroUsize},
    ops::{Add, Sub},
    time::Duration,
};
use sakuya_link::EcnMarking;
use snafu::{OptionExt, Snafu, ensure};

/// `BBR.StartupPacingGain`, about 4 × ln 2 (§2.5).
const STARTUP_PACING_GAIN: f64 = 2.77;
/// `BBR.DrainPacingGain` (§2.5).
const DRAIN_PACING_GAIN: f64 = 0.5;
/// The pacing gain of ProbeBW_DOWN (§5.3.3.1).
const PROBE_BW_DOWN_PACING_GAIN: f64 = 0.9;
/// The pacing gain of ProbeBW_UP (§5.3.3.5).
const PROBE_BW_UP_PACING_GAIN: f64 = 1.25;
/// `BBR.DefaultCwndGain` (§2.6).
const DEFAULT_CWND_GAIN: f64 = 2.0;
/// The window gain of ProbeBW_UP (§5.3.3.5).
const PROBE_BW_UP_CWND_GAIN: f64 = 2.25;
/// `BBR.ProbeRTTCwndGain` (§2.16.2).
const PROBE_RTT_CWND_GAIN: f64 = 0.5;
/// `BBR.PacingMarginPercent` (§2.5).
const PACING_MARGIN_PERCENT: f64 = 1.0;
/// `BBR.LossThresh` (§2.8).
const LOSS_THRESH: f64 = 0.02;
/// `BBR.Beta` (§2.8).
const BETA: f64 = 0.7;
/// `BBR.Headroom` (§2.8).
const HEADROOM: f64 = 0.15;
/// `BBR.MinPipeCwnd`, in maximum datagrams (§2.8).
const MIN_PIPE_CWND_DATAGRAMS: usize = 4;
/// `BBR.ExtraAckedFilterLen`, in rounds (§2.12).
const EXTRA_ACKED_FILTER_LEN: u64 = 10;
/// `BBR.StartupFullLossCnt` (§2.13).
const STARTUP_FULL_LOSS_COUNT: u64 = 6;
/// The growth below which a round counts towards a full pipe (§5.3.1.2).
const FULL_BW_GROWTH: f64 = 1.25;
/// The rounds without that growth that make a full pipe (§5.3.1.2).
const FULL_BW_ROUNDS: u32 = 3;
/// `BBR.MinRTTFilterLen` (§2.16.1); every flow MUST use it (§5.3.4.2).
const MIN_RTT_FILTER_LEN: Duration = Duration::from_secs(10);
/// `BBR.ProbeRTTDuration` (§2.16.2).
const PROBE_RTT_DURATION: Duration = Duration::from_millis(200);
/// The upper bound of the send quantum (§5.6.3).
const MAX_SEND_QUANTUM: usize = 64 * 1024;
/// The interval of the send quantum (§5.6.3).
const SEND_QUANTUM_INTERVAL: Duration = Duration::from_millis(1);
/// The upper bound of the rounds of the Reno coexistence time scale
/// (§5.3.3.8.3).
const RENO_ROUNDS_BOUND: u64 = 63;
/// The bound on `BBR.bw_probe_up_rounds` (§5.3.3.9).
const PROBE_UP_ROUNDS_BOUND: u32 = 30;
/// The least time between bandwidth probes (`T_bbr`, §5.3.3.8.2).
const PROBE_WAIT_BASE: Duration = Duration::from_secs(2);
/// A volume without bound: `Infinity` of the pseudocode.
const UNBOUNDED: usize = usize::MAX;
/// The seed of [`BbrConfig::recommended`].
const RECOMMENDED_SEED: NonZeroU64 = NonZeroU64::new(0x9e37_79b9_7f4a_7c15).unwrap();

/// The constants of [`Bbr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BbrConfig {
    window: CongestionWindowConfig,
    timer_granularity: Duration,
    max_burst_datagrams: NonZeroUsize,
    seed: NonZeroU64,
}

impl BbrConfig {
    /// The constants given: the initial and minimum windows, the precision
    /// of the clock's timers, the most datagrams the pacer lets go at once,
    /// and the seed of the random choices.
    ///
    /// The pacer's burst is what the pacing rate sends in two timer
    /// granularities, at least the initial window and at most
    /// `max_burst_datagrams` datagrams, the burst limit of
    /// [`TokenBucketPacer`](crate::pacing::TokenBucketPacer).
    ///
    /// # Errors
    ///
    /// - [`BbrConfigError::MaxBurstBelowInitialWindow`] if
    ///   `max_burst_datagrams` is fewer datagrams than the initial window.
    /// - [`BbrConfigError::ZeroSeed`] if `seed` is zero: the generator
    ///   would give only zeros.
    pub fn new(
        window: CongestionWindowConfig,
        timer_granularity: Duration,
        max_burst_datagrams: NonZeroUsize,
        seed: u64,
    ) -> Result<Self, BbrConfigError> {
        let initial_window_datagrams = window.initial_window().datagrams();
        ensure!(
            max_burst_datagrams.get() >= initial_window_datagrams,
            MaxBurstBelowInitialWindowSnafu {
                max_burst_datagrams,
                initial_window_datagrams,
            }
        );
        let seed = NonZeroU64::new(seed).context(ZeroSeedSnafu)?;
        Ok(Self {
            window,
            timer_granularity,
            max_burst_datagrams,
            seed,
        })
    }

    /// The defaults for a clock whose timers fire with a precision of
    /// `timer_granularity`: the windows of
    /// [`CongestionWindowConfig::RECOMMENDED`], a burst of at most
    /// [`DEFAULT_MAX_BURST_DATAGRAMS`](crate::pacing::DEFAULT_MAX_BURST_DATAGRAMS)
    /// and a fixed seed.
    pub const fn recommended(timer_granularity: Duration) -> Self {
        Self {
            window: CongestionWindowConfig::RECOMMENDED,
            timer_granularity,
            max_burst_datagrams: crate::pacing::DEFAULT_MAX_BURST_DATAGRAMS,
            seed: RECOMMENDED_SEED,
        }
    }

    /// The initial and minimum windows.
    pub const fn window(&self) -> CongestionWindowConfig {
        self.window
    }

    /// The precision of the clock's timers.
    pub const fn timer_granularity(&self) -> Duration {
        self.timer_granularity
    }

    /// The most datagrams the pacer lets go at once.
    pub const fn max_burst_datagrams(&self) -> NonZeroUsize {
        self.max_burst_datagrams
    }

    /// The seed of the random choices, above zero.
    pub const fn seed(&self) -> u64 {
        self.seed.get()
    }

    /// The same constants with another seed.
    pub(crate) const fn with_seed(self, seed: NonZeroU64) -> Self {
        Self { seed, ..self }
    }
}

/// A [`BbrConfig`] breaks a rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum BbrConfigError {
    /// The burst limit holds fewer datagrams than the initial window.
    #[snafu(display(
        "burst limit of {max_burst_datagrams} datagrams is below the initial window of {initial_window_datagrams}"
    ))]
    MaxBurstBelowInitialWindow {
        /// The rejected limit.
        max_burst_datagrams: NonZeroUsize,
        /// The datagrams of the initial window, above the limit.
        initial_window_datagrams: usize,
    },
    /// The seed of the random choices is zero.
    #[snafu(display("random seed is zero"))]
    ZeroSeed,
}

/// The state of [`Bbr`] in its state machine (§5.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BbrState {
    /// The sending rate doubles each round, until the bandwidth stops
    /// growing or losses are too high (§5.3.1).
    Startup,
    /// The queue Startup built drains (§5.3.2).
    Drain,
    /// Sending slower than the path delivers, to leave headroom
    /// (§5.3.3.1).
    ProbeBwDown,
    /// Sending as fast as the path delivers (§5.3.3.2).
    ProbeBwCruise,
    /// Refilling the pipe for one round before probing (§5.3.3.3).
    ProbeBwRefill,
    /// Sending faster than the path delivers, to probe for more bandwidth
    /// (§5.3.3.4).
    ProbeBwUp,
    /// Holding the data in flight low to measure the minimum RTT
    /// (§5.3.4).
    ProbeRtt,
}

impl BbrState {
    /// IsInAProbeBWState.
    const fn is_probe_bw(self) -> bool {
        matches!(
            self,
            Self::ProbeBwDown | Self::ProbeBwCruise | Self::ProbeBwRefill | Self::ProbeBwUp
        )
    }

    /// IsProbingBW.
    const fn is_probing_bw(self) -> bool {
        matches!(self, Self::Startup | Self::ProbeBwRefill | Self::ProbeBwUp)
    }

    /// `BBR.pacing_gain` in this state (§5.6.1).
    const fn pacing_gain(self) -> f64 {
        match self {
            Self::Startup => STARTUP_PACING_GAIN,
            Self::Drain => DRAIN_PACING_GAIN,
            Self::ProbeBwDown => PROBE_BW_DOWN_PACING_GAIN,
            Self::ProbeBwCruise | Self::ProbeBwRefill | Self::ProbeRtt => 1.0,
            Self::ProbeBwUp => PROBE_BW_UP_PACING_GAIN,
        }
    }

    /// `BBR.cwnd_gain` in this state (§5.6.1).
    const fn cwnd_gain(self) -> f64 {
        match self {
            Self::ProbeBwUp => PROBE_BW_UP_CWND_GAIN,
            Self::ProbeRtt => PROBE_RTT_CWND_GAIN,
            _ => DEFAULT_CWND_GAIN,
        }
    }
}

/// The delivery state of the link path when a packet was sealed (the
/// per-packet state of §4.1.2.1.2): what [`Bbr`] keeps for each packet in
/// flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BbrDeliverySnapshot<I>(DeliverySnapshot<I>);

/// Which loss episode a packet counted as lost belongs to: what [`Bbr`]
/// keeps for each batch of losses, to undo the episode if all its losses
/// turn out to be spurious (§5.5.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BbrLossEpisode(u64);

/// The BBRv3 congestion controller and pacer, with the default probe
/// timeout and ECN policies, those of [`NewReno`](super::new_reno::NewReno).
#[derive(Clone, Debug)]
pub struct Bbr<I> {
    config: BbrConfig,
    /// `C.SMSS`.
    max_datagram_size: usize,
    /// `C.cwnd`.
    cwnd: usize,
    /// `C.pacing_rate`, in bytes per second.
    pacing_rate: f64,
    /// `C.send_quantum`.
    send_quantum: usize,
    bucket: PacingBucket<I>,
    rate_sampler: DeliveryRateSampler<I>,
    state: BbrState,
    random: Xorshift64,
    /// Whether an ACK gave an RTT sample yet: the first one sets the
    /// initial pacing rate again from the smoothed RTT (§5.6.2).
    rtt_seen: bool,

    // rounds (§5.5.1)
    round_count: u64,
    round_start: bool,
    next_round_delivered: u64,
    rounds_since_probe_up: u64,
    /// Whether the window was full in this round and in the one before:
    /// `C.is_cwnd_limited` is either.
    cwnd_limited_this_round: bool,
    cwnd_limited_last_round: bool,
    idle_restart: bool,
    drain_start_round: u64,

    // the model (§2.9, §5.5)
    /// The two slots of the `BBR.max_bw` filter: the cycle of
    /// `cycle_count` and the one before.
    max_bw_slots: [f64; 2],
    cycle_count: u64,
    max_bw: f64,
    bw_shortterm: f64,
    bw: f64,
    min_rtt: Option<MinRtt<I>>,
    min_rtt_expired: bool,
    extra_acked: usize,
    extra_acked_filter: WindowedMax,
    extra_acked_interval_start: Option<I>,
    extra_acked_delivered: usize,
    max_inflight: usize,
    inflight_longterm: usize,
    inflight_shortterm: usize,
    bw_latest: f64,
    inflight_latest: usize,

    // congestion signals (§5.5.10)
    loss_round_delivered: u64,
    loss_round_start: bool,
    is_loss_in_round: bool,
    loss_events_in_round: u64,
    /// When the current loss recovery started; `None` outside one.
    recovery_start: Option<I>,
    /// The first ACK after persistent congestion keeps the minimum window
    /// if it arrives at the instant congestion was declared.
    persistent_congestion_at: Option<I>,

    // Startup (§2.13)
    full_bw_reached: bool,
    full_bw_now: bool,
    full_bw: f64,
    full_bw_count: u32,

    // ProbeBW (§2.14)
    is_bw_probe_stopping: bool,
    check_probe_loss: bool,
    bw_probe_up_acked: usize,
    probe_up_acked_per_inc: usize,
    bw_probe_up_rounds: u32,
    bw_probe_wait: Duration,
    cycle_stamp: Option<I>,
    prev_probe_too_high: bool,
    prev_probe_precautionary: bool,

    // ProbeRTT (§2.16)
    probe_rtt_done_stamp: Option<I>,
    probe_rtt_round_done: bool,
    probe_rtt_cwnd: usize,
    prior_cwnd: usize,

    // undo (§2.15)
    undo_state: Option<BbrState>,
    undo_bw_shortterm: f64,
    undo_inflight_shortterm: usize,
    undo_inflight_longterm: usize,
    loss_episode: LossEpisode,

    duplicate_initial_crypto_answered: bool,
}

/// `BBR.min_rtt` and `BBR.min_rtt_stamp`.
#[derive(Clone, Copy, Debug)]
struct MinRtt<I> {
    value: Duration,
    stamp: I,
}

/// The latest loss episode: from one SaveStateUponLoss to the next.
#[derive(Clone, Copy, Debug)]
struct LossEpisode {
    id: u64,
    /// The packets it counted as lost and not acknowledged since.
    outstanding: usize,
    /// Whether it can still be undone: not after a CE mark, nor twice.
    undoable: bool,
}

/// What one ACK gives the steps of UpdateOnACK.
#[derive(Clone, Copy, Debug)]
struct Ack<I> {
    now: I,
    /// `C.inflight`, after the ACK.
    bytes_in_flight: usize,
    rs: RateSample,
    /// `RS.rtt`.
    rtt: Option<Duration>,
}

/// The bucket of the pacer: the bytes the pacing rate has earned, up to
/// the burst limit.
#[derive(Clone, Copy, Debug)]
struct PacingBucket<I> {
    tokens: usize,
    /// The instant the tokens are counted up to, and the maximum datagram
    /// size of that refill; `None` before the first.
    refilled: Option<(I, usize)>,
}

/// A windowed max filter of three samples (Kathleen Nichols' algorithm,
/// §5.5.5), over a time counted in rounds.
#[derive(Clone, Copy, Debug)]
struct WindowedMax {
    samples: [(u64, usize); 3],
}

impl WindowedMax {
    const fn new() -> Self {
        Self {
            samples: [(0, 0); 3],
        }
    }

    /// Takes `value` at `time` and gives the maximum over the last
    /// `window`.
    fn update(&mut self, time: u64, value: usize, window: u64) -> usize {
        let sample = (time, value);
        let s = &mut self.samples;
        if value >= s[0].1 || time.saturating_sub(s[2].0) > window {
            *s = [sample; 3];
            return value;
        }
        if value >= s[1].1 {
            s[1] = sample;
            s[2] = sample;
        } else if value >= s[2].1 {
            s[2] = sample;
        }
        let elapsed = time.saturating_sub(s[0].0);
        if elapsed > window {
            s[0] = s[1];
            s[1] = s[2];
            s[2] = sample;
            if time.saturating_sub(s[0].0) > window {
                s[0] = s[1];
                s[1] = s[2];
                s[2] = sample;
            }
        } else if s[1].0 == s[0].0 && elapsed > window / 4 {
            s[1] = sample;
            s[2] = sample;
        } else if s[2].0 == s[1].0 && elapsed > window / 2 {
            s[2] = sample;
        }
        s[0].1
    }
}

/// A xorshift64 generator for the random choices of ProbeBW.
#[derive(Clone, Copy, Debug)]
struct Xorshift64(NonZeroU64);

impl Xorshift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        // invariant: xorshift maps a nonzero state to a nonzero state.
        self.0 = NonZeroU64::new(x).unwrap_or(RECOMMENDED_SEED);
        x
    }

    /// 0 or 1.
    fn bit(&mut self) -> u64 {
        self.next() >> 63
    }

    /// A fraction in `[0, 1)`.
    fn fraction(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

mod feedback;
mod model;
impl<I: Ord + Copy + Add<Duration, Output = I> + Sub<Output = Duration>> CongestionController<I>
    for Bbr<I>
{
    type SentState = BbrDeliverySnapshot<I>;
    type LossState = BbrLossEpisode;

    fn window(&self) -> usize {
        self.cwnd
    }

    /// HandleRestartFromIdle (§5.4.1) and OnPacketSent (§4.1.2.2). The
    /// window counts as full in this round when what it leaves is less
    /// than a maximum datagram.
    fn on_packet_sealed(&mut self, packet: &SealedPacket<I>) -> BbrDeliverySnapshot<I> {
        let in_flight_before = packet.bytes_in_flight.saturating_sub(packet.bytes);
        if packet.app_limited {
            self.rate_sampler.mark_app_limited(in_flight_before);
        }
        if in_flight_before == 0 && self.rate_sampler.is_app_limited() {
            self.idle_restart = true;
            self.extra_acked_interval_start = Some(packet.now);
            if self.state.is_probe_bw() {
                self.settle_bucket(packet.now);
                self.set_pacing_rate_with_gain(1.0);
            } else if self.state == BbrState::ProbeRtt {
                self.check_probe_rtt_done(packet.now);
            }
        }
        if self.cwnd.saturating_sub(packet.bytes_in_flight) < self.max_datagram_size {
            self.cwnd_limited_this_round = true;
        }
        BbrDeliverySnapshot(self.rate_sampler.on_sent(
            packet.bytes,
            packet.bytes_in_flight,
            packet.now,
        ))
    }

    /// The bytes count as delivered; once every packet the latest loss
    /// episode counted as lost has arrived, the episode is undone
    /// (§5.5.11.2) and its loss recovery ends. An earlier episode is not
    /// undone.
    fn on_spurious_loss(
        &mut self,
        loss: BbrLossEpisode,
        packets: impl Iterator<Item = SpuriouslyLostPacket<I>>,
        context: &CongestionContext<I>,
    ) {
        let (count, bytes) = packets.fold((0usize, 0usize), |(count, bytes), packet| {
            (count + 1, bytes.saturating_add(packet.bytes))
        });
        self.rate_sampler.on_spuriously_lost(bytes, context.now);
        let episode = &mut self.loss_episode;
        if episode.id != loss.0 || !episode.undoable {
            return;
        }
        episode.outstanding = episode.outstanding.saturating_sub(count);
        if episode.outstanding > 0 {
            return;
        }
        episode.undoable = false;
        self.recovery_start = None;
        self.handle_spurious_loss_detection();
    }

    /// Each CE mark counts as a lost maximum datagram, in `C.lost` and in
    /// the loss events of the round (§3.7: CE marks MUST be treated as
    /// congestion; the draft leaves the response open). The latest loss
    /// episode can no longer be undone.
    ///
    /// The marks counted are at most the datagrams in flight, and at least
    /// one: the peer reports the count, and one ACK can raise it by any
    /// amount, which would otherwise saturate `C.lost` and leave every
    /// later loss rate at zero.
    fn on_ce(&mut self, increase: u64, _reference_sent_at: I, context: &CongestionContext<I>) {
        let in_flight = context
            .bytes_in_flight
            .div_ceil(self.max_datagram_size.max(1))
            .max(1);
        let marks = usize::try_from(increase).map_or(in_flight, |marks| marks.min(in_flight));
        self.rate_sampler
            .on_lost(marks.saturating_mul(self.max_datagram_size));
        let mut saved = false;
        self.note_loss(u64::try_from(marks).unwrap_or(u64::MAX), &mut saved);
        self.loss_episode.undoable = false;
    }

    /// HandleLostPacket for each packet (§5.5.10.2); the first loss outside
    /// a loss recovery starts one, saving the state (OnEnterFastRecovery,
    /// §5.6.4.4).
    fn on_lost(
        &mut self,
        packets: impl Iterator<Item = InFlightPacket<I, BbrDeliverySnapshot<I>>>,
        context: &CongestionContext<I>,
    ) -> BbrLossEpisode {
        let mut saved = false;
        let mut count = 0usize;
        for packet in packets {
            if count == 0 && self.recovery_start.is_none() {
                self.save_state_upon_loss();
                saved = true;
                self.recovery_start = Some(context.now);
            }
            count += 1;
            self.rate_sampler.on_lost(packet.bytes);
            self.handle_lost_packet(&packet.sent_state.0, packet.bytes, context.now, &mut saved);
        }
        let episode = &mut self.loss_episode;
        if episode.undoable {
            episode.outstanding = episode.outstanding.saturating_add(count);
        }
        BbrLossEpisode(episode.id)
    }

    /// The retransmission timeout of §5.6.4.4 (OnEnterRTO): the window is
    /// saved and goes down to the minimum window (RFC 9002 §7.6.2), not
    /// to `C.inflight + 1`. The state of the batch's loss episode was
    /// already saved by [`on_lost`](CongestionController::on_lost), so the
    /// episode can still be undone.
    ///
    /// The loss recovery starts again at this instant, so that the ACK
    /// establishing persistent congestion does not end it and restore the
    /// saved window: it ends with the ACK of a packet sent afterwards.
    fn on_persistent_congestion(&mut self, context: &CongestionContext<I>) {
        self.save_cwnd();
        self.cwnd = self.config.window.minimum_bytes(self.max_datagram_size);
        self.recovery_start = Some(context.now);
        self.persistent_congestion_at = Some(context.now);
    }

    /// BBR sends no datagram beyond the window at a congestion event.
    fn wants_recovery_send(&mut self) -> bool {
        false
    }

    /// UpdateRateSample for each packet and UpdateOnACK (§5.2.3). The
    /// first ACK with an RTT sample sets the initial pacing rate again
    /// from the smoothed RTT (§5.6.2); `RS.rtt` is the latest RTT sample
    /// of the link path.
    fn on_acked(
        &mut self,
        packets: impl Iterator<Item = InFlightPacket<I, BbrDeliverySnapshot<I>>>,
        context: &CongestionContext<I>,
    ) {
        let now = context.now;
        let holds_minimum = self.persistent_congestion_at.take() == Some(now);
        let mut sample = RateSampleBuilder::new();
        let mut newest_sent_at = None;
        for packet in packets {
            self.rate_sampler
                .on_acked(&mut sample, &packet.sent_state.0, packet.bytes, now);
            newest_sent_at = newest_sent_at.max(Some(packet.sent_at));
        }
        let Some(rs) = self.rate_sampler.generate(sample, now, context.rtt.min) else {
            return;
        };
        if let Some(start) = self.recovery_start
            && newest_sent_at.is_some_and(|sent_at| sent_at > start)
        {
            // the loss recovery ends (§5.6.4.4)
            self.recovery_start = None;
            self.restore_cwnd();
        }
        self.settle_bucket(now);
        let rtt = context.rtt_sampled.then_some(context.rtt.latest);
        if rtt.is_some() && !core::mem::replace(&mut self.rtt_seen, true) {
            self.init_pacing_rate(context.rtt.smoothed);
        }
        let ack = Ack {
            now,
            bytes_in_flight: context.bytes_in_flight,
            rs,
            rtt,
        };
        self.update_model_and_state(&ack);
        // UpdateControlParameters
        self.set_pacing_rate_with_gain(self.state.pacing_gain());
        self.set_send_quantum();
        if holds_minimum {
            // Leaving ProbeRTT may have restored the saved window.
            self.cwnd = self.config.window.minimum_bytes(self.max_datagram_size);
        } else {
            self.set_cwnd(&ack.rs);
        }
    }

    fn on_removed(
        &mut self,
        _packets: impl Iterator<Item = RemovedPacket<BbrDeliverySnapshot<I>>>,
        _context: &CongestionContext<I>,
    ) {
    }

    /// As NewReno's: while the window is still the initial window of the
    /// old size, it becomes the initial window of the new one; a size that
    /// shrinks before the handshake is confirmed sets the window to the new
    /// initial window (RFC 9002 §7.2); otherwise only the minimum window
    /// changes.
    fn on_max_datagram_size_changed(
        &mut self,
        new: usize,
        handshake_confirmed: bool,
        _context: &CongestionContext<I>,
    ) {
        let old_initial = self.initial_cwnd();
        let shrinks = new < self.max_datagram_size;
        self.max_datagram_size = new;
        if self.cwnd == old_initial || (shrinks && !handshake_confirmed) {
            self.cwnd = self.initial_cwnd();
        } else {
            self.cwnd = self.cwnd.max(self.config.window.minimum_bytes(new));
        }
        self.set_send_quantum();
    }
}

/// A token bucket refilled at the pacing rate (§5.6.2) up to the burst
/// limit of [`BbrConfig::new`]; the window and RTT of the input are not
/// used.
///
/// The bucket is full at the first refill. A refill that earns less than a
/// byte keeps the time it covered for the next one. It holds nothing back
/// while it has a maximum datagram's worth; below that,
/// [`next_release`](Pacer::next_release) is when it will have it again.
impl<I: Ord + Copy + Add<Duration, Output = I> + Sub<Output = Duration>> Pacer<I> for Bbr<I> {
    fn next_release(&self) -> Option<I> {
        let (refilled_at, max_datagram_size) = self.bucket.refilled?;
        let wanted = max_datagram_size.min(self.bucket_capacity(max_datagram_size));
        let missing = wanted
            .checked_sub(self.bucket.tokens)
            .filter(|bytes| *bytes > 0)?;
        // the time to earn `missing` bytes, rounded up
        let nanos = (missing as f64 * 1e9 / self.pacing_rate).ceil();
        (nanos.is_finite() && nanos < u64::MAX as f64)
            .then(|| refilled_at + Duration::from_nanos(nanos as u64))
    }

    fn allowance(&self) -> usize {
        self.bucket.tokens
    }

    fn refill(&mut self, at: I, input: PacingInput) -> bool {
        let before = (self.bucket.tokens, self.next_release());
        self.earn(at, input.max_datagram_size);
        before != (self.bucket.tokens, self.next_release())
    }

    fn on_charged(&mut self, bytes: usize) {
        self.bucket.tokens = self.bucket.tokens.saturating_sub(bytes);
    }
}

impl<I> PtoPolicy<I> for Bbr<I> {
    fn on_duplicate_initial_crypto(&mut self) -> bool {
        !core::mem::replace(&mut self.duplicate_initial_crypto_answered, true)
    }
}

impl<I: Ord + Copy + Sub<Output = Duration>> EcnPolicy<I> for Bbr<I> {
    fn marking(&mut self, context: &EcnContext<I>) -> EcnMarking {
        ect0_testing_marking(context)
    }

    fn wants_revalidation(&mut self, _context: &EcnContext<I>) -> bool {
        false
    }
}

#[cfg(test)]
mod tests;
