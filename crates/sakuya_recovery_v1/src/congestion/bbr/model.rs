use super::*;

impl<I> Bbr<I> {
    /// A controller in Startup, with the initial window for
    /// `max_datagram_size` (OnInit, §5.2.1).
    ///
    /// Before an RTT sample the initial pacing rate assumes an RTT of
    /// 1 ms (§5.6.2).
    pub fn new(config: BbrConfig, max_datagram_size: usize) -> Self {
        let cwnd = config.window.initial_bytes(max_datagram_size);
        let mut bbr = Self {
            config,
            max_datagram_size,
            cwnd,
            pacing_rate: 0.0,
            send_quantum: 0,
            bucket: PacingBucket {
                tokens: 0,
                refilled: None,
            },
            rate_sampler: DeliveryRateSampler::new(),
            state: BbrState::Startup,
            random: Xorshift64(config.seed),
            rtt_seen: false,
            round_count: 0,
            round_start: false,
            next_round_delivered: 0,
            rounds_since_probe_up: 0,
            cwnd_limited_this_round: false,
            cwnd_limited_last_round: false,
            idle_restart: false,
            drain_start_round: 0,
            max_bw_slots: [0.0; 2],
            cycle_count: 0,
            max_bw: 0.0,
            bw_shortterm: f64::INFINITY,
            bw: 0.0,
            min_rtt: None,
            min_rtt_expired: false,
            extra_acked: 0,
            extra_acked_filter: WindowedMax::new(),
            extra_acked_interval_start: None,
            extra_acked_delivered: 0,
            max_inflight: cwnd,
            inflight_longterm: UNBOUNDED,
            inflight_shortterm: UNBOUNDED,
            bw_latest: 0.0,
            inflight_latest: 0,
            loss_round_delivered: 0,
            loss_round_start: false,
            is_loss_in_round: false,
            loss_events_in_round: 0,
            recovery_start: None,
            persistent_congestion_at: None,
            full_bw_reached: false,
            full_bw_now: false,
            full_bw: 0.0,
            full_bw_count: 0,
            is_bw_probe_stopping: false,
            check_probe_loss: false,
            bw_probe_up_acked: 0,
            probe_up_acked_per_inc: UNBOUNDED,
            bw_probe_up_rounds: 0,
            bw_probe_wait: Duration::ZERO,
            cycle_stamp: None,
            prev_probe_too_high: false,
            prev_probe_precautionary: false,
            probe_rtt_done_stamp: None,
            probe_rtt_round_done: false,
            probe_rtt_cwnd: UNBOUNDED,
            prior_cwnd: 0,
            undo_state: None,
            undo_bw_shortterm: 0.0,
            undo_inflight_shortterm: 0,
            undo_inflight_longterm: 0,
            loss_episode: LossEpisode {
                id: 0,
                outstanding: 0,
                undoable: false,
            },
            duplicate_initial_crypto_answered: false,
        };
        bbr.init_pacing_rate(Duration::from_millis(1));
        bbr
    }

    /// The state in the state machine.
    pub const fn state(&self) -> BbrState {
        self.state
    }

    /// The pacing rate, in bytes per second.
    pub const fn pacing_rate(&self) -> f64 {
        self.pacing_rate
    }

    /// The send quantum `C.send_quantum`, in bytes (§5.6.3): the offload
    /// budget of the window's quantization budget. The pacer's burst limit
    /// does not follow it.
    pub const fn send_quantum(&self) -> usize {
        self.send_quantum
    }

    /// The estimated maximum bandwidth `BBR.max_bw`, in bytes per second;
    /// zero before the first sample.
    pub const fn max_bw(&self) -> f64 {
        self.max_bw
    }

    /// The estimated minimum RTT `BBR.min_rtt`; `None` before the first
    /// sample.
    pub fn min_rtt(&self) -> Option<Duration> {
        self.min_rtt.as_ref().map(|min_rtt| min_rtt.value)
    }

    /// `C.InitialCwnd`.
    pub(super) fn initial_cwnd(&self) -> usize {
        self.config.window.initial_bytes(self.max_datagram_size)
    }

    /// `BBR.MinPipeCwnd`.
    fn min_pipe_cwnd(&self) -> usize {
        MIN_PIPE_CWND_DATAGRAMS.saturating_mul(self.max_datagram_size)
    }

    /// InitPacingRate (§5.6.2) for a smoothed RTT of `smoothed_rtt`.
    pub(super) fn init_pacing_rate(&mut self, smoothed_rtt: Duration) {
        let smoothed_rtt = smoothed_rtt.max(Duration::from_nanos(1)).as_secs_f64();
        let nominal_bandwidth = self.initial_cwnd() as f64 / smoothed_rtt;
        self.pacing_rate = STARTUP_PACING_GAIN * nominal_bandwidth;
        self.set_send_quantum();
    }

    /// SetPacingRateWithGain (§5.6.2). A rate of zero is not taken: it
    /// would never release anything.
    pub(super) fn set_pacing_rate_with_gain(&mut self, pacing_gain: f64) {
        let rate = pacing_gain * self.bw * (100.0 - PACING_MARGIN_PERCENT) / 100.0;
        if rate > 0.0 && (self.full_bw_reached || rate > self.pacing_rate) {
            self.pacing_rate = rate;
        }
    }

    /// SetSendQuantum (§5.6.3).
    pub(super) fn set_send_quantum(&mut self) {
        let interval = SEND_QUANTUM_INTERVAL.as_secs_f64();
        self.send_quantum = ((self.pacing_rate * interval) as usize)
            .min(MAX_SEND_QUANTUM)
            .max(self.max_datagram_size.saturating_mul(2));
    }

    /// The bucket's capacity, for a refill with `max_datagram_size`: what
    /// the pacing rate sends in two timer granularities, at least the
    /// initial window and at most the configured burst, as the burst limit
    /// of [`TokenBucketPacer`](crate::pacing::TokenBucketPacer) (RFC 9002
    /// §7.7: bursts SHOULD stay within the initial window, and MAY be
    /// larger where the path is known to absorb them).
    pub(super) fn bucket_capacity(&self, max_datagram_size: usize) -> usize {
        let two_granularities = self.config.timer_granularity.saturating_mul(2);
        let from_rate = (self.pacing_rate * two_granularities.as_secs_f64()) as usize;
        from_rate
            .max(self.config.window.initial_bytes(max_datagram_size))
            .min(
                self.config
                    .max_burst_datagrams
                    .get()
                    .saturating_mul(max_datagram_size),
            )
    }

    /// `C.is_cwnd_limited`.
    pub(super) const fn is_cwnd_limited(&self) -> bool {
        self.cwnd_limited_this_round || self.cwnd_limited_last_round
    }

    /// BDPMultiple (§5.6.4.2) for the bandwidth `bw`.
    pub(super) fn bdp_multiple(&self, bw: f64, gain: f64) -> usize {
        match &self.min_rtt {
            None => self.initial_cwnd(),
            Some(min_rtt) => (gain * bw * min_rtt.value.as_secs_f64()) as usize,
        }
    }

    /// `BBR.bdp`: zero before the first RTT sample.
    pub(super) fn bdp(&self) -> usize {
        self.min_rtt.as_ref().map_or(0, |min_rtt| {
            (self.bw * min_rtt.value.as_secs_f64()) as usize
        })
    }

    /// QuantizationBudget (§5.6.4.2), with the QUIC offload budget of
    /// §5.5.8.2.
    fn quantization_budget(&self, inflight_cap: usize) -> usize {
        let cap = inflight_cap
            .max(self.send_quantum)
            .max(self.min_pipe_cwnd());
        if self.state == BbrState::ProbeBwUp {
            cap.saturating_add(self.max_datagram_size.saturating_mul(2))
        } else {
            cap
        }
    }

    /// Inflight (§5.6.4.2) for the bandwidth `bw`.
    pub(super) fn inflight(&self, bw: f64, gain: f64) -> usize {
        self.quantization_budget(self.bdp_multiple(bw, gain))
    }

    /// TargetInflight (§5.3.3.8.3).
    pub(super) fn target_inflight(&self) -> usize {
        self.bdp().min(self.cwnd)
    }

    /// InflightWithHeadroom (§5.3.3.9).
    pub(super) fn inflight_with_headroom(&self) -> usize {
        if self.inflight_longterm == UNBOUNDED {
            return UNBOUNDED;
        }
        let headroom =
            ((HEADROOM * self.inflight_longterm as f64) as usize).max(self.max_datagram_size);
        self.inflight_longterm
            .saturating_sub(headroom)
            .max(self.min_pipe_cwnd())
    }

    /// ProbeRTTCwnd (§5.6.4.5).
    pub(super) fn probe_rtt_cwnd(&self) -> usize {
        self.bdp_multiple(self.bw, PROBE_RTT_CWND_GAIN)
            .min(self.probe_rtt_cwnd)
            .max(self.min_pipe_cwnd())
    }

    /// SaveCwnd (§5.6.4.4).
    pub(super) fn save_cwnd(&mut self) {
        if self.recovery_start.is_none() && self.state != BbrState::ProbeRtt {
            self.prior_cwnd = self.cwnd;
        } else {
            self.prior_cwnd = self.prior_cwnd.max(self.cwnd);
        }
    }

    /// RestoreCwnd (§5.6.4.4).
    pub(super) fn restore_cwnd(&mut self) {
        self.cwnd = self.cwnd.max(self.prior_cwnd);
    }

    /// SaveStateUponLoss (§5.5.11.1): a new loss episode starts.
    pub(super) fn save_state_upon_loss(&mut self) {
        self.save_cwnd();
        self.undo_state = None;
        self.undo_bw_shortterm = self.bw_shortterm;
        self.undo_inflight_shortterm = self.inflight_shortterm;
        self.undo_inflight_longterm = self.inflight_longterm;
        self.loss_episode = LossEpisode {
            id: self.loss_episode.id.wrapping_add(1),
            outstanding: 0,
            // A CE signal already in this loss round still contributes to
            // the next model update, even if this ACK starts fast recovery.
            undoable: !self.is_loss_in_round || self.loss_episode.undoable,
        };
    }

    /// NoteLoss (§5.5.10.2) for `events` losses; `saved` tells whether
    /// this batch already saved the state.
    pub(super) fn note_loss(&mut self, events: u64, saved: &mut bool) {
        if !self.is_loss_in_round {
            self.loss_round_delivered = self.rate_sampler.delivered();
            if !*saved {
                self.save_state_upon_loss();
                *saved = true;
            }
        }
        self.is_loss_in_round = true;
        self.loss_events_in_round = self.loss_events_in_round.saturating_add(events);
    }

    /// EnterStartup (§5.3.1.1).
    pub(super) fn enter_startup(&mut self) {
        self.state = BbrState::Startup;
    }

    /// EnterDrain (§5.3.2).
    pub(super) fn enter_drain(&mut self) {
        self.state = BbrState::Drain;
        self.drain_start_round = self.round_count;
    }

    /// StartRound (§5.5.1).
    pub(super) fn start_round(&mut self) {
        self.next_round_delivered = self.rate_sampler.delivered();
    }

    /// StartProbeBW_CRUISE (§5.3.3.9).
    pub(super) fn start_probe_bw_cruise(&mut self) {
        self.state = BbrState::ProbeBwCruise;
    }

    /// StartProbeBW_REFILL (§5.3.3.9).
    pub(super) fn start_probe_bw_refill(&mut self) {
        self.reset_short_term_model();
        self.bw_probe_up_rounds = 0;
        self.bw_probe_up_acked = 0;
        self.prev_probe_precautionary = false;
        self.is_bw_probe_stopping = false;
        self.start_round();
        self.state = BbrState::ProbeBwRefill;
    }

    /// StartProbeBW_UP (§5.3.3.9).
    pub(super) fn start_probe_bw_up(&mut self, rs: &RateSample) {
        self.start_round();
        self.reset_full_bw();
        self.full_bw = rs.delivery_rate;
        self.state = BbrState::ProbeBwUp;
        self.raise_inflight_longterm_slope();
    }

    /// PickProbeWait (§5.3.3.8.3).
    pub(super) fn pick_probe_wait(&mut self) {
        self.rounds_since_probe_up = self.random.bit();
        self.bw_probe_wait =
            PROBE_WAIT_BASE.saturating_add(Duration::from_secs_f64(self.random.fraction()));
    }

    /// IsRenoCoexistenceProbeTime (§5.3.3.8.3), with TargetInflight in
    /// maximum datagrams.
    pub(super) fn is_reno_coexistence_probe_time(&self) -> bool {
        let reno_rounds = self
            .target_inflight()
            .checked_div(self.max_datagram_size)
            .unwrap_or(0) as u64;
        self.rounds_since_probe_up >= reno_rounds.min(RENO_ROUNDS_BOUND)
    }

    /// RaiseInflightLongtermSlope (§5.3.3.9).
    fn raise_inflight_longterm_slope(&mut self) {
        let growth_this_round = 1usize << self.bw_probe_up_rounds;
        self.bw_probe_up_rounds = (self.bw_probe_up_rounds + 1).min(PROBE_UP_ROUNDS_BOUND);
        self.probe_up_acked_per_inc = (self.cwnd / growth_this_round).max(self.max_datagram_size);
    }

    /// ProbeInflightLongtermUpward (§5.3.3.9).
    pub(super) fn probe_inflight_longterm_upward(&mut self, rs: &RateSample) {
        if !self.is_cwnd_limited() || self.cwnd < self.inflight_longterm {
            return;
        }
        self.bw_probe_up_acked = self.bw_probe_up_acked.saturating_add(rs.newly_acked);
        if self.bw_probe_up_acked >= self.probe_up_acked_per_inc
            && let Some(delta) = self
                .bw_probe_up_acked
                .checked_div(self.probe_up_acked_per_inc)
        {
            self.bw_probe_up_acked -= delta * self.probe_up_acked_per_inc;
            self.inflight_longterm = self
                .inflight_longterm
                .saturating_add(delta.saturating_mul(self.max_datagram_size));
        }
        if self.round_start {
            self.raise_inflight_longterm_slope();
        }
    }

    /// ResetCongestionSignals (§5.5.10.3).
    pub(super) fn reset_congestion_signals(&mut self) {
        self.is_loss_in_round = false;
        self.loss_events_in_round = 0;
        self.bw_latest = 0.0;
        self.inflight_latest = 0;
    }

    /// ResetShortTermModel (§5.5.10.3).
    pub(super) fn reset_short_term_model(&mut self) {
        self.bw_shortterm = f64::INFINITY;
        self.inflight_shortterm = UNBOUNDED;
    }

    /// ResetFullBW (§5.3.1.2).
    pub(super) fn reset_full_bw(&mut self) {
        self.full_bw = 0.0;
        self.full_bw_count = 0;
        self.full_bw_now = false;
    }

    /// The slot of the `BBR.max_bw` filter for `BBR.cycle_count`.
    pub(super) const fn max_bw_slot(&self) -> usize {
        (self.cycle_count % 2) as usize
    }

    /// AdvanceMaxBwFilter (§5.5.6): the slot of two cycles ago is
    /// forgotten.
    pub(super) fn advance_max_bw_filter(&mut self) {
        self.cycle_count = self.cycle_count.wrapping_add(1);
        let slot = self.max_bw_slot();
        self.max_bw_slots[slot] = 0.0;
        self.max_bw = self.max_bw_slots[0].max(self.max_bw_slots[1]);
    }

    /// AdaptLowerBoundsFromCongestion (§5.5.10.3).
    pub(super) fn adapt_lower_bounds_from_congestion(&mut self) {
        if self.state.is_probing_bw() || !self.is_loss_in_round {
            return;
        }
        // InitLowerBounds
        if self.bw_shortterm.is_infinite() {
            self.bw_shortterm = self.max_bw;
        }
        if self.inflight_shortterm == UNBOUNDED {
            self.inflight_shortterm = self.cwnd;
        }
        // LossLowerBounds
        self.bw_shortterm = self.bw_latest.max(BETA * self.bw_shortterm);
        self.inflight_shortterm = self
            .inflight_latest
            .max((BETA * self.inflight_shortterm as f64) as usize);
    }

    /// IsInflightTooHigh (§5.5.10.2); QUIC has selective acknowledgments.
    pub(super) fn is_inflight_too_high(lost: usize, tx_in_flight: usize) -> bool {
        lost as f64 > tx_in_flight as f64 * LOSS_THRESH
    }

    /// InflightAtLoss (§5.5.10.2) for a packet of `bytes` sent with
    /// `tx_in_flight` in flight, `lost` lost since.
    pub(super) fn inflight_at_loss(bytes: usize, tx_in_flight: usize, lost: usize) -> usize {
        let inflight_prev = tx_in_flight.saturating_sub(bytes);
        let lost_prev = lost.saturating_sub(bytes);
        let lost_prefix =
            (LOSS_THRESH * inflight_prev as f64 - lost_prev as f64) / (1.0 - LOSS_THRESH);
        inflight_prev.saturating_add(lost_prefix.max(0.0) as usize)
    }

    /// BoundBWForModel (§5.5.10.3).
    pub(super) fn bound_bw_for_model(&mut self) {
        self.bw = self.max_bw.min(self.bw_shortterm);
    }

    /// SetCwnd (§5.6.4.6), with UpdateMaxInflight, BoundCwndForProbeRTT
    /// and BoundCwndForModel.
    pub(super) fn set_cwnd(&mut self, rs: &RateSample) {
        let inflight_cap = self
            .bdp_multiple(self.bw, self.state.cwnd_gain())
            .saturating_add(self.extra_acked);
        self.max_inflight = self.quantization_budget(inflight_cap);
        if self.full_bw_reached {
            self.cwnd = self
                .cwnd
                .saturating_add(rs.newly_acked)
                .min(self.max_inflight);
        } else if self.cwnd < self.max_inflight
            || self.rate_sampler.delivered()
                < super::super::delivery_rate::total(self.initial_cwnd())
        {
            self.cwnd = self.cwnd.saturating_add(rs.newly_acked);
        }
        self.cwnd = self.cwnd.max(self.min_pipe_cwnd());
        if self.state == BbrState::ProbeRtt {
            self.cwnd = self.cwnd.min(self.probe_rtt_cwnd());
        }
        let cap = if self.state.is_probe_bw() && self.state != BbrState::ProbeBwCruise {
            self.inflight_longterm
        } else if matches!(self.state, BbrState::ProbeRtt | BbrState::ProbeBwCruise) {
            self.inflight_with_headroom()
        } else {
            UNBOUNDED
        };
        let cap = cap.min(self.inflight_shortterm).max(self.min_pipe_cwnd());
        self.cwnd = self.cwnd.min(cap);
    }
}
