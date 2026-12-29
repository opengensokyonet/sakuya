use super::*;

impl<I: Ord + Copy + Add<Duration, Output = I> + Sub<Output = Duration>> Bbr<I> {
    /// Earns the tokens of the pacing rate up to `at`, for refills with
    /// `max_datagram_size`. The first refill fills the bucket; one that
    /// earns less than a byte keeps the time it covered for the next.
    pub(super) fn earn(&mut self, at: I, max_datagram_size: usize) {
        let capacity = self.bucket_capacity(max_datagram_size);
        let Some((refilled_at, _)) = self.bucket.refilled else {
            self.bucket = PacingBucket {
                tokens: capacity,
                refilled: Some((at, max_datagram_size)),
            };
            return;
        };
        let elapsed = checked_duration_since(at, refilled_at).unwrap_or(Duration::ZERO);
        let earned = (elapsed.as_secs_f64() * self.pacing_rate) as usize;
        self.bucket.tokens = self.bucket.tokens.saturating_add(earned).min(capacity);
        let refilled_at = if earned == 0 { refilled_at } else { at };
        self.bucket.refilled = Some((refilled_at, max_datagram_size));
    }

    /// Earns the tokens up to `at` at the current rate, before the rate
    /// changes; nothing before the first refill.
    pub(super) fn settle_bucket(&mut self, at: I) {
        if let Some((_, max_datagram_size)) = self.bucket.refilled {
            self.earn(at, max_datagram_size);
        }
    }

    /// HasElapsedInPhase (§5.3.3.9).
    fn has_elapsed_in_phase(&self, interval: Duration, now: I) -> bool {
        self.cycle_stamp
            .is_some_and(|cycle_stamp| now > cycle_stamp + interval)
    }

    /// StartProbeBW_DOWN (§5.3.3.9); EnterProbeBW is the same, the window
    /// gain following the state.
    fn start_probe_bw_down(&mut self, now: I) {
        self.reset_congestion_signals();
        self.probe_up_acked_per_inc = UNBOUNDED;
        self.pick_probe_wait();
        self.cycle_stamp = Some(now);
        self.is_bw_probe_stopping = true;
        self.start_round();
        self.state = BbrState::ProbeBwDown;
    }

    /// IsTimeToProbeBW (§5.3.3.8.3).
    fn is_time_to_probe_bw(&mut self, now: I) -> bool {
        if self.has_elapsed_in_phase(self.bw_probe_wait, now)
            || self.is_reno_coexistence_probe_time()
        {
            self.start_probe_bw_refill();
            return true;
        }
        false
    }

    /// IsTimeToCruise (§5.3.3.9).
    fn is_time_to_cruise(&self, bytes_in_flight: usize) -> bool {
        bytes_in_flight <= self.inflight_with_headroom()
            && bytes_in_flight <= self.inflight(self.max_bw, 1.0)
    }

    /// IsTimeToGoDown (§5.3.3.9).
    fn is_time_to_go_down(&mut self, ack: &Ack<I>) -> bool {
        if self.prev_probe_too_high && ack.bytes_in_flight >= self.inflight_longterm {
            self.prev_probe_precautionary = true;
            return true;
        }
        if self.is_cwnd_limited() && self.cwnd >= self.inflight_longterm {
            self.reset_full_bw();
            self.full_bw = ack.rs.delivery_rate;
        } else if self.full_bw_now {
            return true;
        }
        false
    }

    /// HandleInflightTooHigh (§5.5.10.2).
    fn handle_inflight_too_high(&mut self, tx_in_flight: usize, is_app_limited: bool, now: I) {
        self.prev_probe_too_high = true;
        self.check_probe_loss = false;
        if !is_app_limited {
            self.inflight_longterm =
                tx_in_flight.max((self.target_inflight() as f64 * BETA) as usize);
        }
        if self.state == BbrState::ProbeBwUp {
            self.undo_state = Some(BbrState::ProbeBwUp);
            self.start_probe_bw_down(now);
        }
    }

    /// HandleLostPacket (§5.5.10.2) for a packet of `bytes`; `C.lost`
    /// already counts it.
    pub(super) fn handle_lost_packet(
        &mut self,
        snapshot: &DeliverySnapshot<I>,
        bytes: usize,
        now: I,
        saved: &mut bool,
    ) {
        self.note_loss(1, saved);
        if !self.check_probe_loss {
            return;
        }
        let lost = volume(self.rate_sampler.lost().saturating_sub(snapshot.lost));
        if Self::is_inflight_too_high(lost, snapshot.tx_in_flight) {
            let inflight_at_loss = Self::inflight_at_loss(bytes, snapshot.tx_in_flight, lost);
            self.handle_inflight_too_high(inflight_at_loss, snapshot.is_app_limited, now);
        }
    }

    /// HandleSpuriousLossDetection (§5.5.11.2).
    pub(super) fn handle_spurious_loss_detection(&mut self) {
        self.restore_cwnd();
        self.is_loss_in_round = false;
        self.loss_events_in_round = 0;
        self.reset_full_bw();
        self.bw_shortterm = self.bw_shortterm.max(self.undo_bw_shortterm);
        self.inflight_shortterm = self.inflight_shortterm.max(self.undo_inflight_shortterm);
        self.inflight_longterm = self.inflight_longterm.max(self.undo_inflight_longterm);
        match self.undo_state {
            Some(BbrState::Startup) if self.state != BbrState::Startup => {
                self.full_bw_reached = false;
                if self.state != BbrState::ProbeRtt {
                    self.enter_startup();
                }
            }
            Some(BbrState::ProbeBwUp)
                if !matches!(self.state, BbrState::ProbeBwUp | BbrState::ProbeRtt) =>
            {
                self.start_probe_bw_refill();
            }
            _ => {}
        }
        self.undo_state = None;
    }

    /// CheckProbeRTTDone (§5.3.4.3), with ExitProbeRTT (§5.3.4.4).
    pub(super) fn check_probe_rtt_done(&mut self, now: I) {
        if !self
            .probe_rtt_done_stamp
            .is_some_and(|done_stamp| now > done_stamp)
        {
            return;
        }
        // schedule the next ProbeRTT
        if let Some(min_rtt) = self.min_rtt.as_mut() {
            min_rtt.stamp = now;
        }
        self.restore_cwnd();
        self.reset_short_term_model();
        if self.full_bw_reached {
            self.start_probe_bw_down(now);
            self.start_probe_bw_cruise();
        } else {
            self.enter_startup();
        }
    }

    /// UpdateModelAndState (§5.2.3).
    pub(super) fn update_model_and_state(&mut self, ack: &Ack<I>) {
        let rs = &ack.rs;
        // UpdateLatestDeliverySignals
        self.loss_round_start = false;
        self.bw_latest = self.bw_latest.max(rs.delivery_rate);
        self.inflight_latest = self.inflight_latest.max(rs.delivered);
        if rs.prior_delivered >= self.loss_round_delivered {
            self.loss_round_delivered = self.rate_sampler.delivered();
            self.loss_round_start = true;
        }
        self.update_congestion_signals(rs);
        self.update_ack_aggregation(ack);
        self.check_full_bw_reached(rs);
        // CheckStartupDone
        self.check_startup_high_loss(rs);
        if self.state == BbrState::Startup && self.full_bw_reached {
            self.enter_drain();
        }
        // CheckDrainDone
        if self.state == BbrState::Drain
            && (ack.bytes_in_flight <= self.inflight(self.bw, 1.0)
                || self.round_count > self.drain_start_round.saturating_add(3))
        {
            self.start_probe_bw_down(ack.now);
        }
        self.update_probe_bw_cycle_phase(ack);
        self.update_min_rtt(ack);
        self.check_probe_rtt(ack);
        // AdvanceLatestDeliverySignals
        if self.loss_round_start {
            self.bw_latest = rs.delivery_rate;
            self.inflight_latest = rs.delivered;
            self.loss_events_in_round = 0;
        }
        self.bound_bw_for_model();
    }

    /// UpdateCongestionSignals (§5.5.10.3), with UpdateMaxBw (§5.5.5) and
    /// UpdateRound (§5.5.1).
    fn update_congestion_signals(&mut self, rs: &RateSample) {
        if rs.prior_delivered >= self.next_round_delivered {
            self.start_round();
            self.round_count = self.round_count.saturating_add(1);
            self.rounds_since_probe_up = self.rounds_since_probe_up.saturating_add(1);
            self.round_start = true;
            self.cwnd_limited_last_round = self.cwnd_limited_this_round;
            self.cwnd_limited_this_round = false;
        } else {
            self.round_start = false;
        }
        if rs.delivery_rate > 0.0 && (rs.delivery_rate >= self.max_bw || !rs.is_app_limited) {
            let slot = self.max_bw_slot();
            self.max_bw_slots[slot] = self.max_bw_slots[slot].max(rs.delivery_rate);
            self.max_bw = self.max_bw_slots[0].max(self.max_bw_slots[1]);
        }
        if !self.loss_round_start {
            return;
        }
        self.adapt_lower_bounds_from_congestion();
        self.is_loss_in_round = false;
    }

    /// UpdateACKAggregation (§5.5.9).
    fn update_ack_aggregation(&mut self, ack: &Ack<I>) {
        let interval = self
            .extra_acked_interval_start
            .and_then(|start| checked_duration_since(ack.now, start))
            .unwrap_or(Duration::ZERO);
        let mut expected_delivered = (self.bw * interval.as_secs_f64()) as usize;
        if self.extra_acked_delivered <= expected_delivered {
            self.extra_acked_delivered = 0;
            self.extra_acked_interval_start = Some(ack.now);
            expected_delivered = 0;
        }
        self.extra_acked_delivered = self
            .extra_acked_delivered
            .saturating_add(ack.rs.newly_acked);
        let extra = self
            .extra_acked_delivered
            .saturating_sub(expected_delivered)
            .min(self.cwnd);
        let filter_len = if self.full_bw_reached {
            EXTRA_ACKED_FILTER_LEN
        } else {
            1
        };
        self.extra_acked = self
            .extra_acked_filter
            .update(self.round_count, extra, filter_len);
    }

    /// CheckFullBWReached (§5.3.1.2).
    fn check_full_bw_reached(&mut self, rs: &RateSample) {
        if self.full_bw_now || !self.round_start || rs.is_app_limited {
            return;
        }
        if rs.delivery_rate >= self.full_bw * FULL_BW_GROWTH {
            self.reset_full_bw();
            self.full_bw = rs.delivery_rate;
            return;
        }
        self.full_bw_count += 1;
        self.full_bw_now = self.full_bw_count >= FULL_BW_ROUNDS;
        if self.full_bw_now {
            self.full_bw_reached = true;
        }
    }

    /// CheckStartupHighLoss (§5.3.1.3).
    fn check_startup_high_loss(&mut self, rs: &RateSample) {
        if self.full_bw_reached || !self.loss_round_start || self.recovery_start.is_none() {
            return;
        }
        if self.loss_events_in_round < STARTUP_FULL_LOSS_COUNT {
            return;
        }
        if !Self::is_inflight_too_high(rs.lost, rs.tx_in_flight) {
            return;
        }
        self.undo_state = Some(BbrState::Startup);
        self.full_bw_reached = true;
        self.inflight_longterm = self.bdp().max(self.inflight_latest);
    }

    /// UpdateProbeBWCyclePhase (§5.3.3.9).
    fn update_probe_bw_cycle_phase(&mut self, ack: &Ack<I>) {
        if !self.full_bw_reached || self.adapt_long_term_model(&ack.rs) {
            return;
        }
        match self.state {
            BbrState::ProbeBwDown => {
                if self.is_time_to_probe_bw(ack.now) {
                    return;
                }
                if self.is_time_to_cruise(ack.bytes_in_flight) {
                    self.start_probe_bw_cruise();
                }
            }
            BbrState::ProbeBwCruise => {
                self.is_time_to_probe_bw(ack.now);
            }
            BbrState::ProbeBwRefill => {
                // after one round of REFILL, start UP
                if self.round_start {
                    self.check_probe_loss = true;
                    self.start_probe_bw_up(&ack.rs);
                }
            }
            BbrState::ProbeBwUp => {
                if self.is_time_to_go_down(ack) {
                    self.prev_probe_too_high = false;
                    self.start_probe_bw_down(ack.now);
                }
            }
            BbrState::Startup | BbrState::Drain | BbrState::ProbeRtt => {}
        }
    }

    /// AdaptLongTermModel (§5.3.3.9): whether it decided a transition.
    fn adapt_long_term_model(&mut self, rs: &RateSample) -> bool {
        if self.is_bw_probe_stopping && self.round_start {
            // the end of the samples from the bandwidth probe
            self.check_probe_loss = false;
            self.is_bw_probe_stopping = false;
            if self.state.is_probe_bw() && !rs.is_app_limited {
                self.advance_max_bw_filter();
            }
            if self.state.is_probe_bw()
                && self.prev_probe_precautionary
                && !self.prev_probe_too_high
            {
                self.start_probe_bw_refill();
                return true;
            }
        }
        if !Self::is_inflight_too_high(rs.lost, rs.tx_in_flight) {
            if self.inflight_longterm == UNBOUNDED {
                return false;
            }
            if rs.tx_in_flight > self.inflight_longterm {
                self.inflight_longterm = rs.tx_in_flight;
            }
            if self.state == BbrState::ProbeBwUp {
                self.probe_inflight_longterm_upward(rs);
            }
        }
        false
    }

    /// UpdateMinRTT (§5.3.4.3).
    fn update_min_rtt(&mut self, ack: &Ack<I>) {
        self.min_rtt_expired = self
            .min_rtt
            .is_some_and(|min_rtt| ack.now > min_rtt.stamp + MIN_RTT_FILTER_LEN);
        if self.min_rtt_expired {
            self.probe_rtt_cwnd = self.bdp_multiple(self.bw, PROBE_RTT_CWND_GAIN);
        }
        if let Some(rtt) = ack.rtt
            && (self.min_rtt_expired || self.min_rtt.is_none_or(|min_rtt| rtt < min_rtt.value))
        {
            self.min_rtt = Some(MinRtt {
                value: rtt,
                stamp: ack.now,
            });
        }
    }

    /// CheckProbeRTT (§5.3.4.3), with HandleProbeRTT.
    fn check_probe_rtt(&mut self, ack: &Ack<I>) {
        if self.state != BbrState::ProbeRtt && self.min_rtt_expired && !self.idle_restart {
            self.save_cwnd();
            self.state = BbrState::ProbeRtt;
            self.probe_rtt_done_stamp = None;
            self.is_bw_probe_stopping = true;
            self.start_round();
        }
        if self.state == BbrState::ProbeRtt {
            // ignore the low rate samples of ProbeRTT
            self.rate_sampler.mark_app_limited(ack.bytes_in_flight);
            if self.probe_rtt_done_stamp.is_none() && ack.bytes_in_flight <= self.probe_rtt_cwnd() {
                // wait for at least ProbeRTTDuration and one round
                self.probe_rtt_done_stamp = Some(ack.now + PROBE_RTT_DURATION);
                self.probe_rtt_round_done = false;
                self.start_round();
            } else if self.probe_rtt_done_stamp.is_some() {
                if self.round_start {
                    self.probe_rtt_round_done = true;
                }
                if self.probe_rtt_round_done {
                    self.check_probe_rtt_done(ack.now);
                }
            }
        }
        if ack.rs.delivered > 0 {
            self.idle_restart = false;
        }
    }
}
