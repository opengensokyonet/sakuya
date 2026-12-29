use super::*;

// ---- the planner ----

/// The least room blocked content needs, for each flight class and for a
/// blocked PATH_CHALLENGE, and the least size of a blocked path MTU probe;
/// whether a STREAM waits for pacing, and the least room of
/// [`FlightClass::InFlight`] that would carry all a STREAM waiting for the
/// window could write in one supply.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Thresholds {
    pub(super) stream_waits_for_pacing: bool,
    pub(super) stream_waits_for_window: Option<usize>,
    pub(super) ack_only: Option<usize>,
    pub(super) in_flight: Option<usize>,
    path_challenge: Option<usize>,
    pub(super) pmtu_probe: Option<usize>,
}

pub(super) fn add_least(slot: &mut Option<usize>, need: usize) {
    *slot = Some(slot.map_or(need, |least| least.min(need)));
}

impl Thresholds {
    pub(super) fn add(&mut self, limit: DatagramRoomLimit, need: usize) {
        let slot = match limit {
            DatagramRoomLimit::Class(FlightClass::AckOnly) => &mut self.ack_only,
            DatagramRoomLimit::Class(FlightClass::InFlight) => &mut self.in_flight,
            DatagramRoomLimit::PathChallenge => &mut self.path_challenge,
        };
        add_least(slot, need);
    }

    pub(super) fn add_pmtu_probe(&mut self, size: usize) {
        add_least(&mut self.pmtu_probe, size);
    }

    /// What `found` of the STREAMs leaves, in packets that take `overhead`
    /// beyond their frames.
    pub(super) fn add_streams(&mut self, found: &StreamsFound, overhead: usize) {
        self.stream_waits_for_pacing |= found.waits_for_pacing;
        self.add_whole(found.least_whole, overhead);
        if let Some(min) = found.least_unfit {
            self.add(
                DatagramRoomLimit::Class(FlightClass::InFlight),
                overhead + min,
            );
        }
    }

    /// A STREAM waits for the window that could write all it has in a frame
    /// of `whole` bytes, if one does.
    pub(super) fn add_whole(&mut self, whole: Option<usize>, overhead: usize) {
        if let Some(whole) = whole {
            add_least(
                &mut self.stream_waits_for_window,
                whole.saturating_add(overhead),
            );
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        !self.stream_waits_for_pacing
            && self.stream_waits_for_window.is_none()
            && self.ack_only.is_none()
            && self.in_flight.is_none()
            && self.path_challenge.is_none()
            && self.pmtu_probe.is_none()
    }

    pub(super) fn reached_by(&self, limits: &DatagramLimits) -> bool {
        (self.stream_waits_for_pacing && !pacing_limits_stream(limits))
            || self.stream_waits_for_window.is_some_and(|whole| {
                !window_limits_stream(limits) || limits.capacity_for(FlightClass::InFlight) >= whole
            })
            || self
                .ack_only
                .is_some_and(|need| limits.capacity_for(FlightClass::AckOnly) >= need)
            || self
                .in_flight
                .is_some_and(|need| limits.capacity_for(FlightClass::InFlight) >= need)
            || self
                .path_challenge
                .is_some_and(|need| limits.path_challenge_capacity() >= need)
            || self
                .pmtu_probe
                .is_some_and(|size| limits.pmtu_probe_capacity() >= size)
    }
}

/// Waiting for the pacer can remove a cap that only pacing imposes.
pub(super) fn pacing_limits_stream(limits: &DatagramLimits) -> bool {
    limits.pacing_release_pending
        && limits.probe_permits == 0
        && limits.pacing_allowance
            < limits
                .capacity_for(FlightClass::AckOnly)
                .min(limits.congestion_window_left)
}

/// Waiting for the window can remove a cap that only the congestion window
/// imposes: it leaves less than a full datagram, no probe goes past it, and
/// bytes in flight will change it when acknowledged or declared lost. With
/// nothing in flight no acknowledgment is due, so nothing waits then.
/// Whether a STREAM waits also takes how much it could write
/// ([`window_holds_stream`]).
pub(super) fn window_limits_stream(limits: &DatagramLimits) -> bool {
    limits.probe_permits == 0
        && !limits.nothing_in_flight
        && limits.congestion_window_left < limits.capacity_for(FlightClass::AckOnly)
}

/// The least room of [`FlightClass::InFlight`] that carries all a STREAM
/// could write in one supply (`ready_len` bytes), for a STREAM that needs
/// `need` for its packet's overhead and a frame with one byte of its data,
/// if it waits for the window under `limits`: the window caps it
/// ([`window_limits_stream`]), and the room left is less than that.
///
/// The room is all a datagram of the link path may take now, less the
/// packet's overhead and the frame's header. Content that goes before the
/// STREAM in the datagram, as an ACK that rides along, is not taken off:
/// data that fits the room but not beside that content does not wait, and
/// data that fits the room never waits.
pub(super) fn window_holds_stream(
    limits: &DatagramLimits,
    need: usize,
    ready_len: usize,
) -> Option<usize> {
    let whole = whole_with(need, ready_len);
    (window_limits_stream(limits) && whole > limits.capacity_for(FlightClass::InFlight))
        .then_some(whole)
}

/// The bytes that carry `ready_len` bytes of a STREAM where `need` carry one.
pub(super) fn whole_with(need: usize, ready_len: usize) -> usize {
    ready_len.saturating_add(need.saturating_sub(1))
}

/// When a closing link path sends its close packet again: how many
/// datagrams it had received since the close packet was sealed when it last
/// sent it again; `None` before the first.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct CloseResends {
    sent_at: Option<u64>,
}

impl CloseResends {
    /// Whether the close packet goes again, as `facts` tell: once it is
    /// sealed, and then when the count of the datagrams received reaches a
    /// power of two above the count at the last resend. A count below that
    /// one is of a close packet sealed again: it goes as one just sealed.
    pub(super) fn due(&self, facts: CloseResendFacts) -> bool {
        let received = facts.datagrams_received;
        match self.sent_at {
            None => true,
            Some(sent) if received < sent => true,
            Some(0) => received >= 1,
            Some(sent) => received >= sent.saturating_add(1).next_power_of_two(),
        }
    }

    /// The close packet went again, with `facts` as they were.
    pub(super) fn sent(&mut self, facts: CloseResendFacts) {
        self.sent_at = Some(facts.datagrams_received);
    }
}

/// How many urgencies there are: `0` to `7`.
pub(super) const URGENCIES: usize = 8;

/// Where an intent stands among the intents of one rank, level and urgency
/// when turns do not change it: the driver's content first, in the order it
/// was gathered, then the core's, in the order they were taken in.
pub(super) type IntentOrder = (u8, u64);

pub(super) fn intent_order(held: Held, order: u64) -> IntentOrder {
    match held {
        Held::Driver(_) => (0, order),
        Held::Keyed(_) | Held::Cell(_) => (1, order),
    }
}

/// The planner of one link path in the ranked strategy.
pub struct RankedLinkPathSendPlanner<I: SendStrategyTypes> {
    pub(super) serial: u64,
    /// The zone of the core's intake, once there is one and the planner
    /// planned since.
    pub(super) zone: Option<Arc<SyncZone<I::CloseCause>>>,
    pub(super) role: LinkPathRoleKind,
    /// Whether the link path carries the content of any active link path,
    /// as the core finds it: what it leaves where it waits.
    pub(super) carrying: Arc<AtomicBool>,
    pub(super) limits: Option<DatagramLimits>,
    pub(super) overheads: PacketOverheads,
    pub(super) thresholds: Thresholds,
    /// For each urgency of application data, the intent given its turn
    /// last: the next datagram starts after it.
    pub(super) turns: [Option<IntentOrder>; URGENCIES],
    pub(super) close_resends: CloseResends,
    /// The core's changes of the datagram room: what this planner is told
    /// of the room's inputs is reported there, with no access to the core.
    pub(super) room_watch: Arc<RoomWatch>,
    pub(super) types: PhantomData<fn() -> I>,
}

impl<I: SendStrategyTypes> fmt::Debug for RankedLinkPathSendPlanner<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RankedLinkPathSendPlanner")
            .field("role", &self.role)
            .field("carrying", &self.carrying.load(Ordering::Acquire))
            .field("limits", &self.limits)
            .field("overheads", &self.overheads)
            .field("close_resends", &self.close_resends)
            .finish_non_exhaustive()
    }
}

impl<I: SendStrategyTypes> RankedLinkPathSendPlanner<I> {
    /// What this link path leaves where it waits: whether it takes intents
    /// for any active link path, its room, no content that did not fit yet,
    /// and whether something blocks it.
    fn leave(&self, wait: &mut LinkPathWait, blocked: bool) {
        wait.accepts = self.carrying.load(Ordering::Acquire);
        wait.room = self.limits.as_ref().map(Room::of);
        wait.unplanned = Thresholds::default();
        wait.blocked = blocked;
    }

    /// Wait, leaving with the publisher what wakes this link path, and in
    /// the zone, if there is one, with `waker`, unless the zone changed
    /// since the count `seen`: then plan again. `blocked` when something
    /// blocks the link path, so that a withdrawal may let it send: content
    /// that did not fit, or a plan given out that may not be filled.
    pub(super) fn wait(
        &self,
        published: &mut RankedSendPublisher<I>,
        seen: Option<u64>,
        waker: &Waker,
        blocked: bool,
    ) -> bool {
        if let (Some(zone), Some(seen)) = (&self.zone, seen) {
            let waker = waker.clone();
            let mut waits = lock(&zone.waits);
            if waits.changes != seen {
                return false;
            }
            if let Some(wait) = waits
                .link_paths
                .iter_mut()
                .find(|wait| wait.serial == self.serial)
            {
                wait.waker = Some(waker);
                self.leave(wait, blocked);
            }
        }
        let wait = published.wait_of(self.serial);
        wait.waiting = true;
        wait.marked = false;
        self.leave(&mut wait.wait, blocked);
        true
    }

    /// A plan is given out, whose content left `thresholds`; `seen` is as
    /// [`wait`](Self::wait) takes it.
    ///
    /// A companion can disappear or supply zero. The sender then waits
    /// without polling for a new plan: the pacing wake stays armed, and what
    /// is published or withdrawn from now on wakes it as it wakes a waiting
    /// planner. What changed in the zone since the content was taken in
    /// found no waker and is not in the plan: the sender wakes itself for it.
    pub(super) fn leave_with_plan(
        &mut self,
        published: &mut RankedSendPublisher<I>,
        seen: Option<u64>,
        cx: &mut Context<'_>,
        thresholds: Thresholds,
    ) {
        self.thresholds = Thresholds {
            stream_waits_for_pacing: thresholds.stream_waits_for_pacing,
            stream_waits_for_window: thresholds.stream_waits_for_window,
            ..Thresholds::default()
        };
        if let (Some(zone), Some(seen)) = (&self.zone, seen) {
            let waker = cx.waker().clone();
            let changed = {
                let mut waits = lock(&zone.waits);
                if let Some(wait) = waits
                    .link_paths
                    .iter_mut()
                    .find(|wait| wait.serial == self.serial)
                {
                    wait.waker = Some(waker);
                    self.leave(wait, true);
                }
                waits.changes != seen
            };
            if changed {
                cx.waker().wake_by_ref();
            }
        }
        let wait = published.wait_of(self.serial);
        wait.waiting = true;
        self.leave(&mut wait.wait, true);
    }

    /// The link path is told `limits`: its room in the zone follows, and
    /// whether content published there meanwhile now fits.
    fn zone_content_fits(&self, limits: &DatagramLimits) -> bool {
        let Some(zone) = &self.zone else {
            return false;
        };
        let mut waits = lock(&zone.waits);
        let Some(wait) = waits
            .link_paths
            .iter_mut()
            .find(|wait| wait.serial == self.serial)
        else {
            return false;
        };
        wait.room = Some(Room::of(limits));
        wait.waker.is_some() && wait.unplanned.reached_by(limits)
    }
}

/// Limits that reach a threshold the planner keeps may change its plan, as
/// may content published in the zone meanwhile that the new room fits;
/// content published through the publisher is the publisher's to compare
/// ([`LinkPathSendPlanner::intents_changed`]).
impl<I: SendStrategyTypes> Observe<DatagramLimits> for RankedLinkPathSendPlanner<I> {
    fn observe(&mut self, limits: DatagramLimits) -> PlanChange {
        if self.limits == Some(limits) {
            return PlanChange::None;
        }
        // the room is read from the link's ceiling, the peer's limit and
        // the conclusion of path MTU discovery; the rest does not move it
        let room_moved = self.limits.is_none_or(|before| {
            (
                before.link_ceiling,
                before.peer_max_udp_payload,
                before.pmtu_conclusion,
            ) != (
                limits.link_ceiling,
                limits.peer_max_udp_payload,
                limits.pmtu_conclusion,
            )
        });
        let stalled_changed = self
            .limits
            .is_some_and(|before| before.is_stalled() != limits.is_stalled());
        self.limits = Some(limits);
        if room_moved {
            self.room_watch.changed();
        }
        // both are asked: the room in the zone follows the limits
        let zone_fits = self.zone_content_fits(&limits);
        // the core is told at the next plan, whether the link path carries
        // then may change what it plans
        if stalled_changed || self.thresholds.reached_by(&limits) || zone_fits {
            PlanChange::Possible
        } else {
            PlanChange::None
        }
    }
}

impl<I: SendStrategyTypes> Observe<PacketOverheads> for RankedLinkPathSendPlanner<I> {
    fn observe(&mut self, overheads: PacketOverheads) -> PlanChange {
        if self.overheads == overheads {
            return PlanChange::None;
        }
        let room_moved = self.overheads.one_rtt != overheads.one_rtt;
        self.overheads = overheads;
        if room_moved {
            self.room_watch.changed();
        }
        PlanChange::Possible
    }
}
