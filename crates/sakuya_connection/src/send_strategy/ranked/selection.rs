use super::*;

/// Where a planned intent is held: among the core's intents taken in from
/// the publisher or from the intake, or among the driver's content of the
/// request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Held {
    Keyed(Place),
    Cell(Place),
    Driver(usize),
}

/// Where an intent of the core is: its group ([`KeptIntents`]) and its index
/// in the list there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Place {
    pub(super) group: u8,
    pub(super) index: usize,
}

impl Place {
    pub(super) fn new(group: usize, index: usize) -> Self {
        Self {
            // invariant: there are nine groups
            group: group as u8,
            index,
        }
    }

    pub(super) fn group(self) -> usize {
        usize::from(self.group)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PlannedEntry {
    pub(super) held: Held,
    /// This STREAM can follow content already written to the datagram.
    pub(super) needs_companion: bool,
    pub(super) min: MinimumLengths,
    pub(super) class: FlightClass,
    /// Whether it holds its place when it writes nothing
    /// ([`SendRank::holds_place`]).
    pub(super) holds_place: bool,
    /// For application data: its urgency and where it stands, to give the
    /// next turn after it once it is supplied.
    pub(super) turn: Option<(usize, IntentOrder)>,
    /// Whether the intent stays after a supply that wrote something
    /// ([`RankedIntent::stays_after_writing`]).
    pub(super) stays: bool,
}

/// The items planned for one datagram, packet after packet: usually one or
/// two, inline, as the plan moves whole from the planner to the filling;
/// more go to the heap.
pub(super) type PlannedEntries = SmallVec<[PlannedEntry; 2]>;

/// The core's intents a plan passed over as too large for the link path:
/// usually none or one, inline.
pub(super) type TooLarge = SmallVec<[Held; 1]>;

/// The packets planned for one datagram: at most one of each packet number
/// space, so at most three, inline.
pub(super) type PacketPlans = SmallVec<[PacketPlan; 3]>;

/// One packet of a datagram's plan: its kind and where its items lie among
/// the datagram's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PacketPlan {
    pub(super) kind: PlannedPacketKind,
    pub(super) start: usize,
    pub(super) end: usize,
}

impl PacketPlan {
    /// The next eligible item in rank order, counted from the packet's
    /// first, among the datagram's `items`. If the datagram is still empty,
    /// a deferred STREAM gives the next independent source the opportunity
    /// to open it.
    pub(super) fn next_item(
        &self,
        items: &[PlannedEntry],
        from: usize,
        has_content: bool,
    ) -> Option<usize> {
        let items = &items[self.start..self.end];
        let first = items.get(from)?;
        if has_content || !first.needs_companion {
            return Some(from);
        }
        items[from + 1..]
            .iter()
            .position(|item| !item.needs_companion)
            .map(|offset| from + 1 + offset)
    }
}

/// The kinds of packet a link path in `role` sends, in the order an
/// intent's packet is chosen: the first one with keys that can carry it.
fn kinds_of(role: LinkPathRoleKind) -> &'static [PlannedPacketKind] {
    match role {
        LinkPathRoleKind::Active => &[
            PlannedPacketKind::Initial,
            PlannedPacketKind::Handshake,
            PlannedPacketKind::OneRtt,
            PlannedPacketKind::ZeroRtt,
        ],
        LinkPathRoleKind::Candidate => &[PlannedPacketKind::OneRttProbe],
        LinkPathRoleKind::Settling => &[PlannedPacketKind::SettlingProbe],
        LinkPathRoleKind::Closing | LinkPathRoleKind::Draining => &[],
    }
}

fn carries<I: SendStrategyTypes>(kind: PlannedPacketKind, intent: &I::SendIntents) -> bool {
    match kind {
        PlannedPacketKind::Initial => I::InitialFrameSources::item(intent).is_some(),
        PlannedPacketKind::Handshake => I::HandshakeFrameSources::item(intent).is_some(),
        PlannedPacketKind::ZeroRtt => I::ZeroRttFrameSources::item(intent).is_some(),
        PlannedPacketKind::OneRtt => I::OneRttFrameSources::item(intent).is_some(),
        PlannedPacketKind::OneRttProbe => I::ProbeFrameSources::item(intent).is_some(),
        PlannedPacketKind::SettlingProbe => I::SettlingFrameSources::item(intent).is_some(),
    }
}

/// How many intents of application data the core may hold for the planner to
/// look at all of them: so few are planned at least as fast at once.
const FEW_DATA: usize = 1;

/// What may go into the next datagram, usually one or two, inline.
type Candidates<'e, J> = SmallVec<[Candidate<'e, J>; 2]>;

/// An intent that may go into the next datagram, with what orders it.
struct Candidate<'e, J> {
    rank: SendRank,
    level: EncryptionLevel,
    /// The urgency of application data; `0` for other ranks.
    urgency: usize,
    /// Whether it had its turn in this urgency: those that had theirs go
    /// after those that did not.
    had_turn: bool,
    order: IntentOrder,
    held: Held,
    kind: PlannedPacketKind,
    intent: &'e J,
    min: MinimumLengths,
    /// What its frame source could write in one supply
    /// ([`RankedIntent::ready_len`]), as its state holds it now.
    ready_len: usize,
    class: FlightClass,
    /// The size of the datagram of a path MTU probe.
    exact: Option<usize>,
}

impl<I> RankedLinkPathSendPlanner<I>
where
    I: SendStrategyTypes,
    I::SendIntents: RankedIntent,
{
    /// Begin to plan: what was published through the publisher and the
    /// intake is taken in, and the link path no longer waits with either;
    /// the count of changes in the zone before it was taken in, if there
    /// is a zone.
    pub(super) fn begin(
        &mut self,
        core: &mut RankedSendStrategy<I>,
        published: &mut RankedSendPublisher<I>,
    ) -> Option<u64> {
        if self.zone.is_none() {
            self.zone = core.shared.as_ref().map(|shared| Arc::clone(&shared.zone));
        }
        let wait = published.wait_of(self.serial);
        wait.waiting = false;
        wait.marked = false;
        let changes = self.zone.as_ref().map(|zone| {
            let mut waits = lock(&zone.waits);
            let waker = waits
                .link_paths
                .iter_mut()
                .find(|wait| wait.serial == self.serial)
                .and_then(|wait| wait.waker.take());
            let changes = waits.changes;
            drop(waits);
            // may drop a task, and with it tickets, which look at the zone
            drop(waker);
            changes
        });
        core.take_in(published);
        changes
    }

    /// Gather into `candidates`, which is empty, what may go into the next
    /// datagram of the driver's content `driver` and of the core's intents
    /// in `groups`, in the order it goes; those
    /// that wait no more are counted in `gone`.
    fn gather<'e>(
        &self,
        core: &'e RankedSendStrategy<I>,
        driver: &'e DriverContent<I::SendIntents>,
        groups: impl Iterator<Item = usize> + Clone,
        gone: &mut usize,
        candidates: &mut Candidates<'e, I::SendIntents>,
    ) {
        // not `with_capacity`, which was measured to move the inline room
        candidates.reserve_exact(
            driver.intents.len()
                + groups
                    .clone()
                    .map(|group| core.intents.group(group))
                    .map(|group| group.keyed.len() + group.celled.len())
                    .sum::<usize>(),
        );
        let mut add = |held, order, intent: &'e I::SendIntents, min, ready_len, class| {
            let Some(&kind) = kinds_of(self.role)
                .iter()
                .find(|&&kind| core.can_send(kind) && carries::<I>(kind, intent))
            else {
                return;
            };
            let rank = intent.rank();
            let exact = (rank.priority == SendPriority::PathMtuProbe)
                .then(|| intent.exact_datagram_size())
                .flatten();
            let order = intent_order(held, order);
            let (urgency, had_turn) = if rank.priority == SendPriority::ApplicationData {
                let urgency = usize::from(intent.urgency().get());
                let had_turn = self.turns[urgency].is_some_and(|last| order <= last);
                (urgency, had_turn)
            } else {
                (0, false)
            };
            candidates.push(Candidate {
                rank,
                level: level_of(kind),
                urgency,
                had_turn,
                order,
                held,
                kind,
                intent,
                min,
                ready_len,
                class,
                exact,
            });
        };
        for (index, intent) in driver.intents.iter().enumerate() {
            add(
                Held::Driver(index),
                index as u64,
                intent,
                I::min_lengths(intent),
                intent.ready_len(),
                I::flight_class(intent),
            );
        }
        for group in groups {
            let Group { keyed, celled } = core.intents.group(group);
            for (index, entry) in keyed.iter().enumerate() {
                if entry.state.waiting {
                    add(
                        Held::Keyed(Place::new(group, index)),
                        entry.order,
                        &entry.intent,
                        entry.state.min,
                        entry.state.ready_len,
                        entry.state.class,
                    );
                } else {
                    *gone += 1;
                }
            }
            for (index, entry) in celled.iter().enumerate() {
                if entry.state.is_waiting() {
                    add(
                        Held::Cell(Place::new(group, index)),
                        entry.order,
                        &entry.intent,
                        entry.state.min(),
                        entry.state.ready_len(),
                        entry.state.class,
                    );
                } else {
                    *gone += 1;
                }
            }
        }
        candidates.sort_by_key(|candidate| {
            (
                candidate.rank.priority,
                // a challenge may go where a response waits for the window,
                // and what waits holds back all after it
                I::path_validation(candidate.intent) == Some(PathValidationFrame::Response),
                candidate.level,
                candidate.urgency,
                candidate.had_turn,
                candidate.order,
            )
        });
    }

    /// Whether nothing but the room of the next datagram, and what makes a
    /// STREAM wait to open it, decides which of the core's application data
    /// go into it: the core holds more than [`FEW_DATA`] intents of
    /// application data, all of STREAM frames, and the link path carries them
    /// in 1-RTT packets.
    pub(super) fn takes_turns(&self, core: &RankedSendStrategy<I>) -> bool {
        #[cfg(test)]
        if core.plans_whole {
            return false;
        }
        core.intents.only_streams_above(FEW_DATA)
            && core.can_send(PlannedPacketKind::OneRtt)
            && core.carries(self.serial)
            && self.overheads.one_rtt.is_some()
            && self.limits.is_some()
    }

    /// Plan the packets of the next datagram into `planned`, which is empty,
    /// from the core's intents and the driver's content `driver`.
    ///
    /// With `by_turns`, where the core's application data
    /// [`takes_turns`](Self::takes_turns), the plan has only the first of it,
    /// and what is left for the filling to take an intent at a time: taken
    /// to its end, it is the plan of all. While pacing or the window makes
    /// STREAMs wait, all of them are looked at, in no order, for what ends
    /// their wait and whether one may open the datagram; they are taken only
    /// if something opens it. Not planned, with `false`, if the driver's
    /// content may decide what else goes into the datagram, or if nothing
    /// goes though pacing and the window make no STREAM wait.
    pub(super) fn plan(
        &self,
        core: &RankedSendStrategy<I>,
        driver: &DriverContent<I::SendIntents>,
        by_turns: bool,
        planned: &mut Planned,
    ) -> bool {
        let Some(limits) = &self.limits else {
            return true;
        };
        let takes = self.role == LinkPathRoleKind::Active && core.carries(self.serial);
        let groups = core
            .intents
            .occupied()
            .filter(|&group| takes && (group == OTHERS || !by_turns));
        // usually one or two, inline; more go to the heap, in one allocation
        let mut candidates = Candidates::new();
        self.gather(core, driver, groups, &mut planned.gone, &mut candidates);
        if by_turns
            && candidates.iter().any(|candidate| {
                candidate.kind != PlannedPacketKind::OneRtt
                    || candidate.rank.priority == SendPriority::ApplicationData
                    || I::path_validation(candidate.intent).is_some()
            })
        {
            return false;
        }
        let stopped = self.place(limits, &candidates, planned);
        let Planned {
            content:
                PlannedContent {
                    packets,
                    items,
                    rest,
                },
            thresholds,
            riders,
            gone,
            ..
        } = planned;
        if by_turns {
            let overhead = self.overheads.one_rtt.unwrap_or(0);
            let room = StreamRoom::of(limits, overhead);
            let mut opened = !packets.is_empty();
            let mut goes = !stopped;
            if goes && room.makes_wait() {
                let found = core.intents.look_at_streams(room);
                thresholds.add_streams(&found, overhead);
                *gone += found.gone;
                goes = opened || found.opens;
            }
            if goes {
                *rest = Rest::all(&core.intents, &self.turns, room);
                // up to one that may open the datagram
                while let Some(item) = rest.next(&core.intents, &self.turns) {
                    add_item(packets, items, PlannedPacketKind::OneRtt, item);
                    opened |= !item.needs_companion;
                    if opened {
                        break;
                    }
                }
                thresholds.add_whole(rest.least_whole(), overhead);
            }
            if packets.is_empty() && !room.makes_wait() {
                return false;
            }
        }
        if thresholds.stream_waits_for_pacing || thresholds.stream_waits_for_window.is_some() {
            let skipped = packets
                .iter()
                .take_while(|p| p.next_item(items, 0, false).is_none())
                .count();
            if skipped > 0 {
                let gone = packets[skipped - 1].end;
                packets.drain(..skipped);
                items.drain(..gone);
                for packet in &mut *packets {
                    packet.start -= gone;
                    packet.end -= gone;
                }
            }
        }
        // what rides along goes first in a packet of its kind that the plan
        // has; it opens none, so a datagram without other content in such a
        // packet does not carry it
        for (kind, rider) in riders.iter() {
            let Some(at) = packets.iter().position(|packet| packet.kind == *kind) else {
                continue;
            };
            items.insert(packets[at].start, *rider);
            packets[at].end += 1;
            for packet in &mut packets[at + 1..] {
                packet.start += 1;
                packet.end += 1;
            }
        }
        true
    }

    /// What is planned by turns, taken to its end, is the plan of all.
    ///
    /// Also what ends the wait of STREAMs that pacing or the window makes
    /// wait is the same.
    ///
    /// Only for tests: the application's threads may change an intent in
    /// between, so a difference counts only if the plan by turns is the same
    /// before and after.
    #[cfg(any(test, feature = "test-util"))]
    pub(super) fn check_plan_by_turns(
        &self,
        core: &RankedSendStrategy<I>,
        driver: &DriverContent<I::SendIntents>,
    ) {
        let by_turns = || {
            let mut planned = Planned::default();
            if !self.plan(core, driver, true, &mut planned) {
                return None;
            }
            let PlannedContent {
                mut packets,
                mut items,
                mut rest,
            } = planned.content;
            while let Some(item) = rest.next(&core.intents, &self.turns) {
                add_item(&mut packets, &mut items, PlannedPacketKind::OneRtt, item);
            }
            Some((packets, items, planned.thresholds))
        };
        // nothing may be left to plan by now
        let Some(before) = by_turns() else {
            return;
        };
        let mut whole = Planned::default();
        self.plan(core, driver, false, &mut whole);
        let too_large = !whole.too_large.is_empty();
        let mut thresholds = whole.thresholds;
        if !self
            .limits
            .as_ref()
            .is_some_and(|limits| StreamRoom::of(limits, 0).makes_wait())
        {
            // what fits no empty datagram is not looked for then
            thresholds = before.2;
        }
        let whole = (whole.content.packets, whole.content.items, thresholds);
        if (before != whole || too_large) && by_turns().as_ref() == Some(&before) {
            assert_eq!(before, whole, "planned by turns, and all at once");
            assert!(!too_large, "an intent is too large, and planned by turns");
        }
    }

    /// Place `candidates`, which are in the order they go, into the next
    /// datagram, which may take `limits`: whether nothing ranked after them
    /// goes into it.
    fn place(
        &self,
        limits: &DatagramLimits,
        candidates: &[Candidate<'_, I::SendIntents>],
        planned: &mut Planned,
    ) -> bool {
        let Planned {
            content: PlannedContent { packets, items, .. },
            thresholds,
            too_large,
            riders,
            ..
        } = planned;
        let pace_stream = pacing_limits_stream(limits);
        items.reserve_exact(candidates.len());
        let mut highest: Option<EncryptionLevel> = None;
        for candidate in candidates {
            let &Candidate {
                rank,
                level,
                urgency,
                order,
                held,
                kind,
                intent,
                min,
                ready_len,
                class,
                exact,
                ..
            } = candidate;
            if I::only_piggybacks(intent) {
                // it opens no packet and leaves no threshold: it goes into a
                // packet of its kind the rest of the plan has, if any
                riders.push((
                    kind,
                    PlannedEntry {
                        held,
                        needs_companion: true,
                        min,
                        class,
                        holds_place: false,
                        turn: None,
                        stays: intent.stays_after_writing(),
                    },
                ));
                continue;
            }
            if highest.is_some_and(|highest| level < highest) {
                return true;
            }
            // a kind of packet the link path cannot send now: no room
            // lets it go, so it holds no place and leaves no threshold
            let Some(overhead) = self.overheads.of(kind) else {
                continue;
            };
            if let Some(size) = exact {
                // a path MTU probe leads a datagram of its own: after other
                // content it waits for the next datagram, and it is planned
                // only when its whole size can go now; nothing follows it
                if !packets.is_empty() || size < overhead + min.as_last {
                    continue;
                }
                if size > limits.pmtu_probe_capacity() {
                    thresholds.add_pmtu_probe(size);
                    if rank.holds_place {
                        return true;
                    }
                    continue;
                }
                items.push(PlannedEntry {
                    held,
                    needs_companion: false,
                    min,
                    class,
                    holds_place: rank.holds_place,
                    turn: None,
                    stays: intent.stays_after_writing(),
                });
                packets.push(PacketPlan {
                    kind,
                    start: 0,
                    end: 1,
                });
                return true;
            }
            let needed = EmptyDatagramNeed::of(
                kind,
                overhead,
                min,
                class,
                I::path_validation(intent),
                limits,
                &self.overheads,
            );
            let need = needed.bytes;
            let application_data = rank.priority == SendPriority::ApplicationData;
            // what does not fit an empty datagram is not planned; what does
            // is the writing's to fit
            if !needed.fits(limits) {
                thresholds.add(needed.limit, need);
                // larger than any datagram of the link path, not only than
                // what its windows allow now
                if application_data
                    && !matches!(held, Held::Driver(_))
                    && limits.supports_minimum()
                    && need > limits.max_udp_payload()
                {
                    too_large.push(held);
                }
                // application data that does not fit is passed over, and
                // so is all content while the link path does not carry
                // 1200 bytes: a datagram size probe may still go
                if rank.holds_place && !application_data && limits.supports_minimum() {
                    return true;
                }
                continue;
            }
            highest = Some(level);
            let one_rtt_stream = kind == PlannedPacketKind::OneRtt && intent.is_stream();
            let waits_for_pacing = pace_stream && one_rtt_stream;
            let waits_for_window = one_rtt_stream
                .then(|| window_holds_stream(limits, need, ready_len))
                .flatten();
            let item = PlannedEntry {
                held,
                needs_companion: waits_for_pacing || waits_for_window.is_some(),
                min,
                class,
                holds_place: rank.holds_place,
                turn: application_data.then_some((urgency, order)),
                stays: intent.stays_after_writing(),
            };
            thresholds.stream_waits_for_pacing |= waits_for_pacing;
            if let Some(whole) = waits_for_window {
                add_least(&mut thresholds.stream_waits_for_window, whole);
            }
            add_item(packets, items, kind, item);
        }
        false
    }
}
