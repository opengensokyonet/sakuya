use super::*;

/// What the next datagram is filled with (`PlannedContent`).
#[derive(Debug, Default)]
pub(super) struct PlannedContent {
    pub(super) packets: PacketPlans,
    pub(super) items: PlannedEntries,
    /// What of the core's application data is still to be taken, after the
    /// last of `items`, for the only packet.
    pub(super) rest: Rest,
}

/// What is planned for the next datagram (`Planned`).
#[derive(Debug, Default)]
pub(super) struct Planned {
    pub(super) content: PlannedContent,
    /// Of what does not fit.
    pub(super) thresholds: Thresholds,
    /// The core's application data passed over as larger than any datagram
    /// of the link path while it carries 1200 bytes.
    pub(super) too_large: TooLarge,
    /// Content that only rides along, planned once the rest is.
    pub(super) riders: Riders,
    /// How many intents that wait no more were passed over.
    pub(super) gone: usize,
}

/// Content that only rides along, usually none or an ACK, with the kind of
/// packet it goes in.
type Riders = SmallVec<[(PlannedPacketKind, PlannedEntry); 1]>;

/// Add `item` to the last packet if that is of `kind`, or to one more.
#[inline]
pub(super) fn add_item(
    packets: &mut PacketPlans,
    items: &mut PlannedEntries,
    kind: PlannedPacketKind,
    item: PlannedEntry,
) {
    items.push(item);
    match packets.last_mut() {
        Some(packet) if packet.kind == kind => packet.end = items.len(),
        _ => packets.push(PacketPlan {
            kind,
            start: items.len() - 1,
            end: items.len(),
        }),
    }
}

impl<I> LinkPathSendPlanner<I> for RankedLinkPathSendPlanner<I>
where
    I: SendStrategyTypes,
    I::SendIntents: RankedIntent,
    I::LinkPathIdentifier: Clone + PartialEq,
{
    type Core = RankedSendStrategy<I>;
    type Publisher = RankedSendPublisher<I>;
    type Plan<'a>
        = RankedPlan<'a, I>
    where
        Self: 'a;

    fn poll_plan<'a>(
        &'a mut self,
        core: &'a mut Self::Core,
        published: &mut Self::Publisher,
        driver: &'a DriverContent<I::SendIntents>,
        cx: &mut Context<'_>,
    ) -> Poll<PlannedDatagram<Self::Plan<'a>>> {
        if self.role == LinkPathRoleKind::Closing {
            if let Some(facts) = driver.close
                && self.close_resends.due(facts)
            {
                self.close_resends.sent(facts);
                return Poll::Ready(PlannedDatagram::ResendClose);
            }
            return Poll::Pending;
        }
        self.tell_standing(core, published, driver.preference);
        let mut by_turns_too = true;
        loop {
            let seen = self.begin(core, published);
            core.intents.forget_gone();
            let by_turns = by_turns_too && self.takes_turns(core);
            let mut planned = Planned::default();
            if !self.plan(core, driver, by_turns, &mut planned) {
                by_turns_too = false;
                continue;
            }
            #[cfg(test)]
            {
                core.planned_by_turns = by_turns;
            }
            #[cfg(any(test, feature = "test-util"))]
            if by_turns {
                self.check_plan_by_turns(core, driver);
            }
            core.intents.passed_over_gone(planned.gone);
            if self.role == LinkPathRoleKind::Active {
                // also one that does not carry: what it held as too large
                // for it is forgotten
                core.found_too_large(self.serial, &planned.too_large, published);
            }
            let thresholds = planned.thresholds;
            if !planned.content.packets.is_empty() {
                self.leave_with_plan(published, seen, cx, thresholds);
                return Poll::Ready(PlannedDatagram::Fill(RankedPlan {
                    core,
                    planner: self,
                    driver,
                    content: planned.content,
                    next_packet: 0,
                    feedback: RankedFeedback::default(),
                }));
            }
            let blocked = !thresholds.is_empty();
            self.thresholds = thresholds;
            if self.wait(published, seen, cx.waker(), blocked) {
                // the next plan may be long in coming
                core.intents.forget_gone();
                return Poll::Pending;
            }
        }
    }

    /// The planner's mark is taken, and its room with the publisher follows
    /// its limits; content published that did not fit its room may fit now.
    fn intents_changed(&mut self, published: &mut Self::Publisher) -> PlanChange {
        let limits = self.limits;
        let accepts = self.carrying.load(Ordering::Acquire);
        let wait = published.wait_of(self.serial);
        let marked = core::mem::take(&mut wait.marked);
        wait.wait.accepts = accepts;
        wait.wait.room = limits.as_ref().map(Room::of);
        let reached = wait.waiting
            && limits
                .as_ref()
                .is_some_and(|limits| wait.wait.unplanned.reached_by(limits));
        if marked || reached {
            PlanChange::Possible
        } else {
            PlanChange::None
        }
    }

    /// The planner holds no intents of its own: nothing ends with a role.
    /// Whether the link path takes intents for any active link path follows
    /// the role in the core and in the zone.
    fn role_changed(
        &mut self,
        core: &mut Self::Core,
        role: LinkPathRoleKind,
        _: &mut impl Extend<I::SendIntents>,
    ) -> PlanChange {
        if self.role == role {
            return PlanChange::None;
        }
        self.role = role;
        if role == LinkPathRoleKind::Draining {
            self.close_resends = CloseResends::default();
        }
        let before = core.carrying_serials();
        if let Some(entry) = core
            .link_paths
            .iter_mut()
            .find(|entry| entry.serial == self.serial)
        {
            entry.role = role;
        }
        core.room_watch.changed();
        // the publisher is not lent here: the driver wakes the sending
        // calls of the other link paths
        core.carriers_changed(&before, None, self.serial);
        PlanChange::Possible
    }

    /// The planner holds no intents of its own: nothing ends with it.
    fn ended(self, core: &mut Self::Core, _: &mut impl Extend<I::SendIntents>) {
        let before = core.carrying_serials();
        core.link_paths.retain(|entry| entry.serial != self.serial);
        core.room_watch.changed();
        if let Some(shared) = &core.shared {
            let mut waits = lock(&shared.zone.waits);
            let at = waits
                .link_paths
                .iter()
                .position(|wait| wait.serial == self.serial);
            let left = at.map(|at| waits.link_paths.remove(at));
            drop(waits);
            // its waker too is dropped with the zone let go
            drop(left);
        }
        // the publisher is not lent here: the driver wakes the sending
        // calls of the other link paths
        core.carriers_changed(&before, None, self.serial);
    }
}

// ---- the plan ----

/// What the ranked plan learns from each supply.
#[derive(Debug, Default)]
pub struct RankedFeedback {
    /// Where the item a cursor gave out and that is not yet supplied lies
    /// among the plan's items.
    current: Option<usize>,
    /// At least one source has written to this datagram.
    has_content: bool,
    /// Where the items supplied lie among the plan's, in order, and whether
    /// each wrote anything; usually one or two, inline.
    supplied: SmallVec<[(usize, bool); 2]>,
}

/// The items are consumed once the plan ends, if they wrote anything and
/// do not stay.
impl SupplyFeedback for RankedFeedback {
    fn supplied(&mut self, written: usize) {
        if let Some(current) = self.current.take() {
            self.has_content |= written > 0;
            self.supplied.push((current, written > 0));
        }
    }
}

/// The plan of one datagram in the ranked strategy.
pub struct RankedPlan<'a, I: SendStrategyTypes> {
    core: &'a mut RankedSendStrategy<I>,
    planner: &'a mut RankedLinkPathSendPlanner<I>,
    driver: &'a DriverContent<I::SendIntents>,
    pub(super) content: PlannedContent,
    next_packet: usize,
    feedback: RankedFeedback,
}

impl<I: SendStrategyTypes> fmt::Debug for RankedPlan<'_, I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RankedPlan")
            .field("packets", &self.content.packets)
            .field("items", &self.content.items)
            .field("next_packet", &self.next_packet)
            .field("feedback", &self.feedback)
            .finish_non_exhaustive()
    }
}

impl<I: SendStrategyTypes> RankedPlan<'_, I> {
    fn intent(&self, held: Held) -> &I::SendIntents {
        held_intent(self.core, self.driver, held)
    }

    fn leading_of(&self, packet: usize) -> Option<LeadingContent<I::FrameSourceId>> {
        let packet = self.content.packets.get(packet)?;
        let first = &self.content.items
            [packet.start + packet.next_item(&self.content.items, 0, self.feedback.has_content)?];
        let intent = self.intent(first.held);
        Some(LeadingContent {
            packet: packet.kind,
            source: I::frame_source(intent),
            min: first.min,
            class: first.class,
            leads_probe: I::leads_probe(intent),
        })
    }
}

impl<I: SendStrategyTypes> RankedPlan<'_, I> {
    /// Take from the rest what the item of `packet` counted `from` its first
    /// needs beside it: one more, so that it is known whether it is the last,
    /// and one that may open the datagram while it is empty.
    fn take_from_rest(&mut self, packet: usize, from: usize) {
        while self.content.rest.goes_on() {
            let PacketPlan { start, end, .. } = self.content.packets[packet];
            let ahead = &self.content.items[start + from..end];
            if ahead.len() > 1
                && (self.feedback.has_content || ahead.iter().any(|item| !item.needs_companion))
            {
                return;
            }
            let Some(item) = self
                .content
                .rest
                .next(&self.core.intents, &self.planner.turns)
            else {
                return;
            };
            self.content.items.push(item);
            self.content.packets[packet].end += 1;
            // it may wait for the window only since the plan was made
            let overhead = self.planner.overheads.one_rtt.unwrap_or(0);
            let whole = self.content.rest.least_whole();
            self.planner.thresholds.add_whole(whole, overhead);
        }
    }
}

impl<I: SendStrategyTypes> RankedPlan<'_, I> {
    /// Whether anything in the plan would have waited without a permit past
    /// the window.
    fn relies_on_probe_permit(&self) -> bool {
        let Some(limits) = self.planner.limits else {
            return false; // nothing is planned before the limits are known
        };
        if limits.probe_permits == 0 {
            return false;
        }
        let limits = limits.without_probe_permits();
        let overheads = &self.planner.overheads;
        self.content.packets.iter().any(|packet| {
            overheads.of(packet.kind).is_some_and(|overhead| {
                self.content.items[packet.start..packet.end]
                    .iter()
                    .any(|item| {
                        let intent = self.intent(item.held);
                        // what only rides along was planned without a look at
                        // the limits
                        !I::only_piggybacks(intent)
                            && !EmptyDatagramNeed::of(
                                packet.kind,
                                overhead,
                                item.min,
                                item.class,
                                I::path_validation(intent),
                                &limits,
                                overheads,
                            )
                            .fits(&limits)
                    })
            })
        })
    }
}

/// The intent at `held`, among the core's and the driver's content.
#[inline]
fn held_intent<'e, I: SendStrategyTypes>(
    core: &'e RankedSendStrategy<I>,
    driver: &'e DriverContent<I::SendIntents>,
    held: Held,
) -> &'e I::SendIntents {
    match held {
        Held::Keyed(at) => &core.intents.group(at.group()).keyed[at.index].intent,
        Held::Cell(at) => &core.intents.group(at.group()).celled[at.index].intent,
        Held::Driver(index) => &driver.intents[index],
    }
}

/// The items supplied had their turn; those of the core that wrote
/// anything are consumed, unless they stay after writing, as their sources
/// already resized or withdrew them. The driver's content has no state
/// here: its sources changed their own when they wrote.
impl<I: SendStrategyTypes> Drop for RankedPlan<'_, I> {
    fn drop(&mut self) {
        for (index, wrote) in self.feedback.supplied.drain(..) {
            let entry = self.content.items[index];
            if let Some((urgency, order)) = entry.turn {
                self.planner.turns[urgency] = Some(order);
            }
            if !wrote || entry.stays {
                continue;
            }
            self.core.intents.consumed(entry.held);
        }
        self.core
            .intents
            .passed_over_gone(self.content.rest.passed_over_gone());
    }
}

impl<'a, I: SendStrategyTypes> DatagramFillPlan<I> for RankedPlan<'a, I> {
    type Feedback = RankedFeedback;
    type Initial<'p>
        = RankedCursor<'p, 'a, I, I::InitialFrameSources>
    where
        Self: 'p;
    type Handshake<'p>
        = RankedCursor<'p, 'a, I, I::HandshakeFrameSources>
    where
        Self: 'p;
    type ZeroRtt<'p>
        = RankedCursor<'p, 'a, I, I::ZeroRttFrameSources>
    where
        Self: 'p;
    type OneRtt<'p>
        = RankedCursor<'p, 'a, I, I::OneRttFrameSources>
    where
        Self: 'p;
    type OneRttProbe<'p>
        = RankedCursor<'p, 'a, I, I::ProbeFrameSources>
    where
        Self: 'p;
    type SettlingProbe<'p>
        = RankedCursor<'p, 'a, I, I::SettlingFrameSources>
    where
        Self: 'p;

    fn leading_content(&self) -> Option<LeadingContent<I::FrameSourceId>> {
        self.leading_of(0)
    }

    fn peek_next_packet(&self) -> Option<LeadingContent<I::FrameSourceId>> {
        self.leading_of(self.next_packet)
    }

    fn goes_as_path_challenge(&self) -> bool {
        let has_challenge = self.content.items.iter().any(|item| {
            I::path_validation(self.intent(item.held)) == Some(PathValidationFrame::Challenge)
        });
        has_challenge && !self.relies_on_probe_permit()
    }

    fn next_packet(&mut self) -> Option<PlannedPacket<'_, I, Self>> {
        if self.next_packet >= self.content.packets.len() {
            return None;
        }
        let packet = self.next_packet;
        self.next_packet += 1;
        let kind = self.content.packets[packet].kind;
        Some(match kind {
            PlannedPacketKind::Initial => PlannedPacket::Initial(RankedCursor::new(self, packet)),
            PlannedPacketKind::Handshake => {
                PlannedPacket::Handshake(RankedCursor::new(self, packet))
            }
            PlannedPacketKind::ZeroRtt => PlannedPacket::ZeroRtt(RankedCursor::new(self, packet)),
            PlannedPacketKind::OneRtt => PlannedPacket::OneRtt(RankedCursor::new(self, packet)),
            PlannedPacketKind::OneRttProbe => {
                PlannedPacket::OneRttProbe(RankedCursor::new(self, packet))
            }
            PlannedPacketKind::SettlingProbe => {
                PlannedPacket::SettlingProbe(RankedCursor::new(self, packet))
            }
        })
    }
}

/// The cursor over one packet of a ranked plan, whose frame sources are
/// the set `S`.
pub struct RankedCursor<'p, 'a, I: SendStrategyTypes, S> {
    plan: &'p mut RankedPlan<'a, I>,
    packet: usize,
    next_item: usize,
    sources: PhantomData<fn() -> S>,
}

impl<I: SendStrategyTypes, S> fmt::Debug for RankedCursor<'_, '_, I, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RankedCursor")
            .field("packet", &self.packet)
            .field("next_item", &self.next_item)
            .finish_non_exhaustive()
    }
}

impl<'p, 'a, I: SendStrategyTypes, S> RankedCursor<'p, 'a, I, S> {
    fn new(plan: &'p mut RankedPlan<'a, I>, packet: usize) -> Self {
        Self {
            plan,
            packet,
            next_item: 0,
            sources: PhantomData,
        }
    }
}

impl<I, S> FrameSourceCursor<S> for RankedCursor<'_, '_, I, S>
where
    I: SendStrategyTypes,
    S: FrameSourceSet<Intents = I::SendIntents>,
{
    type Feedback = RankedFeedback;

    fn next(&mut self) -> Option<PlannedItem<'_, S::Item<'_>, RankedFeedback>> {
        let plan = &mut *self.plan;
        // An item dropped without being supplied wrote nothing: whether the
        // datagram goes on is the filling's, as the item tells it.
        plan.feedback.current = None;
        if plan.content.rest.goes_on() {
            plan.take_from_rest(self.packet, self.next_item);
        }
        let packet = plan.content.packets[self.packet];
        let next = packet.next_item(
            &plan.content.items,
            self.next_item,
            plan.feedback.has_content,
        )?;
        let items = &mut plan.content.items[packet.start..packet.end];
        if next > self.next_item {
            items[self.next_item..=next].rotate_right(1);
        }
        let index = packet.start + self.next_item;
        let entry = items[self.next_item];
        self.next_item += 1;
        let last_in_packet = self.next_item == items.len();
        let intent = held_intent(plan.core, plan.driver, entry.held);
        // The packet's kind was chosen because its set carries the intent.
        let item = S::item(intent)?;
        plan.feedback.current = Some(index);
        Some(PlannedItem::new(
            item,
            entry.min,
            entry.class,
            last_in_packet,
            entry.holds_place,
            I::leads_probe(intent),
            &mut plan.feedback,
        ))
    }

    fn pass_over(&mut self, room: usize) {
        self.plan.content.rest.leave_out(room);
    }
}
