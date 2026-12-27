//! A client-side planner that can panic before selecting the next datagram.

use std::{
    cell::Cell,
    panic::panic_any,
    task::{Context, Poll, Waker},
};

use sakuya_connection::send_strategy::{
    AnyActiveLinkPath, DatagramLimits, DriverContent, LinkPathRoleKind, LinkPathSendPlanner,
    Observe, PacketOverheads, PlanChange, PlannedDatagram, SendStrategy, SendStrategyTypes,
    SharedSendStrategy,
    congestion_window::{AnswerCongestionWindow, LinkPathCongestionWindow},
    datagram_room::{AnswerDatagramRoom, LinkPathDatagramRoom, WatchDatagramRoom},
    ranked::{
        RankedIntent, RankedLinkPathSendPlanner, RankedSendIntake, RankedSendPublisher,
        RankedSendStrategy,
    },
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::encryption_level::EncryptionLevel;

thread_local! {
    static PANIC_BEFORE_PLAN: Cell<bool> = const { Cell::new(false) };
    static PANIC_ON_INTENTS_CHANGED: Cell<bool> = const { Cell::new(false) };
    static ROOM_WAKERS: Cell<usize> = const { Cell::new(0) };
}

pub(super) fn panic_before_plan() {
    PANIC_BEFORE_PLAN.set(true);
}

#[allow(dead_code)]
pub(super) fn panic_on_intents_changed() {
    PANIC_ON_INTENTS_CHANGED.set(true);
}

/// How many wakers the strategies of this thread were given for a change of
/// the datagram room.
pub(super) fn room_wakers_given() -> usize {
    ROOM_WAKERS.get()
}

pub struct PanicStrategy<I: SendStrategyTypes>(RankedSendStrategy<I>);

impl<I: SendStrategyTypes> Default for PanicStrategy<I> {
    fn default() -> Self {
        Self(RankedSendStrategy::new())
    }
}

impl<I> SendStrategy<I> for PanicStrategy<I>
where
    I: SendStrategyTypes,
    I::SendIntents: RankedIntent,
    I::LinkPathIdentifier: Clone + PartialEq,
{
    type Destination = AnyActiveLinkPath;
    type LinkPathSendPlanner = PanicPlanner<I>;
    type Publisher = RankedSendPublisher<I>;

    fn add_link_path(
        &mut self,
        id: I::LinkPathIdentifier,
        role: LinkPathRoleKind,
    ) -> PanicPlanner<I> {
        PanicPlanner(self.0.add_link_path(id, role))
    }

    fn send_keys_available(&mut self, level: EncryptionLevel) -> PlanChange {
        self.0.send_keys_available(level)
    }

    fn handshake_confirmed(&mut self) -> PlanChange {
        self.0.handshake_confirmed()
    }

    fn no_more_active_link_paths(&mut self, reason: CloseReason<I::CloseCause>) {
        self.0.no_more_active_link_paths(reason);
    }
}

impl<I> SharedSendStrategy<I> for PanicStrategy<I>
where
    I: SendStrategyTypes,
    I::SendIntents: RankedIntent,
    I::LinkPathIdentifier: Clone + PartialEq,
{
    type Intake = RankedSendIntake<I>;

    fn intake(&mut self) -> Self::Intake {
        self.0.intake()
    }
}

impl<I> AnswerCongestionWindow<I> for PanicStrategy<I>
where
    I: SendStrategyTypes,
    I::SendIntents: RankedIntent,
    I::LinkPathIdentifier: Clone + PartialEq,
{
    fn congestion_window(
        &self,
        destination: &AnyActiveLinkPath,
        link_paths: impl Iterator<Item = LinkPathCongestionWindow<I::LinkPathIdentifier>>,
    ) -> Option<usize> {
        self.0.congestion_window(destination, link_paths)
    }
}

impl<I> AnswerDatagramRoom<I> for PanicStrategy<I>
where
    I: SendStrategyTypes,
    I::SendIntents: RankedIntent,
    I::LinkPathIdentifier: Clone + PartialEq,
{
    fn frame_room(
        &self,
        destination: &AnyActiveLinkPath,
        link_paths: impl Iterator<Item = LinkPathDatagramRoom<I::LinkPathIdentifier>>,
    ) -> Option<usize> {
        self.0.frame_room(destination, link_paths)
    }
}

impl<I> WatchDatagramRoom<I> for PanicStrategy<I>
where
    I: SendStrategyTypes,
    I::SendIntents: RankedIntent,
    I::LinkPathIdentifier: Clone + PartialEq,
{
    fn datagram_room_inputs_changed(&mut self) {
        self.0.datagram_room_inputs_changed();
    }

    fn datagram_room_generation(&self) -> u64 {
        self.0.datagram_room_generation()
    }

    fn wake_on_datagram_room_change(&mut self, waker: &Waker) {
        ROOM_WAKERS.set(ROOM_WAKERS.get() + 1);
        self.0.wake_on_datagram_room_change(waker);
    }
}

pub struct PanicPlanner<I: SendStrategyTypes>(RankedLinkPathSendPlanner<I>);

impl<I: SendStrategyTypes> Observe<DatagramLimits> for PanicPlanner<I> {
    fn observe(&mut self, change: DatagramLimits) -> PlanChange {
        self.0.observe(change)
    }
}

impl<I: SendStrategyTypes> Observe<PacketOverheads> for PanicPlanner<I> {
    fn observe(&mut self, change: PacketOverheads) -> PlanChange {
        self.0.observe(change)
    }
}

impl<I> LinkPathSendPlanner<I> for PanicPlanner<I>
where
    I: SendStrategyTypes,
    I::SendIntents: RankedIntent,
    I::LinkPathIdentifier: Clone + PartialEq,
{
    type Core = PanicStrategy<I>;
    type Publisher = RankedSendPublisher<I>;
    type Plan<'a>
        = <RankedLinkPathSendPlanner<I> as LinkPathSendPlanner<I>>::Plan<'a>
    where
        Self: 'a;

    fn poll_plan<'a>(
        &'a mut self,
        core: &'a mut Self::Core,
        published: &mut Self::Publisher,
        driver: &'a DriverContent<I::SendIntents>,
        cx: &mut Context<'_>,
    ) -> Poll<PlannedDatagram<Self::Plan<'a>>> {
        if PANIC_BEFORE_PLAN.replace(false) {
            panic_any(super::loopback::InjectedPanic);
        }
        self.0.poll_plan(&mut core.0, published, driver, cx)
    }

    fn intents_changed(&mut self, published: &mut Self::Publisher) -> PlanChange {
        if PANIC_ON_INTENTS_CHANGED.replace(false) {
            panic_any(super::loopback::InjectedPanic);
        }
        self.0.intents_changed(published)
    }

    fn role_changed(
        &mut self,
        core: &mut Self::Core,
        role: LinkPathRoleKind,
        ended: &mut impl Extend<I::SendIntents>,
    ) -> PlanChange {
        self.0.role_changed(&mut core.0, role, ended)
    }

    fn ended(self, core: &mut Self::Core, ended: &mut impl Extend<I::SendIntents>) {
        self.0.ended(&mut core.0, ended);
    }
}
