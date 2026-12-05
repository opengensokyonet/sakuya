//! A client-side planner that can panic before selecting the next datagram.

use std::{
    cell::Cell,
    panic::panic_any,
    task::{Context, Poll},
};

use sakuya_connection::send_strategy::{
    AnyActiveLinkPath, DatagramLimits, DriverContent, LinkPathRoleKind, LinkPathSendPlanner,
    Observe, PacketOverheads, PlanChange, PlannedDatagram, SendStrategy, SendStrategyTypes,
    SharedSendStrategy,
    ranked::{
        RankedIntent, RankedLinkPathSendPlanner, RankedSendIntake, RankedSendPublisher,
        RankedSendStrategy,
    },
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::encryption_level::EncryptionLevel;

thread_local! {
    static PANIC_BEFORE_PLAN: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn panic_before_plan() {
    PANIC_BEFORE_PLAN.set(true);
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
