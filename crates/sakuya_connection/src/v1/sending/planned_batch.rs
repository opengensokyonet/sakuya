//! Measure, plan and fill the next datagrams of a live link path.

use super::{
    DatagramBatchOf, EMPTY_DATAGRAMS_PER_POLL,
    conditions_driver::{DatagramConditions, EvaluateDatagramNeeds, MeasuredDatagram},
    fill_datagram_driver::{DatagramRoom, ReportRemainder},
};
use crate::{
    clock::InstantOf,
    error::ConnectionErrorsOf,
    feedback::FeedbackSummariesOf,
    role::LinkPathRole,
    send_strategy::{PacketOverheads, PlannedDatagram},
    share::LogicalPathKeys,
    v1::{
        Choices,
        error::{ConnectionError, V1ConnectionErrorOf},
        send::SendTypes,
        send_planning::{
            DriverLinkPathPlannerOf, HostSendStrategyTypes, SendStrategyCore, SendStrategyOf,
        },
    },
};
use core::task::{Context, Poll};

type Core<T, P> = SendStrategyCore<SendStrategyOf<T, P>>;

#[doc(hidden)]
pub use crate::v1::send_planning::link_path_driver::SendIntentsUnfulfilled;

pub trait FillBatchNeeds<T: Choices, P: LogicalPathKeys + FeedbackSummariesOf, S> {
    fn now(&mut self) -> InstantOf<T>;
    fn conditions(&mut self, now: InstantOf<T>) -> Option<DatagramConditions<T::Link>>;
    /// Report the PMTU change of a measurement made under a fill loan, then
    /// finish the conditions from it.
    fn conditions_after(
        &mut self,
        path: EvaluateDatagramNeeds<T::Link>,
        measured: MeasuredDatagram,
    ) -> DatagramConditions<T::Link>;
    fn role(&mut self) -> LinkPathRole<InstantOf<T>>;
    fn viable_path(&mut self) -> bool;
    fn overheads(&mut self, max_len: usize) -> (Option<usize>, PacketOverheads);
    fn plan_and_fill(
        &mut self,
        batch: &mut DatagramBatchOf<T, P, S>,
        room: DatagramRoom<'_, T::Link>,
        cx: &mut Context<'_>,
        fill: InPlace<'_, T>,
    ) -> Poll<PlannedDatagram<Option<ReportRemainder<T>>>>;
    /// Run what a datagram's report left after its fill loan; whether it
    /// blocks the batch.
    fn report(&mut self, remainder: ReportRemainder<T>) -> bool;
    /// Tell the congestion timer its deadline moved.
    fn congestion_deadline_changed(&mut self);
    fn take_published_change(&mut self) -> bool;
    fn send_intents_changed(&mut self);
    fn filling_ended(&mut self, blocked: bool, waits: bool, cx: &mut Context<'_>) -> bool;
}

/// What one fill loan carries across datagrams: it fills and reports the
/// datagrams of the batch while each report finishes under the loan.
#[doc(hidden)]
pub struct InPlace<'a, T: Choices> {
    /// The batch length before the last datagram filled under the loan.
    pub previous: &'a mut usize,
    /// The conditions measured for the next datagram when the loan ended.
    pub carry: &'a mut Option<Carried<T::Link>>,
    /// Whether a datagram under the loan moved the congestion deadline.
    pub congestion_deadline: &'a mut bool,
}

/// The next datagram's conditions, measured under a fill loan.
#[doc(hidden)]
pub enum Carried<L> {
    /// Measured with a PMTU change still to report.
    Measured {
        /// The facts the datagram was measured with.
        path: EvaluateDatagramNeeds<L>,
        /// What was measured.
        measured: MeasuredDatagram,
    },
    /// Finished, but below the minimum datagram size.
    Conditions(DatagramConditions<L>),
}

/// Run the declared phases in one poll: plan, fill and report the datagrams
/// of the batch under one fill loan, which ends when the conditions for the
/// next datagram need the outside (a PMTU change to report, or room below the
/// minimum datagram size) or when a report has effects that need the outside,
/// which are then done after the loan before the next datagram is measured.
pub fn poll_planned_batch<T, P, S>(
    needs: &mut impl FillBatchNeeds<T, P, S>,
    batch: &mut DatagramBatchOf<T, P, S>,
    cx: &mut Context<'_>,
) -> Result<Poll<()>, V1ConnectionErrorOf<P>>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf,
{
    let at = needs.now();
    let mut empty = 0;
    let mut blocked = false;
    let mut waits = false;
    let mut carry = None;
    let mut congestion_deadline = false;
    while !batch.is_full() {
        let mut previous = batch.len();
        let conditions = match carry.take() {
            None => {
                let Some(conditions) = needs.conditions(at) else {
                    waits = true;
                    break;
                };
                conditions
            }
            Some(Carried::Measured { path, measured }) => needs.conditions_after(path, measured),
            Some(Carried::Conditions(conditions)) => conditions,
        };
        if !conditions.limits.supports_minimum()
            && needs.role() == LinkPathRole::Active
            && !needs.viable_path()
        {
            return Err(ConnectionError::NoViablePath);
        }
        let (shortest, overheads) = needs.overheads(
            conditions
                .limits
                .capacity_for(sakuya_wire_v1::frame::write::FlightClass::AckOnly),
        );
        let room = DatagramRoom {
            link: &conditions.link,
            at,
            limits: conditions.limits,
            overheads,
            shortest,
        };
        let fill = InPlace {
            previous: &mut previous,
            carry: &mut carry,
            congestion_deadline: &mut congestion_deadline,
        };
        let planned = needs.plan_and_fill(batch, room, cx, fill);
        if core::mem::take(&mut congestion_deadline) {
            needs.congestion_deadline_changed();
        }
        match planned {
            Poll::Pending => {
                waits = true;
                break;
            }
            Poll::Ready(PlannedDatagram::ResendClose) => break,
            Poll::Ready(PlannedDatagram::Fill(filled)) => {
                blocked =
                    filled.is_none_or(|remainder| !remainder.is_empty() && needs.report(remainder));
                if blocked {
                    break;
                }
            }
        }
        if batch.len() == previous {
            empty += 1;
            if empty == EMPTY_DATAGRAMS_PER_POLL {
                break;
            }
        }
    }
    if needs.take_published_change() {
        needs.send_intents_changed();
    }
    let empty = batch.is_empty();
    if needs.filling_ended(blocked && empty, (waits || blocked) && empty, cx) {
        cx.waker().wake_by_ref();
    }
    if empty {
        Ok(Poll::Pending)
    } else {
        Ok(Poll::Ready(()))
    }
}

/// Finish the poll after running reactions that may have woken the planner.
pub fn filling_ended<T: Choices, P>(
    planner: &mut DriverLinkPathPlannerOf<T, P>,
    blocked: bool,
    waits: bool,
    cx: &mut Context<'_>,
) -> bool
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    planner
        .live_mut()
        .is_some_and(|p| p.filling_ended(blocked, waits, cx.waker()))
}

/// A single v1 fill projection, with the planner and core separated from
/// the columns that its plan may borrow for the duration of one datagram.
pub struct PlannedDatagramFields<'a, T: Choices, P: LogicalPathKeys + FeedbackSummariesOf, W>
where
    SendTypes<T, P>: HostSendStrategyTypes,
    crate::feedback::FeedbackSummaryOf<T, P>: 'static,
{
    pub planner: &'a mut DriverLinkPathPlannerOf<T, P>,
    pub core: &'a mut Core<T, P>,
    pub writer: W,
    pub close: &'a crate::v1::close_packet::ClosePacket,
    pub packet: nitori_driver::need::View<
        'a,
        super::packet_plans::PacketStateNeeds<T, P>,
        nitori_driver::need::EmptyPos,
    >,
    pub over: crate::clock::LinkIdOf<T>,
    pub recovery: Option<super::conditions_driver::SendRecoveryFields<'a, T, P>>,
    pub events: &'a mut crate::v1::events::ConnectionEventSink<crate::v1::EventsOf<T, P>>,
    pub entry: Option<(
        &'a crate::v1::link::LinkFacts,
        &'a mut crate::v1::amplification::AntiAmplification,
    )>,
    pub peer: crate::v1::recovery::timeout_driver::RecoveryPeerLimits,
    pub granularity: core::time::Duration,
    pub hold_ecn: bool,
}

pub fn threshold_granularity(
    thresholds: &crate::v1::pto::driver::RecoveryThresholds,
) -> core::time::Duration {
    thresholds.0.granularity()
}
