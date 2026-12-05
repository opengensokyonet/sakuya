//! Measure, plan and fill the next datagrams of a live link path.

use super::{
    DatagramBatchOf, EMPTY_DATAGRAMS_PER_POLL,
    conditions_driver::DatagramConditions,
    fill_datagram_driver::{DatagramRoom, FilledDatagram},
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
    fn role(&mut self) -> LinkPathRole<InstantOf<T>>;
    fn viable_path(&mut self) -> bool;
    fn overheads(&mut self, max_len: usize) -> (Option<usize>, PacketOverheads);
    fn plan_and_fill(
        &mut self,
        batch: &mut DatagramBatchOf<T, P, S>,
        room: DatagramRoom<'_, T::Link>,
        cx: &mut Context<'_>,
    ) -> Poll<PlannedDatagram<Option<FilledDatagram<T>>>>;
    fn report(&mut self, filled: FilledDatagram<T>) -> bool;
    fn take_published_change(&mut self) -> bool;
    fn send_intents_changed(&mut self);
    fn filling_ended(&mut self, blocked: bool, waits: bool, cx: &mut Context<'_>) -> bool;
}

/// Run the declared phases in one poll, releasing the plan before reporting
/// the effects of writing frames or borrowing the planner again.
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
    while !batch.is_full() {
        let previous = batch.len();
        let Some(conditions) = needs.conditions(at) else {
            waits = true;
            break;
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
        match needs.plan_and_fill(batch, room, cx) {
            Poll::Pending => {
                waits = true;
                break;
            }
            Poll::Ready(PlannedDatagram::ResendClose) => break,
            Poll::Ready(PlannedDatagram::Fill(filled)) => {
                blocked = filled.is_none_or(|filled| needs.report(filled));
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

/// Run the v1 writer with its actual packet, publisher, ACK and recovery
/// columns. The caller reports the filled datagram after this loan returns.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_poll_plan_and_fill {
    ($fields:expr,$batch:expr,$room:expr,$cx:expr,$choices:ty,$parts:ty,$q:ty,$sent:ty,$padding:ty) => {{
        use ::core::task::Poll;
        use $crate::{
            send_strategy::{DatagramFillPlan, PlannedDatagram},
            v1::{
                send_planning::poll_datagram_plan,
                sending::fill_datagram_driver::{
                    DatagramMarking, FillDatagramNeeds, clear_repeats, fill_datagram,
                    prepare_datagram, repeat_crypto,
                },
            },
        };
        let fields = $fields;
        let room = $room;
        let mut writer = fields.writer;
        let planned = {
            let $crate::composition::__private::nitori_driver::nitori_hetero::list_pat![
                journals, acks, _, _, _
            ] = &writer.ack;
            let contents = $crate::composition::__private::nitori_driver::nitori_hetero::list![
                &**acks,
                &**journals,
                &*writer.crypto,
                &*writer.own,
                &*writer.tokens,
                &*writer.ids,
                &*writer.probe_pings,
                &*writer.response,
                &*writer.pmtu_probe,
                &*writer.validation,
                fields.close
            ];
            poll_datagram_plan::<$choices, $parts, $q>(
                fields.planner,
                fields.core,
                writer.publisher,
                contents,
                room.limits,
                room.overheads,
                $cx,
            )
        };
        match planned {
            Poll::Pending => Poll::Pending,
            Poll::Ready(PlannedDatagram::ResendClose) => Poll::Ready(PlannedDatagram::ResendClose),
            Poll::Ready(PlannedDatagram::Fill(mut plan)) => {
                let filled = (|| {
                    let prepared = prepare_datagram::<$choices, _>(
                        writer.ids,
                        writer.own,
                        writer.pmtu_probe,
                        fields.over,
                        *writer.role,
                        plan.leading_content()?,
                        &room,
                    )?;
                    let repeating = repeat_crypto::<$choices>(writer.probe_pings, writer.crypto);
                    let filled = fields.entry.and_then(|(facts, amplification)| {
                        fill_datagram::<$choices, $parts, $q, _, $sent, $padding>(
                            FillDatagramNeeds {
                                state: fields.packet,
                                events: fields.events,
                                amplification,
                                facts,
                                recovery: fields.recovery,
                            },
                            &mut writer,
                            $batch,
                            &mut plan,
                            room,
                            prepared,
                            DatagramMarking {
                                peer: fields.peer,
                                granularity: fields.granularity,
                                hold_ecn: fields.hold_ecn,
                            },
                        )
                    });
                    if repeating {
                        clear_repeats::<$choices>(writer.crypto);
                    }
                    filled
                })();
                Poll::Ready(PlannedDatagram::Fill(filled))
            }
        }
    }};
}
