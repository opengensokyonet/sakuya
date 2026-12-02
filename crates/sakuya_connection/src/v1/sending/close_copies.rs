//! Append the copies of an already sealed close allowed by the planner.

use core::task::{Context, Poll};

use bytes::Bytes;
use nitori_hetero::list::{List, list_pat};

use crate::{
    feedback::FeedbackSummariesOf,
    send_strategy::{CloseResendFacts, LinkPathSendPlanner, PlannedDatagram},
    share::LogicalPathKeys,
    v1::{
        Choices,
        send::SendTypes,
        send_planning::{
            HostSendStrategyTypes, LinkPathPlannerOf, PublisherOf, SendStrategyCore,
            SendStrategyOf, SendStrategyPublisher,
        },
    },
};

use super::DatagramBatchOf;

type PlannerParts<'a, T, P> = List![
    &'a mut SendStrategyCore<SendStrategyOf<T, P>>,
    &'a mut SendStrategyPublisher<PublisherOf<T, P>>,
    &'a mut LinkPathPlannerOf<T, P>,
];

pub(super) fn fill_close_copies<T, P, S>(
    list_pat![core, publisher, planner]: PlannerParts<'_, T, P>,
    datagram: &Bytes,
    facts: CloseResendFacts,
    batch: &mut DatagramBatchOf<T, P, S>,
    cx: &mut Context<'_>,
    mut charge: impl FnMut(usize) -> bool,
) -> Poll<()>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf,
    SendTypes<T, P>: HostSendStrategyTypes,
{
    let mut waits = false;
    let (send_planner, content) = planner.planner_and_driver_content();
    content.close = Some(facts);
    while !batch.is_full() {
        let Some(strategy) = core.strategy_mut() else {
            waits = true;
            break;
        };
        match send_planner.poll_plan(strategy, publisher.publisher_mut(), content, cx) {
            Poll::Pending => {
                waits = true;
                break;
            }
            Poll::Ready(PlannedDatagram::Fill(_)) => break,
            Poll::Ready(PlannedDatagram::ResendClose) => {
                if charge(datagram.len()) {
                    batch.push_close_packet(datagram.clone());
                }
            }
        }
    }
    planner.filling_ended(false, waits && batch.is_empty(), cx.waker());
    if batch.is_empty() {
        Poll::Pending
    } else {
        Poll::Ready(())
    }
}
