//! Append the copies of an already sealed close allowed by the planner.

use core::task::{Context, Poll};

use nitori_hetero::list::{List, list_pat};

use crate::{
    feedback::FeedbackSummariesOf,
    send_strategy::{CloseResendFacts, LinkPathSendPlanner, PlannedDatagram},
    share::LogicalPathKeys,
    v1::{
        Choices,
        close_packet::SealedClosePacket,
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
    sealed: &SealedClosePacket,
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
        let strategy = core.strategy_mut();
        match apply_close_plan(
            send_planner.poll_plan(strategy, publisher.publisher_mut(), content, cx),
            sealed,
            batch,
            &mut charge,
        ) {
            Poll::Pending => {
                waits = true;
                break;
            }
            Poll::Ready(false) => break,
            Poll::Ready(true) => {}
        }
    }
    planner.filling_ended(false, waits && batch.is_empty(), cx.waker());
    if batch.is_empty() {
        Poll::Pending
    } else {
        Poll::Ready(())
    }
}

/// A ready copy consumes one plan, even if credit does not cover it.
pub(in crate::v1) fn apply_close_plan<F, S, C>(
    plan: Poll<PlannedDatagram<F>>,
    sealed: &SealedClosePacket,
    batch: &mut crate::v1::datagram_batch::DatagramBatch<S, S, S, C>,
    charge: &mut impl FnMut(usize) -> bool,
) -> Poll<bool> {
    match plan {
        Poll::Pending => Poll::Pending,
        Poll::Ready(PlannedDatagram::Fill(_)) => Poll::Ready(false),
        Poll::Ready(PlannedDatagram::ResendClose) => {
            let datagram = sealed.datagram();
            if charge(datagram.len()) {
                batch.push_close_packet(datagram);
                if !sealed.plain_packets().is_empty() {
                    batch.record_last_packets(sealed.plain_packets().to_vec());
                }
            }
            Poll::Ready(true)
        }
    }
}
