//! Measure, plan and fill the next datagrams of a live link path.

use core::task::{Context, Poll};

use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    capability::{Contributed, EachPiece, PieceList, PiecesOf},
    id::Numbered,
    need::{Cap, Clock, EmptyPos, Mut, Plus, PlusView, Pos, Ref},
};
use sakuya_recovery_v1::factory::LendCongestion;
use sakuya_wire_v1::frame::write::FlightClass;

use crate::{
    clock::{ConnectionChoices, InstantOf},
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, InjectSummary},
    frame_source::{
        HandshakePacket, InitialPacket, OneRttPacket, OneRttProbePacket, PartsFrameSources,
        SettlingProbePacket, ZeroRttPacket, driver::FrameWriters,
    },
    part::ProtocolContributions,
    role::LinkPathRole,
    send_strategy::{
        DatagramLimits, DriverContent, FrameSourceSet, Observe, PacketOverheads, PlannedDatagram,
        SendIntentsOf, SendStrategyTypes,
    },
    share::LogicalPathKeys,
    v1::{
        Choices, EventsOf, Side,
        component_events::SendIntentsChanged,
        error::{ConnectionError, V1ConnectionErrorOf},
        events::PacketEvents,
        recovery::{CongestionPartOf, OthersOf, RecoveryFactoryOf},
        send::{SendTypes, pending_driver::DriverContents},
        send_planning::{
            DriverLinkPathPlannerOf, HostSendStrategyTypes, LinkPathSendPlannerOf,
            PathOverheadNeeds, PublisherOf, SendStrategyCore, SendStrategyOf,
            SendStrategyPublisher, path_packet_overheads, poll_datagram_plan,
        },
    },
    write::PaddingSummary,
};

use super::{
    DatagramBatchOf, EMPTY_DATAGRAMS_PER_POLL, PacketSent,
    conditions_driver::{EvaluateDatagramNeeds, ViablePaths, evaluate_datagram, has_viable_path},
    fill_datagram_driver::{
        DatagramRoom, FillDatagramNeeds, ReportFilledDatagram, fill_datagram,
        report_filled_datagram,
    },
    packet_plans::WriteDatagram,
};

type Now<T> = Clock<<T as ConnectionChoices>::Clock>;
type Core<T, P> = SendStrategyCore<SendStrategyOf<T, P>>;
type Planner<T, P> = Mut<DriverLinkPathPlannerOf<T, P>>;
type Publisher<T, P> = Mut<SendStrategyPublisher<PublisherOf<T, P>>>;
type Planning<T, P, Q> =
    HList![Mut<SendStrategyPublisher<PublisherOf<T, P>>>, Contributed<DriverContents, Q>];
type Datagram<T, P, Q> = HList![Planning<T, P, Q>, FillDatagramNeeds<T, P, Q>];
type PlanThenFill<T, P, Q> = HList![Planner<T, P>, Mut<Core<T, P>>, Plus<Datagram<T, P, Q>>];
type FillBatch<T, P, Q> = HList![Now<T>, EvaluateDatagramNeeds<T, P>, PathOverheadNeeds<T, P>, PlanThenFill<T, P, Q>, ReportFilledDatagram<T, P>, Planner<T, P>, Publisher<T, P>, Cap<SendIntentsChanged>, Ref<LinkPathRole<InstantOf<T>>>, ViablePaths<T, P>];

/// Needs for batch filling before its contents go to the link.
pub type FillBatchNeeds<T, P, Q> = Plus<FillBatch<T, P, Q>>;

/// Fill and return a nonempty batch, or wait for the planner to wake this call.
/// A role that needs a close copy is handled by the close-packet sender.
/// Returns `NoViablePath` when no active or validating path can send.
pub fn poll_planned_batch<T, P, Q, S, Padding, I: Pos>(
    mut needs: PlusView<'_, FillBatch<T, P, Q>, I>,
    batch: &mut DatagramBatchOf<T, P, S>,
    cx: &mut Context<'_>,
) -> Result<Poll<()>, V1ConnectionErrorOf<P>>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + SendIntentsOf + 'static,
    P::SendIntents: 'static,
    S: 'static,
    <T::Side as Side>::Own: Numbered,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    FeedbackSummaryOf<T, P>: InjectSummary<PaddingSummary, Padding> + 'static,
    Q: PieceList<DriverContents> + PieceList<FrameWriters> + 'static,
    for<'a> PiecesOf<'a, Q, DriverContents>: EachPiece<
            DriverContents,
            DriverContent<<SendTypes<T, P> as SendStrategyTypes>::SendIntents>,
        >,
    for<'f, 'e> PiecesOf<'f, Q, FrameWriters>: ProtocolContributions<
            P,
            Protocol: WriteDatagram<T, P, PacketSent<'e, EventsOf<T, P>, InstantOf<T>, P>>,
        >,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
        >,
    PartsFrameSources<InitialPacket, P>: FrameSourceSet<Intents = P::SendIntents>,
    PartsFrameSources<HandshakePacket, P>: FrameSourceSet<Intents = P::SendIntents>,
    PartsFrameSources<ZeroRttPacket, P>: FrameSourceSet<Intents = P::SendIntents>,
    PartsFrameSources<OneRttPacket, P>: FrameSourceSet<Intents = P::SendIntents>,
    PartsFrameSources<OneRttProbePacket, P>: FrameSourceSet<Intents = P::SendIntents>,
    PartsFrameSources<SettlingProbePacket, P>: FrameSourceSet<Intents = P::SendIntents>,
    SendTypes<T, P>: HostSendStrategyTypes,
    LinkPathSendPlannerOf<T, P>: Observe<DatagramLimits> + Observe<PacketOverheads>,
{
    let at = needs.take::<Now<T>, _>().now();
    let mut empty = 0;
    let mut blocked = false;
    let mut waits = false;
    while !batch.is_full() {
        let previous = batch.len();
        let Some(conditions) =
            evaluate_datagram::<T, P, _>(needs.take::<EvaluateDatagramNeeds<T, P>, _>(), at)
        else {
            waits = true;
            break;
        };
        if !conditions.limits.supports_minimum()
            && *needs.take::<Ref<LinkPathRole<InstantOf<T>>>, _>() == LinkPathRole::Active
            && !has_viable_path::<T, P, _>(needs.take::<ViablePaths<T, P>, _>())
        {
            return Err(ConnectionError::NoViablePath);
        }
        let (shortest, overheads) = path_packet_overheads::<T, P, EmptyPos>(
            needs.take::<PathOverheadNeeds<T, P>, _>(),
            conditions.limits.capacity_for(FlightClass::AckOnly),
        );
        let filled = {
            let hlist_pat![planner, core, mut lending] = needs.take::<PlanThenFill<T, P, Q>, _>();
            let planned = {
                let hlist_pat![publisher, contents] = lending.take::<Planning<T, P, Q>, _>();
                poll_datagram_plan::<T, P, Q>(
                    planner,
                    core,
                    publisher,
                    contents,
                    conditions.limits,
                    overheads,
                    cx,
                )
            };
            match planned {
                Poll::Ready(PlannedDatagram::Fill(mut plan)) => {
                    fill_datagram::<T, P, Q, _, S, Padding, _>(
                        lending.take::<FillDatagramNeeds<T, P, Q>, _>(),
                        batch,
                        &mut plan,
                        DatagramRoom {
                            link: &conditions.link,
                            at,
                            limits: conditions.limits,
                            overheads,
                            shortest,
                        },
                    )
                }
                Poll::Ready(PlannedDatagram::ResendClose) => break,
                Poll::Pending => {
                    waits = true;
                    break;
                }
            }
        };
        blocked = match filled {
            Some(filled) => report_filled_datagram::<T, P, _>(
                needs.take::<ReportFilledDatagram<T, P>, _>(),
                filled,
            ),
            None => true,
        };
        if blocked {
            break;
        }
        if batch.len() == previous {
            empty += 1;
            if empty == EMPTY_DATAGRAMS_PER_POLL {
                break;
            }
        }
    }
    if needs.take::<Publisher<T, P>, _>().take_changed().is_some() {
        needs.take::<Cap<SendIntentsChanged>, _>().fire(());
    }
    let empty_batch = batch.is_empty();
    if let Some(planner) = needs.take::<Planner<T, P>, _>().live_mut()
        && planner.filling_ended(
            blocked && empty_batch,
            (waits || blocked) && empty_batch,
            cx.waker(),
        )
    {
        cx.waker().wake_by_ref();
    }
    if batch.is_empty() {
        Ok(Poll::Pending)
    } else {
        Ok(Poll::Ready(()))
    }
}
