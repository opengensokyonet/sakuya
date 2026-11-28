//! Fill and send the native link path's batch, keeping it outside the tree.

use core::{future::poll_fn, task::Poll};
use std::sync::Arc;

use frunk_core::HList;
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, LoanHost, LoanNeeds},
    capability::{ContributionNeeds, DispatchSum, EachPart},
    id::Numbered,
    need::{At, Cap, Clock, Mut, Plus, Ref},
};
use sakuya_recovery_v1::{factory::LendCongestion, packet_number_space::PacketNumberSpaceKind};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire::parts::CoprodInjector;

use crate::{
    clock::{ConnectionChoices, InstantOf},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    feedback::{
        FeedbackRunOf, FeedbackSummariesOf, FeedbackSummaryOf, FrameFeedback, InjectSummary,
    },
    frame_source::{
        HandshakePacket, InitialPacket, OneRttPacket, OneRttProbePacket, PartsFrameSources,
        SettlingProbePacket, ZeroRttPacket, driver::FrameWriters,
    },
    kind::{ConnectionPriority, LinkPath},
    role::LinkPathRole,
    send_strategy::{
        DatagramLimits, DriverContent, FrameSourceSet, Observe, PacketOverheads, SendIntentsOf,
        SendStrategyTypes,
    },
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf, Side,
        close::{
            CloseReasonRecord, ImmediateClosePolicy, LocalCloseCause, TransportClose,
            roles_driver::{BeginClosing, begin_closing},
        },
        close_packet::seal_driver::{SealCloseNeeds, seal_close},
        common_choices::ImmediateClosePolicyOf,
        component_events::CloseReasonWritten,
        confirmation::HandshakeConfirmation,
        connection_ids::InitialDestinationConnectionIds,
        error::{ConnectionError, V1ConnectionErrorOf},
        events::PacketEvents,
        receive::v1_error,
        recovery::{CongestionPartOf, OthersOf, RecoveryFactoryOf},
        send::{SendTypes, pending_driver::DriverContents},
        send_planning::{HostSendStrategyTypes, LinkPathSendPlannerOf},
    },
    write::PaddingSummary,
};

use super::{
    DatagramBatchOf, LinkPathSendingLimits, PacketSent,
    close_copies_driver::{FillCloseCopies, poll_close_copies},
    give_up_driver::{GiveUpDatagrams, give_up_datagrams},
    handover_driver::{HandoverBatchExt, SendLoopNeeds},
    key_update_driver::{PrepareSendKeys, prepare_send_keys},
    packet_plans::WriteDatagram,
    planned_batch::{FillBatchNeeds, poll_planned_batch},
};

type CurrentRole<T> = Ref<LinkPathRole<InstantOf<T>>>;
type Now<T> = Clock<<T as ConnectionChoices>::Clock>;
type RetrySource = Ref<InitialDestinationConnectionIds>;
type SendingLimits = Ref<LinkPathSendingLimits>;
type Reason<T, P> = Mut<CloseReasonRecord<CloseCauseOf<T, P>>>;
type EndDataSending<T, P> = At<HandshakeConfirmation, BeginClosing<T, P>>;
type SendWork<T, P, Q> = HList![
    CurrentRole<T>, Now<T>, RetrySource, FillBatchNeeds<T, P, Q>, SealCloseNeeds<T, P>,
    FillCloseCopies<T, P>, GiveUpDatagrams<T, P, Q>, PrepareSendKeys<T, P>,
    Reason<T, P>, Cap<CloseReasonWritten>, EndDataSending<T, P>, SendingLimits,
];

/// All borrows for the sender of a link path.
pub type SendPathNeeds<T, P, Q> = SendLoopNeeds<T, P, Q, Plus<SendWork<T, P, Q>>>;

/// Send until this link path drains or ends. Holding the batch in the call
/// lets receive and timer actions change the tree during the link's send.
#[call]
pub async fn send_path<W, T, P, S, Ls, Padding, Ie>(host: &mut impl LentAccess<Family = W>)
where
    W: CallFamily<K = LinkPath<T, P>>,
    <W as CallFamily>::Q: Composition<Priority = ConnectionPriority>
        + ContributionNeeds<DriverContents>
        + ContributionNeeds<FrameWriters>
        + ContributionNeeds<FrameFeedback>,
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
        + FeedbackSummariesOf
        + ConnectionErrorsOf
        + SendIntentsOf
        + PartStarts<T, P>
        + 'static,
    P::SendIntents: 'static,
    S: 'static,
    Ls: Clone + 'static,
    <T::Side as Side>::Own: Numbered,
    P::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, Ie>,
    ConnectionErrorOf<P>: TransportClose,
    ImmediateClosePolicyOf<T>: ImmediateClosePolicy<CloseCauseOf<T, P>>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    FeedbackSummaryOf<T, P>: InjectSummary<PaddingSummary, Padding> + 'static,
    <W as CallFamily>::Q: EachPart<DriverContents, DriverContent<<SendTypes<T, P> as SendStrategyTypes>::SendIntents>>,
    <W as CallFamily>::Q:
        for<'e> WriteDatagram<T, P, PacketSent<'e, EventsOf<T, P>, InstantOf<T>, P>>,
    <W as CallFamily>::Q: for<'s> DispatchSum<
            FrameFeedback,
            FeedbackRunOf<'s, FeedbackSummaryOf<T, P>>,
            (InstantOf<T>, PacketNumberSpaceKind),
            (),
        >,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
    <W as CallFamily>::C: CallKind<
            <W as CallFamily>::Q,
            <W as CallFamily>::K,
            Needs = SendPathNeeds<T, P, <W as CallFamily>::Q>,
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
    let maximum = host.with(|mut driver| {
        driver.set_wake_priority(ConnectionPriority::Normal);
        driver
            .needs()
            .take::<Plus<SendWork<T, P, W::Q>>, _>()
            .take::<SendingLimits, _>()
            .max_datagrams_per_send
    });
    let mut batch = DatagramBatchOf::<T, P, S>::new(maximum);
    let mut last_retry = None;
    let mut closing = false;
    loop {
        let ready =
            poll_fn(|cx| {
                host.with(|mut driver| {
                    let mut needs = driver.needs().take::<Plus<SendWork<T, P, W::Q>>, _>();
                    let retry = needs.take::<RetrySource, _>().retry_source();
                    if retry != last_retry {
                        // Retry has already removed the previous batch's records.
                        drop(batch.take_accepted(usize::MAX));
                        last_retry = retry;
                    }
                    match *needs.take::<CurrentRole<T>, _>() {
                        LinkPathRole::Draining(_) => Poll::Ready(false),
                        LinkPathRole::Closing(_) => {
                            let now = needs.take::<Now<T>, _>().now();
                            if !closing && !batch.is_empty() {
                                give_up_datagrams::<T, P, W::Q, S, _>(
                                    needs.take::<GiveUpDatagrams<T, P, W::Q>, _>(),
                                    batch.take_accepted(usize::MAX),
                                    now,
                                    None,
                                );
                            }
                            closing = true;
                            let _ =
                                seal_close::<T, P, _>(needs.take::<SealCloseNeeds<T, P>, _>(), now);
                            poll_close_copies::<T, P, S, _>(
                                needs.take::<FillCloseCopies<T, P>, _>(),
                                &mut batch,
                                cx,
                            )
                            .map(|()| true)
                        }
                        _ => {
                            let now = needs.take::<Now<T>, _>().now();
                            let key_update = prepare_send_keys::<T, P, _>(
                                needs.take::<PrepareSendKeys<T, P>, _>(),
                                now,
                            )
                            .map_err(|source| ConnectionError::AeadLimitReached { source });
                            let filled = key_update.and_then(|()| {
                                poll_planned_batch::<T, P, W::Q, S, Padding, _>(
                                    needs.take::<FillBatchNeeds<T, P, W::Q>, _>(),
                                    &mut batch,
                                    cx,
                                )
                            });
                            let error = match filled {
                                Ok(filled) => return filled.map(|()| true),
                                Err(error) => v1_error::<P, Ie>(error),
                            };
                            let written = needs.take::<Reason<T, P>, _>().record(
                                CloseReason::Local(Arc::new(LocalCloseCause::Connection(error))),
                            );
                            if written.is_some() {
                                needs.take::<Cap<CloseReasonWritten>, _>().fire(());
                            }
                            begin_closing::<T, P, _>(needs.take::<EndDataSending<T, P>, _>());
                            if batch.is_empty() {
                                cx.waker().wake_by_ref();
                                Poll::Pending
                            } else {
                                Poll::Ready(true)
                            }
                        }
                    }
                })
            })
            .await;
        if !ready {
            return;
        }
        host.handover_batch::<S, Ls, Plus<SendWork<T, P, W::Q>>>(&mut batch, last_retry)
            .await;
    }
}

/// Send packets planned for one link path.
#[allow(clippy::type_complexity)]
pub struct SendLinkPath<T, P, S, Ls, Padding, Ie>(
    core::marker::PhantomData<fn() -> (T, P, S, Ls, Padding, Ie)>,
);

impl<Q, T, P, S, Ls, Padding: 'static, Ie: 'static> CallKind<Q, LinkPath<T, P>>
    for SendLinkPath<T, P, S, Ls, Padding, Ie>
where
    Q: Composition<Priority = ConnectionPriority>
        + ContributionNeeds<DriverContents>
        + ContributionNeeds<FrameWriters>
        + ContributionNeeds<FrameFeedback>,
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys
        + FeedbackSummariesOf
        + ConnectionErrorsOf
        + SendIntentsOf
        + PartStarts<T, P>
        + 'static,
    P::SendIntents: 'static,
    S: 'static,
    Ls: Clone + 'static,
    <T::Side as Side>::Own: Numbered,
    P::ConnectionErrors: CoprodInjector<V1ConnectionErrorOf<P>, Ie>,
    ConnectionErrorOf<P>: TransportClose,
    ImmediateClosePolicyOf<T>: ImmediateClosePolicy<CloseCauseOf<T, P>>,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    FeedbackSummaryOf<T, P>: InjectSummary<PaddingSummary, Padding> + 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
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
    type Needs = SendPathNeeds<T, P, Q>;
    type Op = SendPath<T, P, S, Ls, Padding, Ie>;

    fn start(_: &mut crate::kind::LinkPathStart<T::Link, InstantOf<T>>) -> Self::Op {
        SendPath::new()
    }
}
