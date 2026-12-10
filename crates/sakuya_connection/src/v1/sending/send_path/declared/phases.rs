//! Consume the short loans in the native sender's order.

use core::{
    num::NonZeroUsize,
    task::{Context, Poll, Waker},
};

use nitori_driver::{
    driver::child_key_step,
    id::Numbered,
    need::EmptyPos,
    nitori_hetero::{
        list, list_pat,
        position::In,
        sum::{Alternative, Sum},
    },
};
use sakuya_link::SendAcceptance;
use sakuya_recovery_v1::factory::LendCongestion;
use sakuya_stream_sets::resets::{StreamResetsOf, StreamResetsOfParts};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::connection_id::ConnectionId;

use crate::{
    clock::{ConnectionChoices, InstantOf},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, InjectSummary},
    frame_source::{
        HandshakePacket, InitialPacket, OneRttPacket, OneRttProbePacket, PartsFrameSources,
        SettlingProbePacket, ZeroRttPacket,
    },
    kind::{self, ConnectionPriority},
    part::position::PartPosition,
    role::LinkPathRole,
    send_strategy::{
        DatagramFillPlan, FrameSourceSet, Observe, PacketOverheads, PlannedDatagram, SendIntentsOf,
    },
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf, ImmediateClosePolicyOf, Part, SendParametersOf, Side,
        StreamSetFamilyOf,
        aead_usage::AeadLimitReachedError,
        close::ImmediateClosePolicy,
        close::roles_driver::CloseDisposition,
        close_packet::seal_driver::seal_close,
        error::V1ConnectionErrorOf,
        events::{ConnectionEvents, PacketEvents},
        feedback::FeedbackSummary,
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf,
            feedback_driver::AdditionalRetainedFeedback,
        },
        send::{SendTypes, V1FrameWriterLoan, pending_driver::GatherV1Content},
        send_planning::{
            ComponentPublishing, DriverLinkPathPlannerOf, HostSendStrategyTypes,
            LinkPathSendPlannerOf, PublisherOf, SendStrategyOf, StrategyPublisherFor,
            path_packet_overheads, poll_datagram_plan,
        },
        sending::{
            DatagramBatchOf,
            accepted_driver::AcceptDatagrams,
            close_copies_driver::{FillCloseCopies, poll_close_copies},
            conditions_driver::{
                DatagramConditions, EvaluateDatagramNeeds, MeasuredDatagram, SendRecoveryFields,
                evaluate_datagram, has_viable_path, with_send_recovery,
            },
            fill_datagram_driver::{
                DatagramMarking, DatagramRoom, FillDatagramNeeds, ReportColumns, ReportNotices,
                ReportRemainder, fill_datagram, prepare_datagram, repeat_crypto, report_in_place,
            },
            give_up_driver::{GiveUpDatagrams, PendingDatagram, give_up_datagrams},
            handover_driver::WakePendingHandover,
            key_update_driver::{prepare_sending_key, report_send_key_update},
            packet_plans::WriteDatagram,
            planned_batch::{
                Carried, FillBatchNeeds, InPlace, PlannedDatagramFields, filling_ended,
                poll_planned_batch, threshold_granularity,
            },
            send_path::{SendPathPhases, SendPathState},
        },
        state_choices::{StateMakerChoices, StateSide},
        streams::{StreamSet, StreamsOf, native_set::StreamSetPositions, send::StreamIntent},
    },
    write::PaddingSummary,
};

use super::{
    DeclaredSendPathLoan, SendExtraWriter, V1DriverContentLoan, V1FrameWriteLoan,
    with_send_path_pos,
};

type Instant<T> = InstantOf<T>;
type Transport<T> = <T as ConnectionChoices>::Link;
type FillFields<'a, T, P, Extra> = PlannedDatagramFields<
    'a,
    T,
    P,
    V1FrameWriterLoan<'a, T, P, <Extra as SendExtraWriter>::Loan<'a>>,
>;

with_send_path_pos! {
    for [I, T, P, Extra];
    impl [I, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls]
        [DeclaredSendPathLoan<'_, I, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls>]
    where [
        T: Choices<Clock: 'static>,
        T::Side: Side<Own = Own>
            + StateSide<
                NewTokens = Tokens,
                OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>> = Early,
            >,
        P: LogicalPathKeys
            + PartStarts<T, P>
            + FeedbackSummariesOf
            + ConnectionErrorsOf
            + StreamResetsOf
            + StreamSetPositions
            + PartPosition<Part>
            + 'static,
        <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
            Alternative<FeedbackSummary<InstantOf<T>>, <P as PartPosition<Part>>::Index>,
        FeedbackSummaryOf<T, P>: 'static,
        EventsOf<T, P>: 'static,
        Q: nitori_driver::call::Composition<Clock = T::Clock, Priority = ConnectionPriority>,
        Own: 'static,
        Tokens: 'static,
        Early: 'static,
        Retained: AdditionalRetainedFeedback<T, P>,
        Extra: SendExtraWriter,
        S: 'static,
        Ls: Clone + 'static,
        SendTypes<T, P>: HostSendStrategyTypes,
        SendStrategyOf<T, P>: 'static,
        DriverLinkPathPlannerOf<T, P>: 'static,
        PublisherOf<T, P>:
            StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
        StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
        StreamsOf<T, P>: StreamSet<
                CloseCauseOf<T, P>,
                SendTypes<T, P>,
                StreamResetsOfParts<P>,
                SendParameters = SendParametersOf<T>,
            > + 'static,
        RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
                InstantOf<T>,
                OthersOf<'a, T, P>,
                Part = CongestionPartOf<T, P>,
                SentState = S,
                LossState = Ls,
            >,
    ]
    {
    fn read_send_state(&mut self) -> SendPathState<Instant<T>> {
        self.read_state(|list_pat![ids, role, clock]| SendPathState {
            retry: ids.retry_source(),
            role: *role,
            now: clock.now(),
        })
    }

    /// Lend the current recovery with its peers in storage order.
    pub fn send_recovery<R>(
        &mut self,
        run: impl for<'a> FnOnce(Option<SendRecoveryFields<'a, T, P>>) -> R,
    ) -> R {
        self.recovery_fields(|list_pat![factory, members]| {
            with_send_recovery::<T, P, _>(factory, members, run)
        })
    }

    /// Read the live link path's datagram limits and amplification credit.
    pub fn path_facts<R>(&mut self, run: impl FnOnce(EvaluateDatagramNeeds<Transport<T>>) -> R) -> R {
        self.read_datagram_facts(|list_pat![over, peer, role, confirmed, entries]| {
            // A live path retains its link entry throughout a send batch.
            let list_pat![link, facts, credit] = entries
                .get(&over)
                .expect("the live send path must have a matching link entry");
            run(EvaluateDatagramNeeds::new(
                &link.0,
                facts,
                credit,
                *peer,
                role.kind(),
                *confirmed,
            ))
        })
    }

    /// Lend the packet writers and the selected recovery for one datagram.
    pub fn plan_and_fill_fields<R>(
        &mut self,
        run: impl for<'a> FnOnce(FillFields<'a, T, P, Extra>) -> R,
    ) -> R {
        self.fill_fields(|list_pat![
            at,
            over,
            planner,
            core,
            list_pat![
                streams,
                publisher,
                ack,
                crypto,
                role,
                response,
                probe_pings,
                pmtu_probe,
                protection,
                validation,
                ids,
                own,
                tokens,
            ],
            extension,
            close,
            numbers,
            initial,
            handshake,
            zero_rtt,
            one_rtt,
            sent,
            usage,
            factory,
            members,
            events,
            mut entries,
            peer,
            thresholds,
            _,
            _,
            _,
            _,
        ]| {
            let path = child_key_step::<kind::Connection<T, P>, kind::LogicalPath<T, P>, _>(at.route())
                .expect("the send path has a logical parent")
                .key;
            let hold_ecn = members.iter().any(|(list_pat![key, link], list_pat![_, _, _, _, ecn])| {
                key == path && link != &over && ecn.marked_outstanding() > 0
            });
            let mut extension = Extra::extract_extra(extension);
            with_send_recovery::<T, P, _>(factory, members, |recovery| {
                let entry = entries
                    .get_mut(&over)
                    .map(|list_pat![_, facts, credit]| (*facts, &mut **credit));
                let fields = PlannedDatagramFields::<T, P, _> {
                    planner,
                    core,
                    writer: V1FrameWriterLoan {
                        streams,
                        publisher,
                        ack,
                        crypto,
                        role,
                        response,
                        probe_pings,
                        pmtu_probe,
                        protection,
                        validation,
                        ids,
                        own,
                        tokens,
                        extension: Extra::reborrow_loan(&mut extension),
                    },
                    close,
                    over: over.clone(),
                    packet: list![
                        path.clone(),
                        over,
                        numbers,
                        initial,
                        handshake,
                        zero_rtt,
                        one_rtt,
                        sent,
                        usage
                    ],
                    recovery,
                    events,
                    entry,
                    peer: *peer,
                    granularity: threshold_granularity(thresholds),
                    hold_ecn,
                };
                run(fields)
            })
        })
    }

    fn accept_fields<R>(&mut self, run: impl FnOnce(AcceptDatagrams<'_, T, P>) -> R) -> R {
        self.accept_columns(|list_pat![
            rejection, peer, journals, recovery, first, numbers, validation, idle, clock, events
        ]| {
            run(AcceptDatagrams {
                rejection,
                peer: *peer,
                journals,
                recovery: recovery.map(|list_pat![loss, ecn]| (loss, ecn)),
                first,
                numbers,
                validation,
                idle,
                clock,
                events,
            })
        })
    }

    /// Settle the accepted prefix of the handed-over datagram batch.
    pub fn accept_datagrams(
        &mut self,
        batch: &mut DatagramBatchOf<T, P, S>,
        receipt: SendAcceptance<Instant<T>>,
        now: Instant<T>,
        ceiling: Option<usize>,
    ) where
        EventsOf<T, P>: PacketEvents<Instant<T>, P>,
    {
        crate::__v1_accept_datagrams!(self, batch, receipt, now, ceiling, T, P, S, Ls)
    }

    fn notify_congestion_update(&mut self) {
        self.congestion_deadline_notice(|firing| firing.defer());
        self.congestion_changed(|firing| firing.defer());
    }

    fn notify_pmtu_update(&mut self) {
        self.pmtu_deadline_notice(|mut firing| firing.fire(()));
        self.pmtu_concluded(|mut firing| firing.fire(()));
    }

    fn notify_probe_timeout(&mut self) {
        if self.has_recovery(|recovery| recovery.is_some()) {
            self.probe_timeout_notice(|firing| firing.defer());
        }
    }

    fn notify_datagram_credit(&mut self) {
        self.amplification_notice(|mut firing| firing.fire(()));
    }

    fn notify_datagram_congestion_deadline(&mut self) {
        self.congestion_deadline_notice(|firing| firing.defer());
    }

    fn notify_datagram_crypto(&mut self) {
        self.crypto_notice(|mut firing| firing.fire(()));
    }
    }
}

impl<I: nitori_driver::need::Pos, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls>
    WakePendingHandover
    for DeclaredSendPathLoan<'_, I, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls>
where
    T: Choices<Clock: 'static>,
    T::Side: Side<Own = Own>
        + StateSide<
            NewTokens = Tokens,
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>> = Early,
        >,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + FeedbackSummariesOf
        + ConnectionErrorsOf
        + StreamResetsOf
        + StreamSetPositions
        + PartPosition<Part>
        + 'static,
    <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
        Alternative<FeedbackSummary<InstantOf<T>>, <P as PartPosition<Part>>::Index>,
    FeedbackSummaryOf<T, P>: 'static,
    EventsOf<T, P>: 'static,
    Q: nitori_driver::call::Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    Own: 'static,
    Tokens: 'static,
    Early: 'static,
    Retained: AdditionalRetainedFeedback<T, P>,
    Extra: SendExtraWriter,
    S: 'static,
    Ls: Clone + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    SendStrategyOf<T, P>: 'static,
    DriverLinkPathPlannerOf<T, P>: 'static,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
{
    fn wake_handover_on_role_change(&mut self, waker: &Waker) {
        self.planner(|planner| planner.keep_send_waker(waker));
    }
}

with_send_path_pos! {
    for [I, T, P, Extra];
    impl [I, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls] [SendPathPhases<T, P, S>
        for DeclaredSendPathLoan<'_, I, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls>]
    where [
        T: Choices<Clock: 'static>,
        T::Side: Side<Own = Own>
            + StateSide<
                NewTokens = Tokens,
                OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>> = Early,
            >,
        ConnectionErrorOf<P>: crate::v1::close::TransportClose,
        P: LogicalPathKeys
            + PartStarts<T, P>
            + FeedbackSummariesOf
            + ConnectionErrorsOf
            + SendIntentsOf
            + StreamResetsOf
            + StreamSetPositions
            + PartPosition<Part, Index: 'static>
            + 'static,
        <P as crate::send_strategy::SendIntentsOf>::SendIntents: 'static,
        <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
            Alternative<FeedbackSummary<InstantOf<T>>, <P as PartPosition<Part>>::Index>,
        FeedbackSummaryOf<T, P>: InjectSummary<PaddingSummary, (<P as PartPosition<Part>>::Index, In<0>)>
            + 'static,
        EventsOf<T, P>: ConnectionEvents<InstantOf<T>> + PacketEvents<InstantOf<T>, P> + 'static,
        ImmediateClosePolicyOf<T>: ImmediateClosePolicy<CloseCauseOf<T, P>>,
        Q: V1DriverContentLoan<T, P>
            + V1FrameWriteLoan<T, P, Extra>
            + for<'e> WriteDatagram<T, P, crate::v1::sending::PacketSent<'e, EventsOf<T, P>, InstantOf<T>, P>>
            + nitori_driver::call::Composition<Clock = T::Clock, Priority = ConnectionPriority>
            + 'static,
        LinkPathSendPlannerOf<T, P>: Observe<crate::send_strategy::DatagramLimits> + Observe<PacketOverheads>,
        Own: Numbered + 'static,
        Tokens: 'static,
        Early: 'static,
        Retained: AdditionalRetainedFeedback<T, P>,
        Extra: SendExtraWriter,
        S: 'static,
        Ls: Clone + 'static,
        SendTypes<T, P>: HostSendStrategyTypes,
        SendStrategyOf<T, P>: 'static,
        DriverLinkPathPlannerOf<T, P>: 'static,
        PublisherOf<T, P>:
            StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
        StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
        StreamsOf<T, P>: StreamSet<
                CloseCauseOf<T, P>,
                SendTypes<T, P>,
                StreamResetsOfParts<P>,
                SendParameters = SendParametersOf<T>,
            > + 'static,
        for<'a> PartsFrameSources<InitialPacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<HandshakePacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<ZeroRttPacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<OneRttPacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<OneRttProbePacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<SettlingProbePacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
                InstantOf<T>,
                OthersOf<'a, T, P>,
                Part = CongestionPartOf<T, P>,
                SentState = S,
                LossState = Ls,
            >,
    ]
    {
    fn sending_limits(&mut self) -> Option<NonZeroUsize> {
        Some(self.read_limits(|limits| limits.max_datagrams_per_send))
    }

    fn send_state(&mut self) -> Option<SendPathState<Instant<T>>> {
        Some(self.read_send_state())
    }

    fn give_up(
        &mut self,
        datagrams: impl IntoIterator<Item = PendingDatagram<T, P, S>>,
        now: Instant<T>,
        link_ceiling: Option<usize>,
    ) {
        let unsent = self.unsent_fields(
            |list_pat![rejection, peer, thresholds, rtt, journals, feedback]| {
                give_up_datagrams::<T, P, _, S>(
                    GiveUpDatagrams {
                        rejection,
                        peer: *peer,
                        thresholds,
                        rtt,
                        journals,
                        feedback,
                    },
                    datagrams,
                    now,
                )
            },
        );
        crate::__v1_give_up_datagrams!(@settle self, unsent, now, link_ceiling);
    }

    fn seal_close(&mut self, now: Instant<T>) {
        seal_close::<T, P>(self, now);
    }

    fn fill_close_copies(&mut self, batch: &mut DatagramBatchOf<T, P, S>, cx: &mut Context<'_>) -> Poll<()> {
        let filled = self.close_copies_fields(|list_pat![core, publisher, planner, packet, over, mut entries]| {
            poll_close_copies(
                FillCloseCopies::<T, P>::on_link(
                    core,
                    publisher,
                    planner,
                    packet,
                    &over,
                    &mut entries,
                ),
                batch,
                cx,
            )
        });
        filled.notify_credit_changed(|| self.amplification_notice(|mut firing| firing.fire(())))
    }

    fn prepare_keys(&mut self, now: Instant<T>) -> Result<(), AeadLimitReachedError> {
        let generation = self.prepare_key(|steps| prepare_sending_key::<T, P, _, _>(steps, now))?;
        if let Some(generation) = generation {
            self.reports(|events| report_send_key_update::<T, P>(events, now, generation));
        }
        Ok(())
    }

    fn fill_batch(
        &mut self,
        batch: &mut DatagramBatchOf<T, P, S>,
        cx: &mut Context<'_>,
    ) -> Result<Poll<()>, V1ConnectionErrorOf<P>> {
        poll_planned_batch(self, batch, cx)
    }

    fn record_close(&mut self, reason: CloseReason<CloseCauseOf<T, P>>) -> bool {
        self.close(|mut closing| closing.write_reason(reason))
    }

    fn notify_close(&mut self) {
        self.close(|mut closing| closing.notify_close());
    }

    fn end_data_sending(&mut self) {
        self.close(|mut closing| closing.begin_closing());
    }

    fn prepare_handover(&mut self, batch: &mut DatagramBatchOf<T, P, S>, retry: Option<ConnectionId>) -> Option<Transport<T>> {
        crate::__v1_prepare_handover!(self, batch, retry, T, P, S)
    }

    fn settle_handover(
        &mut self,
        batch: &mut DatagramBatchOf<T, P, S>,
        retry: Option<ConnectionId>,
        link: &Transport<T>,
        receipt: Option<SendAcceptance<Instant<T>>>,
    ) {
        crate::__v1_settle_handover!(self, batch, retry, link, receipt);
    }
    }
}

with_send_path_pos! {
    for [I, T, P, Extra];
    impl [I, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls] [FillBatchNeeds<T, P, S>
        for DeclaredSendPathLoan<'_, I, T, P, Q, Own, Tokens, Early, Retained, Extra, S, Ls>]
    where [
        T: Choices<Clock: 'static>,
        T::Side: Side<Own = Own>
            + StateSide<
                NewTokens = Tokens,
                OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>> = Early,
            >,
        P: LogicalPathKeys
            + PartStarts<T, P>
            + FeedbackSummariesOf
            + ConnectionErrorsOf
            + crate::send_strategy::SendIntentsOf
            + StreamResetsOf
            + StreamSetPositions
            + PartPosition<Part, Index: 'static>
            + 'static,
        <P as crate::send_strategy::SendIntentsOf>::SendIntents: 'static,
        <P as FeedbackSummariesOf>::FeedbackSummaries<InstantOf<T>>:
            Alternative<FeedbackSummary<InstantOf<T>>, <P as PartPosition<Part>>::Index>,
        FeedbackSummaryOf<T, P>: InjectSummary<PaddingSummary, (<P as PartPosition<Part>>::Index, In<0>)>
            + 'static,
        EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
        Q: V1DriverContentLoan<T, P>
            + V1FrameWriteLoan<T, P, Extra>
            + for<'e> WriteDatagram<T, P, crate::v1::sending::PacketSent<'e, EventsOf<T, P>, InstantOf<T>, P>>
            + nitori_driver::call::Composition<Clock = T::Clock, Priority = ConnectionPriority>
            + 'static,
        LinkPathSendPlannerOf<T, P>: Observe<crate::send_strategy::DatagramLimits> + Observe<PacketOverheads>,
        Own: Numbered + 'static,
        Tokens: 'static,
        Early: 'static,
        Retained: AdditionalRetainedFeedback<T, P>,
        Extra: SendExtraWriter,
        S: 'static,
        Ls: Clone + 'static,
        SendTypes<T, P>: HostSendStrategyTypes,
        SendStrategyOf<T, P>: 'static,
        DriverLinkPathPlannerOf<T, P>: 'static,
        PublisherOf<T, P>:
            StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
        StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
        StreamsOf<T, P>: StreamSet<
                CloseCauseOf<T, P>,
                SendTypes<T, P>,
                StreamResetsOfParts<P>,
                SendParameters = SendParametersOf<T>,
            > + 'static,
        for<'a> PartsFrameSources<InitialPacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<HandshakePacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<ZeroRttPacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<OneRttPacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<OneRttProbePacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        for<'a> PartsFrameSources<SettlingProbePacket, P>:
            FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
        RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
                InstantOf<T>,
                OthersOf<'a, T, P>,
                Part = CongestionPartOf<T, P>,
                SentState = S,
                LossState = Ls,
            >,
    ]
    {
    fn now(&mut self) -> Instant<T> {
        self.handover_fields(|steps| steps.skip().skip().skip().next(|clock| clock.now()).0)
    }

    fn conditions(&mut self, now: Instant<T>) -> Option<DatagramConditions<Transport<T>>> {
        crate::__v1_evaluate_datagram!(self, now)
    }

    fn role(&mut self) -> LinkPathRole<Instant<T>> {
        self.read_send_state().role
    }

    fn viable_path(&mut self) -> bool {
        self.read_viability(|list_pat![links, recoveries, entries]| {
            has_viable_path::<T, P>(&links, &recoveries, &entries)
        })
    }

    fn overheads(&mut self, max_len: usize) -> (Option<usize>, PacketOverheads) {
        self.read_overheads(|fields| path_packet_overheads::<T, P, EmptyPos>(fields, max_len))
    }

    fn conditions_after(
        &mut self,
        path: EvaluateDatagramNeeds<Transport<T>>,
        measured: MeasuredDatagram,
    ) -> DatagramConditions<Transport<T>> {
        if measured.pmtu_changed {
            self.notify_pmtu_update();
        }
        self.pending_pmtu(|pending| evaluate_datagram(path, Some(measured), pending))
    }

    /// Plan and fill datagrams under one fill loan, reporting each as far as
    /// the loan allows, for as long as nothing needs another loan.
    fn plan_and_fill(
        &mut self,
        batch: &mut DatagramBatchOf<T, P, S>,
        room: DatagramRoom<'_, Transport<T>>,
        cx: &mut Context<'_>,
        fill: InPlace<'_, T>,
    ) -> Poll<PlannedDatagram<Option<ReportRemainder<T>>>> {
        let InPlace {
            previous,
            carry,
            congestion_deadline,
        } = fill;
        self.fill_fields(|list_pat![
            at,
            over,
            planner,
            core,
            list_pat![
                mut streams,
                publisher,
                list_pat![journals, obligations, generation, list_pat![timers, waker], clock],
                crypto,
                role,
                response,
                probe_pings,
                pmtu_probe,
                protection,
                validation,
                ids,
                own,
                tokens,
            ],
            extension,
            close,
            numbers,
            initial,
            handshake,
            zero_rtt,
            one_rtt,
            sent,
            usage,
            factory,
            members,
            events,
            mut entries,
            peer,
            thresholds,
            registrar,
            confirmed,
            connection_id_deadlines,
            shared_send_inputs,
        ]| {
            let path = child_key_step::<kind::Connection<T, P>, kind::LogicalPath<T, P>, _>(at.route())
                .expect("the send path has a logical parent")
                .key;
            let hold_ecn = members.iter().any(|(list_pat![key, link], list_pat![_, _, _, _, ecn])| {
                key == path && link != &over && ecn.marked_outstanding() > 0
            });
            let mut extension = Extra::extract_extra(extension);
            let granularity = threshold_granularity(thresholds);
            let peer = *peer;
            let confirmed = *confirmed;
            let now = room.at;
            let mut conditions = DatagramConditions {
                link: room.link.clone(),
                limits: room.limits,
            };
            let mut overheads = room.overheads;
            let mut shortest = room.shortest;
            with_send_recovery::<T, P, _>(factory, members, |mut recovery| loop {
                let room = DatagramRoom {
                    link: &conditions.link,
                    at: now,
                    limits: conditions.limits,
                    overheads,
                    shortest,
                };
                let writer = V1FrameWriterLoan::<T, P, _> {
                    streams: streams.as_deref_mut(),
                    publisher: &mut *publisher,
                    ack: list![
                        &mut *journals,
                        &mut *obligations,
                        &mut *generation,
                        list![&mut *timers, waker],
                        clock,
                    ],
                    crypto: &mut *crypto,
                    role,
                    response: &mut *response,
                    probe_pings: &mut *probe_pings,
                    pmtu_probe: &mut *pmtu_probe,
                    protection,
                    validation: &mut *validation,
                    ids: &mut *ids,
                    own: &mut *own,
                    tokens: &mut *tokens,
                    extension: Extra::reborrow_loan(&mut extension),
                };
                let planned = {
                    let list_pat![journals, acks, _, _, _] = &writer.ack;
                    let contents: GatherV1Content<'_, T> = list![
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
                        close
                    ];
                    poll_datagram_plan::<T, P, Q>(
                        &mut *planner,
                        &mut *core,
                        &mut *writer.publisher,
                        Q::into_content_loan(contents),
                        room.limits,
                        room.overheads,
                        cx,
                    )
                };
                let filled = match planned {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(PlannedDatagram::ResendClose) => {
                        return Poll::Ready(PlannedDatagram::ResendClose);
                    }
                    Poll::Ready(PlannedDatagram::Fill(mut plan)) => (|| {
                        let prepared = prepare_datagram::<T, _>(
                            writer.ids,
                            writer.own,
                            writer.pmtu_probe,
                            over.clone(),
                            *writer.role,
                            plan.leading_content()?,
                            &room,
                        )?;
                        let repeating = repeat_crypto::<T>(writer.probe_pings, writer.crypto);
                        let mut sources = Q::into_write_loan(writer);
                        let entry = entries
                            .get_mut(&over)
                            .map(|list_pat![_, facts, credit]| (*facts, &mut **credit));
                        let filled = entry.and_then(|(facts, amplification)| {
                            fill_datagram::<
                                T,
                                P,
                                Q,
                                _,
                                S,
                                (<P as PartPosition<Part>>::Index, In<0>),
                            >(
                                FillDatagramNeeds {
                                    state: list![
                                        path.clone(),
                                        over.clone(),
                                        &*numbers,
                                        &*initial,
                                        &*handshake,
                                        &*zero_rtt,
                                        &*one_rtt,
                                        &mut *sent,
                                        &mut *usage
                                    ],
                                    events: &mut *events,
                                    amplification,
                                    facts,
                                    recovery: recovery.as_mut().map(SendRecoveryFields::reborrow),
                                },
                                &mut sources,
                                batch,
                                &mut plan,
                                room,
                                prepared,
                                DatagramMarking {
                                    peer,
                                    granularity,
                                    hold_ecn,
                                },
                            )
                        });
                        if repeating {
                            Q::clear_writer_repeats(&mut sources);
                        }
                        filled
                    })(),
                };
                let Some(filled) = filled else {
                    return Poll::Ready(PlannedDatagram::Fill(None));
                };
                let remainder = report_in_place(
                    filled,
                    ReportColumns {
                        ids: &mut *ids,
                        registrar: &mut *registrar,
                        probe_pings: &mut *probe_pings,
                        validation: &mut *validation,
                    },
                    ReportNotices {
                        connection_id_deadlines,
                        shared_send_inputs,
                        congestion_deadline: &mut *congestion_deadline,
                    },
                );
                // Past this point the loan ends with the datagram, and the
                // outer loop goes on from the same state.
                let stop = !remainder.is_empty() || batch.len() == *previous || batch.is_full();
                let done = move || Poll::Ready(PlannedDatagram::Fill(Some(remainder)));
                if stop {
                    return done();
                }
                // The conditions of `__v1_evaluate_datagram!` for the next datagram.
                let Some(list_pat![link, facts, credit]) = entries.get(&over) else {
                    return done();
                };
                let needs = EvaluateDatagramNeeds::new(&link.0, facts, credit, peer, role.kind(), confirmed);
                let Some(current) = recovery.as_mut() else {
                    return done();
                };
                let measured = current.reborrow().measure(&needs, now);
                if measured.congestion_changed {
                    *congestion_deadline = true;
                }
                if measured.pmtu_changed {
                    *carry = Some(Carried::Measured {
                        path: needs,
                        measured,
                    });
                    return done();
                }
                let next = evaluate_datagram(needs, Some(measured), &mut *pmtu_probe);
                if !next.limits.supports_minimum() {
                    *carry = Some(Carried::Conditions(next));
                    return done();
                }
                (shortest, overheads) = path_packet_overheads::<T, P, EmptyPos>(
                    list![
                        &*ids,
                        &*numbers,
                        &*sent,
                        &*initial,
                        &*handshake,
                        &*zero_rtt,
                        &*one_rtt,
                        &*own,
                        over.clone()
                    ],
                    next.limits
                        .capacity_for(sakuya_wire_v1::frame::write::FlightClass::AckOnly),
                );
                conditions = next;
                *previous = batch.len();
            })
        })
    }

    #[inline(always)]
    fn report(&mut self, remainder: ReportRemainder<T>) -> bool {
        crate::__v1_report_datagram_remainder!(self, remainder, T, P)
    }

    fn congestion_deadline_changed(&mut self) {
        self.notify_datagram_congestion_deadline();
    }

    fn take_published_change(&mut self) -> bool {
        self.publisher(|publisher| publisher.take_changed().is_some())
    }

    fn send_intents_changed(&mut self) {
        self.notify_send_intents(|mut firing| firing.fire(()));
    }

    fn filling_ended(&mut self, blocked: bool, waits: bool, cx: &mut Context<'_>) -> bool {
        self.planner(|planner| filling_ended::<T, P>(planner, blocked, waits, cx))
    }
    }
}
