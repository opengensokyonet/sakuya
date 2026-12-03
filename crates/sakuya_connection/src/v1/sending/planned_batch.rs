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
    send_strategy::{PacketOverheads, PlannedDatagram, SendStrategyTypes},
    share::LogicalPathKeys,
    v1::{
        Choices,
        error::{ConnectionError, V1ConnectionErrorOf},
        send::{SendTypes, pending_driver::DriverContentPlans},
        send_planning::{
            DriverLinkPathPlannerOf, HostSendStrategyTypes, SendStrategyCore, SendStrategyOf,
        },
    },
};
use core::task::{Context, Poll};

type Intents<T, P> = <SendTypes<T, P> as SendStrategyTypes>::SendIntents;
type Core<T, P> = SendStrategyCore<SendStrategyOf<T, P>>;

#[doc(hidden)]
pub use crate::v1::send_planning::link_path_driver::SendIntentsUnfulfilled;

pub trait DescendantContentPhases<T: Choices, P, Q: DriverContentPlans<Intents<T, P>>>
where
    SendTypes<T, P>: HostSendStrategyTypes,
{
    fn for_each_planner(
        &mut self,
        visit: impl FnMut(&mut DriverLinkPathPlannerOf<T, P>, Q::Loan<'_>),
    );
}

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

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_plan_and_fill_fields {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty,$choices:ty,$parts:ty,$plan:ident)) => {
        $crate::__v1_plan_and_fill_fields!(
            operations [$($callback)+] ($($state)*)
            ($q, $choices, $parts, $plan;
                writer ['a => $crate::v1::send::V1FrameWriterLoan<'a, $choices, $parts>]
                    [$crate::v1::send::V1FrameWriterLoan]
                established [])
        );
    };
    (operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $plan:ident;
            writer [$lt:lifetime => $writer_ty:ty] [$($writer:tt)+]
            established [$($owner:ty => $field:ident: $column:ident : $queue:ty),* $(,)?])
    ) => {
        $crate::__v1_bind_path_inputs! {
            @parts $q, $choices, $parts;
            [$($owner => [Established: [$column: $queue]]),*];
            PlanAndFillInputs on Link: [List![
                OwnAddress<KeyAddress<Root, Link>>, OwnKey<LinkIdOf<Choices>>,
                Mut<DriverLinkPathPlannerOf<Choices, Protocol>>,
                Mut<SendStrategyCore<SendStrategyOf<Choices, Protocol>>>,
                Mut<SendStrategyPublisher<PublisherOf<Choices, Protocol>>>,
                Under<HandshakeConfirmation, List![Mut<DriverStreamSetOf<Choices, Protocol>> $(, Mut<$queue>)*]>,
                Mut<PathReceiveJournals<InstantOf<Choices>>>,
                Mut<PathAckObligationsOf<Choices>>, Mut<KeyPhaseNumbers>,
                Mut<nitori_driver_timer::TimerTable<nitori_driver::call::ClockOf<Q>, nitori_driver::call::PriorityOf<Q>>>,
                WakerOf<PathAckObligationsOf<Choices>>, Clock<ClockOf<Q>>,
                Mut<CryptoSender<CryptoSendBufferOf<Choices>>>,
                Ref<LinkPathRole<InstantOf<Choices>>>, Mut<PendingPathResponse>,
                Mut<PendingProbePings>, Mut<PendingPmtuProbe>, Ref<PacketProtectionBackend<Crypto>>,
                Mut<PathValidationOf<Choices>>, Mut<ConnectionIdsOf<Choices>>,
                Mut<<SideChoice as Side>::Own>, Mut<<SideChoice as StateSide>::NewTokens>,
                Ref<ClosePacket>, Ref<PacketNumbers>, Ref<InitialKeys<<Choices as StateMakerChoices>::Crypto>>,
                Ref<HandshakeKeys<<Choices as StateMakerChoices>::Crypto>>, Ref<OwnZeroRttKeysOf<Choices>>,
                Ref<OneRttKeys<<Choices as StateMakerChoices>::Crypto, InstantOf<Choices>>>, Mut<PathSendJournalsOf<Choices, Protocol>>,
                Mut<AeadUsage>, Mut<ConnectionRecoveryFactory<RecoveryFactoryOf<Choices, Protocol>>>,
                Under<HandshakeConfirmation, List![
                    Mut<RecoveryCongestion<CongestionPartOf<Choices, Protocol>>>,
                    Ref<RecoveryRtt<RttOf<Choices, Protocol>>>,
                    Mut<RecoveryPmtu<PmtuOf<Choices, Protocol>, InstantOf<Choices>>>,
                    Mut<LinkPathCongestionState<InstantOf<Choices>>>,
                    Mut<LinkPathEcnState<InstantOf<Choices>>>,
                ]>,
                Mut<ConnectionEventSink<EventsOf<Choices, Protocol>>>,
                Under<HandshakeConfirmation, List![Ref<LinkFacts>, Mut<AntiAmplification>]>,
                Ref<RecoveryPeerLimits>, Ref<RecoveryThresholds>,
            ]];
        }
        $crate::__v1_send_loan! {
            $q, $crate::kind::LinkPath<$choices, $parts>; $plan from PlanAndFillInputs;
            [$lt => $crate::v1::sending::planned_batch::PlannedDatagramFields<$lt, $choices, $parts, $writer_ty>]
            |::nitori_driver::nitori_hetero::list_pat![
                at, over, planner, core, publisher, established, journals, acks, key_phases,
                timers, ack_waker, clock, crypto, role, response, probe_pings, pmtu_probe,
                protection, validation, ids, own, tokens, close, numbers, initial, handshake,
                zero_rtt, one_rtt, sent, usage, factory, members, events, mut entries, peer, thresholds
            ], run| {
                use ::nitori_driver::{driver::child_key_step, nitori_hetero::{list, list_pat}};
                use $crate::v1::sending::{conditions_driver::with_send_recovery, planned_batch::PlannedDatagramFields};
                type Root = $crate::kind::Connection<$choices, $parts>;
                type Path = $crate::kind::LogicalPath<$choices, $parts>;
                let path = child_key_step::<Root, Path, _>(at.route()).expect("a live send path must have a logical path").key;
                let hold_ecn = members.iter().any(|(list_pat![key, link], list_pat![_, _, _, _, ecn])| {
                    key == path && link != &over && ecn.marked_outstanding() > 0
                });
                let entry = entries.get_mut(&over).map(|list_pat![facts, credit]| (*facts, &mut **credit));
                $(let mut $field = None;)*
                let streams = established.map(|list_pat![streams $(, $column)*]| {
                    $($field = Some($column);)*
                    streams
                });
                with_send_recovery::<$choices, $parts, _>(factory, members, |recovery| {
                    run(PlannedDatagramFields {
                        planner, core,
                        writer: $($writer)+ {
                            streams, $($field,)* publisher,
                            ack: list![journals, acks, key_phases, list![timers, ack_waker], clock],
                            crypto, role, response, probe_pings, pmtu_probe, protection, validation,
                            ids, own, tokens,
                        },
                        close, over: over.clone(),
                        packet: list![path.clone(), over, numbers, initial, handshake, zero_rtt, one_rtt, sent, usage],
                        recovery, events, entry, peer: *peer,
                        granularity: $crate::v1::sending::planned_batch::threshold_granularity(thresholds),
                        hold_ecn,
                    })
                })
            }
        }
        $($callback)+! { $($state)* => [] }
    };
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
            let ::nitori_driver::nitori_hetero::list_pat![journals, acks, _, _, _] = &writer.ack;
            let contents = ::nitori_driver::nitori_hetero::list![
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

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_planned_batch_fields {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty,$choices:ty,$parts:ty,$overheads:ident,$planner:ident,$publisher:ident,$pending:ident)) => {
        $crate::__v1_bind_path_inputs! {
            $q, $choices, $parts;
            $overheads on Link: [List![
                Ref<ConnectionIdsOf<Choices>>, Ref<PacketNumbers>,
                Ref<PathSendJournalsOf<Choices, Protocol>>, Ref<InitialKeys<<Choices as StateMakerChoices>::Crypto>>,
                Ref<HandshakeKeys<<Choices as StateMakerChoices>::Crypto>>, Ref<OwnZeroRttKeysOf<Choices>>,
                Ref<OneRttKeys<<Choices as StateMakerChoices>::Crypto, InstantOf<Choices>>>, Ref<<SideChoice as Side>::Own>,
                OwnKey<LinkIdOf<Choices>>,
            ]];
            $planner on Link: [Mut<DriverLinkPathPlannerOf<Choices, Protocol>>];
            $publisher on Link: [Mut<SendStrategyPublisher<PublisherOf<Choices, Protocol>>>];
            $pending on Link: [Mut<PendingPmtuProbe>];
        }
        $($callback)+! { $($state)* => [] }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_bind_planned_batch {
    ($loan:ty,$q:ty,$choices:ty,$parts:ty,$sent:ty,$padding:ty) => {
        // Filling runs on the link path already resolved by the send call.
        // While these synchronous phases run, tree requests are only queued.
        impl $crate::v1::sending::planned_batch::FillBatchNeeds<$choices, $parts, $sent> for $loan {
            fn now(&mut self) -> $crate::clock::InstantOf<$choices> {
                self.lend::<HandoverInputs, _>(|steps| {
                    steps.skip().skip().skip().next(|clock| clock.now()).0
                })
            }
            fn conditions(
                &mut self,
                now: $crate::clock::InstantOf<$choices>,
            ) -> Option<
                $crate::v1::sending::conditions_driver::DatagramConditions<
                    <$choices as $crate::clock::ConnectionChoices>::Link,
                >,
            > {
                $crate::__v1_evaluate_datagram!(self, now)
            }
            fn role(&mut self) -> $crate::role::LinkPathRole<$crate::clock::InstantOf<$choices>> {
                self.send_state(|state| state.role)
            }
            fn viable_path(&mut self) -> bool {
                self.viability(|viable| viable)
            }
            fn overheads(
                &mut self,
                max_len: usize,
            ) -> (Option<usize>, $crate::send_strategy::PacketOverheads) {
                self.header_sizes(|fields| {
                    $crate::v1::send_planning::path_packet_overheads::<
                        $choices,
                        $parts,
                        ::nitori_driver::need::EmptyPos,
                    >(fields, max_len)
                })
            }
            fn plan_and_fill(
                &mut self,
                batch: &mut $crate::v1::sending::DatagramBatchOf<$choices, $parts, $sent>,
                room: $crate::v1::sending::fill_datagram_driver::DatagramRoom<
                    '_,
                    <$choices as $crate::clock::ConnectionChoices>::Link,
                >,
                cx: &mut ::core::task::Context<'_>,
            ) -> ::core::task::Poll<
                $crate::send_strategy::PlannedDatagram<
                    Option<$crate::v1::sending::fill_datagram_driver::FilledDatagram<$choices>>,
                >,
            > {
                self.plan_fields(|fields| {
                    $crate::__v1_poll_plan_and_fill!(
                        fields, batch, room, cx, $choices, $parts, $q, $sent, $padding
                    )
                })
            }
            fn report(
                &mut self,
                filled: $crate::v1::sending::fill_datagram_driver::FilledDatagram<$choices>,
            ) -> bool {
                $crate::__v1_report_filled_datagram!(self, filled, $choices, $parts)
            }
            fn take_published_change(&mut self) -> bool {
                // This send phase runs at the link path selected for this batch.
                self.publisher(|p| p.take_changed().is_some())
            }
            fn send_intents_changed(&mut self) {
                self.notify_send_intents(|mut r| r.fire(()))
                    .expect("the live node must lend its notify_send_intents reaction");
            }
            fn filling_ended(
                &mut self,
                blocked: bool,
                waits: bool,
                cx: &mut ::core::task::Context<'_>,
            ) -> bool {
                self.planner(|p| {
                    $crate::v1::sending::planned_batch::filling_ended::<$choices, $parts>(
                        p, blocked, waits, cx,
                    )
                })
            }
        }
    };
}
