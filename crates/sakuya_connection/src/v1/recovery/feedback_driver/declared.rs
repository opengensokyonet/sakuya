//! Feedback for records retained for a late acknowledgment.

use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    capability::Capability,
    need::{
        At, Cap, Clock, Defer, Fire, Members, Mut, OwnKey, Pos, Ref, Sequential, SequentialNeeds,
        Under, View, WakerOf,
    },
};
use nitori_driver_timer::TimerTable;
use nitori_hetero::{
    List,
    list::List0,
    list_pat,
    sum::{Alternative, FullSum, Uninject},
};
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    factory::LendCongestion, packet_number_space::PacketNumberSpaceKind, pmtu::PmtuPolicy,
    send_journals::SendJournals,
};
use sakuya_stream_sets::resets::{StreamResetsOf, StreamResetsOfParts};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, SummaryFeedback},
    kind::{self, ConnectionPriority},
    part::position::PartPosition,
    role::LinkPathRole,
    share::{LogicalPathKeys, PathKey},
    v1::{
        Choices, CloseCauseOf, Part, SendParametersOf, Side, StreamSetFamilyOf,
        component_events::{AckPendingChanged, PacketsLost, PmtuConcluded},
        confirmation::HandshakeConfirmation,
        connection_ids::ConnectionIdsOf,
        crypto::send::CryptoSender,
        ecn::LinkPathEcnState,
        feedback::{
            FeedbackAction, FeedbackSummary, V1FeedbackFields, is_stream_feedback,
            restore_ack_fields, return_stream_feedback_fields,
        },
        key_phase::KeyPhaseNumbers,
        loss_detection::driver::RecoveryLossDetection,
        send::{PendingProbePings, SendTypes},
        send_planning::{
            ComponentPublishing, DriverLinkPathPlannerOf, HostSendStrategyTypes, PublisherOf,
            SendStrategyPublisher, StrategyPublisherFor, core_driver::WakeLinkPlanners,
            link_path_driver::notify_intents_changed,
        },
        spaces::{
            ack_driver::PathAckObligationsOf, driver::PacketNumbers,
            receive_journals_driver::PathReceiveJournals, send_journals_driver::PathSendJournalsOf,
        },
        state_choices::{CryptoSendBufferOf, StateSide},
        streams::{
            StreamSet, StreamsOf,
            native_set::{DriverStreamSetOf, StreamSetPositions},
            send::StreamIntent,
        },
    },
};

use super::{LostPacketContents, PacketLossReport, ProbePingsChanged, return_ending_records};
use crate::v1::recovery::{
    CongestionPartOf, OthersOf, PmtuOf, RecoveryFactoryOf,
    pmtu_driver::{PmtuDeadlineChanged, RecoveryPmtu},
    timeout_driver::{ProbePlan, ProbeRequested, TimedLosses, TimedPacketsLost},
};

/// Feedback whose summary remains in a packet journal.
#[doc(hidden)]
pub trait AdditionalRetainedFeedback<T: Choices, P: FeedbackSummariesOf>: Capability {
    /// Give the summary to the non-v1 source, while retaining the borrowed queue.
    fn report<I: Pos>(loan: &mut Self::Object<'_, I>, summary: &FeedbackSummaryOf<T, P>);
}

/// A layout without a non-v1 source that handles retained packet losses.
#[doc(hidden)]
pub struct NoAdditionalFeedback;

#[nitori_driver::export_needs(export)]
impl Capability for NoAdditionalFeedback {
    type Needs = List0;
    type Object<'a, I: Pos> = ();

    fn assemble<'a, I: Pos>(_: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {}
}

// Every part without retained feedback contributes an empty summary sum.
trait EmptyFeedbackSlots {}

macro_rules! empty_feedback_slots {
    (empty $sum:path) => {
        impl EmptyFeedbackSlots for $sum {}
    };
    (segment $krate:ident::sum::$shape:ident; $r:ident $next:ident;
        $(($item:ident $value:ident $variant:ident))+
    ) => {
        impl<$($item: EmptyFeedbackSlots,)+ $r: FullSum + EmptyFeedbackSlots>
            EmptyFeedbackSlots for $krate::sum::$shape<$($item,)+ $r>
        {}
    };
}

sakuya_wire::parts::for_sum_shapes!(empty_feedback_slots);

impl<T, P> AdditionalRetainedFeedback<T, P> for NoAdditionalFeedback
where
    T: Choices,
    P: PartPosition<Part>
        + FeedbackSummariesOf<
            FeedbackSummaries<InstantOf<T>>: Uninject<
                FeedbackSummary<InstantOf<T>>,
                <P as PartPosition<Part>>::Index,
                Rest: EmptyFeedbackSlots,
            >,
        >,
{
    fn report<I: Pos>(_: &mut Self::Object<'_, I>, _: &FeedbackSummaryOf<T, P>) {}
}

/// Combines two retained-feedback capabilities so multiple extensions handle lost packet summaries.
#[doc(hidden)]
pub struct CombinedRetainedFeedback<A, B>(PhantomData<fn() -> (A, B)>);

#[nitori_driver::export_needs(export)]
impl<A: Capability, B: Capability> Capability for CombinedRetainedFeedback<A, B> {
    type Needs = List![Cap<A>, Cap<B>];
    type Object<'a, I: Pos> = View<'a, Self::Needs, I>;

    fn assemble<'a, I: Pos>(view: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        view
    }
}

impl<T, P, A, B> AdditionalRetainedFeedback<T, P> for CombinedRetainedFeedback<A, B>
where
    T: Choices,
    P: FeedbackSummariesOf,
    A: AdditionalRetainedFeedback<T, P>,
    B: AdditionalRetainedFeedback<T, P>,
{
    fn report<I: Pos>(loan: &mut Self::Object<'_, I>, summary: &FeedbackSummaryOf<T, P>) {
        let list_pat![a, b] = loan;
        A::report::<<I::Head as Pos>::Inner>(a, summary);
        B::report::<<<I::Tail as Pos>::Head as Pos>::Inner>(b, summary);
    }
}

type FeedbackTypes<T, P, Q, Own, Tokens, Extra> = fn() -> (T, P, Q, Own, Tokens, Extra);

type FeedbackLoanPosition<I> = <<<I as Pos>::Tail as Pos>::Head as Pos>::Inner;

/// Return frame contents while their packet record is retained in a journal.
///
/// The journal keeps non-clone summaries for a late ACK. Its loan and these
/// disjoint fields stay live for one packet, with the same planner notifications
/// as ACK restoration and source changes.
#[doc(hidden)]
pub struct ReturnLostFramesInPlace<T, P, Q, Own, Tokens, Extra = NoAdditionalFeedback>(
    PhantomData<FeedbackTypes<T, P, Q, Own, Tokens, Extra>>,
);

/// Return records marked lost by a recovery timer.
#[doc(hidden)]
pub struct ReturnTimedPacketLosses<T, P, Q, Own, Tokens, Extra = NoAdditionalFeedback>(
    PhantomData<FeedbackTypes<T, P, Q, Own, Tokens, Extra>>,
);

/// Return records for the probe datagrams granted by a probe timeout.
#[doc(hidden)]
pub struct FillProbeDatagrams<T, P, Q, Own, Tokens, Extra = NoAdditionalFeedback>(
    PhantomData<FeedbackTypes<T, P, Q, Own, Tokens, Extra>>,
);

/// Return an ending link's outstanding records and release their ECN credit.
#[doc(hidden)]
pub struct ReturnEndingLinkPackets<T, P, Q, Own, Tokens, Extra = NoAdditionalFeedback>(
    PhantomData<FeedbackTypes<T, P, Q, Own, Tokens, Extra>>,
);

macro_rules! loss_feedback_inputs {
    ([$($needs:tt)+]; [$($bounds:tt)+]) => {
        #[nitori_driver::export_needs(export)]
        impl<T, P, Q, Own, Tokens, Extra> Capability for ReturnLostFramesInPlace<T, P, Q, Own, Tokens, Extra>
        where
            $($bounds)+
        {
            type Needs = $($needs)+;
            type Object<'a, I: Pos> = impl PacketLossReport<T, P>;

            fn assemble<'a, I: Pos>(fields: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
                InPlaceLossLoan::<T, P, Q, Own, Tokens, Extra, I> { fields }
            }
        }

        struct InPlaceLossLoan<'a, T, P, Q, Own, Tokens, Extra, I: Pos>
        where
            $($bounds)+
        {
            fields: View<
                'a,
                <ReturnLostFramesInPlace<T, P, Q, Own, Tokens, Extra> as Capability>::Needs,
                I,
            >,
        }

        impl<T, P, Q, Own, Tokens, Extra, I: Pos> PacketLossReport<T, P>
            for InPlaceLossLoan<'_, T, P, Q, Own, Tokens, Extra, I>
        where
            $($bounds)+
        {
            fn report(
                &mut self,
                contents: LostPacketContents<'_, InstantOf<T>, FeedbackSummaryOf<T, P>>,
            ) {
                let list_pat![
                    list_pat![
                        path, journals, connection_ids, side, crypto, tokens,
                        obligations, timers, waker, publisher, set, planners,
                    ],
                    extra,
                ] = &mut self.fields;
                for summary in contents.summaries {
                    let Some(native) = Alternative::<_, <P as PartPosition<Part>>::Index>::get(summary) else {
                        Extra::report::<FeedbackLoanPosition<I>>(extra, summary);
                        continue;
                    };
                    let feedback = SummaryFeedback::Lost(native);
                    let action = if is_stream_feedback(&feedback) {
                        if set.iter_mut().next().is_some_and(|(_, set)| {
                            return_stream_feedback_fields::<T, P>(set, publisher, feedback)
                        }) {
                            FeedbackAction::SendIntentsChanged
                        } else {
                            FeedbackAction::None
                        }
                    } else {
                        V1FeedbackFields::<T> {
                            journals,
                            connection_ids,
                            side,
                            crypto,
                            tokens,
                        }.return_feedback(feedback, contents.space)
                    };
                    match action {
                        FeedbackAction::None => {}
                        FeedbackAction::RestoreAck(before) => {
                            if restore_ack_fields::<T>(
                                obligations, timers, *waker, contents.space, before,
                            ) {
                                WakeLinkPlanners::<
                                    T, P, AckPendingChanged, PacketNumbers,
                                >::wake(
                                    planners.iter_mut().filter_map(
                                        |(_, list_pat![key, planner])| {
                                            (key == path).then_some(&mut **planner)
                                        }
                                    ),
                                );
                            }
                        }
                        FeedbackAction::SendIntentsChanged => {
                            for (_, list_pat![_, planner]) in planners.iter_mut() {
                                notify_intents_changed::<T, P>(planner, publisher);
                            }
                        }
                    }
                }
            }
        }
    };
}

macro_rules! feedback_reaction {
    ([$reaction:ident]; [$point:ty]; [$($bounds:tt)+];
        [$($needs:tt)+]; $body:item
    ) => {
        #[nitori_driver::export_needs(export)]
        impl<T, P, Q, Own, Tokens, Extra> nitori_driver::react::Reaction<$point>
            for $reaction<T, P, Q, Own, Tokens, Extra>
        where
            $($bounds)+
        {
            type Needs = $($needs)+;

            $body
        }
    };
}

type TimedLossNotificationsPosition<I> =
    <<<<I as Pos>::Inner as Pos>::Tail as Pos>::Tail as Pos>::Tail;

macro_rules! recovery_feedback {
    ([$($bounds:tt)+]; [$($lost_frame_inputs:tt)+]; $($method:ident => [$($needs:tt)+];)+) => {
        loss_feedback_inputs! { [$($lost_frame_inputs)+]; [$($bounds)+] }

        struct TimedLossNotifications<'a, I: Pos> {
            steps: Sequential<'a, List![$($($needs)+),+], TimedLossNotificationsPosition<I>, I::Branches>,
        }

        crate::__v1_receive_branches! {
            @access [impl<I: Pos> TimedLossNotifications<'_, I>]
                [TimedLossNotificationsPosition<I>] [];
            $($method => [$($needs)+];)+
        }

        feedback_reaction! {
            [ReturnTimedPacketLosses]; [TimedPacketsLost<InstantOf<T>>]; [$($bounds)+];
            [SequentialNeeds<List![
                List![
                    Mut<PathSendJournalsOf<T, P>>,
                    Cap<ReturnLostFramesInPlace<T, P, Q, Own, Tokens, Extra>>,
                ],
                Mut<LinkPathEcnState<InstantOf<T>>>,
                Mut<RecoveryPmtu<PmtuOf<T, P>, InstantOf<T>>>,
                $($($needs)+,)+
            ]>];
            fn run<I: Pos>(
                mut steps: View<'_, Self::Needs, I>,
                TimedLosses { at, batches }: TimedLosses<'_, InstantOf<T>>,
            ) {
                let mut lost_sizes = Vec::new();
                for (space, batch) in batches {
                    if !steps.reborrow().next(|list_pat![journals, _]| {
                        let Some(journals) = journals.0.get_mut(*space) else {
                            return false;
                        };
                        journals.discard_expired(at);
                        true
                    }).0 {
                        continue;
                    }
                    let mut marked = 0;
                    for &number in &batch.numbers {
                        steps.reborrow().next(|list_pat![journals, mut report]| {
                            let Some(record) = journals.0.get_mut(*space)
                                .and_then(|space| space.declare_lost(number, batch.retain_until))
                            else {
                                return;
                            };
                            marked += u64::from(record.ecn != EcnMarking::NotEct);
                            if !record.pmtu_probe {
                                lost_sizes.push(record.bytes);
                            }
                            if !record.content_handed_back {
                                report.report(LostPacketContents {
                                    at,
                                    space: *space,
                                    summaries: &record.summaries,
                                });
                            }
                        });
                    }
                    steps.reborrow().skip().next(|ecn| ecn.on_lost(*space, marked));
                }
                let pmtu = steps.skip().skip();
                let (changed, steps) = if lost_sizes.is_empty() {
                    (false, pmtu.skip())
                } else {
                    pmtu.next(|pmtu| {
                        pmtu.policy.on_packets(core::iter::empty(), lost_sizes.into_iter(), at)
                    })
                };
                let mut notify = TimedLossNotifications::<I> { steps };
                if changed {
                    notify.pmtu_deadline_changed(|mut firing| firing.fire(()));
                    notify.pmtu_concluded(|mut firing| firing.fire(()));
                }
                notify.packets_lost(|mut firing| firing.fire(()));
            }
        }

        feedback_reaction! {
            [FillProbeDatagrams]; [ProbeRequested<InstantOf<T>>]; [$($bounds)+];
            [SequentialNeeds<List![
                List![
                    Mut<PathSendJournalsOf<T, P>>,
                    Cap<ReturnLostFramesInPlace<T, P, Q, Own, Tokens, Extra>>,
                ],
                List![
                    Mut<PendingProbePings>,
                    At<LinkPathRole<InstantOf<T>>, Defer<ProbePingsChanged>>,
                ],
            ]>];
            fn run<I: Pos>(
                mut steps: View<'_, Self::Needs, I>,
                ProbePlan { at, spaces, datagrams }: ProbePlan<InstantOf<T>>,
            ) {
                for space in spaces.iter() {
                    for _ in 0..datagrams.get() {
                        if !steps.reborrow().next(|list_pat![journals, mut report]| {
                            let Some(record) = journals.0.get_mut(space)
                                .and_then(SendJournals::hand_back_oldest_ack_eliciting_content)
                            else {
                                return false;
                            };
                            report.report(LostPacketContents {
                                at, space, summaries: &record.summaries,
                            });
                            true
                        }).0 {
                            break;
                        }
                    }
                }
                steps.skip().next(|list_pat![pings, notify]| {
                    let _ = pings.probe(spaces.iter(), datagrams);
                    notify.defer();
                });
            }
        }

        feedback_reaction! {
            [ReturnEndingLinkPackets];
            [nitori_driver::react::NodeEnding<kind::LinkPath<T, P>>];
            [$($bounds)+];
            [SequentialNeeds<List![
                List![
                    At<PacketNumbers, OwnKey<PathKey<P>>>,
                    OwnKey<LinkIdOf<T>>,
                    Clock<<T as ConnectionChoices>::Clock>,
                ],
                Mut<PathSendJournalsOf<T, P>>,
                Cap<ReturnLostFramesInPlace<T, P, Q, Own, Tokens, Extra>>,
                Under<KeyPhaseNumbers, List![
                    Ref<RecoveryLossDetection<T, P>>, Mut<LinkPathEcnState<InstantOf<T>>>,
                ]>,
            ]>];
            fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
                let ((identifier, at), mut records) = steps.next(|list_pat![path, link, clock]| {
                    (P::link_path_identifier(&path, &link), clock.now())
                });
                let mut marked = Vec::new();
                for space in PacketNumberSpaceKind::ALL {
                    let (packets, mut report) = records.reborrow().next(|path| {
                        path.0.get_mut(space).map(|journal| {
                            journal.take_link_path(&identifier).collect::<Vec<_>>()
                        })
                    });
                    let Some(packets) = packets else {
                        continue;
                    };
                    let Ok(numbers) = return_ending_records(packets, at, space, |packet| {
                        report.reborrow().next(|mut loan| loan.report(packet));
                        Ok::<(), !>(())
                    });
                    if !numbers.is_empty() {
                        marked.push((space, numbers));
                    }
                }
                if !marked.is_empty() {
                    records.skip().skip().next(|mut owners| {
                        for (_, list_pat![detections, ecn]) in owners.iter_mut() {
                            for (space, numbers) in &marked {
                                if let Some(detection) = detections.0.get(*space) {
                                    let kept = detection.outstanding()
                                        .filter(|packet| {
                                            numbers.binary_search(&packet.number).is_ok()
                                        })
                                        .count();
                                    ecn.on_link_path_ended(
                                        *space, u64::try_from(kept).unwrap_or(u64::MAX),
                                    );
                                }
                            }
                        }
                    });
                }
            }
        }
    };
}

recovery_feedback! {
    [
        T: Choices<Clock: 'static>,
        P: LogicalPathKeys + ConnectionErrorsOf + StreamResetsOf + StreamSetPositions
            + PartPosition<Part>
            + FeedbackSummariesOf<
                FeedbackSummaries<InstantOf<T>>: Alternative<FeedbackSummary<InstantOf<T>>, <P as PartPosition<Part>>::Index>,
            >
            + 'static,
        Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
        T::Side: Side<Own = Own> + StateSide<NewTokens = Tokens>,
        Own: 'static,
        Tokens: 'static,
        Extra: AdditionalRetainedFeedback<T, P>,
        SendTypes<T, P>: HostSendStrategyTypes,
        StreamSetFamilyOf<T>:
            ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
        PublisherOf<T, P>:
            StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
        StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
        DriverLinkPathPlannerOf<T, P>: 'static,
        RecoveryFactoryOf<T, P>:
            LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
    ];
    [List![List![
        At<PacketNumbers, OwnKey<PathKey<P>>>,
        Mut<PathReceiveJournals<InstantOf<T>>>,
        Mut<ConnectionIdsOf<T>>,
        Mut<Own>,
        Mut<CryptoSender<CryptoSendBufferOf<T>>>,
        Mut<Tokens>,
        Mut<PathAckObligationsOf<T>>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<PathAckObligationsOf<T>>,
        Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
        Under<HandshakeConfirmation, Mut<DriverStreamSetOf<T, P>>>,
        Under<HandshakeConfirmation, List![
            At<PacketNumbers, OwnKey<PathKey<P>>>, Mut<DriverLinkPathPlannerOf<T, P>>,
        ]>,
    ], Cap<Extra>]];
    pmtu_deadline_changed => [Fire<PmtuDeadlineChanged>];
    pmtu_concluded => [Fire<PmtuConcluded>];
    packets_lost => [Fire<PacketsLost>];
}
/// Check the notifications that run while a retained packet record is lent.
#[doc(hidden)]
#[macro_export]
#[rustfmt::skip]
macro_rules! __v1_check_in_place_loss_feedback {
    ($q:ty, $choices:ty, $parts:ty) => {
        $crate::__v1_check_in_place_loss_feedback!(@gen [[]]; $q, $choices, $parts);
    };
    (@gen [[$($g_decl_trail:tt)*]]; $q:ty, $choices:ty, $parts:ty) => {
        const _: () = {
            #[allow(dead_code)]
            fn __check_in_place_loss_feedback<$($g_decl_trail)*>() {
                use $crate::composition::__private::nitori_driver::{driver::check_reactions, nitori_hetero::List};
                use $crate::{
                    kind::{Connection, LogicalPath},
                    v1::{
                        component_events::{AckPendingChanged, SendIntentsChanged},
                        driver_declarations::{NotifySendIntents, PacketNumbers},
                        operations::WakeLinkPlanners,
                    },
                };
                check_reactions::<
                    $q,
                    LogicalPath<$choices, $parts>,
                    AckPendingChanged,
                    List![WakeLinkPlanners<$choices, $parts, AckPendingChanged, PacketNumbers>],
                >();
                check_reactions::<
                    $q,
                    Connection<$choices, $parts>,
                    SendIntentsChanged,
                    List![NotifySendIntents<$choices, $parts>],
                >();
            }
        };
    };
}
