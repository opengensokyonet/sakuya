//! Feedback for records retained for a late acknowledgment.

use crate::kind::PathEntryKey;
use crate::v1::connection_ids::PathLocalConnectionIdsOf;
use core::marker::PhantomData;

use crate::protocol::{StreamResetsOf, StreamResetsOfParts};
use nitori_driver::{
    call::Composition,
    capability::Capability,
    need::{
        At, Cap, Clock, Defer, EachChild, Fire, Members, Mut, OwnKey, Pos, Ref, Sequential,
        SequentialNeeds, Under, View, WakerOf,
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
    factory::LendCongestion,
    packet_number_space::PacketNumberSpaceKind,
    pmtu::PmtuPolicy,
    rtt::RttEstimator as _,
    send_journals::{SendJournals, SentPacketState},
};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, SummaryFeedback},
    kind::{self, ConnectionPriority},
    part::BasePartIndex,
    role::ActiveLinkPath,
    share::{LogicalPathKeys, PathKey},
    v1::{
        Choices, CloseCauseOf, SendParametersOf, Side, StreamSetFamilyOf,
        ack::driver::EarlyAcksReady,
        advancing::cancel_driver::HandshakeCancellation,
        close::CloseReasonRecord,
        close_request::DatagramAcceptance,
        component_events::{AckPendingChanged, PacketsLost, PmtuConcluded},
        connection_ids::PathDestinationConnectionIdsOf,
        crypto::send::CryptoSender,
        ecn::LinkPathEcnState,
        feedback::{
            FeedbackAction, FeedbackSummary, V1FeedbackFields, is_stream_feedback,
            restore_ack_fields, return_stream_feedback_fields,
        },
        key_phase::KeyPhaseNumbers,
        loss_detection::driver::RecoveryLossDetection,
        pto::driver::RecoveryThresholds,
        send::{PendingProbePings, SendTypes},
        send_planning::{
            ComponentPublishing, DriverLinkPathPlannerOf, HostSendStrategyTypes, PublisherOf,
            SendStrategyPublisher, StrategyPublisherFor, link_path_driver::notify_intents_changed,
        },
        spaces::{
            ack_driver::PathAckObligationsOf,
            driver::PacketNumbers,
            receive_journals_driver::PathReceiveJournals,
            send_journals_driver::{EarlyDelivery, PathSendJournalsOf},
        },
        state_choices::{CryptoSendBufferOf, StateSide},
        streams::{
            PlacementOf, StreamsOf,
            control::Control,
            native_set::{DriverStreamSetOf, StreamSetPositions},
            send::StreamIntent,
        },
    },
};

use super::{
    LostPacketContents, PacketLossReport, ProbePingsChanged,
    early_return::{ActiveLinkPaths, ReturnPathContents, gives_way, hand_back_all_unacknowledged},
    hands_back_content, lost_record_retention, return_ending_records, return_unwatched_records,
};
use crate::v1::recovery::{
    CongestionPartOf, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
    driver::RecoveryRtt,
    pmtu_driver::{PmtuDeadlineChanged, RecoveryPmtu},
    timeout_driver::{
        ProbePlan, ProbeRequested, RecoveryPeerLimits, TimedLosses, TimedPacketsLost,
    },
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

/// Feedback summaries contributed by parts without a retained-feedback handler.
#[doc(hidden)]
pub trait EmptyFeedbackSlots {}

/// Asserts that a part declaring no retained-feedback capability has no frame-source summaries.
#[doc(hidden)]
pub fn assert_empty_retained_feedback_part<T: Choices, Part: crate::send_strategy::SendIntentPart>()
where
    <Part::FrameSources as crate::frame_source::FrameSourceKinds>::Summaries<InstantOf<T>>:
        EmptyFeedbackSlots,
{
}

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
    P: FeedbackSummariesOf<
        FeedbackSummaries<InstantOf<T>>: Uninject<
            FeedbackSummary<InstantOf<T>>,
            BasePartIndex,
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
/// disjoint fields stay live for one packet. A restored ACK defers
/// `AckPendingChanged` like the other ACK restorations, and a changed source
/// notifies the planners in place with `SendIntentsChanged`'s reaction.
#[doc(hidden)]
pub struct ReturnLostFramesInPlace<T, P, Q, Own, Tokens, Extra = NoAdditionalFeedback>(
    PhantomData<FeedbackTypes<T, P, Q, Own, Tokens, Extra>>,
);

/// Return records marked lost by a recovery timer.
#[doc(hidden)]
pub struct ReturnTimedPacketLosses<T, P, Q, Own, Tokens, Extra = NoAdditionalFeedback>(
    PhantomData<FeedbackTypes<T, P, Q, Own, Tokens, Extra>>,
);

/// Return the content of the logical path's unacknowledged packets, which stay in
/// their journals for late acknowledgments.
#[doc(hidden)]
pub struct ReturnPathContentsInPlace<T, P, Q, Own, Tokens, Extra = NoAdditionalFeedback>(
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

/// Declare lost what an ending recovery layer still watches. The layer can
/// have moved from the link path that sent it, which stays.
#[doc(hidden)]
pub struct ReturnEndingRecoveryPackets<T, P, Q, Own, Tokens, Extra = NoAdditionalFeedback>(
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
                        path, journals, sides, local_ids, side, crypto, tokens,
                        obligations, timers, waker, ack_pending, publishers, set, planners,
                    ],
                    extra,
                ] = &mut self.fields;
                for summary in contents.summaries {
                    let Some(native) = Alternative::<_, BasePartIndex>::get(summary) else {
                        Extra::report::<FeedbackLoanPosition<I>>(extra, summary);
                        continue;
                    };
                    let feedback = SummaryFeedback::Lost(native);
                    let action = if is_stream_feedback(&feedback) {
                        if set.iter_mut().next().zip(publishers.iter_mut().next())
                            .is_some_and(|((_, set), (_, publisher))| {
                                return_stream_feedback_fields::<T, P>(set, publisher, feedback)
                            })
                        {
                            FeedbackAction::SendIntentsChanged
                        } else {
                            FeedbackAction::None
                        }
                    } else {
                        V1FeedbackFields::<T> {
                            journals,
                            connection_ids: sides.iter_mut().find_map(|(key, ids)| {
                                let target: &_ = crate::kind::entry_key::<P, _>(path);
                                (key == target).then_some(&mut **ids)
                            }),
                            local_ids,
                            side,
                            crypto: crypto.iter_mut().next().map(|(_, sender)| &mut **sender),
                            tokens,
                        }.return_feedback(feedback, contents.space)
                    };
                    match action {
                        FeedbackAction::None => {}
                        FeedbackAction::RestoreAck(before) => {
                            // Deferred rather than run here: an extension may
                            // add reactions to the point, and every reaction
                            // registered on it runs.
                            if restore_ack_fields::<T>(
                                obligations, timers, *waker, contents.space, before,
                            ) {
                                ack_pending.defer();
                            }
                        }
                        FeedbackAction::SendIntentsChanged => {
                            if let Some((_, publisher)) = publishers.iter_mut().next() {
                                for (_, planner) in planners.iter_mut() {
                                    notify_intents_changed::<T, P>(planner, publisher);
                                }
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
                        let Some(journals) = journals.spaces.get_mut(*space) else {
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
                            let Some(record) = journals.spaces.get_mut(*space)
                                .and_then(|space| space.declare_lost(number, batch.retain_until))
                            else {
                                return;
                            };
                            marked += u64::from(record.ecn != EcnMarking::NotEct);
                            if !record.pmtu_probe {
                                lost_sizes.push(record.bytes);
                            }
                            if hands_back_content(record) {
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
                    At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
                    At<PendingProbePings, OwnKey<LinkIdOf<T>>>,
                    Under<DatagramAcceptance, Ref<HandshakeCancellation>>,
                ],
                // Where the active link paths are: each entry's key and
                // active link path.
                EachChild<
                    DatagramAcceptance,
                    PathEntryKey<P>,
                    List![
                        Ref<PathEntryKey<P>>,
                        Under<PathEntryKey<P>, Ref<ActiveLinkPath<LinkIdOf<T>>>>,
                    ],
                >,
                List![
                    Mut<PathSendJournalsOf<T, P>>,
                    Cap<ReturnLostFramesInPlace<T, P, Q, Own, Tokens, Extra>>,
                ],
                List![
                    Mut<PendingProbePings>,
                    At<PendingProbePings, Defer<ProbePingsChanged>>,
                ],
            ]>];
            fn run<I: Pos>(
                steps: View<'_, Self::Needs, I>,
                ProbePlan { at, spaces, datagrams, backoff }: ProbePlan<InstantOf<T>>,
            ) {
                let ((path, link, open_alive), steps) = steps.next(|list_pat![path, link, open]| {
                    (path.clone(), link.clone(), !open.is_empty())
                });
                let (beside_another, mut steps) = steps.next(|mut entries| {
                    let mut active_link_paths = ActiveLinkPaths::default();
                    entries.for_each_mut(|_, list_pat![entry, sides]| {
                        let active = sides.iter().next().and_then(|(_, active)| active.link());
                        active_link_paths.see(&entry.0, active, (&path, &link));
                    });
                    open_alive && active_link_paths.own_beside_another()
                });
                // A stalled link path gives way: the unacknowledged content
                // of its logical path goes back so that the others carry
                // it. Otherwise each probe datagram takes the oldest
                // packet's content.
                let all = gives_way(backoff, beside_another);
                steps.reborrow().next(|list_pat![journals, mut report]| {
                    if all {
                        hand_back_all_unacknowledged(&mut journals.spaces, at, |contents| {
                            report.report(contents);
                        });
                        return;
                    }
                    for space in spaces.iter() {
                        for _ in 0..datagrams.get() {
                            let Some(record) = journals.spaces.get_mut(space)
                                .and_then(SendJournals::hand_back_oldest_ack_eliciting_content)
                            else {
                                break;
                            };
                            report.report(LostPacketContents {
                                at, space, summaries: &record.summaries,
                            });
                        }
                    }
                });
                steps.skip().next(|list_pat![pings, notify]| {
                    let _ = pings.probe(spaces.iter(), datagrams);
                    notify.defer();
                });
            }
        }

        feedback_reaction! {
            [ReturnPathContentsInPlace]; [ReturnPathContents]; [$($bounds)+];
            [SequentialNeeds<List![
                Clock<<T as ConnectionChoices>::Clock>,
                List![
                    Mut<PathSendJournalsOf<T, P>>,
                    Cap<ReturnLostFramesInPlace<T, P, Q, Own, Tokens, Extra>>,
                ],
            ]>];
            fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
                let (at, steps) = steps.next(|clock| clock.now());
                steps.next(|list_pat![journals, mut report]| {
                    hand_back_all_unacknowledged(&mut journals.spaces, at, |contents| {
                        report.report(contents);
                    });
                });
            }
        }

        feedback_reaction! {
            [ReturnEndingRecoveryPackets];
            [nitori_driver::react::NodeEnding<kind::Recovery<T, P>>];
            [$($bounds)+];
            [SequentialNeeds<List![
                List![
                    Ref<CloseReasonRecord<CloseCauseOf<T, P>>>,
                    Clock<<T as ConnectionChoices>::Clock>,
                    Ref<RecoveryThresholds>,
                    Ref<RecoveryPeerLimits>,
                    Ref<RecoveryRtt<RttOf<T, P>>>,
                    Ref<RecoveryLossDetection<T, P>>,
                ],
                List![
                    Mut<PathSendJournalsOf<T, P>>,
                    Cap<ReturnLostFramesInPlace<T, P, Q, Own, Tokens, Extra>>,
                ],
            ]>];
            fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
                let ((at, packets), steps) = steps.next(
                    |list_pat![close_reason, clock, thresholds, peer, rtt, detections]| {
                        let at = clock.now();
                        // A closing connection sends nothing of it again. The
                        // recovery layers end before the open phase does.
                        if close_reason.is_written() {
                            return (at, Vec::new());
                        }
                        let estimate = rtt.0.estimate();
                        let mut packets = Vec::new();
                        for space in PacketNumberSpaceKind::ALL {
                            let Some(detection) = detections.0.get(space) else {
                                continue;
                            };
                            let retain_until =
                                at + lost_record_retention(&estimate, thresholds, *peer, space);
                            packets.extend(
                                detection
                                    .outstanding()
                                    .map(|packet| (space, packet.number, retain_until)),
                            );
                        }
                        (at, packets)
                    },
                );
                steps.next(|list_pat![journals, mut report]| {
                    return_unwatched_records(&mut journals.spaces, packets, at, |contents| {
                        report.report(contents);
                    });
                });
            }
        }

        feedback_reaction! {
            [ReturnEndingLinkPackets];
            [nitori_driver::react::NodeEnding<kind::LinkPath<T, P>>];
            [$($bounds)+];
            [SequentialNeeds<List![
                List![
                    At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
                    OwnKey<LinkIdOf<T>>,
                    Clock<<T as ConnectionChoices>::Clock>,
                ],
                Mut<PathSendJournalsOf<T, P>>,
                Cap<ReturnLostFramesInPlace<T, P, Q, Own, Tokens, Extra>>,
                Under<KeyPhaseNumbers, List![
                    Ref<RecoveryLossDetection<T, P>>, Mut<LinkPathEcnState<InstantOf<T>>>,
                ]>,
                At<PacketNumbers, Fire<EarlyAcksReady>>,
            ]>];
            fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
                let ((identifier, link, at), mut records) = steps.next(|list_pat![path, link, clock]| {
                    (P::link_path_identifier(&path, &link), link, clock.now())
                });
                let mut marked = Vec::new();
                for space in PacketNumberSpaceKind::ALL {
                    let (packets, mut report) = records.reborrow().next(|path| {
                        let journal = path.spaces.get_mut(space)?;
                        let mut lost = Vec::new();
                        for record in journal.take_link_path(&identifier) {
                            if matches!(record.state, SentPacketState::Sealed)
                                && let Some(at) = path.early.ack_at(space, record.number)
                            {
                                path.early.delivered.push(EarlyDelivery {
                                    space, at, layer: None, record,
                                });
                            } else {
                                lost.push(record);
                            }
                        }
                        Some(lost)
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
                let (delivered, rest) = records.next(|path| {
                    path.early.release(&link);
                    !path.early.delivered.is_empty()
                });
                let mut rest = rest.skip();
                if !marked.is_empty() {
                    rest.reborrow().next(|mut owners| {
                        for (_, list_pat![detections, ecn]) in owners.iter_mut() {
                            for (space, numbers) in &marked {
                                if let Some(detection) = detections.0.get(*space) {
                                    let kept = detection.outstanding()
                                        .filter(|packet| {
                                            numbers.binary_search(&packet.number).is_ok()
                                        })
                                        .count();
                                    ecn.on_left_without_signal(
                                        *space, u64::try_from(kept).unwrap_or(u64::MAX),
                                    );
                                }
                            }
                        }
                    });
                }
                if delivered {
                    rest.skip().next(|mut firing| firing.fire(()));
                }
            }
        }
    };
}

recovery_feedback! {
    [
        T: Choices<Clock: 'static>,
        P: LogicalPathKeys + ConnectionErrorsOf + StreamResetsOf + StreamSetPositions
            + FeedbackSummariesOf<
                FeedbackSummaries<InstantOf<T>>: Alternative<FeedbackSummary<InstantOf<T>>, BasePartIndex>,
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
        StreamsOf<T, P>: Control<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            PlacementOf<T>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
        DriverLinkPathPlannerOf<T, P>: 'static,
        RecoveryFactoryOf<T, P>:
            LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
    ];
    [List![List![
        At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
        Mut<PathReceiveJournals<InstantOf<T>>>,
        // The send sides by path key: a path entry anchor is ruled out
        // beside the root anchor that reaches the planners through the
        // entries, and so is a second `At` beside theirs.
        Under<DatagramAcceptance, Mut<PathDestinationConnectionIdsOf<T>>>,
        Mut<PathLocalConnectionIdsOf<T>>,
        Mut<Own>,
        Under<DatagramAcceptance, Mut<CryptoSender<CryptoSendBufferOf<T>>>>,
        Mut<Tokens>,
        Mut<PathAckObligationsOf<T>>,
        Mut<TimerTable<<T as ConnectionChoices>::Clock, ConnectionPriority>>,
        WakerOf<PathAckObligationsOf<T>>,
        Defer<AckPendingChanged>,
        Under<DatagramAcceptance, Mut<SendStrategyPublisher<PublisherOf<T, P>>>>,
        Under<DatagramAcceptance, Mut<DriverStreamSetOf<T, P>>>,
        // Keyed by path and link: an `At` here is ruled out beside the
        // other root anchor, whose route parts from this one at the entry.
        Under<DatagramAcceptance, Mut<DriverLinkPathPlannerOf<T, P>>>,
    ], Cap<Extra>]];
    pmtu_deadline_changed => [Fire<PmtuDeadlineChanged>];
    pmtu_concluded => [Fire<PmtuConcluded>];
    packets_lost => [Fire<PacketsLost>];
}
/// Check the notification that runs in place while a retained packet record is
/// lent: `SendIntentsChanged`'s reaction. A restored ACK defers its point.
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
                    kind::Connection,
                    v1::{
                        component_events::SendIntentsChanged,
                        driver_declarations::NotifySendIntents,
                    },
                };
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

#[cfg(test)]
mod tests {
    use core::{cell::RefCell, future::Pending, time::Duration};
    use std::{hash::RandomState, rc::Rc, sync::Arc};

    use bytes::Bytes;
    use kasen_handshake::extension::alpn::ProtocolName;
    use nitori_clock::MonotonicClock;
    use nitori_crypto_aws_lc::AwsLcBackend;
    use nitori_driver::{
        capability::Capability,
        need::{EmptyPos, Pos, View},
    };
    use nitori_hetero::{
        Sum,
        list::{List0, list},
        sum::{Sum0, Sum1, Sum7},
    };
    use sakuya_datagram_routing_v1::{
        claim::{finish::ReleaseUnclaimed, queue::RefCellDatagramDeliveryQueue},
        route::reset::HashMapStatelessResetTokens,
    };
    use sakuya_link::{
        Link, LinkId, MIN_DATAGRAM_SIZE, OutgoingDatagram, ReceivedDatagram, SendAcceptance,
    };
    use sakuya_var_int::VarInt;
    use sakuya_wire_v1::{
        application_error::ApplicationErrorCode, connection_id::ConnectionId, role::Role,
    };

    use super::{
        AdditionalRetainedFeedback, CombinedRetainedFeedback, EmptyFeedbackSlots,
        assert_empty_retained_feedback_part,
    };
    use crate::{
        clock::ConnectionChoices,
        connection_id::local::{
            ConnectionIdGenerationError, ConnectionIdIssuer, IssuedConnectionId,
        },
        feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
        send_strategy::SendIntentPart,
        v1::{
            HandshakeDoneSource, MakerChoices, Side,
            amplification::AddressValidation,
            close::ApplicationClose,
            common_choices::{CommonHostChoices, CommonSide, V1Choices},
            component_events,
            keys::{DirectionKeys, ZeroRttReceiveKeys},
            new_token::{NewTokenIntent, NoNewTokens},
            retry::{ReceivedRetry, RetryDecision},
            state_choices::{StateHostChoices, StateMakerChoices, StateSide},
            stateless_reset::StatelessResetSignal,
        },
    };

    #[derive(Clone)]
    struct TestClock;

    impl MonotonicClock for TestClock {
        type Instant = Duration;
        type Sleep = Pending<()>;

        fn now(&self) -> Duration {
            Duration::ZERO
        }

        fn checked_add(&self, at: Duration, by: Duration) -> Option<Duration> {
            at.checked_add(by)
        }

        fn sleep_until(&self, _: Duration) -> Self::Sleep {
            core::future::pending()
        }

        fn timer_granularity(&self) -> Duration {
            Duration::ZERO
        }
    }

    #[derive(Clone, Debug)]
    struct TestLink(LinkId<(), ()>);

    impl Link for TestLink {
        type Local = ();
        type Peer = ();
        type LentPayload<'a> = Box<[u8]>;
        type Instant = Duration;
        type MaxDatagramSizeError = !;
        type SendError = !;
        type RecvError = !;
        type Recv<'a> = Pending<Result<ReceivedDatagram<Box<[u8]>, Self>, !>>;
        type Ended = Pending<!>;
        type Send<'a> = Pending<Result<SendAcceptance<Duration>, !>>;
        type MaxDatagramSizeChanged = Pending<()>;

        fn id(&self) -> &LinkId<(), ()> {
            &self.0
        }

        fn may_mark_ecn(&self) -> bool {
            false
        }

        fn max_datagram_size(&self) -> Result<usize, !> {
            Ok(MIN_DATAGRAM_SIZE)
        }

        fn recv(&self) -> Self::Recv<'_> {
            core::future::pending()
        }

        fn ended(&self) -> Self::Ended {
            core::future::pending()
        }

        fn send<'a>(&self, _: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
            core::future::pending()
        }

        fn max_datagram_size_changed(&self) -> Pending<()> {
            core::future::pending()
        }
    }

    struct TestIssuer;

    impl ConnectionIdIssuer for TestIssuer {
        type Registration = ();

        fn issue(&mut self) -> Result<IssuedConnectionId<()>, ConnectionIdGenerationError> {
            unreachable!("not used in feedback driver unit tests")
        }
    }

    #[derive(Debug)]
    struct TestAppError;

    impl ApplicationClose for TestAppError {
        fn code(&self) -> ApplicationErrorCode {
            ApplicationErrorCode::new(VarInt::from_u32(0))
        }
    }

    struct TestSide;

    impl CommonSide for TestSide {
        const ROLE: Role = Role::Client;
        type Exporter = ();
        type HandshakeFacts = ();
        type LayerSelection = Option<ProtocolName<Bytes>>;
        type AlertError = !;
    }

    impl StateSide for TestSide {
        type NewTokens = NoNewTokens;
        type OwnZeroRttKeys<
            B: sakuya_packet_protection_v1::backend::CryptoBackend + 'static,
            I: Copy + Ord + 'static,
            V: sakuya_packet_protection_v1::version::VersionProtection<B>,
        > = ();

        fn zero_rtt_receive_keys<
            B: sakuya_packet_protection_v1::backend::CryptoBackend + 'static,
            I: Copy + Ord + 'static,
            V: sakuya_packet_protection_v1::version::VersionProtection<B>,
        >(
            _: &(),
        ) -> ZeroRttReceiveKeys<'_, B, V> {
            ZeroRttReceiveKeys::Gone
        }

        fn zero_rtt_send_keys<
            B: sakuya_packet_protection_v1::backend::CryptoBackend + 'static,
            I: Copy + Ord + 'static,
            V: sakuya_packet_protection_v1::version::VersionProtection<B>,
        >(
            _: &(),
        ) -> Option<&DirectionKeys<B, V>> {
            None
        }

        fn zero_rtt_awaits_retirement<
            B: sakuya_packet_protection_v1::backend::CryptoBackend + 'static,
            I: Copy + Ord + 'static,
            V: sakuya_packet_protection_v1::version::VersionProtection<B>,
        >(
            _: &(),
        ) -> bool {
            false
        }

        fn retire_zero_rtt<
            B: sakuya_packet_protection_v1::backend::CryptoBackend + 'static,
            I: Copy + Ord + 'static,
            V: sakuya_packet_protection_v1::version::VersionProtection<B>,
        >(
            _: &mut (),
        ) -> Option<
            crate::component_event::Happened<
                component_events::KeysRetiring<component_events::level::ZeroRtt>,
            >,
        > {
            None
        }

        fn new_token_waiting(_: &NoNewTokens) -> Option<NewTokenIntent> {
            None
        }

        fn split_initial_secrets(
            _: sakuya_packet_protection_v1::initial::InitialSecrets,
        ) -> (
            kasen_handshake::schedule::TrafficSecret,
            kasen_handshake::schedule::TrafficSecret,
        ) {
            unreachable!("not used in feedback driver unit tests")
        }

        fn later_link_validation() -> AddressValidation {
            AddressValidation::Validated
        }

        fn peer_validates_address_implicitly() -> bool {
            false
        }
    }

    impl Side for TestSide {
        type Start = ();
        type Own = HandshakeDoneSource;

        fn handshake_done_waiting(_: &Self::Own) -> bool {
            false
        }

        fn initial_token(_: &Self::Own) -> Bytes {
            Bytes::new()
        }

        fn on_new_token(_: &mut Self::Own, _: Bytes, _: sakuya_wire::version::Version) {}

        fn on_retry(_: &mut Self::Own, _: &ReceivedRetry, _: Bytes) -> RetryDecision {
            RetryDecision::Abandon
        }

        fn initial_destination_connection_id(_: ConnectionId) -> Option<ConnectionId> {
            None
        }
    }

    struct TestChoices;

    impl ConnectionChoices for TestChoices {
        type Clock = TestClock;
        type Link = TestLink;
    }

    impl V1Choices for TestChoices {
        type Side = TestSide;
        type Host = Self;
    }

    impl StateMakerChoices for TestChoices {
        type Crypto = AwsLcBackend;
        type ResetTokenRegistry =
            HashMapStatelessResetTokens<(), Arc<StatelessResetSignal>, RandomState>;
        type ConnectionIdIssuer = TestIssuer;
    }

    impl MakerChoices for TestChoices {
        type Receiver = RefCellDatagramDeliveryQueue<
            ReceivedDatagram<bytes::BytesMut, TestLink>,
            TestLink,
            ReleaseUnclaimed,
        >;
    }

    impl CommonHostChoices<Self> for TestChoices {
        type ApplicationError = TestAppError;
    }

    impl StateHostChoices<Self> for TestChoices {}

    struct EmptyPart;

    impl SendIntentPart for EmptyPart {
        type SendIntents = Sum0;
        type FrameSources = List0;
    }

    #[test]
    fn empty_feedback_slots_crosses_seven_item_segment_boundary() {
        fn assert_empty<S: EmptyFeedbackSlots>() {}

        assert_empty::<Sum0>();
        assert_empty::<Sum1<Sum0, Sum7<Sum0, Sum0, Sum0, Sum0, Sum0, Sum0, Sum0, Sum0>>>();
        assert_empty::<Sum![Sum0, Sum0, Sum0, Sum0, Sum0, Sum0, Sum0, Sum0]>();
        assert_empty_retained_feedback_part::<TestChoices, EmptyPart>();
    }

    struct DummyFeedbackParts;

    impl FeedbackSummariesOf for DummyFeedbackParts {
        type FeedbackSummaries<I> = Sum1<(), Sum0>;
    }

    struct TagFeedback<const TAG: u8>;

    impl<const TAG: u8> Capability for TagFeedback<TAG> {
        type Needs = List0;
        type Object<'a, I: Pos> = Rc<RefCell<Vec<u8>>>;

        fn assemble<'a, I: Pos>(_: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
            unreachable!("assembled directly in test")
        }
    }

    impl<const TAG: u8> AdditionalRetainedFeedback<TestChoices, DummyFeedbackParts>
        for TagFeedback<TAG>
    {
        fn report<I: Pos>(
            loan: &mut Self::Object<'_, I>,
            _: &FeedbackSummaryOf<TestChoices, DummyFeedbackParts>,
        ) {
            loan.borrow_mut().push(TAG);
        }
    }

    #[test]
    fn combined_retained_feedback_folds_three_extensions_to_the_right() {
        type Folded = CombinedRetainedFeedback<
            TagFeedback<1>,
            CombinedRetainedFeedback<TagFeedback<2>, TagFeedback<3>>,
        >;

        let seen = Rc::new(RefCell::new(Vec::new()));
        let inner = CombinedRetainedFeedback::<TagFeedback<2>, TagFeedback<3>>::assemble::<EmptyPos>(
            list![Rc::clone(&seen), Rc::clone(&seen)],
        );
        let mut loan = Folded::assemble::<EmptyPos>(list![Rc::clone(&seen), inner]);
        <Folded as AdditionalRetainedFeedback<TestChoices, DummyFeedbackParts>>::report::<EmptyPos>(
            &mut loan,
            &Sum1::V0(()),
        );

        assert_eq!(*seen.borrow(), [1, 2, 3]);
    }
}
