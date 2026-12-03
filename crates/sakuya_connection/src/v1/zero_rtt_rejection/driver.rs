//! Discard the records and flight of rejected 0-RTT before rebuilding the layer.

use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    id::Numbered,
    need::{
        Cap, Clock, EachChild, Fire, Members, Mut, OwnKey, Pos, Ref, SequentialNeeds, Under, View,
    },
    react::{Reaction, ReactionPoint},
};
use nitori_hetero::{List, list_pat};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind,
    send_journals::{SendJournals, SentPacketRecord},
};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, SummaryFeedback},
    kind::ConnectionPriority,
    role::LinkPathRole,
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, Part, Side,
        component_events::ZeroRttRejected,
        confirmation::HandshakeConfirmation,
        driver_declarations::Contributed,
        feedback::{
            EarlyFrameFeedback, FeedbackSummary, ReturnEarlyFrameFeedback, ReturnSurvivingFeedback,
        },
        key_phase::KeyPhaseNumbers,
        recovery::{
            RttOf, driver::RecoveryRtt, feedback_driver::LostPacketContents,
            retirement_driver::RemoveRejectedEarlyData, timeout_driver::RecoveryPeerLimits,
        },
        spaces::driver::PacketNumbers,
        spaces::send_journals_driver::PathSendJournalsOf,
        state_choices::StateSide,
    },
};

use super::ZeroRttRejection;

/// The peer rejected 0-RTT. Remove the affected records and recovery
/// state on this logical path.
#[derive(Numbered)]
pub struct RejectPathEarlyData;

impl ReactionPoint for RejectPathEarlyData {
    type Payload<'a> = ();
}

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct EarlyPacketContentsLost;
}

/// Return only summaries whose source survives the end of the early layer.
pub struct EarlyPacketContentsLost<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Numbered for EarlyPacketContentsLost<T, P> {
    type Number = <number::EarlyPacketContentsLost as Numbered>::Number;
}

impl<T, P> ReactionPoint for EarlyPacketContentsLost<T, P>
where
    T: Choices,
    P: FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
{
    type Payload<'a> = LostPacketContents<'a, InstantOf<T>, FeedbackSummaryOf<T, P>>;
}

type RejectedPacketRecord<T, P> =
    SentPacketRecord<InstantOf<T>, FeedbackSummaryOf<T, P>, LinkPathIdentifierOf<T, P>>;

/// Records removed from the path's send journal and the time they were removed.
#[doc(hidden)]
pub struct RejectedEarlyPackets<T: Choices, P: FeedbackSummariesOf + LogicalPathKeys> {
    records: Vec<RejectedPacketRecord<T, P>>,
    at: InstantOf<T>,
}

/// Mark the path's early data rejected and remove its records in link-path order.
#[doc(hidden)]
pub fn take_rejected_early_packets<'a, T, P>(
    rejection: &mut ZeroRttRejection,
    journals: &mut PathSendJournalsOf<T, P>,
    path: &PathKey<P>,
    links: impl IntoIterator<Item = &'a LinkIdOf<T>>,
    now: impl FnOnce() -> InstantOf<T>,
) -> Option<RejectedEarlyPackets<T, P>>
where
    T: Choices,
    P: FeedbackSummariesOf + LogicalPathKeys,
{
    if rejection.is_rejected() {
        return None;
    }
    let space = &mut journals.0.application_data;
    *rejection = ZeroRttRejection::Rejected {
        first_after: space.next_packet_number(),
    };
    let mut records = Vec::new();
    for link in links {
        let identifier = P::link_path_identifier(path, link);
        records.extend(space.take_link_path(&identifier));
    }
    Some(RejectedEarlyPackets { records, at: now() })
}

/// Reject early data on each logical path in storage order.
#[doc(hidden)]
pub struct RejectEarlyDataOnPaths;

#[nitori_driver::export_needs(export)]
impl Reaction<ZeroRttRejected> for RejectEarlyDataOnPaths {
    type Needs = EachChild<HandshakeConfirmation, KeyPhaseNumbers, Fire<RejectPathEarlyData>>;

    fn run<I: Pos>(mut paths: View<'_, Self::Needs, I>, _: ()) {
        paths.for_each_mut(|_, mut firing| firing.fire(()));
    }
}

/// Return rejected early data before clearing the path's recovery state.
#[doc(hidden)]
pub struct RejectEarlyPacketRecords<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Reaction<RejectPathEarlyData> for RejectEarlyPacketRecords<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    RttOf<T, P>: 'static,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<ZeroRttRejection>,
                Mut<PathSendJournalsOf<T, P>>,
                OwnKey<PathKey<P>>,
                Under<KeyPhaseNumbers, List![Ref<LinkPathRole<InstantOf<T>>>, OwnKey<LinkIdOf<T>>]>,
                Clock<<T as ConnectionChoices>::Clock>,
            ],
            Fire<EarlyPacketContentsLost<T, P>>,
            Ref<RecoveryPeerLimits>,
            EachChild<PacketNumbers, LinkPathRole<InstantOf<T>>,
                EachChild<LinkPathRole<InstantOf<T>>, RecoveryRtt<RttOf<T, P>>,
                    Fire<RemoveRejectedEarlyData>>>,
        ],
    >;

    fn run<I: Pos>(steps: View<'_, Self::Needs, I>, _: ()) {
        let (packets, mut feedback) =
            steps.next(|list_pat![rejection, journals, path, links, clock]| {
                take_rejected_early_packets::<T, P>(
                    rejection,
                    journals,
                    &path,
                    links.iter().map(|(_, list_pat![_, link])| link),
                    || clock.now(),
                )
            });
        let Some(RejectedEarlyPackets { records, at }) = packets else {
            return;
        };

        for record in &records {
            if !record.content_handed_back {
                feedback.reborrow().next(|mut firing| {
                    firing.fire(LostPacketContents {
                        at,
                        space: PacketNumberSpaceKind::ApplicationData,
                        summaries: &record.summaries,
                    })
                });
            }
        }

        let (peer, recovery) = feedback.skip().next(|peer| *peer);
        recovery.next(|mut links| {
            links.for_each_mut(|_, mut recoveries| {
                recoveries.for_each_mut(|_, mut firing| firing.fire(peer));
            });
        });
    }
}

/// Return rejected early-data summaries to the surviving v1 frame sources.
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub struct ReturnEarlyPacketFrames<T, P, Q, Own, Tokens>(
    PhantomData<fn() -> (T, P, Q, Own, Tokens)>,
);

#[nitori_driver::export_needs(export)]
impl<T, P, Q, Own, Tokens> Reaction<EarlyPacketContentsLost<T, P>>
    for ReturnEarlyPacketFrames<T, P, Q, Own, Tokens>
where
    T: Choices<Clock: 'static>,
    P: crate::part::position::PartPosition<Part>
        + FeedbackSummariesOf<
            FeedbackSummaries<InstantOf<T>>: nitori_hetero::sum::Alternative<
                FeedbackSummary<InstantOf<T>>,
                <P as crate::part::position::PartPosition<Part>>::Index,
            >,
        > + 'static,
    Q: Composition<Clock = T::Clock, Priority = ConnectionPriority>,
    T::Side: Side<Own = Own> + StateSide<NewTokens = Tokens>,
    Own: 'static,
    Tokens: 'static,
{
    // Only the v1 frame sources participate in early feedback. DATAGRAM
    // owns no surviving-source contribution when the early layer is rejected.
    type Needs =
        SequentialNeeds<List![Cap<Contributed<Cap<ReturnSurvivingFeedback<T, Q, Own, Tokens>>>>]>;

    fn run<I: Pos>(
        mut feedback: View<'_, Self::Needs, I>,
        LostPacketContents {
            at,
            space,
            summaries,
        }: LostPacketContents<'_, InstantOf<T>, FeedbackSummaryOf<T, P>>,
    ) {
        for summary in summaries {
            let Some(summary) = nitori_hetero::sum::Alternative::<
                _,
                <P as crate::part::position::PartPosition<Part>>::Index,
            >::get(summary) else {
                continue;
            };
            feedback.reborrow().next(|loan| {
                loan.dispatch::<EarlyFrameFeedback, ReturnEarlyFrameFeedback<T, Q, Own, Tokens>, _, _, _>(
                    SummaryFeedback::Lost(summary), (at, space),
                );
            });
        }
    }
}
