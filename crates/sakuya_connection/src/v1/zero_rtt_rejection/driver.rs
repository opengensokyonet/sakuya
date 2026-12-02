//! Discard the records and flight of rejected 0-RTT before rebuilding the layer.

use core::marker::PhantomData;

use nitori_driver::{
    call::Composition,
    driver::{ScopedNeed, ScopedOperation},
    id::Numbered,
    need::{Pos, View},
    react::{Reaction, ReactionPoint},
};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind,
    send_journals::{SendJournals, SentPacketRecord},
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    kind,
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices,
        component_events::ZeroRttRejected,
        recovery::{feedback_driver::LostPacketContents, timeout_driver::RecoveryPeerLimits},
        spaces::send_journals_driver::PathSendJournalsOf,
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

/// The root phase that rejects early data on each logical path.
#[doc(hidden)]
pub trait RejectConnectionEarlyDataPhases {
    /// Fire RejectPathEarlyData in logical-path storage order.
    fn reject_paths(&mut self);
}

/// The composition's declared plans for rejecting 0-RTT.
#[doc(hidden)]
pub trait RejectEarlyDataPlans<T, P>: Composition
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + FeedbackSummariesOf + 'static,
{
    type RootPlan: for<'a> ScopedOperation<
            Self,
            kind::Connection<T, P>,
            View<'a>: RejectConnectionEarlyDataPhases,
        > + 'static;
    type PathPlan: for<'a> ScopedOperation<
            Self,
            kind::LogicalPath<T, P>,
            View<'a>: RejectEarlyPacketPhases<T, P>,
        > + 'static;
}

type EarlyDataRejectionTypes<T, P, Q> = fn() -> (T, P, Q);

/// Reject all early data at the root.
#[doc(hidden)]
pub struct RejectConnectionEarlyData<T, P, Q>(PhantomData<EarlyDataRejectionTypes<T, P, Q>>);

impl<T, P, Q> Reaction<ZeroRttRejected> for RejectConnectionEarlyData<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + FeedbackSummariesOf + 'static,
    Q: RejectEarlyDataPlans<T, P>,
{
    type Needs = ScopedNeed<Q, kind::Connection<T, P>, Q::RootPlan>;

    fn run<I: Pos>(mut phases: View<'_, Self::Needs, I>, _: ()) {
        phases.reject_paths();
    }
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

/// Declares the short loan that marks rejection and takes its send records.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_rejected_early_packet_records {
    (
        operations [$($callback:tt)+] ($($state:tt)*)
        ($q:ty, $choices:ty, $parts:ty, $take:ident)
    ) => {
        $($callback)+! {
            $($state)* => [
                scoped [$take] [::core::option::Option<
                    $crate::v1::zero_rtt_rejection::RejectedEarlyPackets<$choices, $parts>,
                >] on [$crate::kind::LogicalPath<$choices, $parts>] {
                    |root, at, context| {
                        use ::nitori_driver::driver::{child_key_step, child_storage, kind_operation_context, operation_context};
                        type Root = $crate::kind::Connection<$choices, $parts>;
                        type Path = $crate::kind::LogicalPath<$choices, $parts>;
                        let key = child_key_step::<Root, Path, _>(at.route())?.key;
                        let paths = child_storage::<Root, Path, _, _>(root.into_parts());
                        let path = paths.get_key_mut(key)?;
                        let ::nitori_driver::nitori_hetero::list_pat![links] = path.children.into_read();
                        let context = operation_context::<$q>(context);
                        let clock = kind_operation_context::<$q, Path, _>(&context).clock;
                        Some($crate::v1::zero_rtt_rejection::take_rejected_early_packets::<$choices, $parts>(
                            &mut path.data.zero_rtt_rejection,
                            &mut path.data.send_journals,
                            key,
                            links.iter().map(|(key, _)| key),
                            || clock.now(),
                        ))
                    }
                }
            ]
        }
    };
}

/// The independently borrowed stages of rejecting 0-RTT on one logical path.
#[doc(hidden)]
pub trait RejectEarlyPacketPhases<T: Choices, P: FeedbackSummariesOf + LogicalPathKeys> {
    /// Mark rejection and take the journals' records if this is the first rejection.
    fn take_records(&mut self) -> Option<RejectedEarlyPackets<T, P>>;

    /// Fire EarlyPacketContentsLost for a record whose contents remain outstanding.
    fn contents_lost(
        &mut self,
        payload: LostPacketContents<'_, InstantOf<T>, FeedbackSummaryOf<T, P>>,
    );

    /// Read peer recovery limits after frame feedback.
    fn peer_limits(&mut self) -> RecoveryPeerLimits;

    /// Fire RemoveRejectedEarlyData in link-path storage order for present recovery nodes.
    fn remove_recoveries(&mut self, peer: RecoveryPeerLimits);
}

/// Reject a path's 0-RTT and return feedback before removing its recovery state.
#[doc(hidden)]
pub struct RejectEarlyPackets<T, P, Q>(PhantomData<EarlyDataRejectionTypes<T, P, Q>>);

impl<T, P, Q> Reaction<RejectPathEarlyData> for RejectEarlyPackets<T, P, Q>
where
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + FeedbackSummariesOf + 'static,
    Q: RejectEarlyDataPlans<T, P>,
{
    type Needs = ScopedNeed<Q, kind::LogicalPath<T, P>, Q::PathPlan>;

    fn run<I: Pos>(mut phases: View<'_, Self::Needs, I>, _: ()) {
        let Some(RejectedEarlyPackets { records, at }) = phases.take_records() else {
            return;
        };
        for record in &records {
            if !record.content_handed_back {
                phases.contents_lost(LostPacketContents {
                    at,
                    space: PacketNumberSpaceKind::ApplicationData,
                    summaries: &record.summaries,
                });
            }
        }
        let peer = phases.peer_limits();
        phases.remove_recoveries(peer);
    }
}
