//! Discard the records and flight of rejected 0-RTT before rebuilding the layer.

use core::marker::PhantomData;

use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    id::Numbered,
    need::{At, Cap, Clock, Members, Mut, OneAtATime, OwnKey, Plus, Pos, Ref, Under, View},
    react::{Reaction, ReactionPoint},
};
use sakuya_recovery_v1::{packet_number_space::PacketNumberSpaceKind, send_journals::SendJournals};

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    role::LinkPathRole,
    share::{LogicalPathKeys, PathKey},
    v1::{
        Choices,
        component_events::ZeroRttRejected,
        confirmation::HandshakeConfirmation,
        recovery::{
            RttOf, driver::RecoveryRtt, feedback_driver::LostPacketContents,
            retirement_driver::RemoveRejectedEarlyData, timeout_driver::RecoveryPeerLimits,
        },
        spaces::{driver::PacketNumbers, send_journals_driver::PathSendJournalsOf},
    },
};

use super::ZeroRttRejection;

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

pub struct RejectConnectionEarlyData;

type Paths = Under<HandshakeConfirmation, OneAtATime<At<PacketNumbers, Cap<RejectPathEarlyData>>>>;

impl Reaction<ZeroRttRejected> for RejectConnectionEarlyData {
    type Needs = HList![Paths];

    fn run<I: Pos>(hlist_pat![mut paths]: View<'_, Self::Needs, I>, _: ()) {
        paths.for_each_mut(|_, mut reject| reject.fire(()));
    }
}

pub struct RejectEarlyPackets<T, P>(PhantomData<fn() -> (T, P)>);

type Links<T> = Under<PacketNumbers, At<LinkPathRole<InstantOf<T>>, OwnKey<LinkIdOf<T>>>>;
type Journals<T, P> = HList![
    Mut<ZeroRttRejection>,
    Mut<PathSendJournalsOf<T, P>>,
    OwnKey<PathKey<P>>,
    Links<T>,
    Clock<<T as ConnectionChoices>::Clock>,
];
type Recoveries<T, P> =
    Under<PacketNumbers, OneAtATime<At<RecoveryRtt<RttOf<T, P>>, Cap<RemoveRejectedEarlyData>>>>;

impl<T, P> Reaction<RejectPathEarlyData> for RejectEarlyPackets<T, P>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
{
    type Needs = Plus<
        HList![
            Journals<T, P>, Cap<EarlyPacketContentsLost<T, P>>, Ref<RecoveryPeerLimits>, Recoveries<T, P>,
        ],
    >;

    fn run<I: Pos>(mut needs: View<'_, Self::Needs, I>, _: ()) {
        let (records, at) = {
            let hlist_pat![rejection, journals, path, links, clock] =
                needs.take::<Journals<T, P>, _>();
            if rejection.is_rejected() {
                return;
            }
            let space = &mut journals.0.application_data;
            *rejection = ZeroRttRejection::Rejected {
                first_after: space.next_packet_number(),
            };
            let mut records = Vec::new();
            for (_, link) in links.iter() {
                let identifier = P::link_path_identifier(&path, link);
                records.extend(space.take_link_path(&identifier));
            }
            (records, clock.now())
        };
        {
            let mut return_contents = needs.take::<Cap<EarlyPacketContentsLost<T, P>>, _>();
            for record in &records {
                if !record.content_handed_back {
                    return_contents.fire(LostPacketContents {
                        at,
                        space: PacketNumberSpaceKind::ApplicationData,
                        summaries: &record.summaries,
                    });
                }
            }
        }
        let peer = *needs.take::<Ref<RecoveryPeerLimits>, _>();
        needs
            .take::<Recoveries<T, P>, _>()
            .for_each_mut(|_, mut remove| remove.fire(peer));
    }
}
