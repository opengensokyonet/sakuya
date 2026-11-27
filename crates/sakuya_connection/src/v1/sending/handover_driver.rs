//! Hand a batch to its link with no driver state borrowed across the send.

use frunk_core::{HList, hlist_pat};
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, LoanHost, LoanNeeds},
    capability::{DispatchSum, PieceList, PiecesOf},
    need::{At, Clock, EmptyPos, Members, Mut, Need, OwnKey, Plus, Ref, Under},
};
use sakuya_link::Link;
use sakuya_recovery_v1::{factory::LendCongestion, packet_number_space::PacketNumberSpaceKind};
use sakuya_wire_v1::connection_id::ConnectionId;

use crate::{
    clock::{ConnectionChoices, InstantOf, LinkIdOf},
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, FrameFeedback, SummaryFeedback},
    kind::{self, ConnectionPriority},
    part::ProtocolContributions,
    role::LinkPathRole,
    share::LogicalPathKeys,
    v1::{
        Choices,
        confirmation::HandshakeConfirmation,
        connection_ids::InitialDestinationConnectionIds,
        link::LinkClone,
        recovery::{CongestionPartOf, OthersOf, RecoveryFactoryOf},
    },
};

use super::{
    DatagramAcceptance, DatagramBatchOf,
    accepted_driver::{AcceptDatagrams, accept_datagrams},
    give_up_driver::{GiveUpDatagrams, HandoverKeys, give_up_datagrams, prune_datagrams},
};

type RetrySource = Ref<InitialDestinationConnectionIds>;
type LinkEntries<T> = At<
    HandshakeConfirmation,
    Under<
        HandshakeConfirmation,
        HList![
            OwnKey<LinkIdOf<T>>,
            Ref<LinkClone<<T as ConnectionChoices>::Link>>
        ],
    >,
>;
type CurrentLink<T> = HList![
    OwnKey<LinkIdOf<T>>,
    Ref<LinkPathRole<InstantOf<T>>>,
    LinkEntries<T>
];
type SendClock<T> = Clock<<T as ConnectionChoices>::Clock>;
type Handover<T, P, Q> = HList![
    CurrentLink<T>, HandoverKeys<T>, SendClock<T>, RetrySource,
    AcceptDatagrams<T, P>, GiveUpDatagrams<T, P, Q>, Mut<DatagramAcceptance>,
];

/// The handover's needs, alongside those used to fill the batch.
pub type SendLoopNeeds<T, P, Q, Rest> = Plus<HList![Plus<Handover<T, P, Q>>, Rest]>;

/// Hand over the current batch once. Settle an accepted prefix or give up
/// the first datagram on error, leaving remaining datagrams for the caller
/// to fill further and hand over again. `sealed_after_retry` is the Retry
/// source CID recorded when the batch was filled.
#[call]
pub async fn handover_batch<W, T, P, S, Ls, Rest>(
    host: &mut impl LentAccess<Family = W>,
    batch: &mut DatagramBatchOf<T, P, S>,
    sealed_after_retry: Option<ConnectionId>,
) where
    W: CallFamily<K = kind::LinkPath<T, P>>,
    <W as CallFamily>::Q: Composition<Priority = ConnectionPriority> + PieceList<FrameFeedback>,
    <W as CallFamily>::C: CallKind<
            <W as CallFamily>::Q,
            <W as CallFamily>::K,
            Needs = SendLoopNeeds<T, P, <W as CallFamily>::Q, Rest>,
        >,
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    S: 'static,
    Ls: Clone + 'static,
    Rest: Need,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
    for<'a, 's> PiecesOf<'a, <W as CallFamily>::Q, FrameFeedback>: ProtocolContributions<
            P,
            Protocol: DispatchSum<
                FrameFeedback,
                SummaryFeedback<'s, FeedbackSummaryOf<T, P>>,
                (InstantOf<T>, PacketNumberSpaceKind),
                (),
            >,
        >,
{
    let Some(link) = host.with(|mut driver| {
        driver.set_wake_priority(ConnectionPriority::Normal);
        let mut needs = driver.needs().take::<Plus<Handover<T, P, W::Q>>, _>();
        if needs.take::<RetrySource, _>().retry_source() != sealed_after_retry {
            drop(batch.take_accepted(usize::MAX));
            return None;
        }
        let link = {
            let hlist_pat![over, role, entries] = needs.take::<CurrentLink<T>, _>();
            if matches!(role, LinkPathRole::Draining(_)) {
                return None;
            }
            let (_, hlist_pat![_, link]) =
                entries.iter().find(|(_, hlist_pat![id, _])| id == &over)?;
            link.0.clone()
        };
        let mut discarded =
            prune_datagrams::<T, P, S, EmptyPos>(needs.take::<HandoverKeys<T>, _>(), batch)
                .peekable();
        if discarded.peek().is_some() {
            let now = needs.take::<SendClock<T>, _>().now();
            give_up_datagrams::<T, P, W::Q, S, _>(
                needs.take::<GiveUpDatagrams<T, P, W::Q>, _>(),
                discarded,
                now,
                link.max_datagram_size().ok(),
            );
        }
        (!batch.is_empty()).then_some(link)
    }) else {
        return;
    };

    let sent = link.send(batch.outgoing()).await;
    host.with(|mut driver| {
        let mut needs = driver.needs().take::<Plus<Handover<T, P, W::Q>>, _>();
        if needs.take::<RetrySource, _>().retry_source() != sealed_after_retry {
            // Retry already returned the old summaries and reset recovery.
            // A success still means the link accepted a datagram.
            if sent.is_ok() {
                *needs.take::<Mut<DatagramAcceptance>, _>() = DatagramAcceptance::Accepted;
            }
            drop(batch.take_accepted(usize::MAX));
            return;
        }
        let now = needs.take::<SendClock<T>, _>().now();
        let ceiling = link.max_datagram_size().ok();
        match sent {
            Ok(acceptance) => accept_datagrams::<T, P, S, Ls, _>(
                needs.take::<AcceptDatagrams<T, P>, _>(),
                batch,
                acceptance,
                now,
                ceiling,
            ),
            Err(_) => {
                if let Some(datagram) = batch.take_first() {
                    give_up_datagrams::<T, P, W::Q, S, _>(
                        needs.take::<GiveUpDatagrams<T, P, W::Q>, _>(),
                        core::iter::once(datagram),
                        now,
                        ceiling,
                    );
                }
            }
        }
    });
}
