//! Handle the unprotected packets that can affect a client attempt.

use core::{ops::ControlFlow, time::Duration};

use frunk_core::{HList, hlist_pat};
use nitori_driver::{
    capability::{Contributed, DispatchSum, PieceList, PiecesOf},
    id::Numbered,
    need::{Cap, Mut, OwnKey, Plus, PlusView, Pos, Ref},
    react::ReactionPoint,
};
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind,
    send_journals::{SendJournals, SentPacketState},
};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::{protected_packet::Packet, role::Role};

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::DestinationConnectionIdStrategy,
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, FrameFeedback, SummaryFeedback},
    part::ProtocolContributions,
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, Side,
        close::{
            CloseReasonRecord,
            roles_driver::{BeginClosing, begin_closing},
        },
        common_choices::{CommonSide, V1Choices},
        component_events::{
            CloseReasonWritten, DestinationConnectionIdsChanged, KeysInstalled, RetryReceived,
            level::Initial,
        },
        connection_ids::{
            ConnectionIdsOf, InitialDestinationConnectionIds, PeerHandshakeConnectionId,
            ResetTokenRegistrarOf,
        },
        keys::{InitialKeys, PacketProtectionBackend},
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf,
            retry_driver::{RestartLinkRecovery, restart_link_recovery},
        },
        retry::{RetryDecision, ValidRetry, check_retry, retry_initial_keys},
        send_planning::core_driver::SendKeysChanged,
        spaces::send_journals_driver::PathSendJournalsOf,
        state_choices::StateMakerChoices,
        version_negotiation::check_version_negotiation,
    },
};
use sakuya_recovery_v1::factory::LendCongestion;

mod number {
    #[derive(nitori_driver::id::Numbered)]
    pub struct RetryReceived;
}

impl Numbered for RetryReceived {
    type Number = <number::RetryReceived as Numbered>::Number;
}

impl ReactionPoint for RetryReceived {
    type Payload<'a> = ();
}

type Backend<T> = Ref<PacketProtectionBackend<<T as StateMakerChoices>::Crypto>>;
type Validate<T> = HList![
    Ref<InitialDestinationConnectionIds>,
    Ref<PeerHandshakeConnectionId>,
    Backend<T>
];
type Losses<T, P, Q> =
    HList![OwnKey<PathKey<P>>, Mut<PathSendJournalsOf<T, P>>, Contributed<FrameFeedback, Q>];
type Own<T> = Mut<<<T as V1Choices>::Side as Side>::Own>;
type Install<T> = HList![
    Backend<T>,
    Mut<InitialKeys<<T as StateMakerChoices>::Crypto>>,
    Mut<InitialDestinationConnectionIds>,
    Mut<ConnectionIdsOf<T>>
];
type Reason<T, P> = Mut<CloseReasonRecord<CloseCauseOf<T, P>>>;
type Steps<T, P, Q> = HList![
    Validate<T>, Losses<T, P, Q>, Own<T>, RestartLinkRecovery<T, P>, Install<T>,
    Cap<KeysInstalled<Initial>>, Cap<DestinationConnectionIdsChanged>, Cap<RetryReceived>,
    Cap<SendKeysChanged>, Reason<T, P>, Cap<CloseReasonWritten>, BeginClosing<T, P>,
];

/// The state and synchronous reactions for a Retry or Version Negotiation packet.
pub type ReceiveUnprotected<T, P, Q> = Plus<Steps<T, P, Q>>;

/// Await the next packet after an invalid or accepted Retry. A valid Version
/// Negotiation or abandoned Retry ends the connection without a close packet.
pub fn receive_unprotected<T, P, Q, Payload, I: Pos>(
    mut needs: PlusView<'_, Steps<T, P, Q>, I>,
    packet: Packet<Payload>,
    over: &LinkIdOf<T>,
    at: InstantOf<T>,
) -> ControlFlow<()>
where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    Q: PieceList<FrameFeedback> + 'static,
    Payload: AsRef<[u8]>,
    <T::Side as Side>::Own: Numbered,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
    for<'a, 's> PiecesOf<'a, Q, FrameFeedback>: ProtocolContributions<
            P,
            Protocol: DispatchSum<
                FrameFeedback,
                SummaryFeedback<'s, FeedbackSummaryOf<T, P>>,
                (InstantOf<T>, PacketNumberSpaceKind),
                (),
            >,
        >,
{
    if <T::Side as CommonSide>::ROLE != Role::Client {
        return ControlFlow::Continue(());
    }
    let reason = {
        let hlist_pat![ids, peer, backend] = needs.take::<Validate<T>, _>();
        let answered = peer.get().is_some() || ids.retry_source().is_some();
        match packet {
            Packet::VersionNegotiation(header, bytes) => {
                let Ok(versions) =
                    check_version_negotiation(&header, bytes.as_ref(), &ids.made_with(), answered)
                else {
                    return ControlFlow::Continue(());
                };
                Ok(CloseReason::VersionNegotiation { versions })
            }
            Packet::Retry(header, bytes) => {
                let Ok(retry) = check_retry(
                    &backend.0,
                    &header,
                    bytes.as_ref(),
                    &ids.made_with(),
                    answered,
                ) else {
                    return ControlFlow::Continue(());
                };
                Err(retry)
            }
            Packet::Protected(_) => {
                unreachable!("an unprotected packet is Retry or Version Negotiation")
            }
        }
    };
    let reason = match reason {
        Ok(reason) => reason,
        Err(retry) => {
            let initial_rtt = return_retry_contents::<
                T,
                P,
                Q,
                <<I::Inner as Pos>::Tail as Pos>::Head,
            >(needs.take::<Losses<T, P, Q>, _>(), over, at);
            if <T::Side as Side>::on_retry(
                needs.take::<Own<T>, _>(),
                &retry.received(initial_rtt),
                retry.token().clone(),
            ) == RetryDecision::Continue
            {
                install_retry::<T, P, Q, I>(&mut needs, retry, over, initial_rtt);
                return ControlFlow::Continue(());
            }
            CloseReason::RetryAbandoned
        }
    };
    if needs.take::<Reason<T, P>, _>().record(reason).is_some() {
        needs.take::<Cap<CloseReasonWritten>, _>().fire(());
    }
    begin_closing::<T, P, _>(needs.take::<BeginClosing<T, P>, _>());
    ControlFlow::Break(())
}

fn return_retry_contents<T, P, Q, I: Pos>(
    hlist_pat![path, journals, pieces]: nitori_driver::need::View<'_, Losses<T, P, Q>, I>,
    over: &LinkIdOf<T>,
    at: InstantOf<T>,
) -> Option<Duration>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    Q: PieceList<FrameFeedback> + 'static,
    for<'a, 's> PiecesOf<'a, Q, FrameFeedback>: ProtocolContributions<
            P,
            Protocol: DispatchSum<
                FrameFeedback,
                SummaryFeedback<'s, FeedbackSummaryOf<T, P>>,
                (InstantOf<T>, PacketNumberSpaceKind),
                (),
            >,
        >,
{
    let identifier = P::link_path_identifier(&path, over);
    let mut initial = None;
    let mut feedback = <_ as ProtocolContributions<P>>::into_protocol(pieces);
    for (space, journal) in journals.0.iter_mut() {
        for record in journal.take_link_path(&identifier) {
            if space == PacketNumberSpaceKind::Initial
                && let SentPacketState::Sent(sent) = record.state
            {
                initial = Some(initial.map_or(sent, |first: InstantOf<T>| first.min(sent)));
            }
            if !record.content_handed_back {
                for summary in &record.summaries {
                    feedback.dispatch_sum(SummaryFeedback::Lost(summary), (at, space));
                }
            }
        }
    }
    initial.filter(|sent| *sent < at).map(|sent| at - sent)
}

fn install_retry<T, P, Q, I: Pos>(
    needs: &mut PlusView<'_, Steps<T, P, Q>, I>,
    retry: ValidRetry,
    over: &LinkIdOf<T>,
    initial_rtt: Option<Duration>,
) where
    T: Choices<Clock: 'static>,
    P: LogicalPathKeys + PartStarts<T, P> + ConnectionErrorsOf + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    Q: PieceList<FrameFeedback> + 'static,
    <T::Side as Side>::Own: Numbered,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
{
    let source = retry.source();
    {
        let hlist_pat![backend, keys, ids, path_ids] = needs.take::<Install<T>, _>();
        let _ = keys.replace(retry_initial_keys(&backend.0, &source));
        DestinationConnectionIdStrategy::<LinkIdOf<T>, InstantOf<T>, ResetTokenRegistrarOf<T>>::on_handshake_connection_id(path_ids.destination_mut(), source);
        ids.retried(source);
    }
    restart_link_recovery::<T, P, _>(
        needs.take::<RestartLinkRecovery<T, P>, _>(),
        over,
        initial_rtt,
    );
    needs.take::<Cap<KeysInstalled<Initial>>, _>().fire(());
    needs
        .take::<Cap<DestinationConnectionIdsChanged>, _>()
        .fire(());
    needs.take::<Cap<RetryReceived>, _>().fire(());
    needs.take::<Cap<SendKeysChanged>, _>().fire(());
}
