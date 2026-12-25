use core::task::{Context, Poll, Waker};

use crate::protocol::{OneRttKeyOf, ProtocolList, StreamResetsOf, VersionOf};
use nitori_driver::{
    need::{EmptyPos, Members as _, Pos},
    nitori_hetero::list_pat,
};
use sakuya_datagram_routing_v1::route::reset::StatelessResetTarget as _;
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::factory::LendCongestion;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::{connection_id::StatelessResetToken, encryption_level::EncryptionLevel};

use crate::{
    clock::{InstantOf, LinkIdOf},
    connection_id::reset_token::ResetTokenRegistry as _,
    dispatch::FrameFieldsErrors,
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    share::{LogicalPathKeys, PathKey},
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf, Side,
        close::roles_driver::CloseDisposition,
        driver_declarations::{DispatchFeedbackCapability, DispatchFrameCapability},
        events::PacketEvents,
        input::driver::{
            NextInput, ReceiveBoxedDelivery, ReceiveOutcomePhases, ReceiveOwnedInput,
            ReceivePacket, ReceiveQueuePhases, ResetSignal, check_queued_validation,
            has_one_rtt_receive_keys, hold_packet, poll_path_input, report_receive_drop,
            stop_receive_input, take_delivery, take_held_candidate,
        },
        keys::{OneRttProtection, RetireEarlyKeys},
        receive::DropReason,
        recovery::{CongestionPartOf, OthersOf, RecoveryFactoryOf},
        state_choices::{StateMakerChoices, StateSide},
    },
};

use super::declared::DeclaredReceive;

impl<I: Pos, T, P, Own, Tokens, Early, Frames, Feedback> ReceiveQueuePhases<T, P>
    for DeclaredReceive<'_, I, T, P, Own, Tokens, Early, Frames, Feedback>
where
    T: Choices<Clock: 'static>,
    T::Side: Side<Own = Own>
        + StateSide<
            NewTokens = Tokens,
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>> = Early,
        >,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + FeedbackSummariesOf
        + StreamResetsOf
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    FeedbackSummaryOf<T, P>: 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
    Own: 'static,
    Tokens: 'static,
    Early: RetireEarlyKeys<InstantOf<T>> + 'static,
    Frames: DispatchFrameCapability<T, P>,
    Feedback: DispatchFeedbackCapability<T, P>,
{
    fn reset_received(&mut self, waker: &Waker) -> bool {
        self.reset(|signal| ResetSignal { signal }.received(waker))
            && self.reset_roles(|steps| {
                let ((sending, open_alive), steps) =
                    steps.next(|list_pat![open, sending]| (!sending.is_empty(), !open.is_empty()));
                if !sending {
                    return false;
                }
                steps
                    .next(|mut entries| {
                        let mut active = false;
                        entries.for_each_mut(|_, steps| {
                            let (keep, steps) = steps.next(|sides| open_alive || !sides.is_empty());
                            if !keep {
                                return;
                            }
                            steps.next(|mut logicals| {
                                logicals.for_each_mut(|_, mut links| {
                                    links.for_each_mut(|_, _| active = true);
                                });
                            });
                        });
                        active
                    })
                    .0
            })
    }

    fn drain_for_reset(&mut self) {
        self.closing(|mut closing| {
            if closing.write_reason(CloseReason::StatelessReset) {
                closing.notify_close();
            }
            closing.begin_draining();
        });
    }

    fn validation_ready(&mut self, waker: &Waker) -> bool {
        self.queue(|queue| check_queued_validation::<T, _>(queue, waker))
    }

    fn poll_input(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<NextInput<T::Link, T::Receiver, VersionOf<P>>> {
        self.poll_fields(|queue| poll_path_input::<T, P, EmptyPos>(queue, cx))
    }

    fn take_delivery(&mut self) -> Option<ReceiveOwnedInput<T, P>> {
        // With the 1-RTT receive keys there, whether the link path is closing
        // is not asked, so the link paths need no walk for each datagram.
        let judged = self.claim_fields(|list_pat![input, peer, keys]| {
            has_one_rtt_receive_keys::<T, P>(keys)
                .then(|| take_delivery::<T, P>(input, peer, keys, |_| false, &mut None))
        });
        if let Some(taken) = judged {
            return taken;
        }
        let closing = self.read_reason(|record| record.is_written());
        let mut unchecked = None;
        let taken = self.judge_fields(|list_pat![input, peer, keys, open, links]| {
            let open_ended = open.is_empty();
            take_delivery::<T, P>(
                input,
                peer,
                keys,
                |over| {
                    closing
                        || (open_ended && links.iter().any(|(_, list_pat![key, _])| key == over))
                },
                &mut unchecked,
            )
        });
        if let Some((over, tail)) = unchecked {
            self.check_stateless_reset(&over, &tail);
        }
        taken
    }

    fn check_stateless_reset(&mut self, over: &LinkIdOf<T>, tail: &StatelessResetToken) {
        // The target is told outside the loan: it wakes a task.
        let target = self.reset(|signal| signal.registry.target_reset_by(&over.peer, tail));
        if let Some(target) = target {
            target.stateless_reset_received();
        }
    }

    fn take_held_candidate(
        &mut self,
        held: ReceiveBoxedDelivery<T>,
    ) -> Option<ReceiveOwnedInput<T, P>> {
        let closing = self.read_reason(|record| record.is_written());
        self.judge_fields(|list_pat![input, peer, keys, open, links]| {
            let open_ended = open.is_empty();
            take_held_candidate::<T, P>(
                input,
                peer,
                keys,
                |over| {
                    closing
                        || (open_ended && links.iter().any(|(_, list_pat![key, _])| key == over))
                },
                held,
            )
        })
    }
}

impl<I: Pos, T, P, Own, Tokens, Early, Frames, Feedback> ReceiveOutcomePhases<T, P>
    for DeclaredReceive<'_, I, T, P, Own, Tokens, Early, Frames, Feedback>
where
    T: Choices<Clock: 'static>,
    T::Side: Side<Own = Own>
        + StateSide<
            NewTokens = Tokens,
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>, VersionOf<P>> = Early,
        >,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + FeedbackSummariesOf
        + StreamResetsOf
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    FeedbackSummaryOf<T, P>: 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    RecoveryFactoryOf<T, P>:
        for<'a> LendCongestion<InstantOf<T>, OthersOf<'a, T, P>, Part = CongestionPartOf<T, P>>,
    Own: 'static,
    Tokens: 'static,
    Early: RetireEarlyKeys<InstantOf<T>> + 'static,
    Frames: DispatchFrameCapability<T, P>,
    Feedback: DispatchFeedbackCapability<T, P>,
{
    fn receive_is_closing(&mut self) -> bool {
        self.read_reason(|record| record.is_written())
    }

    fn report_drop(&mut self, at: InstantOf<T>, level: EncryptionLevel, reason: &DropReason) {
        self.events(|sink| report_receive_drop::<T, P>(sink, at, level, reason));
    }

    fn hold_packet(&mut self, packet: ReceivePacket<T, P>) {
        self.queue(|queue| hold_packet(queue, packet));
    }

    fn write_receive_close(&mut self, reason: CloseReason<CloseCauseOf<T, P>>) -> bool {
        self.closing(|mut closing| closing.write_reason(reason))
    }

    fn notify_receive_close(&mut self) {
        self.closing(|mut closing| closing.notify_close());
    }

    fn begin_receive_close(&mut self) {
        self.closing(|mut closing| closing.begin_closing());
    }

    fn stop_input(&mut self) {
        self.queue(stop_receive_input::<T, _>);
    }
}
