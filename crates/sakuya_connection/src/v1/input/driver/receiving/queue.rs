use core::task::{Context, Poll, Waker};

use nitori_driver::need::{EmptyPos, Members as _, Pos};
use sakuya_datagram_routing_v1::claim::{
    candidate::{DatagramClaimAccess, DatagramClaimOutcome},
    route_match::DatagramRouteMatchInfo,
};
use sakuya_link::Link;
use sakuya_recovery_v1::factory::LendCongestion;
use sakuya_stream_sets::resets::StreamResetsOf;
use sakuya_stream_v1::connection::CloseReason;
use sakuya_wire_v1::encryption_level::EncryptionLevel;

use crate::{
    clock::InstantOf,
    dispatch::FrameFieldsErrors,
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    role::LinkPathRole,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, EventsOf,
        close::roles_driver::CloseDisposition,
        driver_declarations::{DispatchFeedbackCapability, DispatchFrameCapability},
        events::PacketEvents,
        input::driver::{
            NextInput, ReceiveCandidate, ReceiveDatagram, ReceiveOutcomePhases, ReceivePacket,
            ReceiveQueuePhases, ResetSignal, check_queued_validation, hold_packet,
            hold_receive_candidate, judge_candidate, poll_path_input, report_receive_drop,
            stop_receive_input,
        },
        keys::RetireEarlyKeys,
        receive::DropReason,
        recovery::{CongestionPartOf, OthersOf, RecoveryFactoryOf},
        state_choices::{StateMakerChoices, StateSide},
    },
};

use super::declared::DeclaredReceive;

impl<I: Pos, T, P, Own, Tokens, Early, Frames, Feedback> ReceiveQueuePhases<T>
    for DeclaredReceive<'_, I, T, P, Own, Tokens, Early, Frames, Feedback>
where
    T: Choices<Clock: 'static>,
    T::Side: Side<Own = Own>
        + StateSide<
            NewTokens = Tokens,
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>> = Early,
        >,
    <T::Link as Link>::Payload: AsRef<[u8]>,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + FeedbackSummariesOf
        + StreamResetsOf
        + 'static,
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
            && self.reset_roles(|links| {
                links
                    .iter()
                    .any(|(_, role)| !matches!(**role, LinkPathRole::Draining(_)))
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
        self.queue(|queue| check_queued_validation::<T>(queue, waker))
    }

    fn poll_input(&mut self, cx: &mut Context<'_>) -> Poll<NextInput<T::Link, T::Receiver>> {
        self.poll_fields(|queue| poll_path_input::<T, P, EmptyPos>(queue, cx))
    }

    fn judge<'a>(
        &mut self,
        access: DatagramClaimAccess<'a, ReceiveDatagram<T>>,
        route: &DatagramRouteMatchInfo<<T::Link as Link>::Local>,
    ) -> DatagramClaimOutcome<'a, (), (), ReceiveDatagram<T>> {
        self.judge_fields(|inputs| judge_candidate::<T, EmptyPos>(inputs, access, route))
    }

    fn hold_candidate(&mut self, candidate: ReceiveCandidate<T>) {
        self.queue(|queue| hold_receive_candidate::<T>(queue, candidate));
    }
}

use crate::v1::Side;

impl<I: Pos, T, P, Own, Tokens, Early, Frames, Feedback> ReceiveOutcomePhases<T, P>
    for DeclaredReceive<'_, I, T, P, Own, Tokens, Early, Frames, Feedback>
where
    T: Choices<Clock: 'static>,
    T::Side: Side<Own = Own>
        + StateSide<
            NewTokens = Tokens,
            OwnZeroRttKeys<<T as StateMakerChoices>::Crypto, InstantOf<T>> = Early,
        >,
    P: LogicalPathKeys
        + PartStarts<T, P>
        + FrameFieldsErrors<P>
        + ConnectionErrorsOf
        + FeedbackSummariesOf
        + StreamResetsOf
        + 'static,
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

    fn hold_packet(&mut self, packet: ReceivePacket<T>) {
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
        self.queue(stop_receive_input::<T>);
    }
}
