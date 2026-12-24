//! Settle an accepted datagram batch through the native link path.

use sakuya_link::SendAcceptance;
use sakuya_recovery_v1::{
    factory::LendCongestion, loss_detection::InFlightCharge,
    packet_number_space::PacketNumberSpaceKind,
};
use sakuya_wire_v1::packet_number::PacketNumber;

use super::{DatagramBatchOf, accepted::accept_records};
use crate::{
    clock::InstantOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    share::LogicalPathKeys,
    v1::{
        Choices, EventsOf,
        close_request::DatagramAcceptance,
        ecn::LinkPathEcnState,
        events::{ConnectionEventSink, ConnectionEvents, PacketEvents},
        idle::IdleTimeout,
        loss_detection::driver::RecoveryLossDetection,
        recovery::{
            CongestionPartOf, OthersOf, RecoveryFactoryOf, timeout_driver::RecoveryPeerLimits,
        },
        spaces::{driver::PacketNumbers, send_journals_driver::PathSendJournalsOf},
        zero_rtt_rejection::ZeroRttRejection,
    },
};

type AcceptedRecovery<'a, T, P> = (
    &'a mut RecoveryLossDetection<T, P>,
    &'a mut LinkPathEcnState<InstantOf<T>>,
);

pub struct AcceptDatagrams<'a, T: Choices, P: LogicalPathKeys + FeedbackSummariesOf>
where
    FeedbackSummaryOf<T, P>: 'static,
    RecoveryFactoryOf<T, P>:
        LendCongestion<InstantOf<T>, OthersOf<'static, T, P>, Part = CongestionPartOf<T, P>>,
{
    pub rejection: &'a ZeroRttRejection,
    pub peer: RecoveryPeerLimits,
    pub journals: &'a mut PathSendJournalsOf<T, P>,
    /// The recovery layer the datagrams were sealed under, unless they were
    /// sealed under none or it is gone.
    pub recovery: Option<AcceptedRecovery<'a, T, P>>,
    pub first: &'a mut DatagramAcceptance,
    pub numbers: &'a mut PacketNumbers,
    /// Present while the connection is open. A receipt can outlive the idle timer.
    pub idle: Option<&'a mut IdleTimeout<InstantOf<T>>>,
    pub events: &'a mut ConnectionEventSink<EventsOf<T, P>>,
}

pub struct AcceptedDatagrams<S, I> {
    /// The idle timer must be rearmed after an ack-eliciting send.
    pub idle_rearm: bool,
    pub retired: Vec<InFlightCharge<S>>,
    /// The packets whose recovery layer is gone.
    pub unwatched: Vec<(PacketNumberSpaceKind, PacketNumber)>,
    pub peer: RecoveryPeerLimits,
    /// When the link accepted the datagrams.
    pub at: I,
}

/// Consume the accepted prefix, sealed under one recovery layer, and record
/// it before notifying the idle and validation timers. Retired charges are
/// released before refreshing PTO.
pub fn accept_datagrams<T, P, S, Ls>(
    fields: AcceptDatagrams<'_, T, P>,
    batch: &mut DatagramBatchOf<T, P, S>,
    acceptance: SendAcceptance<InstantOf<T>>,
) -> AcceptedDatagrams<S, InstantOf<T>>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P>,
    S: 'static,
    Ls: Clone + 'static,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
            LossState = Ls,
        >,
{
    let (detections, ecn) = fields
        .recovery
        .map(|(loss, ecn)| (&mut loss.0, ecn))
        .unzip();
    let mut untracked = core::mem::take(batch.untracked_mut());
    let (accepted_datagrams, sent_packets) =
        batch.take_accepted_with_events(acceptance.count.get());
    let accepted = accept_records(
        &mut fields.journals.spaces,
        detections,
        ecn,
        &mut untracked,
        accepted_datagrams,
        acceptance.at,
        fields.rejection.is_rejected(),
    );
    *batch.untracked_mut() = untracked;
    *fields.first = DatagramAcceptance::Accepted;
    accepted.mark_numbers(&mut fields.numbers.0);
    let idle_rearm = accepted.ack_eliciting
        && fields
            .idle
            .is_some_and(|idle| idle.ack_eliciting_sent(acceptance.at));
    if <EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED {
        for packet in &sent_packets {
            if let Some(events) = fields.events.active() {
                events.packet_sent(acceptance.at, &packet.as_plain());
            }
            fields.events.packet_of_level(acceptance.at, packet.level);
        }
    }
    AcceptedDatagrams {
        idle_rearm,
        retired: accepted.retired,
        unwatched: accepted.unwatched,
        peer: fields.peer,
        at: acceptance.at,
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_accept_datagrams {
    ($phases:expr,$batch:expr,$layer:expr,$receipt:expr,$now:expr,$ceiling:expr,$choices:ty,$parts:ty,$sent:ty,$loss:ty) => {{
        let phases = &mut *$phases;
        // The call is running on the selected link path within this batch.
        let accepted =
            phases.accept_fields($layer, |fields| {
                $crate::v1::sending::accepted_driver::accept_datagrams::<
                    $choices,
                    $parts,
                    $sent,
                    $loss,
                >(fields, $batch, $receipt)
            });
        if accepted.idle_rearm {
            phases.idle_deadline_changed(|r| r.defer());
        }
        phases.accept_validation(accepted.at);
        phases.validation_timing_changed(|mut r| r.fire(accepted.peer.max_ack_delay));
        if !accepted.retired.is_empty()
            && phases
                .recovery_layer($layer, |recovery| {
                    recovery.remove_retired(
                        accepted.retired,
                        $now,
                        accepted.peer.max_udp_payload,
                        $ceiling,
                    )
                })
                .is_some()
        {
            phases.notify_congestion_update($layer);
        }
        if !accepted.unwatched.is_empty() {
            phases.return_unwatched(accepted.unwatched, $now);
        }
        // Accepting datagrams is also valid before a recovery child exists.
        phases.notify_probe_timeout($layer);
    }};
}
