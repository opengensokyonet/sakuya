//! Settle an accepted datagram batch through the native link path.

use sakuya_link::SendAcceptance;
use sakuya_recovery_v1::{congestion::RemovedPacket, factory::LendCongestion};

use super::{DatagramBatchOf, accepted::accept_records};
use crate::{
    clock::InstantOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    share::LogicalPathKeys,
    v1::{
        Choices,
        close_request::DatagramAcceptance,
        ecn::LinkPathEcnState,
        idle::IdleTimeout,
        loss_detection::driver::RecoveryLossDetection,
        path_validation::PathValidationOf,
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
    pub recovery: Option<AcceptedRecovery<'a, T, P>>,
    pub first: &'a mut DatagramAcceptance,
    pub numbers: &'a mut PacketNumbers,
    pub validation: &'a mut PathValidationOf<T>,
    pub idle: &'a mut IdleTimeout<InstantOf<T>>,
}

pub struct AcceptedDatagrams<S> {
    pub ack_eliciting: bool,
    pub retired: Vec<RemovedPacket<S>>,
    pub peer: RecoveryPeerLimits,
}

/// Consume the accepted prefix and record it before notifying the idle and
/// validation timers. Retired charges are released before refreshing PTO.
pub fn accept_datagrams<T, P, S, Ls>(
    fields: AcceptDatagrams<'_, T, P>,
    batch: &mut DatagramBatchOf<T, P, S>,
    acceptance: SendAcceptance<InstantOf<T>>,
) -> AcceptedDatagrams<S>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + 'static,
    FeedbackSummaryOf<T, P>: 'static,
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
    let accepted = accept_records(
        &mut fields.journals.0,
        detections,
        ecn,
        batch.take_accepted(acceptance.count.get()),
        acceptance.at,
        fields.rejection.is_rejected(),
    );
    *fields.first = DatagramAcceptance::Accepted;
    accepted.mark_numbers(&mut fields.numbers.0);
    fields.validation.accepted(acceptance.at);
    if accepted.ack_eliciting {
        fields.idle.ack_eliciting_sent(acceptance.at);
    }
    AcceptedDatagrams {
        ack_eliciting: accepted.ack_eliciting,
        retired: accepted.retired,
        peer: fields.peer,
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_accept_datagram_fields {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty, $choices:ty, $parts:ty, $plan:ident)) => {

        $crate::__v1_bind_path_inputs! {
            $q, $choices, $parts;
            AcceptedDatagramInputs on Link: [List![
                Ref<ZeroRttRejection>, Ref<RecoveryPeerLimits>, Mut<PathSendJournalsOf<Choices, Protocol>>,
                Under<LinkPathRole<InstantOf<Choices>>, List![
                    Mut<RecoveryLossDetection<Choices, Protocol>>, Mut<LinkPathEcnState<InstantOf<Choices>>>,
                ]>,
                Mut<DatagramAcceptance>, Mut<PacketNumbers>, Mut<PathValidationOf<Choices>>,
                Mut<IdleTimeout<InstantOf<Choices>>>,
            ]];
        }
        $crate::__v1_send_loan! {
            $q, $crate::kind::LinkPath<$choices, $parts>; $plan from AcceptedDatagramInputs;
            ['a => $crate::v1::sending::accepted_driver::AcceptDatagrams<'a, $choices, $parts>]
            |::nitori_driver::nitori_hetero::list_pat![rejection, peer, journals, recovery, first, numbers, validation, idle], run| {
                run($crate::v1::sending::accepted_driver::AcceptDatagrams {
                    rejection, peer: *peer, journals,
                    recovery: recovery.map(|::nitori_driver::nitori_hetero::list_pat![loss, ecn]| (loss, ecn)),
                    first, numbers, validation, idle,
                })
            }
        }
        $($callback)+! { $($state)* => [] }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_accept_datagrams {
    ($phases:expr,$batch:expr,$receipt:expr,$now:expr,$ceiling:expr,$choices:ty,$parts:ty,$sent:ty,$loss:ty) => {{
        let phases = &mut *$phases;
        // The call is running on the selected link path within this batch.
        let accepted =
            phases.accept_fields(|fields| {
                $crate::v1::sending::accepted_driver::accept_datagrams::<
                    $choices,
                    $parts,
                    $sent,
                    $loss,
                >(fields, $batch, $receipt)
            });
        if accepted.ack_eliciting {
            phases.idle_deadline_changed(|mut r| r.fire(()));
        }
        phases
            .validation_timing_changed(|mut r| r.fire(accepted.peer.max_ack_delay))
            .expect("the live node must lend its validation_timing_changed reaction");
        if !accepted.retired.is_empty()
            && phases
                .send_recovery(|recovery| {
                    recovery.map(|recovery| {
                        recovery.remove_retired(
                            accepted.retired,
                            $now,
                            accepted.peer.max_udp_payload,
                            $ceiling,
                        )
                    })
                })
                .is_some()
        {
            phases
                .congestion_deadline_changed(|mut r| r.fire(accepted.peer.max_udp_payload))
                .expect("the live node must lend its congestion_deadline_changed reaction");
            phases.congestion_changed(|mut r| r.fire(()));
        }
        // Accepting datagrams is also valid before a recovery child exists.
        phases.probe_timeout_inputs_changed(|reaction| {
            if let Some(mut reaction) = reaction {
                reaction
                    .fire(accepted.peer)
                    .expect("the live recovery must lend its probe-input reaction");
            }
        });
    }};
}
