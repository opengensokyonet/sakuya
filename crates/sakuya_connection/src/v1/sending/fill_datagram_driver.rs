//! Fill one live datagram after the link path planner has selected its contents.

use kasen_handshake::engine::CryptoLevel;
use nitori_driver::{
    id::Numbered,
    need::{EmptyPos, View},
};
use nitori_hetero::sum::Sum;
use sakuya_link::Link;
use sakuya_recovery_v1::{
    congestion::CongestionController,
    factory::LendCongestion,
    pacing::Pacer,
    packet_number_space::PacketNumberSpaceKind,
    pto::{SecondProbe, probe_timeout},
    rtt::RttEstimator,
};

use crate::{
    clock::{InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, InjectSummary},
    frame_source::{
        HandshakePacket, InitialPacket, OneRttPacket, OneRttProbePacket, PartsFrameSources,
        SettlingProbePacket, ZeroRttPacket,
        driver::{FrameWriteEvent, FrameWriteEvents, FrameWritePlans, FrameWriteRecorder},
    },
    role::LinkPathRole,
    send_strategy::{
        DatagramFillPlan, DatagramLimits, FrameSourceSet, LinkPathRoleKind, PacketOverheads,
        SendIntentsOf,
    },
    share::LogicalPathKeys,
    v1::{
        Choices, EventsOf, Side,
        amplification::{AddressValidation, AntiAmplification},
        common_choices::CommonSide,
        connection_ids::{ConnectionIdsOf, LinkPathResetTokenRegistrar, ResetTokenRegistrarOf},
        crypto::send::CryptoSender,
        datagram_batch::{DatagramWriter, UnchargedCongestion},
        events::{ConnectionEventSink, PacketEvents},
        link::LinkFacts,
        path_validation::PathValidationOf,
        pmtu_probe::PendingPmtuProbe,
        recovery::{
            CongestionPartOf, LinkPathCongestionState, OthersOf, RecoveryFactoryOf,
            congestion_driver::lend_congestion, timeout_driver::RecoveryPeerLimits,
        },
        send::{PendingProbePings, SendTypes},
        spaces::DEFAULT_MAX_ACK_DELAY,
        state_choices::CryptoSendBufferOf,
    },
    write::PaddingSummary,
};

use super::{
    DatagramBatchOf, PacketSent, SealedPacketOf,
    packet_plans::{
        FilledPackets, PacketStateNeeds, WriteDatagram, append_planned_packets_recording,
        packet_state,
    },
    start_datagram::{DatagramStart, choose_datagram_start},
};

/// The current link, limits and packet overheads for the selected plan.
pub struct DatagramRoom<'a, L: Link> {
    /// The selected link.
    pub link: &'a L,
    /// When the connection fills this datagram.
    pub at: L::Instant,
    /// The live congestion, pacing, link size and amplification limits.
    pub limits: DatagramLimits,
    /// The packet overheads using the shortest available destination ID.
    pub overheads: PacketOverheads,
    /// The length of that destination ID, when offered.
    pub shortest: Option<usize>,
}

struct SealResult {
    size: Option<usize>,
    packets: u64,
    ack_eliciting: [bool; 3],
    effects: FilledPackets,
    frame_writes: FrameWriteEvents,
}

/// Effects to apply once the plan and its frame-writing views are released.
pub struct FilledDatagram<T: Choices> {
    datagram: DatagramStart<T>,
    at: InstantOf<T>,
    over: LinkIdOf<T>,
    peer: RecoveryPeerLimits,
    result: SealResult,
    unvalidated: bool,
    charged: bool,
}

pub struct PreparedDatagram<T: Choices> {
    start: DatagramStart<T>,
    scid: sakuya_wire_v1::connection_id::ConnectionId,
    token: bytes::Bytes,
    role: LinkPathRoleKind,
    over: LinkIdOf<T>,
}

pub fn prepare_datagram<T: Choices, Id>(
    ids: &ConnectionIdsOf<T>,
    own: &<T::Side as Side>::Own,
    pending: &PendingPmtuProbe,
    over: LinkIdOf<T>,
    role: LinkPathRole<InstantOf<T>>,
    leading: crate::send_strategy::LeadingContent<Id>,
    room: &DatagramRoom<'_, T::Link>,
) -> Option<PreparedDatagram<T>> {
    let start = choose_datagram_start::<T, _>(
        ids,
        &over,
        room.limits,
        room.overheads,
        room.shortest,
        leading,
        pending.size(),
    )?;
    Some(PreparedDatagram {
        start,
        scid: ids.local(),
        token: <T::Side as Side>::initial_token(own),
        role: role.kind(),
        over,
    })
}

pub fn repeat_crypto<T: Choices>(
    pings: &PendingProbePings,
    crypto: &mut CryptoSender<CryptoSendBufferOf<T>>,
) -> bool {
    let mut repeating = false;
    if pings.second() == Some(SecondProbe::RepeatsCrypto) {
        for (space, level) in [
            (PacketNumberSpaceKind::Initial, CryptoLevel::Initial),
            (PacketNumberSpaceKind::Handshake, CryptoLevel::Handshake),
        ] {
            if pings.pending(space) > 1 {
                crypto.repeat_in_packet(level);
                repeating = true;
            }
        }
    }
    repeating
}

pub fn clear_repeats<T: Choices>(crypto: &mut CryptoSender<CryptoSendBufferOf<T>>) {
    crypto.clear_repeats();
}

pub struct FillDatagramNeeds<'a, T: Choices, P: LogicalPathKeys + FeedbackSummariesOf>
where
    FeedbackSummaryOf<T, P>: 'static,
{
    pub state: View<'a, PacketStateNeeds<T, P>, EmptyPos>,
    pub events: &'a mut ConnectionEventSink<EventsOf<T, P>>,
    pub amplification: &'a mut AntiAmplification,
    pub facts: &'a LinkFacts,
    pub recovery: Option<super::conditions_driver::SendRecoveryFields<'a, T, P>>,
}

/// Recovery inputs used to choose a datagram's ECN marking.
pub struct DatagramMarking {
    /// Peer limits supplying the maximum ACK delay for the application-data PTO.
    pub peer: RecoveryPeerLimits,
    /// Timer granularity used when calculating the PTO for ECN validation.
    pub granularity: core::time::Duration,
    /// Whether another link path of the logical path has marked packets outstanding.
    pub hold_ecn: bool,
}

/// Seal the planned datagram with only the selected writer branches, link
/// entry, and recovery. The caller clears repeated CRYPTO after this loan.
pub fn fill_datagram<T, P, Q, Plan, S, Padding>(
    fields: FillDatagramNeeds<'_, T, P>,
    sources: &mut Q::Loan<'_>,
    batch: &mut DatagramBatchOf<T, P, S>,
    plan: &mut Plan,
    room: DatagramRoom<'_, T::Link>,
    prepared: PreparedDatagram<T>,
    marking: DatagramMarking,
) -> Option<FilledDatagram<T>>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + SendIntentsOf + 'static,
    P::SendIntents: 'static,
    S: 'static,
    <T::Side as Side>::Own: Numbered,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    FeedbackSummaryOf<T, P>: InjectSummary<PaddingSummary, Padding> + 'static,
    Q: FrameWritePlans<P> + 'static,
    Q: for<'e> WriteDatagram<T, P, PacketSent<'e, EventsOf<T, P>, InstantOf<T>, P>>,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
        >,
    for<'a> PartsFrameSources<InitialPacket, P>:
        FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
    for<'a> PartsFrameSources<HandshakePacket, P>:
        FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
    for<'a> PartsFrameSources<ZeroRttPacket, P>:
        FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
    for<'a> PartsFrameSources<OneRttPacket, P>:
        FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
    for<'a> PartsFrameSources<OneRttProbePacket, P>:
        FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
    for<'a> PartsFrameSources<SettlingProbePacket, P>:
        FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
    Plan: DatagramFillPlan<SendTypes<T, P>>,
{
    let DatagramMarking {
        peer,
        granularity,
        hold_ecn,
    } = marking;
    let at = room.at;
    let PreparedDatagram {
        start: datagram,
        scid,
        token,
        role,
        over,
    } = prepared;
    let FillDatagramNeeds {
        state,
        events,
        amplification,
        facts,
        recovery,
    } = fields;
    let state = packet_state::<T, P, EmptyPos>(state, scid, token);
    let (result, charged) = if let Some(recovery) = recovery {
        let super::conditions_driver::SendRecoveryFields {
            factory,
            path,
            over,
            mut members,
            state: recovery,
        } = recovery;
        let super::conditions_driver::SendRecoveryState {
            flight, ecn, rtt, ..
        } = recovery;
        let estimate = rtt.0.estimate();
        let pto = probe_timeout(
            &estimate,
            granularity,
            PacketNumberSpaceKind::ApplicationData,
            peer.max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY),
            0,
        );
        let before = flight.bytes_in_flight();
        let sealed =
            lend_congestion::<T, P, _>(factory, &path, &over, &mut members, |mut control| {
                let marking = ecn.marking(
                    &mut control,
                    room.link.may_mark_ecn() && role == LinkPathRoleKind::Active,
                    hold_ecn,
                    at,
                    estimate,
                    pto,
                );
                let writer = batch.start_observed_datagram(
                    at,
                    datagram.chosen.connection_id(),
                    <T::Side as CommonSide>::ROLE,
                    scid.length(),
                    datagram.max_len,
                    datagram.in_flight_room,
                    datagram.probe,
                    marking,
                    flight,
                    &mut control,
                    amplification,
                    PacketSent {
                        sink: events,
                        at,
                        list: core::marker::PhantomData,
                    },
                );
                let sealed = seal::<T, P, _, _, _, Q, Padding>(
                    writer,
                    state,
                    plan,
                    sources,
                    room.overheads,
                    datagram.pmtu_probe,
                );
                if sealed.size.is_some() {
                    ecn.on_datagram_sealed(marking, sealed.packets);
                    if let Some(size) = datagram.pmtu_probe {
                        flight.on_pmtu_probe_sealed(size);
                    }
                }
                sealed
            });
        (sealed, flight.bytes_in_flight() != before)
    } else if role == LinkPathRoleKind::Candidate {
        let mut flight = LinkPathCongestionState::new();
        let mut control = UnchargedCongestion::new();
        let writer = batch.start_uncharged_datagram(
            at,
            datagram.chosen.connection_id(),
            <T::Side as CommonSide>::ROLE,
            scid.length(),
            datagram.max_len.min(datagram.in_flight_room),
            &mut flight,
            &mut control,
            amplification,
            PacketSent {
                sink: events,
                at,
                list: core::marker::PhantomData,
            },
        );
        (
            seal::<T, P, _, _, _, Q, Padding>(writer, state, plan, sources, room.overheads, None),
            false,
        )
    } else {
        return None;
    };
    let unvalidated = facts.validation == AddressValidation::NotValidated;
    Some(FilledDatagram {
        datagram,
        at,
        over,
        peer,
        result,
        unvalidated,
        charged,
    })
}

pub struct ReportFilledDatagram<T: Choices> {
    pub at: InstantOf<T>,
    pub peer: RecoveryPeerLimits,
    pub size: Option<usize>,
    pub unvalidated: bool,
    pub charged: bool,
    pub discard_initial: bool,
    pub blocked: bool,
    pub ack_eliciting: [bool; 3],
    pub writes: WrittenFrames,
    pub identity: DatagramIdentity<T>,
}
pub struct DatagramIdentity<T: Choices> {
    datagram: DatagramStart<T>,
    over: LinkIdOf<T>,
}
impl<T: Choices> DatagramIdentity<T> {
    pub fn used(
        self,
        ids: &mut ConnectionIdsOf<T>,
        registrar: &mut LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>,
        len: usize,
    ) -> bool {
        self.datagram.chosen.used(
            ids.destination_mut(),
            registrar.registrar_mut(),
            &self.over,
            len,
        )
    }
}
pub fn probe_pings_changed(ack_eliciting: [bool; 3], pings: &mut PendingProbePings) -> bool {
    pings
        .sealed(
            PacketNumberSpaceKind::ALL
                .into_iter()
                .zip(ack_eliciting)
                .filter_map(|(s, ack)| ack.then_some(s)),
        )
        .is_some()
}
pub struct WrittenFrames(FrameWriteEvents);
impl WrittenFrames {
    pub fn retire_connection_id(&self) -> bool {
        self.0.contains(FrameWriteEvent::RetireConnectionId)
    }
    pub fn ack(&self) -> bool {
        self.0.contains(FrameWriteEvent::Ack)
    }
    pub fn handshake_done(&self) -> bool {
        self.0.contains(FrameWriteEvent::HandshakeDone)
    }
    pub fn new_connection_id(&self) -> bool {
        self.0.contains(FrameWriteEvent::NewConnectionId)
    }
    pub fn path_response(&self) -> bool {
        self.0.contains(FrameWriteEvent::PathResponse)
    }
    pub fn path_challenge(&self) -> bool {
        self.0.contains(FrameWriteEvent::PathChallenge)
    }
    pub fn new_token(&self) -> bool {
        self.0.contains(FrameWriteEvent::NewToken)
    }
}

pub fn report_filled_datagram<T: Choices>(filled: FilledDatagram<T>) -> ReportFilledDatagram<T> {
    let FilledDatagram {
        datagram,
        at,
        over,
        peer,
        result,
        unvalidated,
        charged,
    } = filled;
    ReportFilledDatagram {
        at,
        peer,
        size: result.size,
        unvalidated,
        charged,
        discard_initial: result.effects.discard_initial,
        blocked: result.effects.blocked || (result.effects.unfit && result.size.is_none()),
        writes: WrittenFrames(result.frame_writes),
        ack_eliciting: result.ack_eliciting,
        identity: DatagramIdentity { datagram, over },
    }
}

pub fn note_validation<T: Choices>(v: &mut PathValidationOf<T>, len: usize) {
    v.datagram_sealed(len);
}

type Output<'w, T, P, C, O> = DatagramWriter<
    'w,
    SealedPacketOf<T, P>,
    SealedPacketOf<T, P>,
    SealedPacketOf<T, P>,
    C,
    InstantOf<T>,
    O,
>;

fn seal<T, P, C, O, Plan, Writers, Padding>(
    mut writer: Output<'_, T, P, C, O>,
    state: super::packet_plans::PacketState<'_, T, P>,
    plan: &mut Plan,
    writers: &mut Writers::Loan<'_>,
    overheads: PacketOverheads,
    pmtu_probe: Option<usize>,
) -> SealResult
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + SendIntentsOf,
    P::SendIntents: 'static,
    C: CongestionController<InstantOf<T>> + Pacer<InstantOf<T>>,
    O: crate::v1::events::SealObserver,
    Writers: WriteDatagram<T, P, O>,
    FeedbackSummaryOf<T, P>: InjectSummary<PaddingSummary, Padding> + 'static,
    for<'a> PartsFrameSources<InitialPacket, P>:
        FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
    for<'a> PartsFrameSources<HandshakePacket, P>:
        FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
    for<'a> PartsFrameSources<ZeroRttPacket, P>:
        FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
    for<'a> PartsFrameSources<OneRttPacket, P>:
        FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
    for<'a> PartsFrameSources<OneRttProbePacket, P>:
        FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
    for<'a> PartsFrameSources<SettlingProbePacket, P>:
        FrameSourceSet<Intents = P::SendIntents, Item<'a>: Sum>,
    Plan: DatagramFillPlan<SendTypes<T, P>>,
{
    let frame_writes = FrameWriteRecorder::default();
    let effects = append_planned_packets_recording::<T, P, C, O, Writers, Plan, Padding>(
        &mut writer,
        state,
        plan,
        writers,
        overheads,
        pmtu_probe,
        Some(&frame_writes),
    );
    let ack_eliciting = PacketNumberSpaceKind::ALL.map(|space| writer.carries_ack_eliciting(space));
    let packets = PacketNumberSpaceKind::ALL
        .into_iter()
        .filter(|&space| writer.carries(space))
        .count() as u64;
    SealResult {
        size: writer.finish(),
        packets,
        ack_eliciting,
        effects,
        frame_writes: frame_writes.into_events(),
    }
}

/// Release the writing plan before running any of the reactions below.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_report_filled_datagram {
    ($phases:expr,$filled:expr,$choices:ty,$parts:ty) => {{
        use $crate::v1::sending::fill_datagram_driver::{
            note_validation, probe_pings_changed, report_filled_datagram,
        };
        let phases = &mut *$phases;
        // The send path and its ancestors remain live through the datagram report.
        let report = report_filled_datagram($filled);
        if let Some(len) = report.size {
            let changed = phases
                .datagram_identity(
                    |::nitori_driver::nitori_hetero::list_pat![ids, registrar]| {
                        report.identity.used(ids, registrar, len)
                    },
                )
                .expect("the live link must lend its datagram identity fields");
            phases
                .connection_id_deadlines_changed(|mut r| r.fire(()))
                .expect("the live node must lend its connection_id_deadlines_changed reaction");
            if changed || report.writes.retire_connection_id() {
                phases
                    .destination_connection_ids_changed(|mut r| r.fire(()))
                    .flatten()
                    .expect(
                        "the live node must lend its destination_connection_ids_changed reaction",
                    );
            }
            if report.unvalidated {
                phases
                    .amplification_credit_changed(|mut r| r.fire(()))
                    .flatten()
                    .expect("the live node must lend its amplification_credit_changed reaction");
            }
            if phases
                .probe_pings(|pings| probe_pings_changed(report.ack_eliciting, pings))
                .expect("the live link must lend its pending probe pings")
            {
                phases
                    .probe_pings_changed(|mut r| r.fire(()))
                    .expect("the live node must lend its probe_pings_changed reaction");
            }
            phases
                .validation(|v| note_validation::<$choices>(v, len))
                .expect("the live link must lend its validation fields");
            phases
                .validation_timing_changed(|mut r| r.fire(report.peer.max_ack_delay))
                .flatten()
                .expect("the live node must lend its validation_timing_changed reaction");
        } else if report.writes.retire_connection_id() {
            phases
                .destination_connection_ids_changed(|mut r| r.fire(()))
                .flatten()
                .expect("the live node must lend its destination_connection_ids_changed reaction");
        }
        if report.writes.ack() {
            phases
                .ack_pending_changed(|mut r| r.fire(()))
                .flatten()
                .expect("the live node must lend its ack_pending_changed reaction");
        }
        if report.writes.handshake_done() {
            phases
                .handshake_done_pending_changed(|mut r| r.fire(()))
                .flatten()
                .expect("the live node must lend its handshake_done_pending_changed reaction");
        }
        if report.writes.new_connection_id() {
            phases
                .local_connection_ids_changed(|mut r| r.fire(()))
                .flatten()
                .expect("the live node must lend its local_connection_ids_changed reaction");
        }
        if report.writes.path_response() {
            phases
                .path_response_pending_changed(|mut r| r.fire(()))
                .expect("the live node must lend its path_response_pending_changed reaction");
        }
        if report.writes.path_challenge() {
            phases
                .path_challenge_pending_changed(|mut r| r.fire(()))
                .expect("the live node must lend its path_challenge_pending_changed reaction");
        }
        if report.writes.new_token() {
            phases
                .new_token_pending_changed(|mut r| r.fire(()))
                .flatten()
                .expect("the live node must lend its new_token_pending_changed reaction");
        }
        if report.charged {
            phases
                .congestion_deadline_changed(|mut r| r.fire(report.peer.max_udp_payload))
                .expect("the live node must lend its congestion_deadline_changed reaction");
            phases
                .congestion_changed(|mut r| r.fire(()))
                .expect("the live node must lend its congestion_changed reaction");
        }
        if report.discard_initial
            && let Some(changed) = phases
                .initial_discard(
                    |::nitori_driver::nitori_hetero::list_pat![keys, crypto, events]| {
                        $crate::v1::keys::discard_initial_fields::<$choices, $parts>(
                            keys, crypto, events, report.at,
                        )
                    },
                )
                .expect("the live connection must lend its Initial discard fields")
        {
            phases
                .initial_keys_discarded(|mut r| r.fire(()))
                .flatten()
                .expect("the live node must lend its initial_keys_discarded reaction");
            if changed {
                phases
                    .crypto_output_changed(|mut r| r.fire(()))
                    .flatten()
                    .expect("the live node must lend its crypto_output_changed reaction");
            }
            phases
                .send_keys_changed(|mut r| r.fire(()))
                .flatten()
                .expect("the live node must lend its send_keys_changed reaction");
        }
        report.blocked
    }};
}

pub type DatagramIdentityFields<'a, T> = nitori_hetero::List![
    &'a mut ConnectionIdsOf<T>,
    &'a mut LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>
];
pub type InitialDiscardFields<'a, T, P> = nitori_hetero::List![
    &'a mut crate::v1::keys::InitialKeys<
        <T as crate::v1::state_choices::StateMakerChoices>::Crypto,
    >,
    &'a mut CryptoSender<CryptoSendBufferOf<T>>,
    &'a mut ConnectionEventSink<EventsOf<T, P>>
];

#[doc(hidden)]
#[macro_export]
macro_rules! __v1_send_report_fields {
    (operations [$($callback:tt)+] ($($state:tt)*) ($q:ty,$choices:ty,$parts:ty,$ids:ident,$pings:ident,$validation:ident,$discard:ident)) => {
        $($callback)+! { $($state)* => [
            scoped [$ids] [$crate::v1::sending::fill_datagram_driver::DatagramIdentityFields<'a,$choices>]
                on [$crate::kind::LinkPath<$choices,$parts>] {
                |root,at,context| {
                    let view=<$q as ::nitori_driver::driver::OperationView<$crate::kind::LinkPath<$choices,$parts>>>::view(root,at,context)?;
                    Some(::nitori_driver::nitori_hetero::list![view.parent.connection_ids,view.reset_token_registrar])
                }
            }
            scoped [$pings] [&'a mut $crate::v1::send::PendingProbePings] on [$crate::kind::LinkPath<$choices,$parts>]{
                |root,at,context| {
                    Some(<$q as ::nitori_driver::driver::OperationView<$crate::kind::LinkPath<$choices,$parts>>>::view(root,at,context)?.pending_probe_pings)
                }
            }
            scoped [$validation] [&'a mut $crate::v1::path_validation::PathValidationOf<$choices>] on [$crate::kind::LinkPath<$choices,$parts>]{
                |root,at,context| {
                    Some(<$q as ::nitori_driver::driver::OperationView<$crate::kind::LinkPath<$choices,$parts>>>::view(root,at,context)?.path_validation)
                }
            }
            scoped [$discard] [$crate::v1::sending::fill_datagram_driver::InitialDiscardFields<'a,$choices,$parts>]
                on [$crate::kind::LinkPath<$choices,$parts>]{
                |root,_at,_context| {
                    let root = root.into_parts();
                    Some(::nitori_driver::nitori_hetero::list![&mut root.data.initial_keys,&mut root.data.crypto_sender,&mut root.data.events])
                }
            }
        ] }
    };
}

/// Lend a reaction runner on the root, the logical path, the corresponding
/// link entry, or the path's optional recovery within the current batch.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_send_reaction_at {
    ($vis:vis $plan:ident,$q:ty,$choices:ty,$parts:ty,$target:ident,$runner:ty) => {
        $vis struct $plan;
        impl ::nitori_driver::driver::PlanDepth<$q,$crate::kind::LinkPath<$choices,$parts>> for $plan{
            const DEPTH:usize=1+<$runner as ::nitori_driver::driver::PlanDepth<$q,$crate::kind::$target<$choices,$parts>>>::DEPTH;
        }
        impl ::nitori_driver::driver::ScopedOperation<$q,$crate::kind::LinkPath<$choices,$parts>> for $plan{
            type View<'a>=<$runner as ::nitori_driver::driver::ScopedOperation<$q,$crate::kind::$target<$choices,$parts>>>::View<'a>;
            fn lend<R>(root: ::nitori_driver::call::RootMut<'_, $q>,
                at:&::nitori_driver::structure::KeyAddress<::nitori_driver::call::RootOf<$q>,$crate::kind::LinkPath<$choices,$parts>>,
                context:&mut ::nitori_driver::call::ContextOf<$q>,
                f:impl for<'a> FnOnce(Self::View<'a>)->R)->Option<R> {
                let address=$crate::__v1_send_reaction_at!(@address $target,at,$choices,$parts);
                ::nitori_driver::structure::resolve_node(&root,address.route())?;
                // The target was just resolved and the batch has not processed requests.
                Some(<$runner as ::nitori_driver::driver::ScopedOperation<$q,$crate::kind::$target<$choices,$parts>>>::lend(root,&address,context,f)
                    .expect(concat!("the live ", stringify!($target), " must lend ", stringify!($runner))))
            }
        }
    };
    (optional $plan:ident,$q:ty,$choices:ty,$parts:ty,$target:ident,$runner:ty) => {
        struct $plan;
        impl ::nitori_driver::driver::PlanDepth<$q,$crate::kind::LinkPath<$choices,$parts>> for $plan {
            const DEPTH: usize = 1 + <$runner as ::nitori_driver::driver::PlanDepth<
                $q, $crate::kind::$target<$choices,$parts>,
            >>::DEPTH;
        }
        impl ::nitori_driver::driver::ScopedOperation<$q,$crate::kind::LinkPath<$choices,$parts>> for $plan {
            type View<'a> = Option<<$runner as ::nitori_driver::driver::ScopedOperation<
                $q, $crate::kind::$target<$choices,$parts>,
            >>::View<'a>>;
            fn lend<R>(
                root: ::nitori_driver::call::RootMut<'_, $q>,
                at: &::nitori_driver::structure::KeyAddress<::nitori_driver::call::RootOf<$q>,$crate::kind::LinkPath<$choices,$parts>>,
                context: &mut ::nitori_driver::call::ContextOf<$q>,
                f: impl for<'a> FnOnce(Self::View<'a>) -> R,
            ) -> Option<R> {
                let address = $crate::__v1_send_reaction_at!(@address $target,at,$choices,$parts);
                if ::nitori_driver::structure::resolve_node(&root,address.route()).is_none() {
                    return Some(f(None));
                }
                // This optional child was present at the start of the same borrow.
                Some(<$runner as ::nitori_driver::driver::ScopedOperation<
                    $q, $crate::kind::$target<$choices,$parts>,
                >>::lend(root, &address, context, |loan| f(Some(loan)))
                    .expect(concat!("the live ", stringify!($target), " must lend ", stringify!($runner))))
            }
        }
    };
    (@address Connection,$at:expr,$choices:ty,$parts:ty) => {::nitori_driver::structure::KeyAddress::here()};
    (@address LogicalPath,$at:expr,$choices:ty,$parts:ty) => {{
        type Root=$crate::kind::Connection<$choices,$parts>;
        type Path=$crate::kind::LogicalPath<$choices,$parts>;
        let path=::nitori_driver::driver::child_key_step::<Root,Path,_>($at.route())?;
        ::nitori_driver::structure::KeyAddress::child::<Path,_>(path.key.clone())
    }};
    (@address LinkEntry,$at:expr,$choices:ty,$parts:ty) => {{
        type Root=$crate::kind::Connection<$choices,$parts>;
        type Path=$crate::kind::LogicalPath<$choices,$parts>;
        type Link=$crate::kind::LinkPath<$choices,$parts>;
        let path=::nitori_driver::driver::child_key_step::<Root,Path,_>($at.route())?;
        let over=::nitori_driver::driver::child_key_step::<Path,Link,_>(path.below)?;
        ::nitori_driver::structure::KeyAddress::child::<$crate::kind::LinkEntry<$choices,$parts>,_>(over.key.clone())
    }};
    (@address Recovery,$at:expr,$choices:ty,$parts:ty) => {{
        use ::nitori_driver::structure::KeyAddress;
        type Root=$crate::kind::Connection<$choices,$parts>;
        type Path=$crate::kind::LogicalPath<$choices,$parts>;
        type Link=$crate::kind::LinkPath<$choices,$parts>;
        type Recovery=$crate::kind::Recovery<$choices,$parts>;
        let path=::nitori_driver::driver::child_key_step::<Root,Path,_>($at.route())?;
        let over=::nitori_driver::driver::child_key_step::<Path,Link,_>(path.below)?;
        KeyAddress::below::<Path,_,_>(path.key.clone(),KeyAddress::below::<Link,_,_>(over.key.clone(),KeyAddress::child::<Recovery,_>(())))
    }};
}
