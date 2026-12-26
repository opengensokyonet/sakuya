//! Fill one live datagram after the link path planner has selected its contents.

use kasen_handshake::crypto_stream::CryptoLevel;
use nitori_driver::{
    id::Numbered,
    need::{Deferring, EmptyPos, View},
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
    protocol::{OneRttKeyOf, ProtocolList, VersionOf},
    send_strategy::{
        DatagramFillPlan, DatagramLimits, FrameSourceSet, LinkPathRoleKind, PacketOverheads,
        SendIntentsOf,
    },
    share::{LogicalPathKeys, PathKey},
    v1::{
        Choices, EventsOf, Side,
        amplification::{AddressValidation, AntiAmplification},
        common_choices::CommonSide,
        component_events::SharedSendInputsChanged,
        connection_ids::{
            LinkPathResetTokenRegistrar, LocalHandshakeConnectionId,
            PathDestinationConnectionIdsOf, ResetTokenRegistrarOf,
            timer::ConnectionIdDeadlinesChanged,
        },
        crypto::send::CryptoSender,
        datagram_batch::{DatagramWriter, UnchargedCongestion},
        events::{ConnectionEventSink, ConnectionEvents, PacketEvents},
        keys::OneRttProtection,
        link::LinkFacts,
        path_validation::PathValidationOf,
        pmtu_probe::PendingPmtuProbe,
        recovery::{
            CongestionPartOf, LinkPathCongestionState, OthersOf, RecoveryFactoryOf,
            timeout_driver::RecoveryPeerLimits,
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

impl<T: Choices> FilledDatagram<T> {
    /// A datagram can answer probes in several spaces but costs one permit.
    /// Sealing already spent it if the datagram went past the window.
    pub(in crate::v1) fn needs_probe_permit_charge(&self, pings: &PendingProbePings) -> bool {
        self.result.size.is_some()
            && !(self.datagram.probe && self.charged)
            && ack_eliciting_spaces(self.result.ack_eliciting).any(|space| pings.pending(space) > 0)
    }
}

pub struct PreparedDatagram<T: Choices> {
    start: DatagramStart<T>,
    scid: sakuya_wire_v1::connection_id::ConnectionId,
    token: bytes::Bytes,
    role: LinkPathRoleKind,
    over: LinkIdOf<T>,
}

#[allow(
    clippy::too_many_arguments,
    reason = "each is a separate field read under the one fill loan"
)]
pub fn prepare_datagram<T: Choices, Id>(
    ids: &PathDestinationConnectionIdsOf<T>,
    local: &LocalHandshakeConnectionId,
    own: &<T::Side as Side>::Own,
    pending: &PendingPmtuProbe,
    over: LinkIdOf<T>,
    active: Option<&LinkIdOf<T>>,
    role: LinkPathRoleKind,
    leading: crate::send_strategy::LeadingContent<Id>,
    as_path_challenge: bool,
    room: &DatagramRoom<'_, T::Link>,
) -> Option<PreparedDatagram<T>> {
    let start = choose_datagram_start::<T, _>(
        ids.destination(),
        &over,
        active,
        room.limits,
        room.overheads,
        room.shortest,
        leading,
        as_path_challenge,
        pending.size(),
    )?;
    Some(PreparedDatagram {
        start,
        scid: local.get(),
        token: <T::Side as Side>::initial_token(own),
        role,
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

pub struct FillDatagramNeeds<
    'a,
    T: Choices,
    P: ProtocolList + LogicalPathKeys + FeedbackSummariesOf,
> where
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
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
    P: ProtocolList
        + LogicalPathKeys
        + FeedbackSummariesOf
        + ConnectionErrorsOf
        + SendIntentsOf
        + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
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
    let record =
        <EventsOf<T, P> as ConnectionEvents<InstantOf<T>>>::ENABLED && events.active().is_some();
    let mut recorded_packets = Vec::new();
    let layer = recovery
        .as_ref()
        .map(|recovery| recovery.congestion.current.1);
    let (result, charged) = if let Some(recovery) = recovery {
        let super::conditions_driver::SendRecoveryFields {
            mut congestion,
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
        let sealed = congestion.lend(|mut control| {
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
                    packets: &mut recorded_packets,
                    record,
                    marker: core::marker::PhantomData,
                },
            );
            let sealed = seal::<T, P, _, _, _, Q, Padding>(
                writer.in_path_challenge_window(datagram.as_path_challenge),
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
                packets: &mut recorded_packets,
                record,
                marker: core::marker::PhantomData,
            },
        );
        (
            seal::<T, P, _, _, _, Q, Padding>(writer, state, plan, sources, room.overheads, None),
            false,
        )
    } else {
        return None;
    };
    if result.size.is_some() {
        if let Some(layer) = layer {
            batch.record_last_layer(layer, datagram.pmtu_probe);
        }
        if !recorded_packets.is_empty() {
            batch.record_last_packets(recorded_packets);
        }
    }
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

struct ReportFilledDatagram<T: Choices> {
    at: InstantOf<T>,
    peer: RecoveryPeerLimits,
    size: Option<usize>,
    unvalidated: bool,
    charged: bool,
    discard_initial: bool,
    blocked: bool,
    ack_eliciting: [bool; 3],
    writes: WrittenFrames,
    identity: DatagramIdentity<T>,
}
struct DatagramIdentity<T: Choices> {
    datagram: DatagramStart<T>,
    over: LinkIdOf<T>,
}
impl<T: Choices> DatagramIdentity<T> {
    fn used(
        self,
        ids: &mut PathDestinationConnectionIdsOf<T>,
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

fn ack_eliciting_spaces(ack_eliciting: [bool; 3]) -> impl Iterator<Item = PacketNumberSpaceKind> {
    PacketNumberSpaceKind::ALL
        .into_iter()
        .zip(ack_eliciting)
        .filter_map(|(space, ack)| ack.then_some(space))
}

/// Take the probe pings the datagram answered off the pending ones. Nothing
/// is published: the sender plans again before it waits.
fn answer_probe_pings(
    ack_eliciting: [bool; 3],
    writes: &WrittenFrames,
    pings: &mut PendingProbePings,
) {
    let _ = pings.sealed(
        ack_eliciting_spaces(ack_eliciting),
        writes.0.contains(FrameWriteEvent::OneRttPing),
    );
}
struct WrittenFrames(FrameWriteEvents);
impl WrittenFrames {
    fn retire_connection_id(&self) -> bool {
        self.0.contains(FrameWriteEvent::RetireConnectionId)
    }
    fn ack(&self) -> bool {
        self.0.contains(FrameWriteEvent::Ack)
    }
    fn handshake_done(&self) -> bool {
        self.0.contains(FrameWriteEvent::HandshakeDone)
    }
    fn new_connection_id(&self) -> bool {
        self.0.contains(FrameWriteEvent::NewConnectionId)
    }
    fn path_response(&self) -> bool {
        self.0.contains(FrameWriteEvent::PathResponse)
    }
    fn path_challenge(&self) -> bool {
        self.0.contains(FrameWriteEvent::PathChallenge)
    }
    fn new_token(&self) -> bool {
        self.0.contains(FrameWriteEvent::NewToken)
    }
}

fn report_filled_datagram<T: Choices>(filled: FilledDatagram<T>) -> ReportFilledDatagram<T> {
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

/// The columns a datagram's report changes under the fill loan.
pub struct ReportColumns<'a, T: Choices> {
    /// The connection IDs the datagram's destination ID was drawn from.
    pub ids: &'a mut PathDestinationConnectionIdsOf<T>,
    /// The link path's reset-token registrar.
    pub registrar: &'a mut LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>,
    /// The probe PINGs the datagram answered.
    pub probe_pings: &'a mut PendingProbePings,
    /// The path validation that counts the datagram.
    pub validation: Option<&'a mut PathValidationOf<T>>,
}

/// The notices a datagram's report gives under the fill loan.
pub struct ReportNotices<'t> {
    /// Connection ID deadlines moved.
    pub connection_id_deadlines: Deferring<'t, ConnectionIdDeadlinesChanged>,
    /// The datagram changed send inputs shared with the other link paths of
    /// its logical path.
    pub shared_send_inputs: Deferring<'t, SharedSendInputsChanged>,
    /// Set when the datagram charged the congestion controller. Its deferred
    /// point sits at the recovery node, which a link path may not have yet,
    /// so the caller records `CongestionDeadlineChanged` once the loan ends.
    pub congestion_deadline: &'t mut bool,
}

/// The effects of a datagram's report that need a loan other than the fill
/// loan. Whether a report can finish under the fill loan is exactly whether
/// this is the default value: [`ReportRemainder::is_empty`].
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct OutsideEffects {
    /// The datagram was sent on an unvalidated link: its credit changed.
    pub credit_changed: bool,
    /// A path challenge is waiting for the validation timing.
    pub validation_timing: bool,
    /// A HANDSHAKE_DONE frame was written.
    pub handshake_done: bool,
    /// A NEW_CONNECTION_ID frame was written.
    pub new_connection_id: bool,
    /// A PATH_RESPONSE frame was written.
    pub path_response: bool,
    /// A PATH_CHALLENGE frame was written.
    pub path_challenge: bool,
    /// A NEW_TOKEN frame was written.
    pub new_token: bool,
    /// The datagram discards the Initial keys.
    pub discard_initial: bool,
    /// The datagram blocks the batch.
    pub blocked: bool,
}

/// What a datagram's report leaves for after the fill loan.
pub struct ReportRemainder<T: Choices> {
    /// When the datagram was filled.
    pub at: InstantOf<T>,
    /// The peer's maximum ACK delay.
    pub max_ack_delay: Option<core::time::Duration>,
    /// The effects that remain.
    pub effects: OutsideEffects,
}

impl<T: Choices> ReportRemainder<T> {
    /// Whether the report finished under the fill loan. The report macro
    /// consumes every field of [`OutsideEffects`], so the same value decides
    /// both this and what the report does after the loan.
    pub fn is_empty(&self) -> bool {
        self.effects == OutsideEffects::default()
    }
}

/// Report a filled datagram as far as the fill loan allows: the columns it
/// changes and the notices it gives. The rest, which needs other
/// loans, is left for `__v1_report_datagram_remainder!`.
pub fn report_in_place<T: Choices>(
    filled: FilledDatagram<T>,
    columns: ReportColumns<'_, T>,
    notices: ReportNotices<'_>,
) -> ReportRemainder<T> {
    let ReportFilledDatagram {
        at,
        peer,
        size,
        unvalidated,
        charged,
        discard_initial,
        blocked,
        ack_eliciting,
        writes,
        identity,
    } = report_filled_datagram(filled);
    let ReportColumns {
        ids,
        registrar,
        probe_pings,
        validation,
    } = columns;
    let mut effects = OutsideEffects::default();
    if let Some(len) = size {
        let changed = identity.used(ids, registrar, len);
        notices.connection_id_deadlines.defer();
        if changed || writes.retire_connection_id() {
            notices.shared_send_inputs.defer();
        }
        effects.credit_changed = unvalidated;
        // The pings the datagram answered change the planner's next plan
        // only; the filling asks it again before it waits, so there is no
        // `ProbePingsChanged` to defer for its own sender.
        answer_probe_pings(ack_eliciting, &writes, probe_pings);
    } else {
        debug_assert!(
            !writes.retire_connection_id(),
            "unwritten datagram cannot write RETIRE_CONNECTION_ID"
        );
    }
    // Without a challenge waiting for its timing, the validation timer is
    // already armed for the current resend and abandon times. One whose data
    // could not be drawn waits for it too, with or without a datagram.
    effects.validation_timing = validation.is_some_and(|v| note_validation::<T>(v, size));
    if writes.ack() {
        notices.shared_send_inputs.defer();
    }
    effects.handshake_done = writes.handshake_done();
    effects.new_connection_id = writes.new_connection_id();
    effects.path_response = writes.path_response();
    effects.path_challenge = writes.path_challenge();
    effects.new_token = writes.new_token();
    if charged {
        // Only the congestion timer needs telling: the filling reads the
        // congestion controller again before it waits, so there is no
        // `CongestionChanged` to defer for its own sender.
        *notices.congestion_deadline = true;
    }
    effects.discard_initial = discard_initial;
    effects.blocked = blocked;
    ReportRemainder {
        at,
        max_ack_delay: peer.max_ack_delay,
        effects,
    }
}

/// Returns whether a challenge is waiting for its timing. Without one, the
/// datagram leaves the validation timer as it is: sealing moves neither the
/// resend nor the abandon time, and every other change of them rearms the
/// timer where it happens.
fn note_validation<T: Choices>(v: &mut PathValidationOf<T>, size: Option<usize>) -> bool {
    if let Some(len) = size {
        v.datagram_sealed(len);
    }
    v.untimed_attempt().is_some()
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
    P: ProtocolList + LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + SendIntentsOf,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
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

/// Run the effects of a datagram's report that [`report_in_place`] left, once
/// the fill loan is released. Evaluates to whether the datagram blocks the batch.
#[doc(hidden)]
#[macro_export]
macro_rules! __v1_report_datagram_remainder {
    ($phases:expr,$remainder:expr,$choices:ty,$parts:ty) => {{
        use $crate::v1::sending::fill_datagram_driver::{OutsideEffects, ReportRemainder};
        let phases = &mut *$phases;
        let ReportRemainder {
            at,
            max_ack_delay,
            effects,
        } = $remainder;
        let OutsideEffects {
            credit_changed,
            validation_timing,
            handshake_done,
            new_connection_id,
            path_response,
            path_challenge,
            new_token,
            discard_initial,
            blocked,
        } = effects;
        if credit_changed {
            phases.notify_datagram_credit();
        }
        if validation_timing {
            phases.validation_timing_changed(|mut r| r.fire(max_ack_delay));
        }
        if handshake_done {
            phases.handshake_done_pending_changed(|mut r| r.fire(()));
        }
        if new_connection_id {
            phases.local_connection_ids_changed(|mut r| r.fire(()));
        }
        if path_response {
            phases.path_response_pending_changed(|mut r| r.fire(()));
        }
        if path_challenge {
            phases.path_challenge_pending_changed(|mut r| r.fire(()));
        }
        if new_token {
            phases.new_token_pending_changed(|mut r| r.fire(()));
        }
        if discard_initial
            && let Some(changed) = phases.initial_discard(
                |$crate::composition::__private::nitori_driver::nitori_hetero::list_pat![
                    keys,
                    mut senders,
                    events
                ]| {
                    $crate::v1::keys::discard_initial_fields::<$choices, $parts>(
                        keys,
                        senders.iter_mut().next().map(|(_, sender)| &mut **sender),
                        events,
                        at,
                    )
                },
            )
        {
            phases.initial_keys_discarded(|mut r| r.fire(()));
            if changed {
                phases.notify_datagram_crypto();
            }
            phases.send_keys_changed(|mut r| r.fire(()));
        }
        blocked
    }};
}
