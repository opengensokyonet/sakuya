//! Fill one live datagram after the link path planner has selected its contents.

use frunk_core::{HList, hlist_pat};
use kasen_handshake::engine::CryptoLevel;
use nitori_driver::{
    capability::{Contributed, ContributedView, ContributionNeeds},
    id::Numbered,
    need::{At, Cap, Members, Mut, OneAtATime, OwnKey, Plus, PlusView, Pos, Ref, Under},
};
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
        driver::{FrameWriteEvent, FrameWriteEvents, FrameWriteRecorder, FrameWriters},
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
        common_choices::{CommonSide, V1Choices},
        component_events::{
            AckPendingChanged, AmplificationCreditChanged, CongestionChanged,
            DestinationConnectionIdsChanged, HandshakeDonePendingChanged,
            LocalConnectionIdsChanged, NewTokenPendingChanged, PathChallengePendingChanged,
            PathResponsePendingChanged, ProbePingsChanged,
        },
        confirmation::HandshakeConfirmation,
        connection_ids::{
            ConnectionIdsOf, LinkPathResetTokenRegistrar, ResetTokenRegistrarOf,
            timer::ConnectionIdDeadlinesChanged,
        },
        crypto::send::CryptoSender,
        datagram_batch::{DatagramWriter, UnchargedCongestion},
        ecn::LinkPathEcnState,
        events::{ConnectionEventSink, PacketEvents},
        keys::driver::{DiscardInitial, discard_initial},
        link::LinkFacts,
        path_validation::{PathValidationOf, driver::ValidationTimingChanged},
        pmtu_probe::PendingPmtuProbe,
        pto::driver::RecoveryThresholds,
        recovery::{
            CongestionPartOf, LinkPathCongestionState, OthersOf, RecoveryFactoryOf, RttOf,
            congestion_driver::{CongestionNeeds, lend_congestion},
            driver::RecoveryRtt,
            pacing_driver::CongestionDeadlineChanged,
            timeout_driver::RecoveryPeerLimits,
        },
        send::{PendingProbePings, SendTypes},
        spaces::{DEFAULT_MAX_ACK_DELAY, driver::PacketNumbers},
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

type Own<T> = Ref<<<T as V1Choices>::Side as Side>::Own>;
type Role<T> = LinkPathRole<InstantOf<T>>;
type Header<T> = HList![
    Ref<ConnectionIdsOf<T>>,
    Own<T>,
    Ref<PendingPmtuProbe>,
    OwnKey<LinkIdOf<T>>,
    Ref<Role<T>>
];
type Amplification<T> = HList![OwnKey<LinkIdOf<T>>, Mut<AntiAmplification>, Ref<LinkFacts>];
type Entries<T> = At<HandshakeConfirmation, Under<HandshakeConfirmation, Amplification<T>>>;
type Marking<T, P> = HList![Ref<RecoveryPeerLimits>, Ref<RecoveryThresholds>, Under<PacketNumbers, At<RecoveryRtt<RttOf<T, P>>, HList![At<Role<T>, OwnKey<LinkIdOf<T>>>, Ref<LinkPathEcnState<InstantOf<T>>>]>>];
type Recovery<T, P> = HList![CongestionNeeds<T, P>, Mut<LinkPathCongestionState<InstantOf<T>>>, Mut<LinkPathEcnState<InstantOf<T>>>, Ref<RecoveryRtt<RttOf<T, P>>>];
type CurrentRecovery<T, P> =
    Under<Role<T>, OneAtATime<At<RecoveryRtt<RttOf<T, P>>, Recovery<T, P>>>>;
type Sink<T, P> = ConnectionEventSink<EventsOf<T, P>>;
type Wire<T, P, Q> = HList![PacketStateNeeds<T, P>, Contributed<FrameWriters, Q>, Mut<Sink<T, P>>, Entries<T>, CurrentRecovery<T, P>];
type Identity<T> = HList![
    Mut<ConnectionIdsOf<T>>,
    Mut<LinkPathResetTokenRegistrar<ResetTokenRegistrarOf<T>>>
];
type Credit<T> = HList![OwnKey<LinkIdOf<T>>, Cap<AmplificationCreditChanged>];
type CreditEvent<T> =
    At<HandshakeConfirmation, Under<HandshakeConfirmation, OneAtATime<At<LinkFacts, Credit<T>>>>>;
type CryptoOutput<T> = Mut<CryptoSender<CryptoSendBufferOf<T>>>;
type RepeatCrypto<T> = HList![Ref<PendingProbePings>, CryptoOutput<T>];
type Timers<T, P> = Under<
    Role<T>,
    OneAtATime<
        At<
            RecoveryRtt<RttOf<T, P>>,
            Plus<HList![Cap<CongestionDeadlineChanged>, Cap<CongestionChanged>]>,
        >,
    >,
>;
type FillSteps<T, P, Q> = HList![
    Header<T>, Marking<T, P>, Wire<T, P, Q>, RepeatCrypto<T>, CryptoOutput<T>,
];
// Frame-written reactions can borrow the planner once the plan is gone.
type ReportFrameWrites = Plus<
    HList![
        Cap<AckPendingChanged>,
        Cap<HandshakeDonePendingChanged>,
        Cap<LocalConnectionIdsChanged>,
        Cap<PathResponsePendingChanged>,
        Cap<PathChallengePendingChanged>,
        Cap<NewTokenPendingChanged>,
    ],
>;
type ReportSteps<T, P> = HList![
    Identity<T>, Mut<PendingProbePings>, Mut<PathValidationOf<T>>,
    CreditEvent<T>, DiscardInitial<T, P>, Timers<T, P>, Cap<DestinationConnectionIdsChanged>,
    Cap<ConnectionIdDeadlinesChanged>, Cap<ProbePingsChanged>, Cap<ValidationTimingChanged>,
    ReportFrameWrites,
];

/// Live link path state used while the datagram plan is borrowed.
pub type FillDatagramNeeds<T, P, Q> = Plus<FillSteps<T, P, Q>>;

/// The state used to apply the effects after the sender finishes its plan.
pub type ReportFilledDatagram<T, P> = Plus<ReportSteps<T, P>>;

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

type WirePosition<I> = <<<<I as Pos>::Inner as Pos>::Tail as Pos>::Tail as Pos>::Head;

/// Fill the chosen datagram, charging its live link entry and recovery.
/// Return its effects for the caller to apply after dropping the plan.
pub fn fill_datagram<T, P, Q, Plan, S, Padding, I: Pos>(
    mut needs: PlusView<'_, FillSteps<T, P, Q>, I>,
    batch: &mut DatagramBatchOf<T, P, S>,
    plan: &mut Plan,
    room: DatagramRoom<'_, T::Link>,
) -> Option<FilledDatagram<T>>
where
    T: Choices,
    P: LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + SendIntentsOf + 'static,
    P::SendIntents: 'static,
    S: 'static,
    <T::Side as Side>::Own: Numbered,
    EventsOf<T, P>: PacketEvents<InstantOf<T>, P> + 'static,
    FeedbackSummaryOf<T, P>: InjectSummary<PaddingSummary, Padding> + 'static,
    Q: ContributionNeeds<FrameWriters> + 'static,
    Q: for<'e> WriteDatagram<T, P, PacketSent<'e, EventsOf<T, P>, InstantOf<T>, P>>,
    RecoveryFactoryOf<T, P>: for<'a> LendCongestion<
            InstantOf<T>,
            OthersOf<'a, T, P>,
            Part = CongestionPartOf<T, P>,
            SentState = S,
        >,
    PartsFrameSources<InitialPacket, P>: FrameSourceSet<Intents = P::SendIntents>,
    PartsFrameSources<HandshakePacket, P>: FrameSourceSet<Intents = P::SendIntents>,
    PartsFrameSources<ZeroRttPacket, P>: FrameSourceSet<Intents = P::SendIntents>,
    PartsFrameSources<OneRttPacket, P>: FrameSourceSet<Intents = P::SendIntents>,
    PartsFrameSources<OneRttProbePacket, P>: FrameSourceSet<Intents = P::SendIntents>,
    PartsFrameSources<SettlingProbePacket, P>: FrameSourceSet<Intents = P::SendIntents>,
    Plan: DatagramFillPlan<SendTypes<T, P>>,
{
    let at = room.at;
    let (datagram, scid, token, role, over) = {
        let hlist_pat![ids, own, pending, over, role] = needs.take::<Header<T>, _>();
        let leading = plan.leading_content()?;
        let datagram = choose_datagram_start::<T, _>(
            ids,
            &over,
            room.limits,
            room.overheads,
            room.shortest,
            leading,
            pending.size(),
        )?;
        (
            datagram,
            ids.local(),
            <T::Side as Side>::initial_token(own),
            role.kind(),
            over,
        )
    };
    let (peer, granularity, hold_ecn) = {
        let hlist_pat![peer, thresholds, paths] = needs.take::<Marking<T, P>, _>();
        (
            *peer,
            thresholds.0.granularity(),
            paths
                .iter()
                .any(|(_, hlist_pat![link, ecn])| link != &over && ecn.marked_outstanding() > 0),
        )
    };
    let repeating = {
        let hlist_pat![pings, crypto] = needs.take::<RepeatCrypto<T>, _>();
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
    };
    let sealed = (|| {
        let hlist_pat![state, mut sources, events, mut entries, mut recoveries] =
            needs.take::<Wire<T, P, Q>, _>();
        let (_, hlist_pat![_, amplification, facts]) = entries
            .iter_mut()
            .find(|(_, hlist_pat![link, _, _])| link == &over)?;
        let state = packet_state::<T, P, <WirePosition<I> as Pos>::Head>(state, scid, token);
        let mut state = Some(state);
        let mut result = None;
        let mut charged = false;
        recoveries.for_each_mut(
            |_, hlist_pat![hlist_pat![factory, path, over, mut peers], flight, ecn, rtt]| {
                let Some(state) = state.take() else {
                    return;
                };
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
                    lend_congestion::<T, P, _>(factory, &path, &over, &mut peers, |mut control| {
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
                        let sealed = seal::<T, P, _, _, _, _, Padding>(
                            writer,
                            state,
                            plan,
                            &mut sources,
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
                charged = flight.bytes_in_flight() != before;
                result = Some(sealed);
            },
        );
        if result.is_none() && role == LinkPathRoleKind::Candidate {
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
            result = Some(seal::<T, P, _, _, _, _, Padding>(
                writer,
                state.expect("no recovery took the packet state"),
                plan,
                &mut sources,
                room.overheads,
                None,
            ));
        }
        Some((
            result?,
            facts.validation == AddressValidation::NotValidated,
            charged,
        ))
    })();
    if repeating {
        needs.take::<CryptoOutput<T>, _>().clear_repeats();
    }
    let (result, unvalidated, charged) = sealed?;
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

/// Report the datagram to its ID strategies and update the sender's timers.
/// Report whether the plan was blocked.
pub fn report_filled_datagram<T, P, I: Pos>(
    mut needs: PlusView<'_, ReportSteps<T, P>, I>,
    filled: FilledDatagram<T>,
) -> bool
where
    T: Choices,
    P: LogicalPathKeys + ConnectionErrorsOf + 'static,
    EventsOf<T, P>: 'static,
{
    let FilledDatagram {
        datagram,
        at,
        over,
        peer,
        result,
        unvalidated,
        charged,
    } = filled;
    let frame_writes = result.frame_writes;
    let retired_id = frame_writes.contains(FrameWriteEvent::RetireConnectionId);
    if let Some(len) = result.size {
        let hlist_pat![ids, registrar] = needs.take::<Identity<T>, _>();
        let changed =
            datagram
                .chosen
                .used(ids.destination_mut(), registrar.registrar_mut(), &over, len);
        needs
            .take::<Cap<ConnectionIdDeadlinesChanged>, _>()
            .fire(());
        if changed || retired_id {
            needs
                .take::<Cap<DestinationConnectionIdsChanged>, _>()
                .fire(());
        }
        if unvalidated {
            needs
                .take::<CreditEvent<T>, _>()
                .for_each_mut(|_, hlist_pat![link, mut credit]| {
                    if link == over {
                        credit.fire(());
                    }
                });
        }
        if needs
            .take::<Mut<PendingProbePings>, _>()
            .sealed(
                PacketNumberSpaceKind::ALL
                    .into_iter()
                    .zip(result.ack_eliciting)
                    .filter_map(|(space, ack)| ack.then_some(space)),
            )
            .is_some()
        {
            needs.take::<Cap<ProbePingsChanged>, _>().fire(());
        }
        needs
            .take::<Mut<PathValidationOf<T>>, _>()
            .datagram_sealed(len);
        needs
            .take::<Cap<ValidationTimingChanged>, _>()
            .fire(peer.max_ack_delay);
    } else if retired_id {
        needs
            .take::<Cap<DestinationConnectionIdsChanged>, _>()
            .fire(());
    }
    if !frame_writes.is_empty() {
        let mut report = needs.take::<ReportFrameWrites, _>();
        if frame_writes.contains(FrameWriteEvent::Ack) {
            report.take::<Cap<AckPendingChanged>, _>().fire(());
        }
        if frame_writes.contains(FrameWriteEvent::HandshakeDone) {
            report
                .take::<Cap<HandshakeDonePendingChanged>, _>()
                .fire(());
        }
        if frame_writes.contains(FrameWriteEvent::NewConnectionId) {
            report.take::<Cap<LocalConnectionIdsChanged>, _>().fire(());
        }
        if frame_writes.contains(FrameWriteEvent::PathResponse) {
            report.take::<Cap<PathResponsePendingChanged>, _>().fire(());
        }
        if frame_writes.contains(FrameWriteEvent::PathChallenge) {
            report
                .take::<Cap<PathChallengePendingChanged>, _>()
                .fire(());
        }
        if frame_writes.contains(FrameWriteEvent::NewToken) {
            report.take::<Cap<NewTokenPendingChanged>, _>().fire(());
        }
    }
    if charged {
        needs
            .take::<Timers<T, P>, _>()
            .for_each_mut(|_, mut timers| {
                timers
                    .take::<Cap<CongestionDeadlineChanged>, _>()
                    .fire(peer.max_udp_payload);
                timers.take::<Cap<CongestionChanged>, _>().fire(());
            });
    }
    if result.effects.discard_initial {
        discard_initial::<T, P, _>(needs.take::<DiscardInitial<T, P>, _>(), at);
    }
    result.effects.blocked || (result.effects.unfit && result.size.is_none())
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
    writers: &mut ContributedView<'_, FrameWriters, Writers, impl Pos>,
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
    PartsFrameSources<InitialPacket, P>: FrameSourceSet<Intents = P::SendIntents>,
    PartsFrameSources<HandshakePacket, P>: FrameSourceSet<Intents = P::SendIntents>,
    PartsFrameSources<ZeroRttPacket, P>: FrameSourceSet<Intents = P::SendIntents>,
    PartsFrameSources<OneRttPacket, P>: FrameSourceSet<Intents = P::SendIntents>,
    PartsFrameSources<OneRttProbePacket, P>: FrameSourceSet<Intents = P::SendIntents>,
    PartsFrameSources<SettlingProbePacket, P>: FrameSourceSet<Intents = P::SendIntents>,
    Plan: DatagramFillPlan<SendTypes<T, P>>,
{
    let frame_writes = FrameWriteRecorder::default();
    let effects = append_planned_packets_recording::<T, P, C, O, _, Plan, Padding>(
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
