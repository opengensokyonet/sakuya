//! The loss detection state of a link path's recovery layer, one for each
//! packet number space, and what a batch of losses does to the link path.
//!
//! The state of a space is [`LossDetectionState`]: the packets the link
//! accepted, by their consecutive sequence numbers on this link path. Its
//! deadline is the time threshold's: the earliest loss time among the
//! spaces. When it comes, each space whose loss time came is looked at
//! again, and the packets it declares lost are one batch.
//!
//! A batch leaves the bytes in flight. Its packets that count for
//! congestion go to the lent controller as one congestion event, are
//! tested for persistent congestion, and are kept to recognize a late
//! acknowledgment; the others leave without a signal. Every packet of the
//! batch, including one with only ACK frames, then goes back to the send
//! journals of the logical path, which keep its record as declared lost
//! for as long, and each summary of its frames goes back to its frame
//! source as lost.
pub(super) mod driver;
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub use driver::RecoveryLossDetection;
pub(super) mod timer;

use crate::share::LogicalPathKeys;
use crate::v1::common_choices::V1Choices;
use crate::v1::state_choices::{StateChoices, StateHostChoices};
use core::{ops::Add, ops::Sub, time::Duration};

use nitori_hetero::list::List;
use sakuya_link::{EcnMarking, Link};
use sakuya_recovery_v1::{
    congestion::{CongestionContext, CongestionController, InFlightPacket, RemovedPacket},
    factory::{LendCongestion, RecoveryFactory},
    loss::{LossThresholds, loss_delay},
    loss_detection::{LossDetectionState, LostBatch, Outstanding},
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaceState, PacketNumberSpaces},
    persistent_congestion::{
        LostPacket, establishes_persistent_congestion, persistent_congestion_duration,
    },
    pmtu::{PmtuPolicy, PmtuProbeFailure},
    pto::{ProbeCount, probe_timeout},
    rtt::{RttEstimate, RttEstimator},
    send_journals::SendJournals,
};
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::parameters::ParametersOf;
use sakuya_wire_v1::{
    packet_number::PacketNumber,
    transport_parameters::{
        TransportParameterSlots, TransportParameterSpace,
        integer::{MaxAckDelay, MaxUdpPayloadSize},
    },
};

use super::component_events::{CongestionChanged, PacketsLost, PmtuConcluded};
use crate::v1::SendParametersOf;
use crate::v1::StreamSetFamilyOf;
use crate::{
    call::CallBundle,
    clock::{ConnectionChoices, InstantOf},
    component::{ArgsOf, Build, DataComponent, LineageOf, ParentsOf, RequestOf},
    component_event::Happened,
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf},
    frame_source::{EstablishedSourceComponentsOf, EstablishedSourceComponentsOfParts},
    layer,
    others::OtherNodes,
    send_strategy::DatagramLimits,
    share::{
        FlatMut, FlatRef, LineageLists, LineagePartList, LinkPathIdentifierOf, NodeData, PartList,
    },
    take::{GetAt, Lineage, OptionalRefs, ReadEach, Take, TakeEach},
};

use super::{
    Choices, EventsOf,
    ecn::LinkPathEcnState,
    events::{self, ConnectionEventSink, ConnectionEvents},
    feedback::LineageFeedback,
    keys::{HandshakeKeys, InitialKeys},
    link::LinkClone,
    parameters::PeerTransportParameters,
    recovery::{
        CongestionPartOf, LinkPathCongestionState, LossStateOf, OthersOf, PmtuOf,
        RecoveryFactoryOf, RttOf, SentStateOf, datagram_size_limits, lend_congestion,
        peer_max_udp_payload_size,
    },
    send::SendTypes,
    send_planning::{ComponentPublishing, HostSendStrategyTypes},
    spaces::{DEFAULT_MAX_ACK_DELAY, SendJournalsOf, live_spaces, peer_max_ack_delay},
    streams::send::StreamIntent,
};

/// The loss detection states of a link path, one for each packet number
/// space, of the types the recovery factory of the choices `T` gives.
pub type LossDetectionOf<T, L> =
    PacketNumberSpaces<LossDetectionState<InstantOf<T>, SentStateOf<T, L>, LossStateOf<T, L>>>;

/// The facts of a link path that a batch of losses is handled with.
#[derive(Clone, Copy, Debug)]
pub(super) struct LossFacts<I> {
    /// The instant of this poll.
    pub(super) now: I,
    /// The link path's RTT estimate.
    pub(super) rtt: RttEstimate,
    /// The thresholds of loss detection.
    pub(super) thresholds: LossThresholds,
    /// The peer's `max_ack_delay`, `None` while it is not known.
    pub(super) peer_max_ack_delay: Option<Duration>,
    /// The size limits in effect when loss detection runs.
    pub(super) limits: DatagramLimits,
    /// Whether an ACK frame that declares the batch gave the link path a new
    /// RTT sample; never at an expiry.
    pub(super) rtt_sampled: bool,
}

/// What a batch of losses on a link path declared lost in one space.
#[derive(Debug)]
pub(super) struct DeclaredBatch<I> {
    /// The packet numbers, oldest first.
    pub(super) numbers: Vec<PacketNumber>,
    /// Until when the packets are kept as declared lost: three probe
    /// timeouts of the space, without backoff, from the instant they were
    /// declared lost.
    pub(super) retain_until: I,
    /// Whether the batch establishes persistent congestion, which the
    /// caller tells the RTT estimate of.
    pub(super) persistent: bool,
}

/// Handle the batch `lost` of the space `space`, just declared lost on this
/// link path: its packets leave the bytes in flight; those that count for
/// congestion are one congestion event of `access`, and are kept as
/// declared lost for three probe timeouts of the space without backoff.
/// Returns the numbers of the batch's packets, for the send journals, with
/// until when they are kept, and whether the batch establishes persistent
/// congestion.
///
/// A loss of the Handshake or Application Data space below every packet
/// number acknowledged in it, or before any was, does not count for
/// congestion (RFC 9002 §7.4, MAY): the peer may not have had the keys yet.
/// Path MTU probes anywhere in the batch also leave without a signal
/// (RFC 9000 §14.4); their sizes go to the probing policy.
pub(super) fn declare_lost<I, S, Ls, A>(
    space: PacketNumberSpaceKind,
    mut lost: LostBatch<'_, I, S, Ls>,
    numbers: Option<&PacketNumberSpaceState>,
    state: &mut LinkPathCongestionState<I>,
    access: &mut A,
    facts: &LossFacts<I>,
    mut probe_lost: impl FnMut(usize),
) -> DeclaredBatch<I>
where
    I: Ord + Copy + Add<Duration, Output = I> + Sub<Output = Duration>,
    Ls: Clone,
    A: CongestionController<I, SentState = S, LossState = Ls>,
{
    let ignored = |p: &Outstanding<I, S>| {
        p.pmtu_probe
            || (space != PacketNumberSpaceKind::Initial
                && numbers.is_none_or(|n| n.loss_may_ignore_congestion(p.number)))
    };
    let granularity = facts.thresholds.granularity();
    let pto = probe_timeout(
        &facts.rtt,
        granularity,
        space,
        facts.peer_max_ack_delay.unwrap_or(DEFAULT_MAX_ACK_DELAY),
        0,
    );
    let retain_until = facts.now + pto.saturating_mul(3);
    let persistent = establishes_persistent_congestion(
        lost.packets()
            .filter(|p| p.in_flight.is_some() && !ignored(p))
            .map(|p| LostPacket {
                seq: p.seq,
                sent_at: p.sent_at,
                ack_eliciting: p.ack_eliciting,
            }),
        persistent_congestion_duration(&facts.rtt, granularity, facts.peer_max_ack_delay),
        state.first_rtt_sample_at(),
    );
    let mut numbers = Vec::with_capacity(lost.len());
    let mut removed = Vec::new();
    let mut counted = Vec::new();
    while let Some(packet) = lost.next() {
        numbers.push(packet.number);
        let without_signal = ignored(&packet);
        let Some(charge) = packet.in_flight else {
            continue;
        };
        state.remove_in_flight(charge.bytes);
        if packet.pmtu_probe {
            state.on_pmtu_probe_settled();
            probe_lost(charge.bytes);
        }
        if without_signal {
            removed.push(RemovedPacket {
                bytes: charge.bytes,
                sent_state: charge.sent_state,
            });
        } else {
            lost.keep(packet.number, packet.sent_at, charge.bytes);
            counted.push(InFlightPacket {
                bytes: charge.bytes,
                sent_at: packet.sent_at,
                app_limited: charge.app_limited,
                sent_state: charge.sent_state,
            });
        }
    }
    let context = CongestionContext {
        now: facts.now,
        bytes_in_flight: state.bytes_in_flight(),
        rtt: facts.rtt,
        rtt_sampled: facts.rtt_sampled,
        max_datagram_size: facts.limits.max_udp_payload(),
    };
    if !removed.is_empty() {
        access.on_removed(removed.into_iter(), &context);
    }
    if counted.is_empty() {
        return DeclaredBatch {
            numbers,
            retain_until,
            persistent,
        };
    }
    let loss = access.on_lost(counted.into_iter(), &context);
    if persistent {
        access.on_persistent_congestion(&context);
    }
    if access.wants_recovery_send() {
        state.grant_probe_permits(ProbeCount::One);
    }
    lost.finish(loss, retain_until);
    DeclaredBatch {
        numbers,
        retain_until,
        persistent,
    }
}

/// Each space whose keys are not discarded starts with nothing sent.
impl<T, L, S, Ls, Ii, Ih> Build<T, L, layer::Recovery, (Ii, Ih)>
    for PacketNumberSpaces<LossDetectionState<InstantOf<T>, S, Ls>>
where
    T: StateChoices,
    L: LineagePartList<T>,
    for<'v> <L as LineageLists<'v, T>>::LinkPath:
        GetAt<InitialKeys<T::Crypto>, Ii> + GetAt<HandshakeKeys<T::Crypto>, Ih>,
{
    fn build<'v>(
        parents: &mut ParentsOf<'v, T, L, layer::Recovery>,
        _: &mut ArgsOf<T, L, layer::Recovery>,
    ) -> Self {
        live_spaces::<T, _, Ii, Ih, _>(parents, |_| LossDetectionState::new())
    }
}

/// The deadline is the earliest loss time among the spaces, which the calls
/// change. When it comes, each space whose loss time came declares its
/// packets lost by the time threshold, against the largest packet number
/// acknowledged in the space, and its losses are one batch (RFC 9002
/// §6.1.2, Appendix A.10). The time threshold's batch has the loss steps
/// only; then its packets go back to the send journals of the logical path,
/// which drop what is past its retention first, and the summaries of their
/// frames go back to their frame sources as lost.
impl<T, L, S, Ls, Id, In, If, Ipp, Ima, It, Jx, Jr, Hf, Is, Iev>
    DataComponent<T, L, layer::Recovery, ((Id, In, If), (Ipp, Ima), It, (Jx, Jr), Hf, Is, Iev)>
    for PacketNumberSpaces<LossDetectionState<InstantOf<T>, S, Ls>>
where
    T: Choices,
    L: LineagePartList<T> + FeedbackSummariesOf + ConnectionErrorsOf,
    SendTypes<T, L>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, StreamIntent<SendParametersOf<T>>>,
    L: EstablishedSourceComponentsOf<T, L>,
    for<'s> NodeData<T, L, layer::Established>: FlatMut<'s>,
    for<'s> <NodeData<T, L, layer::Established> as FlatMut<'s>>::Out:
        TakeEach<'s, EstablishedSourceComponentsOfParts<T, L>, Is>,
    L: ParametersOf<TransportParameterSpace>,
    S: 'static,
    Ls: Clone + 'static,
    RecoveryFactoryOf<T, L>: RecoveryFactory<T::Link>
        + for<'s> LendCongestion<
            InstantOf<T>,
            OthersOf<'s, T, L>,
            Part = CongestionPartOf<T, L>,
            SentState = S,
            LossState = Ls,
        >,
    TransportParameterSlots<L>:
        Lookup<Option<MaxUdpPayloadSize>, Ipp> + Lookup<Option<MaxAckDelay>, Ima>,
    for<'v> <L as LineageLists<'v, T>>::Recovery: GetAt<Self, Id>
        + GetAt<PacketNumberSpaces<PacketNumberSpaceState>, In>
        + ReadEach<LossFactsReads<T, L>, If>
        + TakeEach<'v, LossTakes<T, L, Self>, It>,
    for<'v> <<L as LineageLists<'v, T>>::Recovery as TakeEach<'v, LossTakes<T, L, Self>, It>>::Rest:
        LineageFeedback<T, L, EstablishedSourceComponentsOfParts<T, L>, Hf>
            + GetAt<ConnectionEventSink<EventsOf<T, L>>, Iev>,
    for<'a> NodeData<T, L, layer::Recovery>: FlatRef<'a>,
    for<'a> <NodeData<T, L, layer::Recovery> as FlatRef<'a>>::Out:
        Lookup<&'a CongestionPartOf<T, L>, Jx> + Lookup<&'a RttOf<T, L>, Jr>,
{
    const DEADLINE: bool = true;
    fn deadline<'v>(lineage: &LineageOf<'v, T, L, layer::Recovery>) -> Option<InstantOf<T>> {
        lineage
            .get::<Self, Id>()
            .iter()
            .filter_map(|(_, detection)| detection.loss_time())
            .min()
    }
    fn expire<'v, B: CallBundle>(
        lineage: LineageOf<'v, T, L, layer::Recovery>,
        others: &mut OtherNodes<'v, T, L, B>,
        now: InstantOf<T>,
    ) -> Option<RequestOf<T, L>> {
        let facts = loss_facts::<T, L, Ipp, Ima, _, If>(&lineage, now);
        let numbers = lineage
            .get::<PacketNumberSpaces<PacketNumberSpaceState>, In>()
            .clone();
        let (
            nitori_hetero::list::list_pat![
                mut factory,
                mut part,
                mut rtt,
                mut spaces,
                mut state,
                mut journals,
                mut pmtu,
                mut ecn
            ],
            mut rest,
        ) = Take::<LossTakes<T, L, Self>, It>::take(lineage);
        let delay = loss_delay(&facts.rtt, &facts.thresholds);
        let threshold = facts.thresholds.packet_threshold();
        let mut concluded = false;
        let (batches, window) = lend_congestion::<T, L, B, Jx, Jr, _>(
            &mut *factory,
            &mut *part,
            others,
            |mut access| {
                let mut batches = Vec::new();
                for (space, detection) in spaces.iter_mut() {
                    if detection.loss_time().is_none_or(|at| at > now) {
                        continue;
                    }
                    let numbers = numbers.get(space);
                    // with nothing acknowledged nothing is eligible, and the loss
                    // time goes
                    let largest = numbers
                        .and_then(PacketNumberSpaceState::largest_acked)
                        .unwrap_or(PacketNumber::ZERO);
                    detection.discard_expired(now);
                    let lost = detection.detect_lost(now, largest, delay, threshold);
                    batches.push((
                        space,
                        declare_lost(
                            space,
                            lost,
                            numbers,
                            &mut *state,
                            &mut access,
                            &facts,
                            |size| {
                                concluded |=
                                    pmtu.on_probe_failed(size, PmtuProbeFailure::Lost, now);
                            },
                        ),
                    ));
                }
                // read only for the events
                let window = <EventsOf<T, L> as ConnectionEvents<InstantOf<T>>>::ENABLED
                    .then(|| access.window());
                (batches, window)
            },
        );
        if <EventsOf<T, L> as ConnectionEvents<InstantOf<T>>>::ENABLED
            && let Some(events) = rest
                .get_mut::<ConnectionEventSink<EventsOf<T, L>>, Iev>()
                .active::<InstantOf<T>>()
        {
            for (space, batch) in &batches {
                for &number in &batch.numbers {
                    events.packet_lost(
                        now,
                        &events::LostPacket {
                            space: *space,
                            number: number.get(),
                            trigger: Some(events::LossTrigger::TimeThreshold),
                        },
                    );
                }
            }
            let estimate = rtt.estimate();
            events.recovery_metrics(
                now,
                &events::RecoveryMetrics {
                    min_rtt: estimate.min,
                    smoothed_rtt: estimate.smoothed,
                    latest_rtt: estimate.latest,
                    rtt_variance: estimate.variation,
                    // invariant: read whenever the events are enabled
                    congestion_window: window.expect("read for the events"),
                    bytes_in_flight: state.bytes_in_flight(),
                },
            );
        }
        // the controller heard of the losses, which left the bytes in flight
        rest.publish(Happened::<CongestionChanged>::new());
        if batches.iter().any(|(_, batch)| !batch.numbers.is_empty()) {
            rest.publish(Happened::<PacketsLost>::new());
        }
        let mut established =
            others.borrow_established_optional::<EstablishedSourceComponentsOfParts<T, L>, Is>();
        let mut lost_sizes = Vec::new();
        for (space, batch) in &batches {
            if batch.persistent {
                rtt.on_persistent_congestion();
            }
            let Some(journals) = journals.get_mut(*space) else {
                continue;
            };
            journals.discard_expired(now);
            let marked = hand_back_lost::<T, L, _, _, Hf>(
                journals,
                &mut rest,
                &mut established,
                now,
                *space,
                batch,
                &mut lost_sizes,
            );
            ecn.on_lost(*space, marked);
        }
        if !lost_sizes.is_empty() {
            concluded |= pmtu.on_packets(core::iter::empty(), lost_sizes.into_iter(), now);
        }
        if concluded {
            rest.publish(Happened::<PmtuConcluded>::new());
        }
        None
    }
}

/// What the time threshold's expiry takes out of a recovery layer's lineage,
/// with the loss detection states `D`: the factory, the stored part of
/// congestion control, the RTT estimate, `D`, the fixed congestion state,
/// the logical path's send journals, the probing policy and the ECN state.
pub(super) type LossTakes<T, L, D> = List![
    RecoveryFactoryOf<T, L>,
    CongestionPartOf<T, L>,
    RttOf<T, L>,
    D,
    LinkPathCongestionState<InstantOf<T>>,
    SendJournalsOf<T, L>,
    PmtuOf<T, L>,
    LinkPathEcnState<InstantOf<T>>
];

/// Hand the packets of `batch`, declared lost in `space`, back to the
/// space's `journals`, which keep their records as declared lost until the
/// batch's retention ends, and the summaries of their frames back to their
/// frame sources as lost, in `lineage` with the components of the
/// established layer `established` appended, at `now`. A packet the journals do
/// not have as sent, such as one whose record went with the end of its link
/// path, gives nothing back. The sizes of ordinary packets, including
/// ACK-only packets, are appended to `lost_sizes` for the probing policy.
/// Returns how many of the packets were sent with an ECN marking, for the
/// link path's ECN state.
pub(super) fn hand_back_lost<T, L, V, X, Hf>(
    journals: &mut <<T as V1Choices>::Host as StateHostChoices<T>>::SendJournals<
        FeedbackSummaryOf<T, L>,
        LinkPathIdentifierOf<T, L>,
    >,
    lineage: &mut Lineage<'_, V>,
    established: &mut X::Optional<'_>,
    now: InstantOf<T>,
    space: PacketNumberSpaceKind,
    batch: &DeclaredBatch<InstantOf<T>>,
    lost_sizes: &mut Vec<usize>,
) -> u64
where
    T: Choices,
    L: PartList<T> + FeedbackSummariesOf,
    X: OptionalRefs,
    V: LineageFeedback<T, L, X, Hf>,
{
    let mut marked = 0u64;
    for &number in &batch.numbers {
        let Some(record) = journals.declare_lost(number, batch.retain_until) else {
            continue;
        };
        if record.ecn != EcnMarking::NotEct {
            marked += 1;
        }
        if !record.pmtu_probe {
            lost_sizes.push(record.bytes);
        }
        // content a probe timeout handed back already is not handed back
        // twice
        if record.content_handed_back {
            continue;
        }
        V::lost_each(lineage, established, now, space, &record.summaries);
    }
    marked
}

/// The components of a recovery layer's lineage that [`loss_facts`] reads.
pub(super) type LossFactsReads<T, L> = List![
    LossThresholds,
    RttOf<T, L>,
    PmtuOf<T, L>,
    PeerTransportParameters<TransportParameterSlots<L>>,
    LinkClone<<T as ConnectionChoices>::Link>
];

/// The facts of the link path a batch of losses is handled with, read from
/// its recovery layer's lineage at `now`.
pub(super) fn loss_facts<T, L, Ipp, Ima, V, If>(
    lineage: &crate::take::Lineage<'_, V>,
    now: InstantOf<T>,
) -> LossFacts<InstantOf<T>>
where
    T: StateChoices,
    L: ParametersOf<TransportParameterSpace> + LogicalPathKeys + 'static,
    TransportParameterSlots<L>:
        Lookup<Option<MaxUdpPayloadSize>, Ipp> + Lookup<Option<MaxAckDelay>, Ima>,
    V: ReadEach<LossFactsReads<T, L>, If>,
{
    let nitori_hetero::list::list_pat![thresholds, rtt, pmtu, peer, link] =
        lineage.read_each::<LossFactsReads<T, L>, If>();
    let limits = datagram_size_limits(
        pmtu.conclusion(),
        peer_max_udp_payload_size::<L, Ipp>(peer),
        link.0.max_datagram_size().ok(),
    );
    LossFacts {
        now,
        rtt: rtt.estimate(),
        thresholds: *thresholds,
        peer_max_ack_delay: peer_max_ack_delay::<L, Ima>(peer),
        limits,
        rtt_sampled: false,
    }
}
