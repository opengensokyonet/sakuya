//! The probe timeout of a link path (RFC 9002 §6.2).
//!
//! The component keeps the backoff count only; its deadline is computed
//! when it is read, from the link path's RTT estimate, its loss detection
//! state and the facts of the connection. What to send when it expires is
//! the lent [`PtoPolicy`]'s choice.

pub(super) mod driver;

use crate::role::LinkPathRoleChanged;
use crate::share::LogicalPathKeys;
use crate::v1::state_choices::{StateChoices, StateMakerChoices, StateSide};
use core::{ops::Add, time::Duration};

use nitori_hetero::list::List;
use sakuya_recovery_v1::{
    factory::{LendCongestion, RecoveryFactory},
    loss::LossThresholds,
    loss_detection::LossDetectionState,
    packet_number_space::{
        PacketNumberSpaceKind, PacketNumberSpaceSet, PacketNumberSpaceState, PacketNumberSpaces,
    },
    pmtu::{PmtuPolicy, PmtuProbeFailure},
    pto::{PtoAction, PtoExpiry, PtoPolicy, probe_timeout},
    rtt::{RttEstimate, RttEstimator},
    send_journals::SendJournals,
};
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::parameters::ParametersOf;
use sakuya_wire_v1::transport_parameters::{
    TransportParameterSlots, TransportParameterSpace,
    integer::{MaxAckDelay, MaxUdpPayloadSize},
};

use crate::v1::SendParametersOf;
use crate::{
    call::CallBundle,
    clock::{CheckedAdd, InstantOf},
    component::{ArgsOf, Build, ComponentTypeList, DataComponent, LineageOf, ParentsOf, RequestOf},
    component_event::{EventSubscriptions, Happened, NodeStarted, TriggeredEvents},
    error::ConnectionErrorsOf,
    feedback::FeedbackSummariesOf,
    frame_source::{EstablishedSourceComponentsOf, EstablishedSourceComponentsOfParts},
    layer,
    others::OtherNodes,
    share::{FlatMut, FlatRef, LineageLists, LineagePartList, NodeData},
    take::{GetAt, ReadEach, Take, TakeEach},
};

use super::{
    Choices, EventsOf,
    amplification::AntiAmplification,
    component_events::{
        AckReceived, AmplificationCreditChanged, CongestionChanged, HandshakeConfirmed,
        KeysDiscarded, KeysInstalled, PacketsLost, PacketsSent, PeerTransportParametersKnown,
        PmtuConcluded, RetryReceived, RttSampled, SpaceRetired, level,
    },
    confirmation::HandshakeConfirmation,
    ecn::LinkPathEcnState,
    events::{self, ConnectionEventSink, ConnectionEvents},
    feedback::LineageFeedback,
    keys::HandshakeKeys,
    link::LinkFacts,
    loss_detection::{LossFactsReads, declare_lost, hand_back_lost, loss_facts},
    parameters::PeerTransportParameters,
    recovery::{
        CongestionPartOf, LinkPathCongestionState, OthersOf, PmtuOf, RecoveryFactoryOf, RttOf,
        lend_congestion,
    },
    send::{PendingProbePings, SendTypes},
    send_planning::{ComponentPublishing, HostSendStrategyTypes},
    spaces::{DEFAULT_MAX_ACK_DELAY, SendJournalsOf, peer_max_ack_delay},
    streams::send::StreamIntent,
};
use crate::role::LinkPathRole;
use crate::v1::StreamSetFamilyOf;

/// The probe timeout of a link path (RFC 9002 §6.2): how many times it
/// expired since the last acknowledgment that acknowledged something new,
/// when it last expired, and since when a client probes with nothing
/// ack-eliciting outstanding.
///
/// The deadline is computed from it when it is read. Only an `Active` link
/// path sets one; a link path whose loss detection waits on the time
/// threshold in any space sets none (§6.2.1), nor does one whose address
/// the anti-amplification limit holds back (§6.2.2.1). The backoff has no
/// upper bound; the duration saturates.
///
/// A timeout counts from the later of the last ack-eliciting packet sent in
/// its space and the last expiry, so that a deadline is never in the past
/// after one expires: once a probe is sent, its send time is the later one,
/// as in Appendix A.9.
///
/// A client whose peer has not acknowledged any of its Handshake packets,
/// before the handshake is confirmed, keeps a probe timeout even with
/// nothing ack-eliciting outstanding (§6.2.2.1, MUST): it counts from when
/// that started, in the Handshake space once there are Handshake keys and
/// in the Initial space before (Appendix A.8).
///
/// `I` is the instant of the connection's clock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProbeTimeout<I> {
    backoff: u32,
    expired_at: Option<I>,
    anti_deadlock_since: Option<I>,
    armed: Option<driver::ArmedProbeTimeout<I>>,
    path_changed: bool,
}

impl<I: Ord + Copy + Add<Duration, Output = I> + CheckedAdd<Duration>> ProbeTimeout<I> {
    /// Not expired yet.
    pub const fn new() -> Self {
        Self {
            backoff: 0,
            expired_at: None,
            anti_deadlock_since: None,
            armed: None,
            path_changed: false,
        }
    }

    /// How many times it expired without a new acknowledgment.
    pub const fn backoff(&self) -> u32 {
        self.backoff
    }

    /// When it last expired, `None` before it did.
    pub const fn expired_at(&self) -> Option<I> {
        self.expired_at
    }

    /// Since when a client probes with nothing ack-eliciting outstanding,
    /// `None` while it does not.
    pub const fn anti_deadlock_since(&self) -> Option<I> {
        self.anti_deadlock_since
    }

    /// It expired at `now`: the backoff grows by one (RFC 9002 §6.2.1,
    /// MUST).
    pub fn expired(&mut self, now: I) {
        self.backoff = self.backoff.saturating_add(1);
        self.expired_at = Some(now);
    }

    /// An ACK frame newly acknowledged packets of the link path: the backoff
    /// is reset (RFC 9002 §6.2.1, Appendix A.7), and the next timeout counts
    /// from the last ack-eliciting packet sent in its space, not from the
    /// last expiry, as Appendix A.8 sets the timer.
    pub fn reset_backoff(&mut self) {
        self.backoff = 0;
        self.expired_at = None;
    }

    /// The client probes with nothing ack-eliciting outstanding since
    /// `since`, or, with `None`, no longer does.
    pub fn set_anti_deadlock_since(&mut self, since: Option<I>) {
        self.anti_deadlock_since = since;
    }

    /// When a timeout counts from whose last ack-eliciting packet was sent
    /// at `sent_at`.
    fn counts_from(&self, sent_at: I) -> I {
        self.expired_at.map_or(sent_at, |at| at.max(sent_at))
    }

    /// The instant it expires and the space whose timeout it is: the
    /// earliest among the spaces with ack-eliciting packets outstanding,
    /// leaving out the Application Data space before the handshake is
    /// confirmed (§6.2.1, Appendix A.8); or, while a client probes with
    /// nothing outstanding, the one of `anti_deadlock_space`. `None` with
    /// neither. A space whose timeout is past the last instant `I` can
    /// represent gives none: with the backoff that high, the idle timeout
    /// ended the connection long before.
    ///
    /// `peer_max_ack_delay` is the peer's in the Application Data space.
    pub(super) fn earliest<S, Ls>(
        &self,
        spaces: &PacketNumberSpaces<LossDetectionState<I, S, Ls>>,
        rtt: &RttEstimate,
        granularity: Duration,
        peer_max_ack_delay: Duration,
        confirmation: HandshakeConfirmation,
        anti_deadlock_space: PacketNumberSpaceKind,
    ) -> Option<(I, PacketNumberSpaceKind)> {
        self.earliest_with(
            spaces,
            rtt,
            granularity,
            peer_max_ack_delay,
            confirmation,
            anti_deadlock_space,
            CheckedAdd::checked_add,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn earliest_with<S, Ls>(
        &self,
        spaces: &PacketNumberSpaces<LossDetectionState<I, S, Ls>>,
        rtt: &RttEstimate,
        granularity: Duration,
        peer_max_ack_delay: Duration,
        confirmation: HandshakeConfirmation,
        anti_deadlock_space: PacketNumberSpaceKind,
        checked_add: impl Fn(I, Duration) -> Option<I>,
    ) -> Option<(I, PacketNumberSpaceKind)> {
        // A loss time takes precedence over the PTO in every space.
        if spaces
            .iter()
            .any(|(_, detection)| detection.loss_time().is_some())
        {
            return None;
        }
        let duration =
            |space| probe_timeout(rtt, granularity, space, peer_max_ack_delay, self.backoff);
        if let Some(since) = self.anti_deadlock_since {
            let space = anti_deadlock_space;
            return Some((
                checked_add(self.counts_from(since), duration(space))?,
                space,
            ));
        }
        spaces
            .iter()
            .filter(|(space, _)| {
                *space != PacketNumberSpaceKind::ApplicationData
                    || confirmation == HandshakeConfirmation::Confirmed
            })
            .filter(|(_, detection)| detection.has_ack_eliciting_outstanding())
            .filter_map(|(space, detection)| {
                let sent_at = detection.last_ack_eliciting_sent_at()?;
                Some((
                    checked_add(self.counts_from(sent_at), duration(space))?,
                    space,
                ))
            })
            .min_by_key(|(at, _)| *at)
    }
}

/// The spaces with ack-eliciting packets outstanding on the link path.
fn in_flight_spaces<I, S, Ls>(
    spaces: &PacketNumberSpaces<LossDetectionState<I, S, Ls>>,
) -> PacketNumberSpaceSet
where
    I: Ord + Copy + Add<Duration, Output = I>,
{
    spaces
        .iter()
        .filter(|(_, detection)| detection.has_ack_eliciting_outstanding())
        .map(|(space, _)| space)
        .collect()
}

/// A link path starts with no backoff.
impl<T: StateChoices, L> Build<T, L, layer::Recovery, ()> for ProbeTimeout<InstantOf<T>>
where
    L: LineagePartList<T>,
{
    fn build<'v>(
        _: &mut ParentsOf<'v, T, L, layer::Recovery>,
        _: &mut ArgsOf<T, L, layer::Recovery>,
    ) -> Self {
        Self::new()
    }
}

/// The deadline is computed when it is read, from what it reads: itself,
/// the RTT estimate and the loss detection state of the layer, the role of
/// the link path, the anti-amplification limit and the facts of its
/// logical link, the handshake confirmation and the Handshake keys, the
/// packet number spaces' state, the peer's transport parameters and the
/// thresholds of loss detection. It subscribes, for its deadline only, to
/// what changes these: the Handshake keys installed and discarded, the
/// peer's transport parameters known, a Retry, the anti-amplification
/// credit changed, the role changed and an RTT sample.
///
/// Its handler starts and ends a client's probing with nothing
/// ack-eliciting outstanding, at the instant of the poll that finds it
/// starts or ends: it runs when the handshake is confirmed, an ACK frame
/// was processed, packets were sent or declared lost, a space was retired,
/// and when the recovery layer is built.
///
/// When it expires the backoff grows by one and the lent policy says what
/// to do. A probe grants as many permits past the window as datagrams and
/// wants a PING sent on the link path in each space the policy gives and
/// in the expired one, in place of the last probe's, with what the policy
/// says the second of two datagrams carries ([`PendingProbePings`]); a
/// choice to declare the packets in flight lost is a batch of losses in
/// each space, as the time threshold's, handed back to the send journals
/// and the parts as the time threshold's is.
///
/// When the link path cannot send 1200 bytes, expiry declares the packets
/// in flight lost directly.
impl<T, L, S, Ls, Ipt, Ir, If, Ipp, Ima, It, Jx, Jr, Hf, Is, Iev>
    DataComponent<T, L, layer::Recovery, ((Ipt, Ir, If), (Ipp, Ima), It, (Jx, Jr), Hf, Is, Iev)>
    for ProbeTimeout<InstantOf<T>>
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
    for<'v> <L as LineageLists<'v, T>>::Recovery: GetAt<ProbeTimeout<InstantOf<T>>, Ipt>
        + ReadEach<ProbeTimeoutReads<T, L, S, Ls>, Ir>
        + ReadEach<LossFactsReads<T, L>, If>
        + TakeEach<'v, ProbeTimeoutTakes<T, L, S, Ls>, It>,
    for<'v> <<L as LineageLists<'v, T>>::Recovery as TakeEach<
        'v,
        ProbeTimeoutTakes<T, L, S, Ls>,
        It,
    >>::Rest: LineageFeedback<T, L, EstablishedSourceComponentsOfParts<T, L>, Hf>
        + GetAt<ConnectionEventSink<EventsOf<T, L>>, Iev>,
    for<'a> NodeData<T, L, layer::Recovery>: FlatRef<'a>,
    for<'a> <NodeData<T, L, layer::Recovery> as FlatRef<'a>>::Out:
        Lookup<&'a CongestionPartOf<T, L>, Jx> + Lookup<&'a RttOf<T, L>, Jr>,
{
    const DEADLINE: bool = true;
    fn subscribes(out: &mut EventSubscriptions) {
        out.add::<HandshakeConfirmed>()
            .add::<AckReceived>()
            .add::<PacketsSent>()
            .add::<PacketsLost>()
            .add::<SpaceRetired>()
            .add::<NodeStarted<layer::Recovery>>()
            .for_deadline::<KeysInstalled<level::Handshake>>()
            .for_deadline::<KeysDiscarded<level::Handshake>>()
            .for_deadline::<PeerTransportParametersKnown>()
            .for_deadline::<RetryReceived>()
            .for_deadline::<AmplificationCreditChanged>()
            .for_deadline::<LinkPathRoleChanged>()
            .for_deadline::<RttSampled>();
    }
    fn deadline<'v>(lineage: &LineageOf<'v, T, L, layer::Recovery>) -> Option<InstantOf<T>> {
        earliest::<T, L, S, Ls, Ima>(lineage.read_each::<ProbeTimeoutReads<T, L, S, Ls>, Ir>())
            .map(|(at, _)| at)
    }
    fn expire<'v, B: CallBundle>(
        lineage: LineageOf<'v, T, L, layer::Recovery>,
        others: &mut OtherNodes<'v, T, L, B>,
        now: InstantOf<T>,
    ) -> Option<RequestOf<T, L>> {
        let reads = lineage.read_each::<ProbeTimeoutReads<T, L, S, Ls>, Ir>();
        let (_, expired_space) = earliest::<T, L, S, Ls, Ima>(reads)?;
        let nitori_hetero::list::list_pat![_, _, _, _, _, _, _, _, _, _, numbers] = reads;
        let numbers = numbers.clone();
        let facts = loss_facts::<T, L, Ipp, Ima, _, If>(&lineage, now);
        let (
            nitori_hetero::list::list_pat![
                mut pto, mut factory, mut part, mut rtt, mut spaces, mut state, mut journals, mut pings, mut pmtu, mut ecn
            ],
            mut rest,
        ) = Take::<ProbeTimeoutTakes<T, L, S, Ls>, It>::take(lineage);
        pto.expired(now);
        let expiry = PtoExpiry {
            at: now,
            expired_space,
            in_flight_spaces: in_flight_spaces(&*spaces),
            backoff: pto.backoff(),
            rtt: facts.rtt,
        };
        let mut probed = None;
        let mut concluded = false;
        let (batches, window) =
            lend_congestion::<T, L, B, Jx, Jr, _>(&mut *factory, &mut *part, others, |mut access| {
            let mut batches = Vec::new();
            let action = if facts.limits.supports_minimum() {
                access.on_pto_expired(&expiry)
            } else {
                PtoAction::MarkInFlightLost
            };
            match action {
                PtoAction::Probe { datagrams, spaces } => {
                    state.grant_probe_permits(datagrams);
                    probed = Some((spaces.with(expired_space), datagrams));
                }
                PtoAction::MarkInFlightLost => {
                    for (space, detection) in spaces.iter_mut() {
                        detection.discard_expired(now);
                        let batch = declare_lost(
                            space,
                            detection.take_all(),
                            numbers.get(space),
                            &mut *state,
                            &mut access,
                            &facts,
                            |size| {
                                concluded |=
                                    pmtu.on_probe_failed(size, PmtuProbeFailure::Lost, now);
                            },
                        );
                        batches.push((space, batch));
                    }
                }
            }
            // read only for the events
            let window = <EventsOf<T, L> as ConnectionEvents<InstantOf<T>>>::ENABLED
                .then(|| sakuya_recovery_v1::congestion::CongestionController::window(&access));
            (batches, window)
        });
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
                            trigger: Some(events::LossTrigger::ProbeTimeout),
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
        // the controller heard of the expiry
        rest.publish(Happened::<CongestionChanged>::new());
        if batches.iter().any(|(_, batch)| !batch.numbers.is_empty()) {
            rest.publish(Happened::<PacketsLost>::new());
        }
        let mut established =
        others.borrow_established_optional::<EstablishedSourceComponentsOfParts<T, L>, Is>();
        if let Some((spaces, datagrams)) = probed {
            // the oldest content still in flight, one packet's for each
            // probe datagram, goes back to its frame sources as lost, for
            // the probes to carry (RFC 9002 §6.2.4); the packets stay in
            // flight and count no loss
            for space in spaces.iter() {
                let Some(journals) = journals.get_mut(space) else {
                    continue;
                };
                for _ in 0..datagrams.get() {
                    let Some(record) = journals.hand_back_oldest_ack_eliciting_content() else {
                        break;
                    };
                    LineageFeedback::<T, L, EstablishedSourceComponentsOfParts<T, L>, Hf>::lost_each(
                        &mut rest,
                        &mut established,
                        now,
                        space,
                        &record.summaries,
                    );
                }
            }
            // a PING when nothing else is to be sent
            let probing = pings.probe(spaces.iter(), datagrams);
            rest.publish(probing);
        }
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
    fn on_events<'v, B: CallBundle>(
        _: TriggeredEvents<'_>,
        mut lineage: LineageOf<'v, T, L, layer::Recovery>,
        _: &mut OtherNodes<'v, T, L, B>,
        now: InstantOf<T>,
    ) -> Option<RequestOf<T, L>> {
        let reads = lineage.read_each::<ProbeTimeoutReads<T, L, S, Ls>, Ir>();
        let probes = probes_with_nothing_outstanding::<T, L, S, Ls>(reads);
        let pto = reads.0;
        let since = match (probes, pto.anti_deadlock_since()) {
            (true, None) => Some(now),
            (false, Some(_)) => None,
            (true, Some(_)) | (false, None) => return None,
        };
        lineage
            .get_mut::<ProbeTimeout<InstantOf<T>>, Ipt>()
            .set_anti_deadlock_since(since);
        None
    }
}

/// What the probe timeout's expiry takes out of a recovery layer's lineage.
type ProbeTimeoutTakes<T, L, S, Ls> = List![
    ProbeTimeout<InstantOf<T>>,
    RecoveryFactoryOf<T, L>,
    CongestionPartOf<T, L>,
    RttOf<T, L>,
    PacketNumberSpaces<LossDetectionState<InstantOf<T>, S, Ls>>,
    LinkPathCongestionState<InstantOf<T>>,
    SendJournalsOf<T, L>,
    PendingProbePings,
    PmtuOf<T, L>,
    LinkPathEcnState<InstantOf<T>>
];

/// What the probe timeout reads: its deadline and its handler look at
/// these.
type ProbeTimeoutReads<T, L, S, Ls> = List![
    ProbeTimeout<InstantOf<T>>,
    PacketNumberSpaces<LossDetectionState<InstantOf<T>, S, Ls>>,
    RttOf<T, L>,
    LossThresholds,
    HandshakeConfirmation,
    PeerTransportParameters<TransportParameterSlots<L>>,
    LinkPathRole<InstantOf<T>>,
    AntiAmplification,
    LinkFacts,
    HandshakeKeys<<T as StateMakerChoices>::Crypto>,
    PacketNumberSpaces<PacketNumberSpaceState>
];

/// The borrows of what the probe timeout reads.
type ProbeTimeoutRefs<'s, T, L, S, Ls> =
    <ProbeTimeoutReads<T, L, S, Ls> as ComponentTypeList>::Refs<'s>;

/// Whether the client whose probe timeout reads `reads` probes with nothing
/// ack-eliciting outstanding: its peer has not acknowledged any of its
/// Handshake packets, the handshake is not confirmed, and nothing
/// ack-eliciting is outstanding on the link path (RFC 9002 §6.2.2.1,
/// Appendix A.8). A server never does: it assumes the client validated its
/// address.
fn probes_with_nothing_outstanding<T, L, S, Ls>(reads: ProbeTimeoutRefs<'_, T, L, S, Ls>) -> bool
where
    T: StateChoices,
    L: ParametersOf<TransportParameterSpace> + LogicalPathKeys + 'static,
    S: 'static,
    Ls: 'static,
{
    let nitori_hetero::list::list_pat![_, detection, _, _, confirmation, _, _, _, _, _, numbers] =
        reads;
    !<T::Side as StateSide>::peer_validates_address_implicitly()
        && *confirmation != HandshakeConfirmation::Confirmed
        && numbers
            .get(PacketNumberSpaceKind::Handshake)
            .is_none_or(|handshake| handshake.largest_acked().is_none())
        && !detection
            .iter()
            .any(|(_, detection)| detection.has_ack_eliciting_outstanding())
}

/// The instant the probe timeout that reads `reads` expires, and the space
/// whose timeout it is.
fn earliest<T, L, S, Ls, Ima>(
    reads: ProbeTimeoutRefs<'_, T, L, S, Ls>,
) -> Option<(InstantOf<T>, PacketNumberSpaceKind)>
where
    T: StateChoices,
    L: ParametersOf<TransportParameterSpace> + LogicalPathKeys + 'static,
    S: 'static,
    Ls: 'static,
    TransportParameterSlots<L>: Lookup<Option<MaxAckDelay>, Ima>,
{
    let nitori_hetero::list::list_pat![
        pto,
        spaces,
        rtt,
        thresholds,
        confirmation,
        peer,
        role,
        amplification,
        facts,
        handshake_keys,
        _
    ] = reads;
    if *role != LinkPathRole::Active {
        return None;
    }
    // a server at the limit waits for the client's next datagram
    // (§6.2.2.1)
    if amplification.credit(facts.validation) == Some(0) {
        return None;
    }
    let peer_max_ack_delay = peer_max_ack_delay::<L, Ima>(peer).unwrap_or(DEFAULT_MAX_ACK_DELAY);
    let anti_deadlock_space = if handshake_keys.send().is_some() {
        PacketNumberSpaceKind::Handshake
    } else {
        PacketNumberSpaceKind::Initial
    };
    pto.earliest(
        spaces,
        &rtt.estimate(),
        thresholds.granularity(),
        peer_max_ack_delay,
        *confirmation,
        anti_deadlock_space,
    )
}
