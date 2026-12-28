//! Seal the planned packets into an in-progress datagram.

use crate::kind::PathEntryKey;
use bytes::Bytes;

use nitori_driver::need::{Mut, OwnKey, Pos, Ref, View};
use nitori_hetero::sum::Sum;
use sakuya_recovery_v1::{
    congestion::CongestionController,
    pacing::Pacer,
    packet_number_space::{PacketNumberSpaceKind, PacketNumberSpaceState, PacketNumberSpaces},
    send_journals::SendJournals,
};
use sakuya_wire_v1::{connection_id::ConnectionId, role::Role};

use crate::{
    clock::{InstantOf, LinkIdOf},
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, InjectSummary},
    frame_source::{
        HandshakePacket, InitialPacket, OneRttPacket, OneRttProbePacket, PartsFrameSources,
        SettlingProbePacket, ZeroRttPacket, driver::FrameWriteRecorder,
    },
    protocol::{InitialKeysOf, OneRttKeyOf, ProtocolList, VersionOf},
    send_strategy::{
        DatagramFillPlan, FrameSourceSet, PacketOverheads, PlannedPacket, PlannedPacketKind,
        SendIntentsOf,
    },
    share::{LinkPathIdentifierOf, LogicalPathKeys, PathKey},
    v1::{
        Choices, OwnZeroRttKeysOf,
        aead_usage::{AeadUsage, check_keys_without_update},
        common_choices::CommonSide,
        datagram_batch::DatagramWriter,
        events::SealObserver,
        keys::{HandshakeKeys, InitialKeySlot, OneRttKeysOf, OneRttProtection},
        packet_writer::{FILL_TOKEN, PacketWriter},
        send::SendTypes,
        spaces::{SendJournalsOf, driver::PacketNumbers, send_journals_driver::PathSendJournalsOf},
        state_choices::{StateHostChoices, StateMakerChoices, StateSide},
    },
    write::PaddingSummary,
};

use super::{
    SealedPacketOf,
    fill_packet_driver::{WritePacket, fill_from_sources},
    next_fits,
};

type Journal<T, P> =
    <<T as crate::v1::common_choices::V1Choices>::Host as StateHostChoices<T>>::SendJournals<
        FeedbackSummaryOf<T, P>,
        LinkPathIdentifierOf<T, P>,
    >;
type Attempt<'a, T, P> = <Journal<T, P> as SendJournals<
    FeedbackSummaryOf<T, P>,
    InstantOf<T>,
    LinkPathIdentifierOf<T, P>,
>>::Attempt<'a>;
type Writer<'a, T, P, O> = PacketWriter<
    'a,
    Attempt<'a, T, P>,
    <T as crate::v1::state_choices::StateMakerChoices>::Crypto,
    O,
    VersionOf<P>,
    OneRttKeyOf<<T as crate::v1::state_choices::StateMakerChoices>::Crypto, P>,
    PathKey<P>,
>;
type Datagram<'a, T, P, C, O> = DatagramWriter<
    'a,
    SealedPacketOf<T, P>,
    SealedPacketOf<T, P>,
    SealedPacketOf<T, P>,
    C,
    InstantOf<T>,
    O,
>;

/// Frame sources required by all packet kinds in a datagram plan.
pub trait WriteDatagram<T, P, O>:
    for<'d> WritePacket<P, InitialPacket, Writer<'d, T, P, O>>
    + for<'d> WritePacket<P, HandshakePacket, Writer<'d, T, P, O>>
    + for<'d> WritePacket<P, ZeroRttPacket, Writer<'d, T, P, O>>
    + for<'d> WritePacket<P, OneRttPacket, Writer<'d, T, P, O>>
    + for<'d> WritePacket<P, OneRttProbePacket, Writer<'d, T, P, O>>
    + for<'d> WritePacket<P, SettlingProbePacket, Writer<'d, T, P, O>>
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys + FeedbackSummariesOf,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    FeedbackSummaryOf<T, P>: 'static,
    O: SealObserver,
    for<'a> PartsFrameSources<InitialPacket, P>: FrameSourceSet<Item<'a>: Sum>,
    for<'a> PartsFrameSources<HandshakePacket, P>: FrameSourceSet<Item<'a>: Sum>,
    for<'a> PartsFrameSources<ZeroRttPacket, P>: FrameSourceSet<Item<'a>: Sum>,
    for<'a> PartsFrameSources<OneRttPacket, P>: FrameSourceSet<Item<'a>: Sum>,
    for<'a> PartsFrameSources<OneRttProbePacket, P>: FrameSourceSet<Item<'a>: Sum>,
    for<'a> PartsFrameSources<SettlingProbePacket, P>: FrameSourceSet<Item<'a>: Sum>,
{
}

impl<T, P, O, S> WriteDatagram<T, P, O> for S
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys + FeedbackSummariesOf,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    FeedbackSummaryOf<T, P>: 'static,
    O: SealObserver,
    for<'a> PartsFrameSources<InitialPacket, P>: FrameSourceSet<Item<'a>: Sum>,
    for<'a> PartsFrameSources<HandshakePacket, P>: FrameSourceSet<Item<'a>: Sum>,
    for<'a> PartsFrameSources<ZeroRttPacket, P>: FrameSourceSet<Item<'a>: Sum>,
    for<'a> PartsFrameSources<OneRttPacket, P>: FrameSourceSet<Item<'a>: Sum>,
    for<'a> PartsFrameSources<OneRttProbePacket, P>: FrameSourceSet<Item<'a>: Sum>,
    for<'a> PartsFrameSources<SettlingProbePacket, P>: FrameSourceSet<Item<'a>: Sum>,
    S: for<'d> WritePacket<P, InitialPacket, Writer<'d, T, P, O>>
        + for<'d> WritePacket<P, HandshakePacket, Writer<'d, T, P, O>>
        + for<'d> WritePacket<P, ZeroRttPacket, Writer<'d, T, P, O>>
        + for<'d> WritePacket<P, OneRttPacket, Writer<'d, T, P, O>>
        + for<'d> WritePacket<P, OneRttProbePacket, Writer<'d, T, P, O>>
        + for<'d> WritePacket<P, SettlingProbePacket, Writer<'d, T, P, O>>,
{
}

/// Packet state lent to the fill that follows a datagram plan.
pub struct PacketState<'a, T: Choices, P: ProtocolList + LogicalPathKeys + FeedbackSummariesOf>
where
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    FeedbackSummaryOf<T, P>: 'static,
{
    pub(super) path_key: PathKey<P>,
    pub(super) path: LinkPathIdentifierOf<T, P>,
    pub(super) scid: ConnectionId,
    pub(super) initial_token: Bytes,
    pub(super) numbers: &'a mut PacketNumberSpaces<PacketNumberSpaceState>,
    pub(super) initial: &'a InitialKeySlot<InitialKeysOf<T::Crypto, P>>,
    pub(super) handshake: &'a HandshakeKeys<T::Crypto, VersionOf<P>>,
    pub(super) early: &'a OwnZeroRttKeysOf<T, P>,
    pub(super) one_rtt: &'a OneRttKeysOf<T, P>,
    pub(super) journals: &'a mut SendJournalsOf<T, P>,
    pub(super) usage: &'a mut AeadUsage,
    quic_bit: &'a mut crate::protocol::QuicBitState<P>,
}

/// Keys, packet numbers and journals borrowed for the selected fill.
pub type PacketStateNeeds<T, P> = ::nitori_driver::nitori_hetero::List![
    nitori_driver::need::At<PathEntryKey<P>, OwnKey<PathKey<P>>>,
    OwnKey<LinkIdOf<T>>,
    Mut<PacketNumbers>,
    Ref<InitialKeySlot<InitialKeysOf<<T as StateMakerChoices>::Crypto, P>>>,
    Ref<HandshakeKeys<<T as StateMakerChoices>::Crypto, VersionOf<P>>>,
    Ref<OwnZeroRttKeysOf<T, P>>,
    Ref<OneRttKeysOf<T, P>>,
    Mut<PathSendJournalsOf<T, P>>,
    Mut<AeadUsage>,
    Mut<crate::protocol::QuicBitState<P>>,
];

/// Keep the current packet state and the header values fixed for this fill.
pub fn packet_state<'a, T, P, I: Pos>(
    ::nitori_driver::nitori_hetero::list_pat![
        path, link, numbers, initial, handshake, early, one_rtt, journals, usage, quic_bit
    ]: View<'a, PacketStateNeeds<T, P>, I>,
    scid: ConnectionId,
    initial_token: Bytes,
) -> PacketState<'a, T, P>
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys + FeedbackSummariesOf + 'static,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    FeedbackSummaryOf<T, P>: 'static,
{
    let identifier = P::link_path_identifier(&path, &link);
    PacketState {
        path_key: path,
        path: identifier,
        scid,
        initial_token,
        numbers: &mut numbers.0,
        initial,
        handshake,
        early,
        one_rtt,
        journals: &mut journals.spaces,
        usage,
        quic_bit,
    }
}

/// Effects of filling the planned packets, to apply once the writer ends.
#[derive(Clone, Copy, Debug, Default)]
pub struct FilledPackets {
    /// The client sealed its first Handshake packet; retire Initial after
    /// the rest of this fill has released the keys.
    pub discard_initial: bool,
    /// The plan stopped because the next planned packet could not begin.
    pub blocked: bool,
    /// A planned frame did not fit.
    pub unfit: bool,
}

/// Apply a plan in its packet order and oust any unused tail of the plan.
/// Headers and protection remain in this module, and sources write frames
/// only through the space and position given by `fill_from_sources`.
pub fn append_planned_packets<T, P, C, O, Q, Plan, Padding>(
    datagram: &mut Datagram<'_, T, P, C, O>,
    state: PacketState<'_, T, P>,
    plan: &mut Plan,
    sources: &mut Q::Loan<'_>,
    overheads: PacketOverheads,
    pmtu_probe: Option<usize>,
) -> FilledPackets
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + SendIntentsOf,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    P::SendIntents: 'static,
    C: CongestionController<InstantOf<T>> + Pacer<InstantOf<T>>,
    O: SealObserver,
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
    Q: WriteDatagram<T, P, O>,
{
    append_planned_packets_recording::<T, P, C, O, Q, Plan, Padding>(
        datagram, state, plan, sources, overheads, pmtu_probe, None,
    )
}

pub(super) fn append_planned_packets_recording<T, P, C, O, Q, Plan, Padding>(
    datagram: &mut Datagram<'_, T, P, C, O>,
    state: PacketState<'_, T, P>,
    plan: &mut Plan,
    sources: &mut Q::Loan<'_>,
    mut overheads: PacketOverheads,
    pmtu_probe: Option<usize>,
    events: Option<&FrameWriteRecorder>,
) -> FilledPackets
where
    T: Choices,
    P: ProtocolList + LogicalPathKeys + FeedbackSummariesOf + ConnectionErrorsOf + SendIntentsOf,
    VersionOf<P>: sakuya_packet_protection_v1::version::VersionProtection<T::Crypto>,
    OneRttKeyOf<T::Crypto, P>: OneRttProtection<T::Crypto, VersionOf<P>, PathKey<P>>,
    P::SendIntents: 'static,
    C: CongestionController<InstantOf<T>> + Pacer<InstantOf<T>>,
    O: SealObserver,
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
    Q: WriteDatagram<T, P, O>,
{
    if let Some(size) = pmtu_probe {
        datagram.raise_floor(size);
    }
    let mut result = FilledPackets::default();
    let mut leading_probe = pmtu_probe.is_some();
    let mut check_probe = |leads_probe| {
        let allowed = core::mem::replace(&mut leading_probe, false);
        assert_eq!(
            allowed, leads_probe,
            "a datagram size probe must be planned first"
        );
        allowed
    };
    // A packet of keys at their limit is not started, so it follows no other:
    // an Initial packet before it pads the datagram as its last packet.
    let at_limit = |next| check_keys_without_update(next).is_err();
    if state
        .journals
        .handshake
        .as_ref()
        .is_some_and(|journals| at_limit(journals.next_packet_number()))
    {
        overheads.handshake = None;
    }
    if at_limit(state.journals.application_data.next_packet_number()) {
        overheads.zero_rtt = None;
    }
    if state.one_rtt.send().is_some_and(|keys| {
        state
            .usage
            .only_closing_packets_left(keys.generation().aead())
    }) {
        overheads.one_rtt = None;
    }
    let largest = |space| {
        state
            .numbers
            .get(space)
            .and_then(PacketNumberSpaceState::largest_acked)
    };

    macro_rules! fill {
        ($kind:ty, $writer:expr, $cursor:ident, $check:expr) => {{
            let Ok(writer) = $writer else {
                result.blocked = true;
                break;
            };
            fill_from_sources::<P, $kind, _, _, Q>(
                writer.open(),
                &FILL_TOKEN,
                &mut $cursor,
                sources,
                $check,
                events.map(|events| {
                    events.for_packet(<$kind as crate::frame_source::PacketKind>::KIND)
                }),
            )
        }};
    }
    // The keys that are never updated: the next filling closes the connection.
    macro_rules! stop_at_limit {
        ($journals:expr) => {
            if check_keys_without_update($journals.next_packet_number()).is_err() {
                result.blocked = true;
                break;
            }
        };
    }
    macro_rules! select {
        ($kind:expr) => {
            |version: VersionOf<P>| {
                crate::protocol::QuicBitSpec::fixed_bit(
                    &mut state.quic_bit.0,
                    crate::protocol::QuicBitContext {
                        kind: $kind,
                        closing: false,
                        role: <T::Side as crate::v1::common_choices::CommonSide>::ROLE,
                        path: &state.path_key,
                        version: sakuya_wire_v1::header::LongHeaderVersion::version(version),
                    },
                )
            }
        };
    }
    macro_rules! short {
        ($planned:expr,$kind:ty, $cursor:ident, $check:expr) => {{
            let Some(keys) = state.one_rtt.send() else {
                result.blocked = true;
                break;
            };
            if state
                .usage
                .only_closing_packets_left(keys.generation().aead())
            {
                result.blocked = true;
                break;
            }
            let attempt = state
                .journals
                .application_data
                .start_attempt(state.path.clone());
            let Ok(mut writer) = datagram.start_one_rtt_packet_for_selecting(
                select!($planned),
                attempt,
                keys,
                state.usage,
                state.path_key.clone(),
                largest(PacketNumberSpaceKind::ApplicationData),
            ) else {
                result.blocked = true;
                break;
            };
            if pmtu_probe.is_some() {
                writer.mark_pmtu_probe();
            }
            fill_from_sources::<P, $kind, _, _, Q>(
                writer.open(),
                &FILL_TOKEN,
                &mut $cursor,
                sources,
                $check,
                events.map(|events| {
                    events.for_packet(<$kind as crate::frame_source::PacketKind>::KIND)
                }),
            )
        }};
    }

    loop {
        let Some(packet) = plan.next_packet() else {
            break;
        };
        let kind = packet.kind();
        let (supplied, items) = {
            let packet = packet;
            match packet {
                PlannedPacket::Initial(mut cursor) => {
                    let keys = (!result.discard_initial)
                        .then(|| state.initial.send_keys())
                        .flatten();
                    let (Some(keys), Some(journals)) = (keys, state.journals.initial.as_mut())
                    else {
                        result.blocked = true;
                        break;
                    };
                    stop_at_limit!(journals);
                    let attempt = journals.start_attempt(state.path.clone());
                    fill!(
                        InitialPacket,
                        datagram.start_initial_packet_for_selecting(
                            select!(kind),
                            attempt,
                            keys,
                            largest(PacketNumberSpaceKind::Initial),
                            state.scid,
                            state.initial_token.clone()
                        ),
                        cursor,
                        |_| false
                    )
                }
                PlannedPacket::Handshake(mut cursor) => {
                    let (Some(keys), Some(journals)) =
                        (state.handshake.send(), state.journals.handshake.as_mut())
                    else {
                        result.blocked = true;
                        break;
                    };
                    stop_at_limit!(journals);
                    let attempt = journals.start_attempt(state.path.clone());
                    fill!(
                        HandshakePacket,
                        datagram.start_handshake_packet_for_selecting(
                            select!(kind),
                            attempt,
                            keys,
                            largest(PacketNumberSpaceKind::Handshake),
                            state.scid
                        ),
                        cursor,
                        |_| false
                    )
                }
                PlannedPacket::ZeroRtt(mut cursor) => {
                    let Some(keys) = <T::Side as StateSide>::zero_rtt_send_keys(state.early) else {
                        result.blocked = true;
                        break;
                    };
                    stop_at_limit!(state.journals.application_data);
                    let attempt = state
                        .journals
                        .application_data
                        .start_attempt(state.path.clone());
                    fill!(
                        ZeroRttPacket,
                        datagram.start_zero_rtt_packet_for_selecting(
                            select!(kind),
                            attempt,
                            keys,
                            largest(PacketNumberSpaceKind::ApplicationData),
                            state.scid
                        ),
                        cursor,
                        |_| false
                    )
                }
                PlannedPacket::OneRtt(mut cursor) => {
                    short!(kind, OneRttPacket, cursor, &mut check_probe)
                }
                PlannedPacket::OneRttProbe(mut cursor) => {
                    short!(kind, OneRttProbePacket, cursor, |_| false)
                }
                PlannedPacket::SettlingProbe(mut cursor) => {
                    short!(kind, SettlingProbePacket, cursor, |_| false)
                }
            }
        };
        result.unfit |= items.unfit;
        let more = !items.held_place
            && plan
                .peek_next_packet()
                .is_some_and(|next| next_fits(&next, &supplied, &overheads, &FILL_TOKEN));
        supplied.conclude(&FILL_TOKEN, more);
        if kind == PlannedPacketKind::Handshake
            && <T::Side as CommonSide>::ROLE == Role::Client
            && datagram.carries(PacketNumberSpaceKind::Handshake)
            && !result.discard_initial
            && state.initial.send_keys().is_some()
        {
            result.discard_initial = true;
            datagram.keep_initial_packets();
            overheads.initial = None;
        }
        if !more {
            break;
        }
    }
    // An acknowledgment can arrive before the link reports that it took the
    // datagram, so its packets count as sent from here on.
    for space in PacketNumberSpaceKind::ALL {
        if datagram.carries(space)
            && let Some(numbers) = state.numbers.get_mut(space)
        {
            numbers.marked_sent(datagram.marking());
        }
    }
    result
}
