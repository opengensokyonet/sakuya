//! Read the current path table while planning and again when filling a packet.

use crate::{
    MultipathChoices, Part,
    abandonment::{LocalAbandonRecord, PathAbandonWritten},
    frames::{
        PathSummary,
        control::{
            PathAckFrames, PathAckIntent, PathConnectionIdIntent, PathControlFrames,
            PathControlIntent, PathControlSource, PathControlSummary, PathNewConnectionIdFrames,
            PathRetireConnectionIdFrames,
        },
    },
    paths::{PathAdmissions, budget::PathLimitPolicy},
    preparation::{PathTable, PathTableOf},
};
use core::marker::PhantomData;
use nitori_driver::{
    capability::{BranchOwner, Contribute, DispatchBranch, EachRun},
    need::{At, Defer, Deferring, Members, Mut, Pos, Ref, Under, View},
    nitori_hetero::{List, list_pat},
    react::{Deferred, ReactionPoint},
};
use sakuya_connection::{
    clock::InstantOf,
    connection_id::{
        local::{NewConnectionIdSummary, PendingNewConnectionIds},
        sequence_map::PendingRetireConnectionIds,
    },
    feedback::InjectSummary,
    frame_source::{
        FrameSourceItemsOf, FrameSourcePart, PacketKind,
        driver::{FrameWriters, PacketForFrameSource},
    },
    kind::LogicalPathAdmissions,
    part::{BasePartIndex, PartPosition},
    send_strategy::{DriverContent, PlannedPacketKind, SendIntentPart, SendIntentsOf},
    share::LogicalPathKeys,
    v1::{
        Choices, DestinationConnectionIdStrategyOf, LocalConnectionIdStrategyOf,
        close_request::DatagramAcceptance,
        confirmation::HandshakeConfirmation,
        feedback::AckSummary,
        packet_service::{Application, frame::WriteWith},
        send::{
            ExtensionWriterLoan, GatherPaths, RetireConnectionIdSummary, SendIntents, SendPaths,
            pending_driver::{DriverContents, GatherWriterContent},
        },
        sending::send_path::ExtraMembers,
    },
    write::{ClassOfSource, PacketPosition, PacketWriting, SummaryOf, Supplied},
};
use sakuya_wire::parts::{Alternative, In, Sum3, Sum4};
use sakuya_wire_multipath::path_id::PathId;

/// Wake waiting senders when a control frame becomes pending.
#[derive(nitori_driver::id::Numbered)]
pub struct PathControlPending;

impl ReactionPoint for PathControlPending {
    type Payload<'a> = ();
    type Timing = Deferred;
}

/// A newly advertised limit may allow another preparation after this loan.
#[derive(nitori_driver::id::Numbered)]
pub struct PathLimitSent;

impl ReactionPoint for PathLimitSent {
    type Payload<'a> = ();
    type Timing = Deferred;
}

pub(crate) mod targets;

pub use targets::WakeCarriers;

type Intents = Sum3<PathControlIntent, PathAckIntent, PathConnectionIdIntent>;
type Items<'a> = FrameSourceItemsOf<'a, Part>;

impl SendIntentPart for Part {
    type SendIntents = Intents;
    type FrameSources = List![
        PathControlFrames,
        PathAckFrames,
        PathNewConnectionIdFrames,
        PathRetireConnectionIdFrames,
    ];
}

impl<K: PacketKind> FrameSourcePart<K> for Part {
    fn item(intent: &Intents) -> Option<FrameSourceItemsOf<'_, Self>> {
        (K::KIND == PlannedPacketKind::OneRtt).then(|| targets::intent_item(intent))
    }
}

type Slot<'a, T, P> = List![
    Option<&'a mut PathTableOf<T>>,
    Option<&'a mut LogicalPathAdmissions<P>>,
    List![
        Deferring<'a, PathLimitSent>,
        Deferring<'a, PathAbandonWritten>,
    ],
    ExtraMembers<'a, LocalAbandonRecord>,
];

/// Read the pending controls for the planner, including while the writer is borrowed.
pub struct GatherPathControl<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Contribute<DriverContents> for GatherPathControl<T, P>
where
    T: Choices<Host: MultipathChoices>,
{
    type Needs = List![
        Under<DatagramAcceptance, Ref<PathTableOf<T>>>,
        Under<DatagramAcceptance, Ref<LocalAbandonRecord>>,
    ];
}

impl<T, P, J> EachRun<DriverContents, DriverContent<J>> for GatherPathControl<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: PartPosition<Part> + SendIntentsOf<SendIntents = J>,
    J: Alternative<Intents, <P as PartPosition<Part>>::Index>,
{
    fn each_run<I: Pos>(
        list_pat![tables, abandons]: View<'_, Self::Needs, I>,
        out: &mut DriverContent<J>,
    ) {
        let Some((_, table)) = tables.iter().next() else {
            return;
        };
        gather::<_, _, <P as PartPosition<Part>>::Index>(
            table,
            |f| {
                for (_, abandon) in abandons.iter() {
                    f(abandon);
                }
            },
            out,
        );
    }
}

// Each path entry's local abandonment may supply a pending PATH_ABANDON,
// whichever path the datagram is for (RFC 10069 §3.4). A frame naming a
// path ID above the peer's limit waits for a MAX_PATH_ID covering it (§4).
fn gather<F: PathLimitPolicy, J: Alternative<Intents, Idx>, Idx>(
    table: &PathTable<F>,
    abandons: impl FnOnce(&mut dyn FnMut(&LocalAbandonRecord)),
    out: &mut DriverContent<J>,
) {
    let Some(paths) = table.paths() else {
        return;
    };
    abandons(&mut |abandon| {
        if let Some(frame) = abandon.pending()
            && paths.peer_allows(frame.path_id().get())
        {
            out.intents
                .push(J::inject(Sum3::V0(PathControlIntent::PathAbandon(frame))));
        }
    });
    for frame in paths
        .pending_first_ids()
        .filter(|frame| paths.peer_allows(frame.path_id().get()))
    {
        out.intents
            .push(J::inject(Sum3::V0(PathControlIntent::PathCidsBlocked(
                frame,
            ))));
    }
    // A status names its path but travels on any path (RFC 10069 §4.3).
    // Only a prepared or open path has one pending, and a path is prepared
    // under the peer's limit, which never falls: the peer allows its ID.
    for status in paths.pending_path_statuses() {
        out.intents.push(J::inject(Sum3::V0(status.intent())));
    }
    if let Some(frame) = paths.pending_paths_blocked() {
        out.intents
            .push(J::inject(Sum3::V0(PathControlIntent::PathsBlocked(frame))));
    }
    if let Some(frame) = paths.pending_max_path_id() {
        out.intents
            .push(J::inject(Sum3::V0(PathControlIntent::MaxPathId(frame))));
    }
}

impl<T, P, J> GatherWriterContent<Slot<'_, T, P>, GatherPaths<'_, T, P>, J>
    for GatherPathControl<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys<Key = PathId> + PartPosition<Part> + SendIntentsOf<SendIntents = J>,
    J: Alternative<Intents, <P as PartPosition<Part>>::Index>
        + Alternative<SendIntents, BasePartIndex>,
    LocalConnectionIdStrategyOf<T>: PendingNewConnectionIds,
    DestinationConnectionIdStrategyOf<T>: PendingRetireConnectionIds,
{
    fn gather_writer_content(
        slot: &Slot<'_, T, P>,
        paths: &GatherPaths<'_, T, P>,
        out: &mut DriverContent<J>,
    ) {
        let list_pat![table, _, _, abandons] = slot;
        let Some(table) = table.as_deref() else {
            return;
        };
        gather::<_, _, <P as PartPosition<Part>>::Index>(table, |f| abandons.for_each(f), out);
        // Before the negotiation, no path but the initial one exists.
        if let Some(table) = table.paths() {
            out.preference = targets::preference_of(table, *paths.own_key);
            // The handshake has concluded once it is confirmed: the peer
            // then knows the negotiation too (RFC 10069 §2.3).
            if paths.confirmation == HandshakeConfirmation::Confirmed {
                targets::gather_own::<T, P, J, <P as PartPosition<Part>>::Index>(table, paths, out);
            }
            targets::gather_targets::<T, P, J, <P as PartPosition<Part>>::Index>(
                table,
                &paths.others,
                out,
            );
        }
    }
}

/// Write planned controls from the current connection table.
pub struct WritePathControl<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> BranchOwner for WritePathControl<T, P> {
    type Part = Part;
}

#[nitori_driver::export_needs(export)]
impl<T, P> Contribute<FrameWriters> for WritePathControl<T, P>
where
    T: Choices<Host: MultipathChoices>,
    P: LogicalPathKeys + 'static,
{
    // An `At` holding the `Under` would not lend beside the sender's
    // exclusive borrows.
    type Needs = List![
        Under<DatagramAcceptance, Mut<PathTableOf<T>>>,
        Under<DatagramAcceptance, Mut<LogicalPathAdmissions<P>>>,
        At<
            DatagramAcceptance,
            List![
                Defer<PathLimitSent>,
                Defer<PathAbandonWritten>,
            ],
        >,
        Under<DatagramAcceptance, List![Mut<LocalAbandonRecord>]>,
    ];
}

type Index<P> = <P as PartPosition<Part>>::Index;

// Keep the original extension slot, path columns and packet recorder.
impl<T, P, S, D, Loan, Item, Packet, Output>
    WriteWith<Application<S, D>, Loan, Item, Packet, Output> for WritePathControl<T, P>
where
    Self: DispatchBranch<Loan, Item, Packet, Output>,
{
    fn write_with(
        loan: &mut Loan,
        _: &mut Application<S, D>,
        item: Item,
        packet: Packet,
    ) -> Output {
        <Self as DispatchBranch<Loan, Item, Packet, Output>>::run(loan, item, packet)
    }
}

impl<'slot, 'loan, T, P, W, Position, Pub>
    DispatchBranch<
        ExtensionWriterLoan<'loan, Pub, Slot<'slot, T, P>, SendPaths<'loan, T, P>, PathId>,
        FrameSourceItemsOf<'_, Part>,
        PacketForFrameSource<'_, W, Position>,
        Supplied<W, ClassOfSource, Position>,
    > for WritePathControl<T, P>
where
    T: Choices<Host: MultipathChoices, Clock: 'static>,
    P: LogicalPathKeys<Key = PathId, Admission = PathAdmissions> + PartPosition<Part> + 'static,
    LocalConnectionIdStrategyOf<T>: PendingNewConnectionIds,
    DestinationConnectionIdStrategyOf<T>: PendingRetireConnectionIds,
    W: PacketWriting,
    SummaryOf<W>: InjectSummary<PathControlSummary, (Index<P>, In<0>)>
        + InjectSummary<PathSummary<AckSummary<InstantOf<T>>>, (Index<P>, In<1>)>
        + InjectSummary<PathSummary<NewConnectionIdSummary>, (Index<P>, In<2>)>
        + InjectSummary<PathSummary<RetireConnectionIdSummary>, (Index<P>, In<3>)>,
    Position: PacketPosition,
{
    fn run(
        loan: &mut ExtensionWriterLoan<
            'loan,
            Pub,
            Slot<'slot, T, P>,
            SendPaths<'loan, T, P>,
            PathId,
        >,
        item: FrameSourceItemsOf<'_, Part>,
        packet: PacketForFrameSource<'_, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position> {
        // Only a negotiated table gathers the intents of paths.
        let list_pat![table, _, _, _] = &*loan.slot;
        let negotiated = table.as_deref().and_then(PathTable::paths);
        let intent = match item {
            Sum4::V0(intent) => intent,
            Sum4::V1(ack) => {
                return targets::write_ack::<T, P, W, Position, (Index<P>, In<1>)>(
                    &mut loan.paths,
                    loan.sending,
                    ack,
                    packet,
                );
            }
            Sum4::V2(target) => {
                let Some(table) = negotiated else {
                    return packet.unchanged();
                };
                return targets::write_new_id::<T, P, W, Position, (Index<P>, In<2>)>(
                    table,
                    &mut loan.paths,
                    loan.sending,
                    target,
                    packet,
                );
            }
            Sum4::V3(target) => {
                let Some(table) = negotiated else {
                    return packet.unchanged();
                };
                return targets::write_retire_id::<T, P, W, Position, (Index<P>, In<3>)>(
                    table,
                    &mut loan.paths,
                    loan.sending,
                    target,
                    packet,
                );
            }
            Sum4::Next(never) => match never {},
        };
        let list_pat![table, permissions, list_pat![sent, written], abandons] = &mut *loan.slot;
        let (Some(paths), Some(permissions)) = (
            table.as_deref_mut().and_then(PathTable::paths_mut),
            permissions.as_deref_mut(),
        ) else {
            return packet.unchanged();
        };
        let sending = loan.sending;
        let written = *written;
        let before = paths.local_limit();
        let supplied = packet.supply::<_, (Index<P>, In<0>)>(
            &mut PathControlSource {
                paths,
                admissions: &mut permissions.paths,
                abandons: abandons.reborrow(),
                // The datagram carrying the frame is the abandoned path's
                // last (RFC 10069 §3.4); its send side ends after this loan.
                stop: |path: PathId| {
                    sending.end(&path);
                    written.defer();
                },
            },
            intent,
        );
        if paths.local_limit() > before {
            sent.defer();
        }
        supplied
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::budget::{OnePathAtATime, PathBudget};
    use core::num::NonZeroU64;
    use sakuya_connection::frame_source::{
        HandshakePacket, InitialPacket, OneRttPacket, OneRttProbePacket, SettlingProbePacket,
        ZeroRttPacket,
    };
    use sakuya_wire::parts::Sum1;
    use sakuya_wire_multipath::transport_parameter::InitialMaxPathId;
    use sakuya_wire_v1::connection_id::ConnectionId;

    #[test]
    fn regathering_observes_the_current_limit_once_and_only_for_active_one_rtt() {
        let initial = Some(InitialMaxPathId::new(PathId::ZERO));
        let budget = PathBudget::new(NonZeroU64::new(3).unwrap(), initial).unwrap();
        let mut table = PathTable::<_>::new_negotiating(Some(budget), OnePathAtATime);
        let mut out = DriverContent::<Sum1<Intents>>::new();
        let read = |table: &PathTable<OnePathAtATime>, out: &mut DriverContent<Sum1<Intents>>| {
            out.clear();
            gather::<_, _, In<0>>(table, |_| {}, out);
        };
        read(&table, &mut out);
        assert!(out.intents.is_empty());
        let id = ConnectionId::new(b"cid").unwrap();
        table.negotiate(initial, initial, id, id).unwrap();
        read(&table, &mut out);
        assert!(out.intents.is_empty());
        let paths = table.paths_mut().unwrap();
        assert!(paths.local_open_blocked());
        let first = paths.pending_max_path_id().unwrap();
        read(&table, &mut out);
        let [Sum1::V0(intent)] = out.intents.as_slice() else {
            panic!()
        };
        assert_eq!(*intent, Sum3::V0(PathControlIntent::MaxPathId(first)));
        assert!(<Part as FrameSourcePart<OneRttPacket>>::item(intent).is_some());
        assert!(<Part as FrameSourcePart<InitialPacket>>::item(intent).is_none());
        assert!(<Part as FrameSourcePart<HandshakePacket>>::item(intent).is_none());
        assert!(<Part as FrameSourcePart<ZeroRttPacket>>::item(intent).is_none());
        assert!(<Part as FrameSourcePart<OneRttProbePacket>>::item(intent).is_none());
        assert!(<Part as FrameSourcePart<SettlingProbePacket>>::item(intent).is_none());

        let paths = table.paths_mut().unwrap();
        paths.sent_max_path_id(&first);
        read(&table, &mut out);
        assert!(out.intents.is_empty());
        let paths = table.paths_mut().unwrap();
        paths.lost_max_path_id(first.maximum_path_id().get());
        assert!(paths.local_open_blocked());
        let next = paths.pending_max_path_id().unwrap();
        assert!(next.maximum_path_id().get() > first.maximum_path_id().get());
        read(&table, &mut out);
        assert_eq!(
            out.intents,
            [Sum1::V0(Sum3::V0(PathControlIntent::MaxPathId(next)))]
        );
    }

    #[test]
    fn a_pending_status_is_gathered_as_its_frame_and_only_rides_one_rtt() {
        use crate::paths::PathStatus;
        use sakuya_var_int::VarInt;
        let limit = Some(InitialMaxPathId::new(PathId::new(1)));
        let budget = PathBudget::new(NonZeroU64::new(2).unwrap(), limit).unwrap();
        let mut table = PathTable::<_>::new_negotiating(Some(budget), OnePathAtATime);
        let id = ConnectionId::new(b"cid").unwrap();
        table.negotiate(limit, limit, id, id).unwrap();
        let mut out = DriverContent::<Sum1<Intents>>::new();
        let read = |table: &PathTable<OnePathAtATime>, out: &mut DriverContent<Sum1<Intents>>| {
            out.clear();
            gather::<_, _, In<0>>(table, |_| {}, out);
        };
        let paths = table.paths_mut().unwrap();
        let path = paths
            .prepare_next(
                HandshakeConfirmation::Confirmed,
                PathId::MAX,
                &mut PathAdmissions::default(),
                |_| Ok::<_, !>(()),
            )
            .unwrap()
            .unwrap();
        read(&table, &mut out);
        assert!(out.intents.is_empty());
        table
            .paths_mut()
            .unwrap()
            .set_local_status(path, PathStatus::Backup);
        read(&table, &mut out);
        let [Sum1::V0(intent)] = out.intents.as_slice() else {
            panic!()
        };
        let Sum3::V0(PathControlIntent::PathStatusBackup(frame)) = *intent else {
            panic!()
        };
        assert_eq!(frame.path_id().get(), path);
        assert_eq!(frame.path_status_sequence_number().get(), VarInt::ZERO);
        assert!(<Part as FrameSourcePart<OneRttPacket>>::item(intent).is_some());
        assert!(<Part as FrameSourcePart<InitialPacket>>::item(intent).is_none());
        assert!(<Part as FrameSourcePart<HandshakePacket>>::item(intent).is_none());
        assert!(<Part as FrameSourcePart<ZeroRttPacket>>::item(intent).is_none());
        assert!(<Part as FrameSourcePart<OneRttProbePacket>>::item(intent).is_none());
        assert!(<Part as FrameSourcePart<SettlingProbePacket>>::item(intent).is_none());
    }
}
