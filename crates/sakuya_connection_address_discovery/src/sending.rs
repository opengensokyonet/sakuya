//! The OBSERVED_ADDRESS frames that a link path sends.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{BranchOwner, Contribute, DispatchBranch, EachRun},
    need::{At, Mut, Pos, Ref, View},
    nitori_hetero::{List, list_pat},
};
use sakuya_connection::{
    clock::ConnectionChoices,
    feedback::InjectSummary,
    frame_source::{
        FrameSource, FrameSourceItemsOf, FrameSourceKind, FrameSourcePart, PacketKind,
        driver::{FrameWriters, PacketForFrameSource},
    },
    kind::PathEntryKey,
    part::PartPosition,
    send_strategy::{
        DriverContent, MinimumLengths, PlannedPacketKind, SendIntent, SendIntentPart,
        SendIntentsOf,
        ranked::{RankedIntent, SendPriority, SendRank},
    },
    share::{LogicalPathKeys, PathKey},
    v1::{
        Choices,
        link::LinkClone,
        packet_service::{Application, frame::WriteWith},
        send::{
            ExtensionWriterLoan, GatherPaths, SendPaths, SendingPath,
            pending_driver::{DriverContents, GatherWriterContent},
        },
    },
    write::{ClassOfSource, OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_var_int::VarInt;
use sakuya_wire::parts::{Alternative, In, Sum1};
use sakuya_wire_address_discovery::ObservedAddressFrame;
use sakuya_wire_v1::frame::write::InFlightClass;

use crate::{
    Part,
    driver_state::{AddressDiscoveryState, AddressDiscoveryStateOf},
};

/// The intent to send an OBSERVED_ADDRESS frame on the link path it is
/// about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedAddressIntent(ObservedAddressFrame);

/// Which report an OBSERVED_ADDRESS frame in a packet was, by its sequence
/// number, which no other report of the connection has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedAddressSummary {
    sequence_number: VarInt,
}

impl ObservedAddressSummary {
    pub(crate) const fn sequence_number(self) -> VarInt {
        self.sequence_number
    }
}

impl SendIntent for ObservedAddressIntent {
    type SourceKey = VarInt;
    type Class = InFlightClass;

    fn source_key(&self) -> VarInt {
        self.0.sequence_number().get()
    }

    fn min_lengths(&self) -> MinimumLengths {
        let length = self.0.encoded_len();
        MinimumLengths {
            with_length: length,
            as_last: length,
        }
    }
}

impl RankedIntent for ObservedAddressIntent {
    fn rank(&self) -> SendRank {
        SendRank {
            priority: SendPriority::Control,
            holds_place: true,
        }
    }
}

/// The kind of the extension's frame source.
pub enum ObservedAddressFrames {}

impl FrameSourceKind for ObservedAddressFrames {
    type Item<'a> = &'a ObservedAddressIntent;
    type Summary<I> = ObservedAddressSummary;
}

impl SendIntentPart for Part {
    type SendIntents = Sum1<ObservedAddressIntent>;
    type FrameSources = List![ObservedAddressFrames];
}

/// OBSERVED_ADDRESS is a probing frame, so a candidate sends it too.
impl<K: PacketKind> FrameSourcePart<K> for Part {
    fn item(intent: &Self::SendIntents) -> Option<FrameSourceItemsOf<'_, Self>> {
        matches!(
            K::KIND,
            PlannedPacketKind::OneRtt | PlannedPacketKind::OneRttProbe
        )
        .then(|| match intent {
            Sum1::V0(intent) => Sum1::V0(intent),
            Sum1::Next(never) => match *never {},
        })
    }
}

/// Read the report due on a link path for its planner.
pub struct GatherReports<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Contribute<DriverContents> for GatherReports<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    type Needs = List![
        Ref<AddressDiscoveryStateOf<T, P>>,
        At<
            LinkClone<<T as ConnectionChoices>::Link>,
            Ref<LinkClone<<T as ConnectionChoices>::Link>>,
        >,
        Ref<PathEntryKey<P>>,
    ];
}

type PartIndex<P> = <P as PartPosition<Part>>::Index;

fn gather<K, L, Id, J, Index>(
    state: &AddressDiscoveryState<K, L, Id>,
    path: &K,
    link: &L,
    out: &mut DriverContent<J>,
) where
    K: PartialEq,
    L: PartialEq,
    J: Alternative<Sum1<ObservedAddressIntent>, Index>,
{
    if let Some(frame) = state.link_paths.due(|own| own == path, link) {
        out.intents
            .push(J::inject(Sum1::V0(ObservedAddressIntent(frame))));
    }
}

impl<T, P, J> EachRun<DriverContents, DriverContent<J>> for GatherReports<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartPosition<Part> + SendIntentsOf<SendIntents = J> + 'static,
    J: Alternative<Sum1<ObservedAddressIntent>, PartIndex<P>>,
{
    fn each_run<I: Pos>(
        list_pat![state, link, path]: View<'_, Self::Needs, I>,
        out: &mut DriverContent<J>,
    ) {
        gather::<_, _, _, J, PartIndex<P>>(state, &path.0, link.id(), out);
    }
}

// Both planning and writing borrow the carrier from the sender's path loan.
type Slot<'a, T, P> = List![&'a mut AddressDiscoveryStateOf<T, P>];

impl<T, P, J> GatherWriterContent<Slot<'_, T, P>, GatherPaths<'_, T, P>, J> for GatherReports<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartPosition<Part> + SendIntentsOf<SendIntents = J>,
    J: Alternative<Sum1<ObservedAddressIntent>, PartIndex<P>>,
{
    fn gather_writer_content(
        list_pat![state]: &Slot<'_, T, P>,
        paths: &GatherPaths<'_, T, P>,
        out: &mut DriverContent<J>,
    ) {
        if let Some(link) = paths.others.carrier() {
            gather::<_, _, _, J, PartIndex<P>>(state, paths.own_key, link, out);
        }
    }
}

/// Write the report due on the link path that sends the packet.
pub struct WriteReports<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> BranchOwner for WriteReports<T, P> {
    type Part = Part;
}

#[nitori_driver::export_needs(export)]
impl<T, P> Contribute<FrameWriters> for WriteReports<T, P>
where
    T: Choices,
    P: LogicalPathKeys + 'static,
{
    type Needs = List![Mut<AddressDiscoveryStateOf<T, P>>];
}

struct Reports<'a, K: 'static, L: 'static, Id: 'static> {
    state: &'a mut AddressDiscoveryState<K, L, Id>,
    path: SendingPath<'a, K>,
    link: &'a L,
}

impl<K: PartialEq, L: PartialEq, Id> FrameSource for Reports<'_, K, L, Id> {
    type Summary = ObservedAddressSummary;
    type Class = InFlightClass;
    type Item<'a> = &'a ObservedAddressIntent;

    fn supply<W, Position, Index>(
        &mut self,
        &ObservedAddressIntent(frame): &ObservedAddressIntent,
        mut packet: OpenPacket<W, InFlightClass, Position>,
    ) -> Supplied<W, InFlightClass, Position>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<Self::Summary, Index>,
        Position: PacketPosition,
    {
        let link_paths = &mut self.state.link_paths;
        // The report may have changed since the packet was planned.
        let is_due = link_paths.due(|path| self.path.is(path), self.link) == Some(frame);
        if is_due && frame.encoded_len() <= packet.remaining() {
            let sequence_number = frame.sequence_number().get();
            let summary =
                <SummaryOf<W>>::inject_summary(ObservedAddressSummary { sequence_number });
            if packet.write_frame(frame, summary).is_ok() {
                link_paths.written(sequence_number);
            }
        }
        Supplied::Open(packet)
    }

    // What became of a report comes through the frame feedback.
    fn delivered(&mut self, _: PacketNumberSpaceKind, _: Self::Summary) {}

    fn lost(&mut self, _: PacketNumberSpaceKind, _: &Self::Summary) {}
}

impl<'loan, 'slot, T, P, W, Position, Pub, A, D>
    WriteWith<
        Application<A, D>,
        ExtensionWriterLoan<'loan, Pub, Slot<'slot, T, P>, SendPaths<'loan, T, P>, PathKey<P>>,
        FrameSourceItemsOf<'_, Part>,
        PacketForFrameSource<'_, W, Position>,
        Supplied<W, ClassOfSource, Position>,
    > for WriteReports<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartPosition<Part> + 'static,
    W: PacketWriting,
    SummaryOf<W>: InjectSummary<ObservedAddressSummary, (PartIndex<P>, In<0>)>,
    Position: PacketPosition,
{
    fn write_with(
        loan: &mut ExtensionWriterLoan<
            'loan,
            Pub,
            Slot<'slot, T, P>,
            SendPaths<'loan, T, P>,
            PathKey<P>,
        >,
        _: &mut Application<A, D>,
        item: FrameSourceItemsOf<'_, Part>,
        packet: PacketForFrameSource<'_, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position> {
        Self::run(loan, item, packet)
    }
}

impl<'loan, 'slot, T, P, W, Position, Pub>
    DispatchBranch<
        ExtensionWriterLoan<'loan, Pub, Slot<'slot, T, P>, SendPaths<'loan, T, P>, PathKey<P>>,
        FrameSourceItemsOf<'_, Part>,
        PacketForFrameSource<'_, W, Position>,
        Supplied<W, ClassOfSource, Position>,
    > for WriteReports<T, P>
where
    T: Choices,
    P: LogicalPathKeys + PartPosition<Part> + 'static,
    W: PacketWriting,
    SummaryOf<W>: InjectSummary<ObservedAddressSummary, (PartIndex<P>, In<0>)>,
    Position: PacketPosition,
{
    fn run(
        loan: &mut ExtensionWriterLoan<
            'loan,
            Pub,
            Slot<'slot, T, P>,
            SendPaths<'loan, T, P>,
            PathKey<P>,
        >,
        item: FrameSourceItemsOf<'_, Part>,
        packet: PacketForFrameSource<'_, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position> {
        let list_pat![state] = &mut *loan.slot;
        let Some(link) = loan.paths.others.carrier() else {
            return packet.unchanged();
        };
        let path = loan.sending;
        match item {
            Sum1::V0(intent) => packet
                .supply::<_, (PartIndex<P>, In<0>)>(&mut Reports { state, path, link }, intent),
            Sum1::Next(never) => match never {},
        }
    }
}
