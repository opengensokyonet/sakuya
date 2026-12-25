//! Supply a planned DATAGRAM from the driver's current established layer.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{BranchOwner, Contribute, DispatchBranch},
    need::{Mut, Under},
};
use sakuya_connection::{
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, InjectSummary},
    frame_source::{
        FrameSource, FrameSourceItemsOf,
        driver::{FrameWriters, PacketForFrameSource},
    },
    v1::{
        Choices, CloseCauseOf,
        close_request::DatagramAcceptance,
        packet_service::{Application, frame::WriteWith},
        send::{ExtensionWriterLoan, SendTypes},
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendDestinationOf,
            SendStrategyPublisher, StrategyPublisherFor,
        },
    },
    write::{ClassOfSource, OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_wire::parts::Sum1;
use sakuya_wire_v1::frame::write::InFlightClass;

use crate::{
    DatagramChoices, DatagramIntent, DatagramQueues, DatagramQueuesFamilyOf, DatagramSide, Part,
    Urgency,
    access::{Access, InDriver},
    control::PlacementOf,
    send::DatagramSummary,
};

use super::{DriverDatagramQueuesOf, Queues};

type LayerQueues<T, P> = DriverDatagramQueuesOf<T, P>;
type Publisher<T, P> = SendStrategyPublisher<PublisherOf<T, P>>;

/// The DATAGRAM frame-writing contribution. The composition infers the
/// positions of its intent and frame summary.
#[allow(clippy::type_complexity)]
pub struct WriteDatagram<T, P, I, S>(PhantomData<fn() -> (T, P, I, S)>);

/// Bind the datagram intent and summary to their slots in a composition.
pub const fn infer_datagram_writer<T, P, I, S>() -> WriteDatagram<T, P, I, S>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + FeedbackSummariesOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: StrategyPublisherFor<DatagramIntent<Urgency>, I, SendDestinationOf<T, P>>,
    FeedbackSummaryOf<T, P>: InjectSummary<DatagramSummary, S>,
{
    WriteDatagram(PhantomData)
}

/// The current queues and planner publisher lent to write a DATAGRAM.
pub struct DatagramWriter<'t, T, P, I, S, Q = crate::DatagramQueuesOf<T, P>>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
{
    pub(crate) queues: Option<&'t mut Q>,
    pub(crate) publisher: &'t mut Publisher<T, P>,
    pub(crate) positions: PhantomData<fn() -> (I, S)>,
}

#[nitori_driver::export_needs(export)]
impl<T, P, I, S> Contribute<FrameWriters> for WriteDatagram<T, P, I, S>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>:
        crate::control::Control<CloseCauseOf<T, P>, SendTypes<T, P>, PlacementOf<T>> + 'static,
    PublisherOf<T, P>: 'static,
{
    // Both writers use the publisher from the v1 contribution. Nitori accepts
    // one contribution per loan, so the native sender borrows this queue directly
    // through its `[write ...]` need instead of borrowing a second contribution.
    type Needs = Under<DatagramAcceptance, Mut<DriverDatagramQueuesOf<T, P>>>;
}

impl<T, P, I, S, Q> FrameSource for DatagramWriter<'_, T, P, I, S, Q>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Q: DatagramQueues<CloseCauseOf<T, P>, SendTypes<T, P>>,
    PublisherOf<T, P>: StrategyPublisherFor<DatagramIntent<Urgency>, I, SendDestinationOf<T, P>>,
{
    type Summary = DatagramSummary;
    type Class = InFlightClass;
    type Item<'a> = &'a DatagramIntent<Urgency>;

    fn supply<W, Position, J>(
        &mut self,
        intent: &DatagramIntent<Urgency>,
        packet: OpenPacket<W, InFlightClass, Position>,
    ) -> Supplied<W, InFlightClass, Position>
    where
        W: PacketWriting,
        Position: PacketPosition,
        SummaryOf<W>: InjectSummary<DatagramSummary, J>,
    {
        match self.queues.as_deref_mut() {
            Some(queues) => queues.supply_datagram::<I, _, W, Position, J>(
                self.publisher.publisher_mut(),
                intent.key(),
                packet,
            ),
            None => Supplied::Open(packet),
        }
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, summary: DatagramSummary) {
        if let Some(queues) = self.queues.as_deref_mut() {
            queues.on_frame_delivered(summary);
        }
    }

    fn lost(&mut self, _: PacketNumberSpaceKind, summary: &DatagramSummary) {
        if let Some(queues) = self.queues.as_deref_mut() {
            queues.on_frame_lost(*summary);
        }
    }
}

impl<T, P, I, S> BranchOwner for WriteDatagram<T, P, I, S> {
    type Part = Part;
}

type Loan<'loan, 'slot, T, P, Paths, K> =
    ExtensionWriterLoan<'loan, PublisherOf<T, P>, Option<&'slot mut LayerQueues<T, P>>, Paths, K>;

impl<T, P, I, S> WriteDatagram<T, P, I, S>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>:
        crate::control::Control<CloseCauseOf<T, P>, SendTypes<T, P>, PlacementOf<T>> + 'static,
    PublisherOf<T, P>:
        StrategyPublisherFor<DatagramIntent<Urgency>, I, SendDestinationOf<T, P>> + 'static,
{
    fn supply<W, Position, Paths, K>(
        loan: &mut Loan<'_, '_, T, P, Paths, K>,
        access: &mut impl Access<T, P, PlacementOf<T>>,
        item: FrameSourceItemsOf<'_, Part>,
        packet: PacketForFrameSource<'_, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<DatagramSummary, S>,
        Position: PacketPosition,
    {
        let intent = match item {
            Sum1::V0(intent) => intent,
            Sum1::Next(never) => match never {},
        };
        let Some(layer) = loan.slot.as_deref_mut() else {
            return packet.unchanged();
        };
        access.write::<I, S, W, Position>(layer, loan.publisher, intent, packet)
    }
}

impl<'loan, 'slot, 'item, 'packet, T, P, I, S, W, Position, Paths, K>
    DispatchBranch<
        Loan<'loan, 'slot, T, P, Paths, K>,
        FrameSourceItemsOf<'item, Part>,
        PacketForFrameSource<'packet, W, Position>,
        Supplied<W, ClassOfSource, Position>,
    > for WriteDatagram<T, P, I, S>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>:
        crate::control::Control<CloseCauseOf<T, P>, SendTypes<T, P>, PlacementOf<T>> + 'static,
    PublisherOf<T, P>:
        StrategyPublisherFor<DatagramIntent<Urgency>, I, SendDestinationOf<T, P>> + 'static,
    InDriver: Access<T, P, PlacementOf<T>>,
    W: PacketWriting,
    SummaryOf<W>: InjectSummary<DatagramSummary, S>,
    Position: PacketPosition,
{
    fn run(
        loan: &mut Loan<'loan, 'slot, T, P, Paths, K>,
        item: FrameSourceItemsOf<'item, Part>,
        packet: PacketForFrameSource<'packet, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position> {
        Self::supply(loan, &mut InDriver, item, packet)
    }
}

impl<'loan, 'slot, 'item, 'packet, T, P, I, S, W, Position, Paths, K, A, D>
    WriteWith<
        Application<A, D>,
        Loan<'loan, 'slot, T, P, Paths, K>,
        FrameSourceItemsOf<'item, Part>,
        PacketForFrameSource<'packet, W, Position>,
        Supplied<W, ClassOfSource, Position>,
    > for WriteDatagram<T, P, I, S>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>:
        crate::control::Control<CloseCauseOf<T, P>, SendTypes<T, P>, PlacementOf<T>> + 'static,
    PublisherOf<T, P>:
        StrategyPublisherFor<DatagramIntent<Urgency>, I, SendDestinationOf<T, P>> + 'static,
    D: Access<T, P, PlacementOf<T>>,
    W: PacketWriting,
    SummaryOf<W>: InjectSummary<DatagramSummary, S>,
    Position: PacketPosition,
{
    fn write_with(
        loan: &mut Loan<'loan, 'slot, T, P, Paths, K>,
        application: &mut Application<A, D>,
        item: FrameSourceItemsOf<'item, Part>,
        packet: PacketForFrameSource<'packet, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position> {
        Self::supply(loan, application.datagrams_mut(), item, packet)
    }
}
