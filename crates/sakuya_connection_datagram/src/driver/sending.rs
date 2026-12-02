//! Supply a planned DATAGRAM from the driver's current established layer.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{Contribute, DispatchRun},
    need::{Need, Pos, View},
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
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
    },
    write::{ClassOfSource, OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_stream_v1::send_options::destination::Unfulfilled;
use sakuya_wire::parts::Sum1;
use sakuya_wire_v1::frame::write::InFlightClass;

use crate::{
    DatagramChoices, DatagramIntent, DatagramQueues, DatagramQueuesFamilyOf, DatagramSide, Part,
    Urgency, send::DatagramSummary,
};

use super::{DriverDatagramQueues, Queues};

type LayerQueues<T, P> = DriverDatagramQueues<Queues<T, P>>;
type Publisher<T, P> = SendStrategyPublisher<PublisherOf<T, P>>;

/// Fields split from the held send planner to write a DATAGRAM.
#[doc(hidden)]
pub struct DatagramWriteFields<'a, T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
{
    pub queues: Option<&'a mut LayerQueues<T, P>>,
    pub publisher: &'a mut Publisher<T, P>,
}

/// The DATAGRAM writer borrows only its queues and publisher.
#[doc(hidden)]
pub struct DatagramWriteNeeds<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Need for DatagramWriteNeeds<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    LayerQueues<T, P>: 'static,
    PublisherOf<T, P>: 'static,
{
    type View<'a, I: Pos> = DatagramWriteFields<'a, T, P>;
}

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
    PublisherOf<T, P>: StrategyPublisherFor<DatagramIntent<Urgency>, I>,
    FeedbackSummaryOf<T, P>: InjectSummary<DatagramSummary, S>,
{
    WriteDatagram(PhantomData)
}

/// The current queues and planner publisher lent to write a DATAGRAM.
pub struct DatagramWriter<'t, T, P, I, S>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
{
    queues: Option<&'t mut LayerQueues<T, P>>,
    publisher: &'t mut Publisher<T, P>,
    positions: PhantomData<fn() -> (I, S)>,
}

impl<T, P, I, S> Contribute<FrameWriters> for WriteDatagram<T, P, I, S>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    LayerQueues<T, P>: 'static,
    PublisherOf<T, P>: 'static,
{
    type Needs = DatagramWriteNeeds<T, P>;
}

impl<T, P, I, S> FrameSource for DatagramWriter<'_, T, P, I, S>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: DatagramQueues<CloseCauseOf<T, P>, SendTypes<T, P>>,
    PublisherOf<T, P>: StrategyPublisherFor<DatagramIntent<Urgency>, I>,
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
            Some(queues) => queues.0.supply_datagram::<I, _, W, Position, J>(
                self.publisher.publisher_mut(),
                intent.key(),
                packet,
            ),
            None => Supplied::Open(packet),
        }
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, summary: DatagramSummary) {
        if let Some(queues) = self.queues.as_deref_mut() {
            queues.0.on_frame_delivered(summary);
        }
    }

    fn lost(&mut self, _: PacketNumberSpaceKind, summary: &DatagramSummary) {
        if let Some(queues) = self.queues.as_deref_mut() {
            queues.0.on_frame_lost(*summary);
        }
    }

    fn unfulfilled(&mut self, intent: &DatagramIntent<Urgency>, cause: Unfulfilled) {
        if let Some(queues) = self.queues.as_deref_mut() {
            queues.0.on_intent_unfulfilled::<I, _>(
                self.publisher.publisher_mut(),
                intent.key(),
                cause,
            );
        }
    }
}

impl<'a, T, P, I, S, W, Position>
    DispatchRun<
        FrameWriters,
        FrameSourceItemsOf<'a, Part>,
        PacketForFrameSource<'_, W, Position>,
        Supplied<W, ClassOfSource, Position>,
    > for WriteDatagram<T, P, I, S>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: DatagramQueues<CloseCauseOf<T, P>, SendTypes<T, P>> + 'static,
    PublisherOf<T, P>: StrategyPublisherFor<DatagramIntent<Urgency>, I> + 'static,
    W: PacketWriting,
    SummaryOf<W>: InjectSummary<DatagramSummary, S>,
    Position: PacketPosition,
{
    fn dispatch_run<J: Pos>(
        DatagramWriteFields { queues, publisher }: View<'_, Self::Needs, J>,
        item: FrameSourceItemsOf<'a, Part>,
        packet: PacketForFrameSource<'_, W, Position>,
    ) -> Supplied<W, ClassOfSource, Position> {
        match item {
            Sum1::V0(intent) => packet.supply::<_, S>(
                &mut DatagramWriter::<T, P, I, S> {
                    queues,
                    publisher,
                    positions: PhantomData,
                },
                intent,
            ),
            Sum1::Next(never) => match never {},
        }
    }
}
