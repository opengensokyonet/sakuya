//! Supply planned stream frames from the current established layer.

use core::marker::PhantomData;

use crate::protocol::{StreamResetsOf, StreamResetsOfParts};
use sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind;
use sakuya_wire_v1::frame::write::InFlightClass;

use crate::{
    error::ConnectionErrorsOf,
    feedback::InjectSummary,
    frame_source::{FrameSource, driver::PacketForFrameSource},
    v1::{
        Choices, CloseCauseOf, SendParametersOf, StreamSetFamilyOf,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, StrategyPublisherFor,
        },
        streams::{
            StreamSet,
            send::{StreamFrameKind, StreamIntent},
        },
    },
    write::{ClassOfSource, OpenPacket, PacketPosition, PacketWriting, SummaryOf, Supplied},
};

use super::StreamSetPositions;

struct StreamFrameSource<'a, T: Choices, P, F, Set>
where
    P: ConnectionErrorsOf + StreamResetsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    streams: &'a mut Set,
    publisher: &'a mut PublisherOf<T, P>,
    frame: PhantomData<fn() -> F>,
}

impl<T, P, F, Set> FrameSource for StreamFrameSource<'_, T, P, F, Set>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    Set: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
    F: StreamFrameKind,
{
    type Class = InFlightClass;
    type Item<'a> = F::Item<'a>;
    type Summary = F::FrameSummary;

    fn supply<W, Position, S>(
        &mut self,
        item: Self::Item<'_>,
        packet: OpenPacket<W, InFlightClass, Position>,
    ) -> Supplied<W, InFlightClass, Position>
    where
        W: PacketWriting,
        Position: PacketPosition,
        SummaryOf<W>: InjectSummary<Self::Summary, S>,
    {
        F::supply::<
            Set,
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            P::Intent,
            W,
            Position,
            S,
        >(self.streams, self.publisher, item, packet)
    }

    fn delivered(&mut self, _: PacketNumberSpaceKind, summary: Self::Summary) {
        self.streams
            .on_frame_delivered::<P::Intent, _>(self.publisher, F::set_summary(summary));
    }

    fn lost(&mut self, _: PacketNumberSpaceKind, summary: &Self::Summary) {
        self.streams
            .on_frame_lost::<P::Intent, _>(self.publisher, F::set_summary(*summary));
    }
}

pub(in crate::v1) fn supply_stream_frame<T, P, F, W, Position, S, Set>(
    streams: &mut Set,
    publisher: &mut PublisherOf<T, P>,
    item: F::Item<'_>,
    packet: PacketForFrameSource<'_, W, Position>,
) -> Supplied<W, ClassOfSource, Position>
where
    T: Choices,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    Set: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
    F: StreamFrameKind,
    W: PacketWriting,
    Position: PacketPosition,
    SummaryOf<W>: InjectSummary<F::FrameSummary, S>,
{
    packet.supply::<_, S>(
        &mut StreamFrameSource::<T, P, F, Set> {
            streams,
            publisher,
            frame: PhantomData,
        },
        item,
    )
}
