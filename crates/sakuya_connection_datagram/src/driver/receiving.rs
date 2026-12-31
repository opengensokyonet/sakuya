//! Validate and deliver DATAGRAM frames received by the driver.

use core::marker::PhantomData;

use nitori_driver::nitori_hetero::{List, list_pat};
use nitori_driver::{
    capability::{Contribute, DispatchRun},
    need::{At, Fire, Members, Mut, Pos, Ref, SequentialNeeds, Under, View},
};
use sakuya_connection::{
    clock::InstantOf,
    dispatch::{DispatchFacts, FrameReceivers},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    v1::{
        Choices, CloseCauseOf,
        close_request::DatagramAcceptance,
        component_events::SendIntentsChanged,
        packet_service::{Application, frame::ReceiveWith},
        parameters::LocalTransportParameters,
        send::SendTypes,
    },
};
use sakuya_wire::parts::{Alternative, PartsError};
use sakuya_wire_datagram::DatagramFrame;

use crate::{
    ConnectionError, DatagramChoices, DatagramIntent, DatagramQueuesFamilyOf, DatagramSide,
    Urgency,
    access::{Access, InDriver, unavailable},
    check_announced,
    control::{Control, PlacementOf},
};

use super::{DriverDatagramQueuesOf, Queues};
use sakuya_connection::v1::send_planning::{
    ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
};

/// The DATAGRAM contribution to [`FrameReceivers`]. `I` is the inferred
/// place of the extension's error in the connection's error sum.
///
/// A queue choice cannot supply a missing protocol part.
///
/// ```compile_fail,E0277
/// use sakuya_connection::{part::PartPosition, v1};
/// use sakuya_wire::parts::List;
/// fn needs_datagrams<P: PartPosition<sakuya_connection_datagram::Part>>() {}
/// needs_datagrams::<List![v1::Part]>();
/// ```
#[allow(clippy::type_complexity)]
#[must_use = "install the receiver to process DATAGRAM frames"]
pub struct ReceiveDatagram<T, P, I>(PhantomData<fn() -> (T, P, I)>);

/// Infer the error position of the DATAGRAM frame receiver in a composition.
pub const fn infer_datagram_receiver<T, P, I>() -> ReceiveDatagram<T, P, I>
where
    P: ConnectionErrorsOf<ConnectionErrors: Alternative<ConnectionError, I>>,
{
    ReceiveDatagram(PhantomData)
}

type Facts<T, P> = DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>;

#[nitori_driver::export_needs(export)]
impl<T, P, I> Contribute<FrameReceivers> for ReceiveDatagram<T, P, I>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: 'static,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: Control<CloseCauseOf<T, P>, SendTypes<T, P>, PlacementOf<T>> + 'static,
{
    type Needs = SequentialNeeds<
        List![
            List![
                Under<DatagramAcceptance, Ref<LocalTransportParameters<sakuya_connection_datagram::Part>>>,
                Under<DatagramAcceptance, Mut<DriverDatagramQueuesOf<T, P>>>,
                Under<DatagramAcceptance, Mut<SendStrategyPublisher<PublisherOf<T, P>>>>,
            ],
            At<DatagramAcceptance, Fire<SendIntentsChanged>>,
        ],
    >;
}

impl<T, P, I> ReceiveDatagram<T, P, I>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys
        + ConnectionErrorsOf<ConnectionErrors: Alternative<ConnectionError, I>>
        + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: 'static,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: Control<CloseCauseOf<T, P>, SendTypes<T, P>, PlacementOf<T>> + 'static,
{
    fn deliver<J: Pos, D: Access<T, P, PlacementOf<T>>>(
        view: View<'_, <Self as Contribute<FrameReceivers>>::Needs, J>,
        access: &mut D,
        frame: DatagramFrame<&[u8]>,
        (packet, closing): (&Facts<T, P>, bool),
    ) -> Result<(), ConnectionErrorOf<P>> {
        let mut changed = false;
        let (result, notify) = view.next(|list_pat![announced, mut queues, mut publishers]| {
            let Some((_, announced)) = announced.iter().next() else {
                return unavailable(closing, &frame);
            };
            check_announced(announced, &frame)?;
            let Some((_, layer)) = queues.iter_mut().next() else {
                return unavailable(closing, &frame);
            };
            let Some((_, publisher)) = publishers.iter_mut().next() else {
                return unavailable(closing, &frame);
            };
            let result = access.receive(
                layer,
                publisher.publisher_mut(),
                closing,
                packet.level(),
                frame,
            );
            changed = D::MAY_PUBLISH && publisher.take_changed().is_some();
            result
        });
        if changed {
            notify.next(|mut firing| firing.fire(()));
        }
        result.map_err(|error| PartsError(P::ConnectionErrors::inject(error)))
    }
}

impl<'f, T, P, I>
    DispatchRun<
        FrameReceivers,
        DatagramFrame<&'f [u8]>,
        (&Facts<T, P>, bool),
        Result<(), ConnectionErrorOf<P>>,
    > for ReceiveDatagram<T, P, I>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys
        + ConnectionErrorsOf<ConnectionErrors: Alternative<ConnectionError, I>>
        + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: 'static,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: Control<CloseCauseOf<T, P>, SendTypes<T, P>, PlacementOf<T>> + 'static,
    InDriver: Access<T, P, PlacementOf<T>>,
{
    fn dispatch_run<J: Pos>(
        view: View<'_, Self::Needs, J>,
        frame: DatagramFrame<&'f [u8]>,
        arg: (&Facts<T, P>, bool),
    ) -> Result<(), ConnectionErrorOf<P>> {
        Self::deliver::<J, _>(view, &mut InDriver, frame, arg)
    }
}

impl<'f, T, P, I, A, D>
    ReceiveWith<
        Application<A, D>,
        DatagramFrame<&'f [u8]>,
        (&Facts<T, P>, bool),
        Result<(), ConnectionErrorOf<P>>,
    > for ReceiveDatagram<T, P, I>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: LogicalPathKeys
        + ConnectionErrorsOf<ConnectionErrors: Alternative<ConnectionError, I>>
        + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: 'static,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: Control<CloseCauseOf<T, P>, SendTypes<T, P>, PlacementOf<T>> + 'static,
    D: Access<T, P, PlacementOf<T>>,
{
    fn receive_with<J: Pos>(
        view: View<'_, Self::Needs, J>,
        application: &mut Application<A, D>,
        frame: DatagramFrame<&'f [u8]>,
        arg: (&Facts<T, P>, bool),
    ) -> Result<(), ConnectionErrorOf<P>> {
        Self::deliver::<J, _>(view, application.datagrams_mut(), frame, arg)
    }
}
