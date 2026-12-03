//! Validate and deliver DATAGRAM frames received by the driver.

use core::marker::PhantomData;

use bytes::Bytes;
use nitori_driver::nitori_hetero::{List, list_pat};
use nitori_driver::{
    capability::{Contribute, DispatchRun},
    need::{Members, Mut, Pos, Ref, Under, View},
};
use sakuya_connection::{
    clock::InstantOf,
    dispatch::{DispatchFacts, FrameReceivers},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    v1::{
        Choices, CloseCauseOf, confirmation::HandshakeConfirmation,
        parameters::LocalTransportParameters, send::SendTypes,
    },
};
use sakuya_wire::parts::{Alternative, PartsError};
use sakuya_wire_datagram::DatagramFrame;

use crate::{
    ConnectionError, DatagramChoices, DatagramIntent, DatagramQueues, DatagramQueuesFamilyOf,
    DatagramQueuesOf, DatagramSide, Urgency, check_announced, deliver_received_datagram,
};

use super::{DriverDatagramQueues, Queues};
use sakuya_connection::v1::send_planning::{ComponentPublishing, HostSendStrategyTypes};

/// The DATAGRAM contribution to [`FrameReceivers`]. `I` is the inferred
/// place of the extension's error in the connection's error sum.
#[allow(clippy::type_complexity)]
pub struct ReceiveDatagram<T, P, I>(PhantomData<fn() -> (T, P, I)>);

/// Infer the error position of the DATAGRAM frame receiver in a composition.
pub const fn infer_datagram_receiver<T, P, I>() -> ReceiveDatagram<T, P, I>
where
    P: ConnectionErrorsOf<ConnectionErrors: Alternative<ConnectionError, I>>,
{
    ReceiveDatagram(PhantomData)
}

#[nitori_driver::export_needs(export)]
impl<T, P, I> Contribute<FrameReceivers> for ReceiveDatagram<T, P, I>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: 'static,
{
    type Needs = List![
        Ref<LocalTransportParameters<sakuya_connection_datagram::Part>>,
        Under<HandshakeConfirmation, Mut<DriverDatagramQueues<DatagramQueuesOf<T, P>>>>,
    ];
}

impl<T, P, I>
    DispatchRun<
        FrameReceivers,
        DatagramFrame<Bytes>,
        (
            &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
            bool,
        ),
        Result<(), ConnectionErrorOf<P>>,
    > for ReceiveDatagram<T, P, I>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf<ConnectionErrors: Alternative<ConnectionError, I>>
        + LogicalPathKeys
        + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: DatagramQueues<CloseCauseOf<T, P>, SendTypes<T, P>> + 'static,
{
    fn dispatch_run<J: Pos>(
        list_pat![announced, mut queues]: View<'_, Self::Needs, J>,
        frame: DatagramFrame<Bytes>,
        (packet, closing): (
            &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
            bool,
        ),
    ) -> Result<(), ConnectionErrorOf<P>> {
        let put_error = |error| PartsError(P::ConnectionErrors::inject(error));
        check_announced(announced, &frame).map_err(put_error)?;
        let queues = queues.iter_mut().next().map(|(_, queues)| &mut queues.0);
        deliver_received_datagram::<_, SendTypes<T, P>, _>(queues, closing, packet.level(), frame)
            .map_err(put_error)
    }
}
