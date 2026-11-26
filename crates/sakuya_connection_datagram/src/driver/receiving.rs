//! Validate and deliver DATAGRAM frames received by the driver.

use core::marker::PhantomData;

use bytes::Bytes;
use frunk_core::{HList, coproduct::CoprodInjector, hlist::HNil, hlist_pat};
use nitori_driver::{
    capability::{Contribute, DispatchRun},
    need::{At, Locator, Mut, OneOrNone, Pos, Ref, Under, View},
};
use sakuya_connection::{
    clock::InstantOf,
    dispatch::{DispatchFacts, FrameReceivers},
    error::{ConnectionErrorOf, ConnectionErrorsOf},
    share::{LinkPathIdentifierOf, LogicalPathKeys},
    v1::{Choices, CloseCauseOf, parameters::LocalTransportParameters, send::SendTypes},
};
use sakuya_wire::parts::PartsError;
use sakuya_wire_datagram::DatagramFrame;

use crate::{
    ConnectionError, DatagramChoices, DatagramIntent, DatagramQueues, DatagramQueuesFamilyOf,
    DatagramSide, Part, Urgency, check_announced, deliver_received_datagram,
};

use super::{ConfiguredQueues, DriverDatagramQueues, Queues};
use sakuya_connection::v1::send_planning::{ComponentPublishing, HostSendStrategyTypes};

type LayerQueues<T, P> = DriverDatagramQueues<Queues<T, P>>;

/// Locate the queues of the current established layer when it exists.
pub struct CurrentQueues<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Locator for CurrentQueues<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
{
    type Among = Under<ConfiguredQueues<T>, LayerQueues<T, P>>;
    type Input = HNil;
    type Count = OneOrNone;
    type Key = ();

    fn pick<'t, I: Pos>(_: View<'t, Self::Input, I>, among: &[()]) -> Option<()> {
        among.first().copied()
    }
}

/// The DATAGRAM contribution to [`FrameReceivers`]. `I` is the inferred
/// place of the extension's error in the connection's error sum.
#[allow(clippy::type_complexity)]
pub struct ReceiveDatagram<T, P, I>(PhantomData<fn() -> (T, P, I)>);

/// Infer the error position of the DATAGRAM frame receiver in a composition.
pub const fn infer_datagram_receiver<T, P, I>() -> ReceiveDatagram<T, P, I>
where
    P: ConnectionErrorsOf<ConnectionErrors: CoprodInjector<ConnectionError, I>>,
{
    ReceiveDatagram(PhantomData)
}

/// The DATAGRAM receiver lent for a packet's frames.
pub struct DatagramReceiver<'t, T, P, I>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
{
    announced: &'t LocalTransportParameters<Part>,
    queues: Option<&'t mut LayerQueues<T, P>>,
    index: PhantomData<fn() -> I>,
}

impl<T, P, I> Contribute<FrameReceivers> for ReceiveDatagram<T, P, I>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: 'static,
{
    type Needs = HList![
        Ref<LocalTransportParameters<Part>>,
        At<CurrentQueues<T, P>, Mut<LayerQueues<T, P>>>,
    ];
    type Piece<'t> = DatagramReceiver<'t, T, P, I>;

    fn assemble<'t, J: Pos>(
        hlist_pat![announced, queues]: View<'t, Self::Needs, J>,
    ) -> Self::Piece<'t> {
        DatagramReceiver {
            announced,
            queues,
            index: PhantomData,
        }
    }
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
    > for DatagramReceiver<'_, T, P, I>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf<ConnectionErrors: CoprodInjector<ConnectionError, I>> + LogicalPathKeys,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: DatagramQueues<CloseCauseOf<T, P>, SendTypes<T, P>>,
{
    fn dispatch_run(
        &mut self,
        frame: DatagramFrame<Bytes>,
        (packet, closing): (
            &DispatchFacts<InstantOf<T>, LinkPathIdentifierOf<T, P>>,
            bool,
        ),
    ) -> Result<(), ConnectionErrorOf<P>> {
        let put_error = |error| PartsError(P::ConnectionErrors::inject(error));
        check_announced(self.announced, &frame).map_err(put_error)?;
        let queues = self.queues.as_deref_mut().map(|queues| &mut queues.0);
        deliver_received_datagram::<_, SendTypes<T, P>, _>(queues, closing, packet.level(), frame)
            .map_err(put_error)
    }
}
