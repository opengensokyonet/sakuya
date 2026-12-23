//! The capability of the queues of an established layer through the shared
//! connection, written once for every queues: sending and receiving on the
//! handle of the layer ([`Datagrams`]), what a writer sends through
//! ([`SharedDatagramSend`]), the ticket of a datagram sent
//! ([`SharedDatagramTicket`]), and the watch of how much a datagram can
//! hold ([`DatagramPayloadSizeWatch`]).
//!
//! Such a capability holds the connection in its wrapper and the identity
//! of its layer; a ticket also holds the pointer to its credential
//! ([`CredentialPointer`](sakuya_connection::v1::application_handles::credential::CredentialPointer)), which names its datagram's key
//! ([`DatagramTicketCredential`]). Each operation first borrows the
//! connection to be lent the established layer while it is the
//! capability's own, and has the layer's queues do it
//! ([`DatagramQueues::send_held`] and the others), lent the send
//! strategy's publisher; when it changed, the reactions to the changed
//! send intents run afterwards; a ticket names its datagram to the queues by lending them
//! its credential. The last holder of a
//! ticket's credential hands it back to the queues when it drops its
//! ticket, which withdraws the datagram, or when it releases it, which
//! does not.
//!
//! Once the layer ended, a capability reads what its queues left
//! ([`DatagramLayerRemains`]), lent by the same entry from the part's cell
//! outside the tree, held by the connection's driver. A receive drains the
//! unread datagrams, then reports the end. Who waits on the queues is woken
//! by the queues as their layer ends, also after a panic.
//!
//! The capabilities work with every composition `composition!` writes
//! with the extension ([`DatagramAccess`]); the trait parameter `I` of
//! [`Datagrams`] and the others is the place of the datagram intents in
//! the composition's sum of intents, which follows from where the part is
//! in the composition's parts.

mod room;
mod ticket;

pub use room::DatagramPayloadSizeWatch;
pub use ticket::SharedDatagramTicket;

use core::{
    fmt,
    future::{Future, poll_fn},
    marker::PhantomData,
    task::Poll,
};
use sakuya_connection::v1::common_choices::V1Choices;

use bytes::Bytes;
use nitori_driver::{
    driver::Lend,
    need::{Cap, Mut, SequentialNeeds},
    nitori_hetero::{List, list, list_pat},
};
use sakuya_stream_v1::{
    connection::{LayerEnd, LayerEndedError},
    send_options::urgency::Urgency,
};
use sakuya_wire::parts::In;

use super::{
    DATAGRAM_AUTH, DatagramChoices, DatagramLayerRemains, DatagramLayerRemainsOf, DatagramQueues,
    DatagramQueuesFamilyOf, DatagramQueuesOf, DatagramQueuesRemainsOf, DatagramSide, Part,
    application::{
        DatagramFrameLimits, DatagramSend, DatagramWriter, Datagrams, DroppedDatagrams,
        SendDatagramError,
    },
    driver::DriverDatagramQueuesOf,
    send::{DatagramIntent, DatagramTicketCredential},
};
use sakuya_connection::{
    connection_driver::{ConnectionComposition, FindPartRetained},
    error::ConnectionErrorsOf,
    kind,
    part::PartPosition,
    send_strategy::{KnownSendIntent, SendStrategyTypes},
    share::LogicalPathKeys,
    shared::SharedConnection,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        application_handles::{
            atomic_caps::{
                NotifySendIntentsCap, ScopedSendIntentPublisher, SendIntentPublisherCap,
            },
            connection::ConnectionAccess,
            entry::{LayerEnded, LayerLoan},
            established_layer::{EstablishedLayerHandle, SharedEstablishedLayer},
        },
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendDestinationOf,
            StrategyPublisherFor,
        },
    },
};

type ChoicesOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Choices;
type ProtocolOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Protocol;

/// What a datagram received is on the side of the choices `T`.
type ReceivedOf<T> = <<T as V1Choices>::Side as DatagramSide>::Received;

/// What the capabilities of the queues through the shared connection
/// borrow of the established layer: the queues and the send strategy's
/// publisher capability they are lent; and then, when the publisher changed,
/// the reactions to the changed send intents.
#[doc(hidden)]
pub type QueuesNeeds<T, L> = SequentialNeeds<
    List![
        List![
            Mut<DriverDatagramQueuesOf<T, L>>,
            Cap<SendIntentPublisherCap<T, L>>,
        ],
        Cap<NotifySendIntentsCap>,
    ],
>;

/// A composition whose connections the DATAGRAM capabilities through the
/// shared connection work with (`DatagramAccess`): the connection handle works
/// with it ([`ConnectionAccess`]), its established layer lends the queues with
/// the send strategy's publisher capability and the reactions to the changed
/// send intents ([`QueuesNeeds`]), and the layer's entry lends what the part
/// keeps of the layers that ended, in the part's cell among its parts'
/// ([`FindPartRetained`]). Every composition `composition!` writes with the
/// extension is one.
pub trait DatagramAccess:
    ConnectionAccess<
        Choices: Choices<Side: DatagramSide, Host: DatagramChoices>,
        Protocol: FindPartRetained<Part, Self::Choices, Self::Protocol>,
        Driver: Lend<
            kind::Established<Self::Choices, Self::Protocol>,
            QueuesNeeds<Self::Choices, Self::Protocol>,
        >,
    >
where
    SendTypes<Self::Choices, Self::Protocol>: HostSendStrategyTypes,
    PublisherOf<Self::Choices, Self::Protocol>: 'static,
    DatagramQueuesFamilyOf<Self::Choices>:
        ComponentPublishing<SendTypes<Self::Choices, Self::Protocol>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<Self::Choices, Self::Protocol>: DatagramQueues<
            CloseCauseOf<Self::Choices, Self::Protocol>,
            SendTypes<Self::Choices, Self::Protocol>,
        > + crate::control::Control<
            CloseCauseOf<Self::Choices, Self::Protocol>,
            SendTypes<Self::Choices, Self::Protocol>,
            crate::control::PlacementOf<Self::Choices>,
        > + 'static,
{
}

impl<C> DatagramAccess for C
where
    C: ConnectionAccess<
            Choices: Choices<Side: DatagramSide, Host: DatagramChoices>,
            Protocol: FindPartRetained<Part, Self::Choices, Self::Protocol>,
            Driver: Lend<
                kind::Established<Self::Choices, Self::Protocol>,
                QueuesNeeds<Self::Choices, Self::Protocol>,
            >,
        >,
    SendTypes<Self::Choices, Self::Protocol>: HostSendStrategyTypes,
    PublisherOf<Self::Choices, Self::Protocol>: 'static,
    DatagramQueuesFamilyOf<Self::Choices>:
        ComponentPublishing<SendTypes<Self::Choices, Self::Protocol>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<Self::Choices, Self::Protocol>: DatagramQueues<
            CloseCauseOf<Self::Choices, Self::Protocol>,
            SendTypes<Self::Choices, Self::Protocol>,
        > + crate::control::Control<
            CloseCauseOf<Self::Choices, Self::Protocol>,
            SendTypes<Self::Choices, Self::Protocol>,
            crate::control::PlacementOf<Self::Choices>,
        > + 'static,
{
}

type ScopedDatagramPublisher<'p, T, L, Ix> = ScopedSendIntentPublisher<
    'p,
    PublisherOf<T, L>,
    DatagramIntent<Urgency>,
    SendDestinationOf<T, L>,
    (Ix, In<0>),
>;

/// What an operation through the shared connection reaches of the queues
/// of a layer: the queues and the scoped publisher they are lent, while
/// the layer is there; otherwise how it ended and what its queues left,
/// which is there unless the layer had no queues.
enum QueuesReach<
    'a,
    'p,
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    L: ConnectionErrorsOf,
    Ix,
> where
    SendTypes<T, L>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<T, L>: crate::control::Control<CloseCauseOf<T, L>, SendTypes<T, L>, crate::control::PlacementOf<T>>,
{
    Queues(
        &'a mut DriverDatagramQueuesOf<T, L>,
        &'a mut ScopedDatagramPublisher<'p, T, L, Ix>,
    ),
    Gone(
        Option<&'a mut DatagramLayerRemainsOf<T>>,
        LayerEnd<CloseCauseOf<T, L>>,
    ),
}

/// Lend what `op` reaches of the queues of the layer `layer` once, through
/// the layer's entry: see [`QueuesReach`]. When the publisher changed
/// there, the reactions to the changed send intents run afterwards.
fn reach_queues<S, Ix, R>(
    layer: &SharedEstablishedLayer<S>,
    op: impl for<'a, 'p> FnOnce(QueuesReach<'a, 'p, ChoicesOf<S>, ProtocolOf<S>, Ix>) -> R,
) -> R
where
    S: SharedConnection<Composition: DatagramAccess>,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>:
        LogicalPathKeys + PartStarts<ChoicesOf<S>, ProtocolOf<S>> + ConnectionErrorsOf + 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    <SendTypes<ChoicesOf<S>, ProtocolOf<S>> as SendStrategyTypes>::SendIntents:
        KnownSendIntent<DatagramIntent<Urgency>, (Ix, In<0>)>,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: StrategyPublisherFor<
            DatagramIntent<Urgency>,
            (Ix, In<0>),
            SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>,
        > + 'static,
    DatagramQueuesFamilyOf<ChoicesOf<S>>:
        ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>: DatagramQueues<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
        > + crate::control::Control<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            crate::control::PlacementOf<ChoicesOf<S>>,
        > + 'static,
{
    layer.lend_layer_with::<QueuesNeeds<ChoicesOf<S>, ProtocolOf<S>>, DatagramQueuesRemainsOf<ChoicesOf<S>>, _>(
        list![list![DATAGRAM_AUTH, ()], ()],
        DATAGRAM_AUTH,
        |loan| match loan {
            LayerLoan::Live(needs) => {
                let ((result, changed), notify) = needs.next(|list_pat![queues, mut publisher]| {
                    let mut scoped = publisher.scoped::<DatagramIntent<Urgency>, (Ix, In<0>)>(DATAGRAM_AUTH);
                    let result = op(QueuesReach::Queues(queues, &mut scoped));
                    (result, scoped.take_changed())
                });
                if let Some(changed) = changed {
                    notify.next(|mut firing| firing.notify(changed));
                }
                result
            }
            LayerLoan::Ended(LayerEnded { end, left }) => op(QueuesReach::Gone(left, end)),
        },
    )
}

/// Reading how many datagrams were dropped on the handle of the
/// established layer `S`, whatever its queues, and `I` as for [`Datagrams`].
/// Once the layer ended, it reads the part's cell.
impl<S, Ix> DroppedDatagrams<(Ix, In<0>)> for EstablishedLayerHandle<S>
where
    S: SharedConnection<Composition: DatagramAccess>,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>: LogicalPathKeys
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + PartPosition<Part, Index = Ix>
        + 'static,
    Ix: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    <SendTypes<ChoicesOf<S>, ProtocolOf<S>> as SendStrategyTypes>::SendIntents:
        KnownSendIntent<DatagramIntent<Urgency>, (Ix, In<0>)>,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: StrategyPublisherFor<
            DatagramIntent<Urgency>,
            (Ix, In<0>),
            SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>,
        > + 'static,
    DatagramQueuesFamilyOf<ChoicesOf<S>>:
        ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>: DatagramQueues<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
        > + crate::control::Control<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            crate::control::PlacementOf<ChoicesOf<S>>,
        > + 'static,
    DatagramLayerRemainsOf<ChoicesOf<S>>: DatagramLayerRemains,
{
    fn dropped_datagrams(&self) -> u64 {
        reach_queues::<S, Ix, _>(self.reach(), |reach| {
            match reach {
            QueuesReach::Queues(queues, ..) => queues.dropped_datagrams::<
                CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
                SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            >(),
            QueuesReach::Gone(kept, _) => kept.map_or(0, |kept| kept.dropped()),
        }
        })
    }
}

/// The capability of the queues through the shared connection, on the
/// handle of an established layer, whatever its queues: each call, and
/// each poll of a receive, lends the layer once. The writer holds the
/// connection and the layer's identity; a ticket also holds its datagram's
/// key and its credential. Once the layer ended, a receive reads what the
/// queues left in the part's cell until nothing is left, then reports the
/// end.
/// `I`, the place of the datagram intents in the composition's sum of
/// intents, is that of the part's first intent.
impl<S, Ix> Datagrams<(Ix, In<0>)> for EstablishedLayerHandle<S>
where
    S: SharedConnection<Composition: DatagramAccess>,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>: LogicalPathKeys
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + PartPosition<Part, Index = Ix>
        + 'static,
    Ix: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    <SendTypes<ChoicesOf<S>, ProtocolOf<S>> as SendStrategyTypes>::SendIntents:
        KnownSendIntent<DatagramIntent<Urgency>, (Ix, In<0>)>,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    DatagramQueuesFamilyOf<ChoicesOf<S>>: crate::DatagramQueuesFamily<Placement = crate::control::InTree>
        + ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>: DatagramQueues<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            Received = ReceivedOf<ChoicesOf<S>>,
        > + 'static,
    DatagramLayerRemainsOf<ChoicesOf<S>>: DatagramLayerRemains<Received = ReceivedOf<ChoicesOf<S>>>,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: StrategyPublisherFor<
            DatagramIntent<Urgency>,
            (Ix, In<0>),
            SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>,
        >,
{
    type Received = ReceivedOf<ChoicesOf<S>>;
    type SendCapability = SharedDatagramSend<S, (Ix, In<0>)>;
    type CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;
    type RecvDatagram<'a>
        = impl Future<
            Output = Result<
                ReceivedOf<ChoicesOf<S>>,
                LayerEndedError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>,
            >,
        > + 'a
    where
        Self: 'a;

    fn datagram_writer(&self) -> DatagramWriter<Self::SendCapability> {
        DatagramWriter::new(SharedDatagramSend {
            layer: self.reach().clone(),
            places: PhantomData,
        })
    }

    fn recv_datagram(&self) -> Self::RecvDatagram<'_> {
        poll_fn(move |cx| {
            reach_queues::<S, Ix, _>(self.reach(), |reach| match reach {
                QueuesReach::Queues(queues, _) => queues.queues_mut().poll_receive(cx),
                QueuesReach::Gone(kept, end) => Poll::Ready(
                    kept.and_then(|kept| kept.pop_received())
                        .ok_or_else(|| LayerEndedError::new(end)),
                ),
            })
        })
    }
}

/// The capability of the send queue through the shared connection
/// (`SharedDatagramSend`), which a [`DatagramWriter`] holds: the connection
/// in its wrapper and the layer's identity. `I` is the place of the
/// datagram intents, as [`Datagrams`] names it. It holds no credential: dropping it means nothing to the
/// protocol. A clone sends to the same queue.
pub struct SharedDatagramSend<S, I> {
    layer: SharedEstablishedLayer<S>,
    places: PhantomData<fn() -> I>,
}

impl<S: Clone, I> Clone for SharedDatagramSend<S, I> {
    fn clone(&self) -> Self {
        Self {
            layer: self.layer.clone(),
            places: PhantomData,
        }
    }
}

impl<S, I> fmt::Debug for SharedDatagramSend<S, I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedDatagramSend").finish_non_exhaustive()
    }
}

/// Datagrams use the send strategy's destination and an urgency; each send
/// lends the layer once, and the queues keep the datagram for its ticket,
/// if it has one.
impl<S, Ix> DatagramSend for SharedDatagramSend<S, (Ix, In<0>)>
where
    S: SharedConnection<Composition: DatagramAccess>,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>: LogicalPathKeys
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + PartPosition<Part, Index = Ix>
        + 'static,
    Ix: 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    <SendTypes<ChoicesOf<S>, ProtocolOf<S>> as SendStrategyTypes>::SendIntents:
        KnownSendIntent<DatagramIntent<Urgency>, (Ix, In<0>)>,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: 'static,
    DatagramQueuesFamilyOf<ChoicesOf<S>>: crate::DatagramQueuesFamily<Placement = crate::control::InTree>
        + ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>: DatagramQueues<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
        > + 'static,
    DatagramLayerRemainsOf<ChoicesOf<S>>: DatagramLayerRemains,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: StrategyPublisherFor<
            DatagramIntent<Urgency>,
            (Ix, In<0>),
            SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>,
        >,
{
    type Parameters = Urgency;
    type Destination = SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>;
    type CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;
    type Ticket = SharedDatagramTicket<S, (Ix, In<0>), DatagramTicketCredential>;

    fn send_with(
        &self,
        payload: Bytes,
        parameters: &Urgency,
        destination: &SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>,
    ) -> Result<Self::Ticket, SendDatagramError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>> {
        let key = reach_queues::<S, Ix, _>(&self.layer, |reach| match reach {
            QueuesReach::Queues(queues, publish) => queues
                .queues_mut()
                .send_held::<(Ix, In<0>), _, _>(publish, payload, parameters, destination),
            QueuesReach::Gone(_, end) => Err(LayerEndedError::new(end).into()),
        })?;
        Ok(SharedDatagramTicket {
            layer: self.layer.clone(),
            credential: Some(DatagramTicketCredential::new(key)),
            give_back: SharedDatagramTicket::<S, (Ix, In<0>), DatagramTicketCredential>::give_back,
            places: PhantomData,
        })
    }

    fn send_and_release_with(
        &self,
        payload: Bytes,
        parameters: &Urgency,
        destination: &SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>,
    ) -> Result<(), SendDatagramError<CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>> {
        reach_queues::<S, Ix, _>(&self.layer, |reach| match reach {
            QueuesReach::Queues(queues, publish) => queues
                .queues_mut()
                .send_and_release::<(Ix, In<0>), _, _>(publish, payload, parameters, destination),
            QueuesReach::Gone(_, end) => Err(LayerEndedError::new(end).into()),
        })
    }

    /// Nothing fits once the layer ended.
    fn datagram_limits(&self) -> DatagramFrameLimits {
        reach_queues::<S, Ix, _>(&self.layer, |reach| {
            match reach {
            QueuesReach::Queues(queues, ..) => queues.limits::<
                CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
                SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            >(),
            QueuesReach::Gone(..) => DatagramFrameLimits {
                guaranteed: 0,
                peer: 0,
            },
        }
        })
    }
}
