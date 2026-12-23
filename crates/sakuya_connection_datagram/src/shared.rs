//! The datagrams of an established layer, on its handle ([`Datagrams`]),
//! whatever its queues, and the watch of how much a datagram can hold
//! ([`DatagramPayloadSizeWatch`]).
//!
//! The queues of the layer make the handles of the datagrams
//! ([`DatagramQueues::datagram_send`], [`DatagramQueues::datagram_reader`]).
//! They are given an entry to the layer ([`DatagramLayerLender`]): the
//! connection in its wrapper and the identity of the layer. Queues held in
//! the connection keep it in their handles, which borrow the connection once
//! for each operation; queues the application shares give handles that hold
//! their shared state instead, and borrow nothing afterwards.
//!
//! Each loan of the entry reaches the established layer while it is the
//! entry's own. When the send strategy's publisher changed there, the
//! reactions to the changed send intents run afterwards. Once the layer
//! ended, the handles are made of what its queues left
//! ([`DatagramQueues::Remains`]), lent by the same entry from the part's cell
//! outside the tree.
//!
//! The capabilities work with every composition `composition!` writes
//! with the extension ([`DatagramAccess`]). The place of the datagram intents
//! in the composition's sum of intents follows from where the part is in the
//! composition's parts.

mod lender;
mod room;

pub use lender::{DatagramLayerLender, DatagramLender};
pub use room::DatagramPayloadSizeWatch;

use nitori_driver::{
    driver::Lend,
    need::{Cap, Mut, SequentialNeeds},
    nitori_hetero::{List, list, list_pat},
};
use sakuya_stream_v1::{
    connection::LayerEnd,
    send_options::{destination::AnyActiveLinkPath, urgency::Urgency},
};
use sakuya_wire::parts::In;

use super::{
    DATAGRAM_AUTH, DatagramChoices, DatagramLayerRemains, DatagramLayerRemainsOf, DatagramQueues,
    DatagramQueuesFamilyOf, DatagramQueuesOf, DatagramQueuesRemainsOf, DatagramSide, Part,
    application::{DatagramSend, DatagramWriter, Datagrams, DroppedDatagrams},
    driver::DriverDatagramQueuesOf,
    send::DatagramIntent,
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
            layer_call::LayerLender,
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

/// Where the datagram intents are in the composition's sum of intents: the
/// part's first.
type PlaceOf<S> = (<ProtocolOf<S> as PartPosition<Part>>::Index, In<0>);
/// The queues of the layer.
type QueuesOf<S> = DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>;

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

/// The send strategy's publisher for the datagrams' intents alone, at the
/// place `Ij`, as it is lent for `'p`.
#[doc(hidden)]
pub type ScopedDatagramPublisher<'p, T, L, Ij> = ScopedSendIntentPublisher<
    'p,
    PublisherOf<T, L>,
    DatagramIntent<Urgency>,
    SendDestinationOf<T, L>,
    Ij,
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
    Ij,
> where
    SendTypes<T, L>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, L>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<T, L>: crate::control::Control<CloseCauseOf<T, L>, SendTypes<T, L>, crate::control::PlacementOf<T>>,
{
    Queues(
        &'a mut DriverDatagramQueuesOf<T, L>,
        &'a mut ScopedDatagramPublisher<'p, T, L, Ij>,
    ),
    Gone(
        Option<&'a mut DatagramLayerRemainsOf<T>>,
        LayerEnd<CloseCauseOf<T, L>>,
    ),
}

/// Lend what `op` reaches of the queues of the layer `layer` once, through
/// the layer's entry: see [`QueuesReach`]. When the publisher changed
/// there, the reactions to the changed send intents run afterwards.
fn reach_queues<S, R>(
    layer: &SharedEstablishedLayer<S>,
    op: impl for<'a, 'p> FnOnce(QueuesReach<'a, 'p, ChoicesOf<S>, ProtocolOf<S>, PlaceOf<S>>) -> R,
) -> R
where
    S: SharedConnection<Composition: DatagramAccess>,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>: LogicalPathKeys
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + PartPosition<Part>
        + 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    <SendTypes<ChoicesOf<S>, ProtocolOf<S>> as SendStrategyTypes>::SendIntents:
        KnownSendIntent<DatagramIntent<Urgency>, PlaceOf<S>>,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: StrategyPublisherFor<
            DatagramIntent<Urgency>,
            PlaceOf<S>,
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
                    let mut scoped = publisher.scoped::<DatagramIntent<Urgency>, PlaceOf<S>>(DATAGRAM_AUTH);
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
/// established layer `S`, whatever its queues.
/// Once the layer ended, it reads the part's cell.
impl<S> DroppedDatagrams for EstablishedLayerHandle<S>
where
    S: SharedConnection<Composition: DatagramAccess>,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>: LogicalPathKeys
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + PartPosition<Part>
        + 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    <SendTypes<ChoicesOf<S>, ProtocolOf<S>> as SendStrategyTypes>::SendIntents:
        KnownSendIntent<DatagramIntent<Urgency>, PlaceOf<S>>,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: StrategyPublisherFor<
            DatagramIntent<Urgency>,
            PlaceOf<S>,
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
        reach_queues(self.reach(), |reach| {
            match reach {
            QueuesReach::Queues(queues, _) => queues.dropped_datagrams::<
                CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
                SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            >(),
            QueuesReach::Gone(kept, _) => kept.map_or(0, |kept| kept.dropped()),
        }
        })
    }
}

/// The entry to the datagrams of the layer of `handle`.
fn lender<S: SharedConnection>(handle: &EstablishedLayerHandle<S>) -> DatagramLayerLender<S> {
    DatagramLayerLender {
        layer: handle.reach().clone(),
    }
}

/// The layer's queues make the handles, whatever the queues: taking one
/// borrows the connection once. Once the layer ended, they are made of what
/// its queues left.
impl<S> Datagrams for EstablishedLayerHandle<S>
where
    S: SharedConnection<Composition: DatagramAccess>,
    ChoicesOf<S>: Choices<Side: DatagramSide, Host: DatagramChoices>,
    ProtocolOf<S>: LogicalPathKeys
        + PartStarts<ChoicesOf<S>, ProtocolOf<S>>
        + ConnectionErrorsOf
        + PartPosition<Part>
        + 'static,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>: HostSendStrategyTypes,
    <SendTypes<ChoicesOf<S>, ProtocolOf<S>> as SendStrategyTypes>::SendIntents:
        KnownSendIntent<DatagramIntent<Urgency>, PlaceOf<S>>,
    PublisherOf<ChoicesOf<S>, ProtocolOf<S>>: StrategyPublisherFor<
            DatagramIntent<Urgency>,
            PlaceOf<S>,
            SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>,
        > + 'static,
    DatagramQueuesFamilyOf<ChoicesOf<S>>: crate::DatagramQueuesFamily<Placement = crate::control::InTree>
        + ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>: DatagramQueues<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
            Remains = DatagramLayerRemainsOf<ChoicesOf<S>>,
        > + 'static,
    DatagramLayerLender<S>:
        LayerLender<Set = QueuesOf<S>, CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>>,
    SendOf<S>: DatagramSend<
            Parameters: Default,
            Destination: From<AnyActiveLinkPath>,
            CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            Ticket = TicketOf<S>,
        >,
{
    type SendCapability = SendOf<S>;
    type Reader = ReaderOf<S>;

    fn datagram_writer(&self) -> DatagramWriter<Self::SendCapability> {
        let lender = lender(self);
        DatagramWriter::new(reach_queues(&lender.layer, |reach| match reach {
            QueuesReach::Queues(queues, _) => queues.queues_mut().datagram_send(&lender),
            QueuesReach::Gone(_, end) => QueuesOf::<S>::datagram_send_after_end(&lender, end),
        }))
    }

    fn datagram_reader(&self) -> Self::Reader {
        let lender = lender(self);
        reach_queues(&lender.layer, |reach| match reach {
            QueuesReach::Queues(queues, _) => queues.queues_mut().datagram_reader(&lender),
            QueuesReach::Gone(left, end) => {
                QueuesOf::<S>::datagram_reader_after_end(&lender, left.map(|left| &*left), end)
            }
        })
    }
}

/// What the layer's queues send through.
type SendOf<S> = <QueuesOf<S> as DatagramQueues<
    CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
>>::Send<DatagramLayerLender<S>>;
/// The reader the layer's queues give.
type ReaderOf<S> = <QueuesOf<S> as DatagramQueues<
    CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
>>::Reader<DatagramLayerLender<S>>;
/// The ticket the layer's queues give for a datagram.
type TicketOf<S> = <QueuesOf<S> as DatagramQueues<
    CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
    SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
>>::Ticket<DatagramLayerLender<S>>;
