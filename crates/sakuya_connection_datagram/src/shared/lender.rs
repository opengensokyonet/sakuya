//! The entry to the datagrams of an established layer: what the handles
//! that keep it borrow the layer through.

use core::fmt;

use sakuya_connection::{
    error::ConnectionErrorsOf,
    part::PartPosition,
    send_strategy::{KnownSendIntent, PublishOutcome, SendStrategyTypes},
    share::LogicalPathKeys,
    shared::SharedConnection,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        application_handles::{established_layer::SharedEstablishedLayer, layer_call::LayerLender},
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendDestinationOf,
            StrategyPublisherFor, StrategyPublisherForTicket,
        },
    },
};
use sakuya_stream_v1::{connection::LayerEndedError, send_options::urgency::Urgency};

use super::{
    ChoicesOf, DatagramAccess, PlaceOf, ProtocolOf, QueuesReach, ScopedDatagramPublisher,
    reach_queues,
};
use crate::{
    DatagramChoices, DatagramQueues, DatagramQueuesFamily, DatagramQueuesFamilyOf,
    DatagramQueuesOf, DatagramSide, Part, control::InTree, send::DatagramIntent,
};

/// An entry to one established layer that lends its datagram queues, and,
/// with them, the send strategy's publisher for the datagrams' intents
/// (`DatagramLender`).
///
/// The publisher is a loan of its own and takes the datagrams' intents
/// alone, so its type carries the time it is lent for:
/// [`LayerLender::Publisher`] has no place for that.
pub trait DatagramLender: LayerLender {
    /// Where the datagram intents are in the composition's sum of intents.
    type Place;
    /// Where a datagram is sent.
    type Destination;
    /// The ticket the publisher gives for a datagram's intent.
    type IntentTicket;
    /// The publisher, lent for `'p`.
    type DatagramPublisher<'p>: StrategyPublisherForTicket<
            DatagramIntent<Urgency>,
            Self::Place,
            Self::IntentTicket,
            Self::Destination,
        >;

    /// Borrow the layer once for `op`, as [`LayerLender::with`] does, with
    /// the publisher.
    ///
    /// # Errors
    ///
    /// How the layer ended, once it did; `op` does not run then.
    fn with_publisher<R>(
        &self,
        op: impl for<'p> FnOnce(&mut Self::Set, &mut Self::DatagramPublisher<'p>) -> R,
    ) -> Result<R, LayerEndedError<Self::CloseCause>>;
}

/// The entry to the datagrams of an established layer through the shared
/// connection (`DatagramLayerLender`). A clone is an entry to the same layer.
pub struct DatagramLayerLender<S> {
    pub(super) layer: SharedEstablishedLayer<S>,
}

impl<S: Clone> Clone for DatagramLayerLender<S> {
    fn clone(&self) -> Self {
        Self {
            layer: self.layer.clone(),
        }
    }
}

impl<S> fmt::Debug for DatagramLayerLender<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatagramLayerLender")
            .field("layer", &self.layer)
            .finish()
    }
}

/// It lends the queues alone; [`DatagramLender::with_publisher`] lends the
/// publisher as well.
impl<S> LayerLender for DatagramLayerLender<S>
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
    DatagramQueuesFamilyOf<ChoicesOf<S>>: DatagramQueuesFamily<Placement = InTree>
        + ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>: DatagramQueues<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
        > + 'static,
{
    type Set = DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>;
    type Publisher = ();
    type CloseCause = CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>;

    fn with<R>(
        &self,
        op: impl FnOnce(&mut Self::Set, &mut ()) -> R,
    ) -> Result<R, LayerEndedError<Self::CloseCause>> {
        reach_queues(&self.layer, |reach| match reach {
            QueuesReach::Queues(queues, _) => Ok(op(queues.queues_mut(), &mut ())),
            QueuesReach::Gone(_, end) => Err(LayerEndedError::new(end)),
        })
    }
}

/// When the publisher changed, the reactions to the changed send intents run
/// before the layer is let go.
impl<S> DatagramLender for DatagramLayerLender<S>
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
    DatagramQueuesFamilyOf<ChoicesOf<S>>: DatagramQueuesFamily<Placement = InTree>
        + ComponentPublishing<SendTypes<ChoicesOf<S>, ProtocolOf<S>>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<ChoicesOf<S>, ProtocolOf<S>>: DatagramQueues<
            CloseCauseOf<ChoicesOf<S>, ProtocolOf<S>>,
            SendTypes<ChoicesOf<S>, ProtocolOf<S>>,
        > + 'static,
{
    type Place = PlaceOf<S>;
    type Destination = SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>;
    type IntentTicket = <PublisherOf<ChoicesOf<S>, ProtocolOf<S>> as PublishOutcome<
        DatagramIntent<Urgency>,
        SendDestinationOf<ChoicesOf<S>, ProtocolOf<S>>,
    >>::Outcome;
    type DatagramPublisher<'p> =
        ScopedDatagramPublisher<'p, ChoicesOf<S>, ProtocolOf<S>, PlaceOf<S>>;

    fn with_publisher<R>(
        &self,
        op: impl for<'p> FnOnce(&mut Self::Set, &mut Self::DatagramPublisher<'p>) -> R,
    ) -> Result<R, LayerEndedError<Self::CloseCause>> {
        reach_queues(&self.layer, |reach| match reach {
            QueuesReach::Queues(queues, publish) => Ok(op(queues.queues_mut(), publish)),
            QueuesReach::Gone(_, end) => Err(LayerEndedError::new(end)),
        })
    }
}
