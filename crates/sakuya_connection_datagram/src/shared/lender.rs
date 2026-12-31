//! The entry to the datagrams of an established layer: what the handles
//! that keep it borrow the layer through.

use core::fmt;

use sakuya_connection::{
    shared::{ConnectionState, SharedState},
    v1::{
        application_handles::{established_layer::SharedEstablishedLayer, layer_call::LayerLender},
        send_planning::StrategyPublisherForTicket,
    },
};
use sakuya_stream_v1::{connection::LayerEndedError, send_options::urgency::Urgency};

use super::{CompositionOf, DatagramAccess, EndCauseOf, QueuesOf, QueuesReach};
use crate::send::DatagramIntent;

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
    S: SharedState + Clone + ConnectionState<Composition: DatagramAccess>,
{
    type Set = QueuesOf<S>;
    type Publisher = ();
    type CloseCause = EndCauseOf<S>;

    fn with<R>(
        &self,
        op: impl FnOnce(&mut Self::Set, &mut ()) -> R,
    ) -> Result<R, LayerEndedError<Self::CloseCause>> {
        self.with_publisher(|queues, _| op(queues, &mut ()))
    }
}

/// When the publisher changed, the reactions to the changed send intents run
/// before the layer is let go.
impl<S> DatagramLender for DatagramLayerLender<S>
where
    S: SharedState + Clone + ConnectionState<Composition: DatagramAccess>,
{
    type Place = <CompositionOf<S> as DatagramAccess>::Place;
    type Destination = <CompositionOf<S> as DatagramAccess>::Destination;
    type IntentTicket = <CompositionOf<S> as DatagramAccess>::IntentTicket;
    type DatagramPublisher<'p> = <CompositionOf<S> as DatagramAccess>::Publisher<'p>;

    fn with_publisher<R>(
        &self,
        op: impl for<'p> FnOnce(&mut Self::Set, &mut Self::DatagramPublisher<'p>) -> R,
    ) -> Result<R, LayerEndedError<Self::CloseCause>> {
        CompositionOf::<S>::reach_queues(&self.layer, |reach| match reach {
            QueuesReach::Queues { queues, publisher } => Ok(op(queues, publisher)),
            QueuesReach::Gone { end, .. } => Err(LayerEndedError::new(end)),
        })
    }
}
