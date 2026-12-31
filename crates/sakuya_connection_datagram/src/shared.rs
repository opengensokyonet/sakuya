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
//! The capabilities work with every composition that keeps the queues in the
//! connection: each implements [`DatagramAccess`], with the driver part the
//! extension adds to it. The place of the datagram intents in the
//! composition's sum of intents follows from where the part is in the
//! composition's parts.

#[doc(hidden)]
pub mod access;
mod lender;
mod room;

pub use access::{DatagramAccess, QueuesReach};
pub use lender::{DatagramLayerLender, DatagramLender};
pub use room::DatagramPayloadSizeWatch;

use nitori_driver::{driver::Lend, need::Ref};
use sakuya_connection::{
    connection_driver::ConnectionComposition,
    kind,
    shared::{ConnectionState, SharedState},
    v1::{
        CloseCauseOf,
        application_handles::{
            connection::ConnectionAccess, entry::LayerLoan,
            established_layer::EstablishedLayerHandle,
        },
        parameters::LocalTransportParameters,
    },
};
use sakuya_stream_v1::connection::LayerEndedError;
use sakuya_stream_v1::send_options::destination::AnyActiveLinkPath;

use super::{
    DatagramLayerRemains, DatagramQueues, MaxDatagramFrameSize, Part, announced_size,
    application::{DatagramSend, DatagramWriter, Datagrams, DroppedDatagrams, LocalDatagrams},
};

type CompositionOf<S> = <S as ConnectionState>::Composition;
/// The connection's own reason for closing, which a layer's end carries.
type EndCauseOf<S> = CloseCauseOf<
    <CompositionOf<S> as ConnectionComposition>::Choices,
    <CompositionOf<S> as ConnectionComposition>::Protocol,
>;
/// The queues of the layer.
type QueuesOf<S> = <CompositionOf<S> as DatagramAccess>::Queues;
type SendTypesOf<S> = <CompositionOf<S> as DatagramAccess>::SendTypes;

impl<S, C> LocalDatagrams for EstablishedLayerHandle<S>
where
    S: SharedState + Clone + ConnectionState<Composition = C>,
    C: ConnectionAccess,
    C::Driver:
        Lend<kind::Established<C::Choices, C::Protocol>, Ref<LocalTransportParameters<Part>>>,
{
    fn local_max_datagram_frame_size(
        &self,
    ) -> Result<Option<MaxDatagramFrameSize>, LayerEndedError<Self::CloseCause>> {
        self.reach()
            .lend_layer::<Ref<LocalTransportParameters<Part>>, (), _>(|loan| match loan {
                LayerLoan::Live(local) => Ok(announced_size(local)),
                LayerLoan::Ended(ended) => Err(LayerEndedError::new(ended.end)),
            })
    }
}

/// Reading how many datagrams were dropped on the handle of the
/// established layer `S`, whatever its queues.
/// Once the layer ended, it reads the part's cell.
impl<S> DroppedDatagrams for EstablishedLayerHandle<S>
where
    S: SharedState
        + Clone
        + ConnectionState<Composition: DatagramAccess<Remains: DatagramLayerRemains>>,
{
    fn dropped_datagrams(&self) -> u64 {
        CompositionOf::<S>::dropped_datagrams(self.reach(), DatagramLayerRemains::dropped)
    }
}

/// The entry to the datagrams of the layer of `handle`.
fn lender<S: SharedState + Clone + ConnectionState>(
    handle: &EstablishedLayerHandle<S>,
) -> DatagramLayerLender<S> {
    DatagramLayerLender {
        layer: handle.reach().clone(),
    }
}

/// The layer's queues make the handles, whatever the queues: taking one
/// borrows the connection once. Once the layer ended, they are made of what
/// its queues left.
impl<S> Datagrams for EstablishedLayerHandle<S>
where
    S: SharedState + Clone + ConnectionState<Composition: DatagramAccess>,
    QueuesOf<S>: DatagramQueues<
            EndCauseOf<S>,
            SendTypesOf<S>,
            Remains = <CompositionOf<S> as DatagramAccess>::Remains,
        >,
    SendOf<S>: DatagramSend<
            Parameters: Default,
            Destination: From<AnyActiveLinkPath>,
            CloseCause = EndCauseOf<S>,
            Ticket = TicketOf<S>,
        >,
{
    type SendCapability = SendOf<S>;
    type Reader = ReaderOf<S>;

    fn datagram_writer(&self) -> DatagramWriter<Self::SendCapability> {
        let lender = lender(self);
        DatagramWriter::new(CompositionOf::<S>::reach_queues(
            &lender.layer,
            |reach| match reach {
                QueuesReach::Queues { queues, .. } => queues.datagram_send(&lender),
                QueuesReach::Gone { end, .. } => {
                    QueuesOf::<S>::datagram_send_after_end(&lender, end)
                }
            },
        ))
    }

    fn datagram_reader(&self) -> Self::Reader {
        let lender = lender(self);
        CompositionOf::<S>::reach_queues(&lender.layer, |reach| match reach {
            QueuesReach::Queues { queues, .. } => queues.datagram_reader(&lender),
            QueuesReach::Gone { end, left } => {
                QueuesOf::<S>::datagram_reader_after_end(&lender, left.map(|left| &*left), end)
            }
        })
    }
}

/// What the layer's queues send through.
type SendOf<S> =
    <QueuesOf<S> as DatagramQueues<EndCauseOf<S>, SendTypesOf<S>>>::Send<DatagramLayerLender<S>>;
/// The reader the layer's queues give.
type ReaderOf<S> =
    <QueuesOf<S> as DatagramQueues<EndCauseOf<S>, SendTypesOf<S>>>::Reader<DatagramLayerLender<S>>;
/// The ticket the layer's queues give for a datagram.
type TicketOf<S> =
    <QueuesOf<S> as DatagramQueues<EndCauseOf<S>, SendTypesOf<S>>>::Ticket<DatagramLayerLender<S>>;
