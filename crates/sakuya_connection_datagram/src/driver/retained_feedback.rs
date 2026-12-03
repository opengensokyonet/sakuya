//! Return a lost DATAGRAM while the journal keeps its summary for a late ACK.

use core::marker::PhantomData;
use nitori_driver::{
    capability::Capability,
    need::{Members, Mut, Pos, Under, View},
};
use sakuya_connection::{
    error::ConnectionErrorsOf,
    feedback::{FeedbackSummariesOf, FeedbackSummaryOf, SummaryFeedback},
    part::PartPosition,
    v1::{
        Choices, CloseCauseOf,
        confirmation::HandshakeConfirmation,
        driver_declarations::AdditionalRetainedFeedback,
        send::SendTypes,
        send_planning::{ComponentPublishing, HostSendStrategyTypes},
    },
};
use sakuya_wire::parts::{Alternative, Sum1};

use crate::{
    DatagramChoices, DatagramIntent, DatagramQueues, DatagramQueuesFamilyOf, DatagramQueuesOf,
    DatagramSide, DatagramSummary, Part, Urgency,
};

use super::{DatagramFrameFeedback, DriverDatagramQueues};

/// The DATAGRAM contribution to losses retained in a send journal.
#[doc(hidden)]
pub struct DatagramRetainedFeedback<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Capability for DatagramRetainedFeedback<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<T, P>: 'static,
{
    type Needs = Under<HandshakeConfirmation, Mut<DriverDatagramQueues<DatagramQueuesOf<T, P>>>>;
    type Object<'a, I: Pos> = View<'a, Self::Needs, I>;

    fn assemble<'a, I: Pos>(queues: View<'a, Self::Needs, I>) -> Self::Object<'a, I> {
        queues
    }
}

impl<T, P> AdditionalRetainedFeedback<T, P> for DatagramRetainedFeedback<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf
        + PartPosition<Part>
        + FeedbackSummariesOf<
            FeedbackSummaries<sakuya_connection::clock::InstantOf<T>>: Alternative<
                Sum1<DatagramSummary>,
                <P as PartPosition<Part>>::Index,
            >,
        > + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    DatagramQueuesOf<T, P>: DatagramQueues<CloseCauseOf<T, P>, SendTypes<T, P>> + 'static,
{
    fn report<I: Pos>(queues: &mut Self::Object<'_, I>, summary: &FeedbackSummaryOf<T, P>) {
        if let Some(summary) = Alternative::<_, <P as PartPosition<Part>>::Index>::get(summary) {
            // Established is the optional child holding this part's only queue.
            let queues = queues.iter_mut().next().map(|(_, queue)| &mut **queue);
            DatagramFrameFeedback::<T, P>::return_feedback(queues, SummaryFeedback::Lost(summary));
        }
    }
}
