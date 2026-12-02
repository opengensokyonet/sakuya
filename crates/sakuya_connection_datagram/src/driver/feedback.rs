//! Return feedback to the DATAGRAM queues of the current established layer.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{Contribute, DispatchRun},
    need::{Members, Mut, Pos, Under, View},
};
use sakuya_connection::{
    error::ConnectionErrorsOf,
    feedback::{FrameFeedback, SummaryFeedback},
    v1::{
        Choices, CloseCauseOf,
        confirmation::HandshakeConfirmation,
        send::SendTypes,
        send_planning::{ComponentPublishing, HostSendStrategyTypes},
    },
};
use sakuya_wire::parts::Sum1;

use crate::{
    DatagramChoices, DatagramIntent, DatagramQueues, DatagramQueuesFamilyOf, DatagramQueuesOf,
    DatagramSide, DatagramSummary, Urgency,
};

use super::{DriverDatagramQueues, Queues};

/// The DATAGRAM part of the driver's frame feedback.
pub struct DatagramFrameFeedback<T, P>(PhantomData<fn() -> (T, P)>);

#[nitori_driver::export_needs(export)]
impl<T, P> Contribute<FrameFeedback> for DatagramFrameFeedback<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: 'static,
{
    type Needs = Under<HandshakeConfirmation, Mut<DriverDatagramQueues<DatagramQueuesOf<T, P>>>>;
}

impl<T, P, A> DispatchRun<FrameFeedback, SummaryFeedback<'_, Sum1<DatagramSummary>>, A, ()>
    for DatagramFrameFeedback<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: DatagramQueues<CloseCauseOf<T, P>, SendTypes<T, P>> + 'static,
{
    fn dispatch_run<J: Pos>(
        mut queues: View<'_, Self::Needs, J>,
        feedback: SummaryFeedback<'_, Sum1<DatagramSummary>>,
        _: A,
    ) {
        // Established is an optional child of the connection, so there is at most one queue row.
        Self::return_feedback(
            queues.iter_mut().next().map(|(_, queue)| &mut **queue),
            feedback,
        );
    }
}

impl<T, P> DatagramFrameFeedback<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: DatagramQueues<CloseCauseOf<T, P>, SendTypes<T, P>> + 'static,
{
    /// Return a summary to the queue held by a combined journal and feedback loan.
    #[doc(hidden)]
    pub fn return_feedback(
        queues: Option<&mut DriverDatagramQueues<Queues<T, P>>>,
        feedback: SummaryFeedback<'_, Sum1<DatagramSummary>>,
    ) {
        let Some(queues) = queues else {
            return;
        };
        match feedback {
            SummaryFeedback::Delivered(summary) => queues.0.on_frame_delivered(summary.extract()),
            SummaryFeedback::Lost(Sum1::V0(summary)) => queues.0.on_frame_lost(*summary),
            SummaryFeedback::Lost(Sum1::Next(none)) => match *none {},
        }
    }
}
