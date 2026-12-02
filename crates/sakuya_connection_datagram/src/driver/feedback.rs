//! Return feedback to the DATAGRAM queues of the current established layer.

use core::marker::PhantomData;

use nitori_driver::{
    capability::{Contribute, DispatchRun},
    need::{Pos, View},
};
use sakuya_connection::{
    error::ConnectionErrorsOf,
    feedback::{FrameFeedback, SummaryFeedback},
    v1::{
        Choices, CloseCauseOf,
        send::SendTypes,
        send_planning::{ComponentPublishing, HostSendStrategyTypes},
    },
};
use sakuya_wire::parts::Sum1;

use crate::{
    DatagramChoices, DatagramIntent, DatagramQueues, DatagramQueuesFamilyOf, DatagramSide,
    DatagramSummary, Urgency,
};

use super::{OptionalDatagramQueues, Queues};

/// The DATAGRAM part of the driver's frame feedback.
pub struct DatagramFrameFeedback<T, P>(PhantomData<fn() -> (T, P)>);

impl<T, P> Contribute<FrameFeedback> for DatagramFrameFeedback<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: 'static,
{
    type Needs = OptionalDatagramQueues<Queues<T, P>>;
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
        queues: View<'_, Self::Needs, J>,
        feedback: SummaryFeedback<'_, Sum1<DatagramSummary>>,
        _: A,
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
