//! Return feedback to the DATAGRAM queues of the current established layer.

use core::marker::PhantomData;

use frunk_core::{
    HList,
    coproduct::{CNil, Coproduct},
    hlist_pat,
};
use nitori_driver::{
    capability::{Contribute, DispatchRun},
    need::{Members, Mut, Pos, Under, View},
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

use crate::{
    DatagramChoices, DatagramIntent, DatagramQueues, DatagramQueuesFamilyOf, DatagramSide,
    DatagramSummary, Urgency,
};

use super::{ConfiguredQueues, DriverDatagramQueues, Queues};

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
    type Needs = HList![Under<ConfiguredQueues<T>, Mut<DriverDatagramQueues<Queues<T, P>>>>];
}

impl<T, P, A>
    DispatchRun<FrameFeedback, SummaryFeedback<'_, Coproduct<DatagramSummary, CNil>>, A, ()>
    for DatagramFrameFeedback<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: DatagramQueues<CloseCauseOf<T, P>, SendTypes<T, P>> + 'static,
{
    fn dispatch_run<J: Pos>(
        hlist_pat![mut queues]: View<'_, Self::Needs, J>,
        feedback: SummaryFeedback<'_, Coproduct<DatagramSummary, CNil>>,
        _: A,
    ) {
        let Some((_, queues)) = queues.iter_mut().next() else {
            return;
        };
        match feedback {
            SummaryFeedback::Delivered(summary) => queues.0.on_frame_delivered(summary.extract()),
            SummaryFeedback::Lost(Coproduct::Inl(summary)) => queues.0.on_frame_lost(*summary),
            SummaryFeedback::Lost(Coproduct::Inr(none)) => match *none {},
        }
    }
}
