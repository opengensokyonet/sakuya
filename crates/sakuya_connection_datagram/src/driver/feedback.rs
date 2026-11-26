//! Return feedback to the DATAGRAM queues of the current established layer.

use core::marker::PhantomData;

use frunk_core::{
    HList,
    coproduct::{CNil, Coproduct},
    hlist_pat,
};
use nitori_driver::{
    capability::{Contribute, DispatchRun},
    need::{At, Mut, Pos, View},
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

use super::{DriverDatagramQueues, Queues, receiving::CurrentQueues};

/// The DATAGRAM part of the driver's frame feedback.
pub struct DatagramFrameFeedback<T, P>(PhantomData<fn() -> (T, P)>);

/// The queue loan for DATAGRAM frame feedback.
pub struct DatagramFeedback<'t, T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
{
    queues: Option<&'t mut DriverDatagramQueues<Queues<T, P>>>,
}

impl<T, P> Contribute<FrameFeedback> for DatagramFrameFeedback<T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: 'static,
{
    type Needs = HList![At<CurrentQueues<T, P>, Mut<DriverDatagramQueues<Queues<T, P>>>>];
    type Piece<'t> = DatagramFeedback<'t, T, P>;

    fn assemble<'t, I: Pos>(hlist_pat![queues]: View<'t, Self::Needs, I>) -> Self::Piece<'t> {
        DatagramFeedback { queues }
    }
}

impl<T, P, A>
    DispatchRun<FrameFeedback, SummaryFeedback<'_, Coproduct<DatagramSummary, CNil>>, A, ()>
    for DatagramFeedback<'_, T, P>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices>,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    DatagramQueuesFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    Queues<T, P>: DatagramQueues<CloseCauseOf<T, P>, SendTypes<T, P>>,
{
    fn dispatch_run(
        &mut self,
        feedback: SummaryFeedback<'_, Coproduct<DatagramSummary, CNil>>,
        _: A,
    ) {
        let Some(queues) = self.queues.as_deref_mut() else {
            return;
        };
        match feedback {
            SummaryFeedback::Delivered(summary) => queues.0.on_frame_delivered(summary.extract()),
            SummaryFeedback::Lost(Coproduct::Inl(summary)) => queues.0.on_frame_lost(*summary),
            SummaryFeedback::Lost(Coproduct::Inr(none)) => match *none {},
        }
    }
}
