//! Lend the stream set and its publisher for a frame.

use crate::protocol::{StreamResetsOf, StreamResetsOfParts};
use sakuya_stream_sets::resets::StreamResets;

use crate::{
    error::ConnectionErrorsOf,
    v1::{
        Choices, CloseCauseOf, SendParametersOf, StreamSetFamilyOf,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
        streams::{StreamSet, StreamSetFrameErrorOf, StreamsOf, send::StreamIntent},
    },
};

use super::{DriverStreamSetOf, StreamSetPositions};

/// Apply a reset using the named established stream set and root publisher.
/// The result includes whether the publisher's reaction should run after this borrow.
#[doc(hidden)]
pub fn receive_stream_reset_fields<T, P>(
    set: &mut DriverStreamSetOf<T, P>,
    publish: &mut SendStrategyPublisher<PublisherOf<T, P>>,
    frame: <StreamResetsOfParts<P> as StreamResets>::ResetFrame,
) -> (
    Result<(), StreamSetFrameErrorOf<StreamResetsOfParts<P>>>,
    bool,
)
where
    T: Choices,
    P: ConnectionErrorsOf + StreamResetsOf + StreamSetPositions,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<SendParametersOf<T>>, P::Intent> + 'static,
    StreamsOf<T, P>: StreamSet<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = SendParametersOf<T>,
        > + 'static,
{
    let received = set
        .streams_mut()
        .on_reset_frame::<P::Intent, _>(publish.publisher_mut(), frame);
    (received, publish.take_changed().is_some())
}
