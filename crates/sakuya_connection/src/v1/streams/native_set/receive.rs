//! Lend the stream set and its publisher for a frame.

use sakuya_stream_sets::resets::{StreamResets, StreamResetsOf, StreamResetsOfParts};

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

/// The selected established layer and the root's send publisher.
#[doc(hidden)]
pub struct StreamFrameTarget<'a, S, P> {
    pub set: Option<&'a mut S>,
    pub publisher: &'a mut SendStrategyPublisher<P>,
}

/// Short-borrow the frame target, then run the composition's ordered reactions.
#[doc(hidden)]
pub trait StreamFramePhases<S, P> {
    fn stream_frame<R>(&mut self, f: impl FnOnce(StreamFrameTarget<'_, S, P>) -> R) -> R;
    fn send_intents_changed(&mut self);
}

/// Deliver an extension's reset frame. A missing established layer gives
/// `None`; the receiving part decides what this means for that frame.
pub fn receive_stream_reset<T, P>(
    phases: &mut impl StreamFramePhases<DriverStreamSetOf<T, P>, PublisherOf<T, P>>,
    frame: <StreamResetsOfParts<P> as StreamResets>::ResetFrame,
) -> Option<Result<(), StreamSetFrameErrorOf<StreamResetsOfParts<P>>>>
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
    let (received, changed) = phases.stream_frame(|target| {
        Some(receive_stream_reset_fields::<T, P>(
            target.set?,
            target.publisher,
            frame,
        ))
    })?;
    if changed {
        phases.send_intents_changed();
    }
    Some(received)
}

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
