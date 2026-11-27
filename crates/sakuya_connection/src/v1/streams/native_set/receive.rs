//! Lend the stream set and its publisher for a frame.

use frunk_core::{HList, hlist_pat};
use nitori_driver::need::{Cap, Members, Mut, Plus, Pos, Under, View};
use sakuya_stream_sets::resets::{StreamResets, StreamResetsOf, StreamResetsOfParts};

use crate::{
    error::ConnectionErrorsOf,
    v1::{
        Choices, CloseCauseOf, SendParametersOf, StreamSetFamilyOf,
        component_events::SendIntentsChanged,
        confirmation::HandshakeConfirmation,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, SendStrategyPublisher,
            StrategyPublisherFor,
        },
        streams::{StreamSet, StreamSetFrameErrorOf, StreamsOf, send::StreamIntent},
    },
};

use super::{DriverStreamSetOf, StreamSetPositions};

pub(in crate::v1) type StreamFrameTarget<T, P> = HList![
    Under<HandshakeConfirmation, Mut<DriverStreamSetOf<T, P>>>,
    Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
];

/// The established stream set and publisher, followed by their send reaction.
pub type ReceiveStreamFrameNeeds<T, P> =
    Plus<HList![StreamFrameTarget<T, P>, Cap<SendIntentsChanged>]>;

/// Deliver an extension's reset frame. A missing established layer gives
/// `None`; the receiving part decides what this means for that frame.
pub fn receive_stream_reset<T, P, I: Pos>(
    mut needs: View<'_, ReceiveStreamFrameNeeds<T, P>, I>,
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
    let (received, changed) = {
        let hlist_pat![mut sets, publish] = needs.take::<StreamFrameTarget<T, P>, _>();
        let (_, set) = sets.iter_mut().next()?;
        let received = set
            .streams_mut()
            .on_reset_frame::<P::Intent, _>(publish.publisher_mut(), frame);
        (received, publish.take_changed().is_some())
    };
    if changed {
        needs.take::<Cap<SendIntentsChanged>, _>().fire(());
    }
    Some(received)
}
