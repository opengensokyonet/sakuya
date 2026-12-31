//! Transfer an established layer's inputs on the first stream operation.

use super::*;
use crate::v1::streams::{StreamSetFamily, control::ByOwner};

impl<T, P, Peer, Intent> DriverStreamSet<T, P, Peer, Intent>
where
    T: Choices,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    StreamSetFamilyOf<T>: StreamSetFamily<Placement = ByOwner>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<SendParametersOf<T>>>,
{
    /// A second owner cannot replace an active set.
    pub(in crate::v1::streams) fn start_selected(
        &mut self,
        start: impl FnOnce(
            StreamSetFacts<<StreamResetsOfParts<P> as StreamResets>::PeerSupport>,
            SharedEventsOf<T, P>,
            Option<usize>,
            crate::shared::writer_wakes::Queue,
            crate::v1::streams::delivery::Queue<SharedEventsOf<T, P>>,
            crate::v1::application_handles::connection::RetainedLayerOf<T, P>,
        ) -> StreamsOf<T, P>,
    ) {
        let Some(after) = &self.after_panic else {
            return;
        };
        if !matches!(self.streams, State::Waiting(_)) {
            return;
        }
        let State::Waiting(inputs) = core::mem::replace(&mut self.streams, State::Starting) else {
            unreachable!("the pending inputs are exclusively borrowed")
        };
        #[cfg(feature = "test-util")]
        if let Some(count) = &self.constructions {
            count.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        self.streams = State::Active(start(
            inputs.facts,
            inputs.events,
            inputs.congestion_window,
            inputs.writers,
            inputs.batches,
            after.handle.retain_layer(self.layer),
        ));
    }
}
