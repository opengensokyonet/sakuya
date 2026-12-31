//! Application access to the stream set of a continued layer.
use super::{Layer, Running};
use crate::connection_driver::Cleanup;
use crate::{
    SAKUYA_AUTH,
    connection_driver::{ConnectionComposition, ConnectionState},
    error::ConnectionErrorsOf,
    kind::Established,
    protocol::StreamResetsOfParts,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf, SharedEventsOf,
        application_handles::shared_stream::HeldSetNeeds,
        common_choices::CommonHostChoices,
        packet_service::Application,
        send::SendTypes,
        send_planning::{
            ComponentPublishing, HostSendStrategyTypes, PublisherOf, StrategyPublisherFor,
        },
        streams::{
            StreamSetFamily,
            held_ends::HeldEnds,
            native_set::{DriverStreamSetOf, StreamSetPositions},
            owner::{
                DeferredStreams, SelectedIntakeOf, SelectedSetOf, SelectedStreamAccess,
                SelectedStreams,
            },
            send::StreamIntent,
        },
    },
};
use nitori_driver::driver::Lend;

impl<R, C, T, P, F, D, Params> Running<R, SelectedStreams<T, P, F>, D>
where
    R: ConnectionState<Composition = C>,
    C: ConnectionComposition<Choices = T, Protocol = P>,
    Application<SelectedStreams<T, P, F>, D>: Layer<C>,
    C::Driver: Lend<Established<T, P>, HeldSetNeeds<T, P>>,
    T: Choices,
    T::Host: CommonHostChoices<T, Streams = DeferredStreams<Params>>,
    Params: Clone + PartialEq + Default + 'static,
    P: ConnectionErrorsOf + StreamSetPositions + LogicalPathKeys + PartStarts<T, P> + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = Params>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<Params>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<Params>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = Params,
            Config = F::Config,
            Events = SharedEventsOf<T, P>,
            Intake = SelectedIntakeOf<T, P, F>,
        >,
{
    /// Access this layer's stream set and its send publisher. The first
    /// access starts the set if a frame did not already do so. Returns
    /// `None` while changing layers or after the layer has ended.
    pub fn with_streams<O>(
        &mut self,
        op: impl FnOnce(&mut SelectedSetOf<T, P, F>, &mut PublisherOf<T, P>) -> O,
    ) -> Option<O> {
        self.with_stream_access(|access| access.with_set(op))
    }

    /// Borrow this layer's stream operations. An opened or accepted half
    /// can be kept past the callback and used again with this activation.
    /// Returns `None` at a selection boundary or after the layer ended.
    ///
    /// Polling a borrowed half or registering a stream waiter in `op`
    /// may clone the task waker during this exclusive borrow. Its clone
    /// callback must not reenter this connection or its application slot.
    pub fn with_stream_access<O>(
        &mut self,
        op: impl FnOnce(&mut SelectedStreamAccess<'_, T, P, F>) -> O,
    ) -> Option<O> {
        let mut op = Some(op);
        self.with_deferred(|running, deferred| {
            running.stream_access(deferred, |access| {
                op.take().expect("one stream borrow")(access)
            })
        })
    }

    fn stream_access<O>(
        &mut self,
        deferred: &mut Cleanup<C::Driver>,
        op: impl FnOnce(&mut SelectedStreamAccess<'_, T, P, F>) -> O,
    ) -> Option<O> {
        self.with_component::<DriverStreamSetOf<T, P>, _>(
            deferred,
            SAKUYA_AUTH,
            |application, state, publisher| {
                application.streams_mut().with_access(state, publisher, op)
            },
        )
    }
}

impl<H, R, C, T, P, F, D, Params> super::ApplicationHandle<H>
where
    H: super::ApplicationStorage<Driver = Running<R, SelectedStreams<T, P, F>, D>>,
    R: ConnectionState<Composition = C>,
    C: ConnectionComposition<Choices = T, Protocol = P>,
    Application<SelectedStreams<T, P, F>, D>: Layer<C>,
    C::Driver: Lend<Established<T, P>, HeldSetNeeds<T, P>>,
    T: Choices,
    T::Host: CommonHostChoices<T, Streams = DeferredStreams<Params>>,
    Params: Clone + PartialEq + Default + 'static,
    P: ConnectionErrorsOf + StreamSetPositions + LogicalPathKeys + PartStarts<T, P> + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: StreamSetFamily<SendParameters = Params>
        + ComponentPublishing<SendTypes<T, P>, StreamIntent<Params>>,
    PublisherOf<T, P>: StrategyPublisherFor<StreamIntent<Params>, P::Intent> + 'static,
    SelectedSetOf<T, P, F>: HeldEnds<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            StreamResetsOfParts<P>,
            SendParameters = Params,
            Config = F::Config,
            Events = SharedEventsOf<T, P>,
            Intake = SelectedIntakeOf<T, P, F>,
        >,
{
    /// Work with this connection's selected stream set. A clone of the
    /// handle can use or give back halves obtained through another clone.
    /// The driver may no longer exist, in which case the callback is skipped.
    ///
    /// Polling a borrowed half or registering a stream waiter in `op`
    /// may clone the task waker during this exclusive borrow. Its clone
    /// callback must not reenter this connection or its application slot.
    pub fn with_stream_access<O>(
        &self,
        op: impl FnOnce(&mut SelectedStreamAccess<'_, T, P, F>) -> O,
    ) -> Option<O> {
        let mut op = Some(op);
        self.with_current(|running, deferred| {
            running.stream_access(deferred, |access| {
                op.take().expect("one stream borrow")(access)
            })
        })
        .flatten()
    }
}
