//! Select or keep one layer's queues and lend them for application operations.

use nitori_driver::{
    driver::Lend,
    need::{At, Fire, Mut, SequentialNeeds},
    nitori_hetero::{List, list_pat},
};
use sakuya_connection::{
    connection_driver::ConnectionComposition,
    kind,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        close_request::DatagramAcceptance,
        component_events::SendIntentsChanged,
        continuation::{
            ApplicationHandle, ApplicationStorage, ContinueFrom, DriverOwner, Layer, Participant,
            Running, Start,
        },
        packet_service::Application,
    },
};

use super::{
    Choices, CloseCauseOf, ComponentIntake, ComponentPublishing, ConnectionErrorsOf,
    DatagramChoices, DatagramIntent, DatagramQueues, DatagramQueuesFamily, DatagramSide,
    DeferredDatagrams, DriverDatagramQueuesOf, HostSendStrategyTypes, Part, PartPosition,
    PublisherOf, SelectedAccess, SelectedDatagrams, SelectedIntakeOf, SelectedQueuesOf,
    SendDestinationOf, SendStrategyPublisher, SendTypes, SharedEventsOf, Slot,
    StrategyPublisherFor, Urgency,
};
use crate::access::InDriver;

/// Choose queues for a new layer. A valid selection of the same family
/// keeps its original configuration, intake, queues and pending notices.
pub struct UseDatagrams<F: DatagramQueuesFamily> {
    config: F::Config,
}

impl<F: DatagramQueuesFamily> UseDatagrams<F> {
    /// Settings for a layer without a previous selection.
    pub fn new(config: F::Config) -> Self {
        Self { config }
    }
}

impl<T, P, F> Participant<T, P> for SelectedDatagrams<T, P, F>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices<DatagramQueues = DeferredDatagrams>>,
    P: ConnectionErrorsOf + PartPosition<Part>,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: DatagramQueuesFamily + ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    F::Remains<T::Side>: crate::DatagramLayerRemains,
    SelectedQueuesOf<T, P, F>: DatagramQueues<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            Config = F::Config,
            Events = SharedEventsOf<T, P>,
            Intake = SelectedIntakeOf<T, P, F>,
            Remains = F::Remains<T::Side>,
        >,
    PublisherOf<T, P>:
        StrategyPublisherFor<DatagramIntent<Urgency>, Slot<P>, SendDestinationOf<T, P>>,
{
    const SELECTED: bool = true;
    type Retained = F::Remains<T::Side>;

    fn retained_mut(&mut self) -> Option<&mut Self::Retained> {
        match &mut self.state {
            super::State::Ended(records) => Some(records),
            _ => None,
        }
    }

    fn take_retained(&mut self) -> Option<Self::Retained> {
        self.take_remains()
    }

    fn register(&mut self, waker: &core::task::Waker) {
        if matches!(
            self.state,
            super::State::Dormant(_) | super::State::Active { .. }
        ) {
            self.tickets.register(waker);
        }
    }

    fn synchronize(&mut self, publisher: Option<&mut PublisherOf<T, P>>) {
        SelectedDatagrams::synchronize(self, publisher);
    }
}

impl<T, P, F> ContinueFrom<T, P, InDriver> for UseDatagrams<F>
where
    T: Choices<Side: DatagramSide>,
    P: ConnectionErrorsOf + PartPosition<Part>,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: DatagramQueuesFamily + ComponentIntake<SendTypes<T, P>, DatagramIntent<Urgency>, Slot<P>>,
    SelectedDatagrams<T, P, F>: Participant<T, P>,
{
    type Next = SelectedDatagrams<T, P, F>;

    fn continue_from(self, _: Option<InDriver>, start: &mut Start<'_, T, P>) -> Self::Next {
        SelectedDatagrams::new(
            self.config,
            start.intake::<F, DatagramIntent<Urgency>, Slot<P>>(),
        )
    }
}

impl<T, P, F> ContinueFrom<T, P, SelectedDatagrams<T, P, F>> for UseDatagrams<F>
where
    T: Choices<Side: DatagramSide>,
    P: ConnectionErrorsOf + PartPosition<Part>,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: DatagramQueuesFamily + ComponentIntake<SendTypes<T, P>, DatagramIntent<Urgency>, Slot<P>>,
    SelectedDatagrams<T, P, F>: Participant<T, P>,
{
    type Next = SelectedDatagrams<T, P, F>;

    fn continue_from(
        self,
        previous: Option<Self::Next>,
        start: &mut Start<'_, T, P>,
    ) -> Self::Next {
        previous.unwrap_or_else(|| self.continue_from(None::<InDriver>, start))
    }
}

type Needs<T, P> = SequentialNeeds<
    List![
        List![
            Mut<DriverDatagramQueuesOf<T, P>>,
            Mut<SendStrategyPublisher<PublisherOf<T, P>>>,
        ],
        At<DatagramAcceptance, Fire<SendIntentsChanged>>,
    ],
>;

/// Application operations on a running connection's selected DATAGRAM queues.
pub trait RunningDatagrams<T, P, F>
where
    T: Choices<Side: DatagramSide>,
    P: ConnectionErrorsOf + PartPosition<Part>,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: DatagramQueuesFamily + ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
{
    /// Synchronize the current layer, lend its queues and publisher, then
    /// report any change to the send plan. The first operation creates the
    /// queues. An unavailable driver or layer returns None without calling
    /// the operation. Do not reenter the connection during the loan.
    fn with_datagrams<O>(
        &mut self,
        op: impl FnOnce(&mut SelectedQueuesOf<T, P, F>, &mut PublisherOf<T, P>) -> O,
    ) -> Option<O>;

    /// Drain received datagrams after the layer has ended, including
    /// after the shared driver has finished or been cancelled. All clones
    /// consume the same records. A live or unused queue returns `None`; so
    /// does a shared driver whose teardown panicked before storing the
    /// records, indistinguishable from having none.
    fn with_datagram_remains<O>(
        &mut self,
        op: impl FnOnce(&mut F::Remains<T::Side>) -> O,
    ) -> Option<O>;

    /// Borrow this activation for ticket operations. Returns None if the
    /// layer is unavailable. Use the ticket itself after the layer ends.
    fn with_datagram_access<O>(
        &mut self,
        op: impl FnOnce(SelectedAccess<'_, T, P, F>) -> O,
    ) -> Option<O>;
}

impl<R, C, A, T, P, F> RunningDatagrams<T, P, F> for Running<R, A, SelectedDatagrams<T, P, F>>
where
    T: Choices<Side: DatagramSide, Host: DatagramChoices<DatagramQueues = DeferredDatagrams>>,
    P: ConnectionErrorsOf + PartPosition<Part> + LogicalPathKeys + PartStarts<T, P> + 'static,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: DatagramQueuesFamily + ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    F::Remains<T::Side>: crate::DatagramLayerRemains,
    SelectedQueuesOf<T, P, F>: DatagramQueues<
            CloseCauseOf<T, P>,
            SendTypes<T, P>,
            Config = F::Config,
            Events = SharedEventsOf<T, P>,
            Intake = SelectedIntakeOf<T, P, F>,
            Remains = F::Remains<T::Side>,
        >,
    PublisherOf<T, P>:
        StrategyPublisherFor<DatagramIntent<Urgency>, Slot<P>, SendDestinationOf<T, P>> + 'static,
    R: DriverOwner<Composition = C>,
    C: ConnectionComposition<Choices = T, Protocol = P>,
    C::Driver: Lend<kind::Established<T, P>, Needs<T, P>>,
    Application<A, SelectedDatagrams<T, P, F>>: Layer<C, ExtensionRecords = F::Remains<T::Side>>,
{
    fn with_datagrams<O>(
        &mut self,
        op: impl FnOnce(&mut SelectedQueuesOf<T, P, F>, &mut PublisherOf<T, P>) -> O,
    ) -> Option<O> {
        self.with_datagram_access(|access| access.with_queues(op))
    }

    fn with_datagram_remains<O>(
        &mut self,
        op: impl FnOnce(&mut F::Remains<T::Side>) -> O,
    ) -> Option<O> {
        self.with_extension_records(crate::DATAGRAM_AUTH, op)
    }

    fn with_datagram_access<O>(
        &mut self,
        op: impl FnOnce(SelectedAccess<'_, T, P, F>) -> O,
    ) -> Option<O> {
        self.with_extension(crate::DATAGRAM_AUTH, |driver, datagrams| {
            driver
                .lend::<_, Needs<T, P>, _>(&kind::Established::<T, P>::at(), |steps| {
                    let ((result, changed), notify) = steps.next(|list_pat![layer, publisher]| {
                        let result = datagrams.with_access(layer, publisher.publisher_mut(), op);
                        (result, publisher.take_changed().is_some())
                    });
                    if changed {
                        notify.next(|mut firing| firing.fire(()));
                    }
                    result
                })
                .ok()
                .flatten()
                .flatten()
        })
        .flatten()
    }
}

impl<T, P, F> nitori_driver::driver::ExternalAuthority for SelectedDatagrams<T, P, F>
where
    T: Choices<Side: DatagramSide>,
    P: ConnectionErrorsOf,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: DatagramQueuesFamily + ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
{
    type Authority = crate::DatagramAuth;
}

// The proof stays inside the extension. Both the slot and the driver
// are borrowed only for this operation, never while the application waits.
impl<H, R, A, T, P, F> RunningDatagrams<T, P, F> for ApplicationHandle<H>
where
    T: Choices<Side: DatagramSide>,
    P: ConnectionErrorsOf + PartPosition<Part>,
    SendTypes<T, P>: HostSendStrategyTypes,
    F: DatagramQueuesFamily + ComponentPublishing<SendTypes<T, P>, DatagramIntent<Urgency>>,
    R: DriverOwner,
    Application<A, SelectedDatagrams<T, P, F>>:
        Layer<R::Composition, ExtensionRecords = F::Remains<T::Side>>,
    Running<R, A, SelectedDatagrams<T, P, F>>: RunningDatagrams<T, P, F>,
    H: ApplicationStorage<Driver = Running<R, A, SelectedDatagrams<T, P, F>>>,
{
    fn with_datagrams<O>(
        &mut self,
        op: impl FnOnce(&mut SelectedQueuesOf<T, P, F>, &mut PublisherOf<T, P>) -> O,
    ) -> Option<O> {
        self.with_extension(crate::DATAGRAM_AUTH, |running| running.with_datagrams(op))
            .flatten()
    }

    fn with_datagram_remains<O>(
        &mut self,
        op: impl FnOnce(&mut F::Remains<T::Side>) -> O,
    ) -> Option<O> {
        self.with_extension_records(crate::DATAGRAM_AUTH, op)
    }

    fn with_datagram_access<O>(
        &mut self,
        op: impl FnOnce(SelectedAccess<'_, T, P, F>) -> O,
    ) -> Option<O> {
        self.with_extension(crate::DATAGRAM_AUTH, |running| {
            running.with_datagram_access(op)
        })
        .flatten()
    }
}
