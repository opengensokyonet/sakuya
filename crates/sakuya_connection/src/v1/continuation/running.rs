//! Moving a live transport between the components selected for its layers.

use super::{Attachment, Change, ContinueFrom, Layer, Participant, Selection, Start};
use crate::connection_driver::Cleanup;
use crate::{
    SAKUYA_AUTH,
    connection_driver::{
        ConnectionComposition, ConnectionDriver, ConnectionEntry, ConnectionState,
    },
    kind,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        close_request::DatagramAcceptance,
        component_events::SendIntentsChanged,
        packet_service::{Application, Attached, Placement},
        send::SendTypes,
        send_planning::{
            HostSendStrategyTypes, PublisherOf, SendStrategyCore, SendStrategyOf,
            SendStrategyPublisher,
        },
        streams::{PlacementOf, access::InDriver},
    },
};
use core::{
    fmt,
    marker::PhantomData,
    task::{Context, Poll},
};
use nitori_driver::{
    call::Respond,
    driver::{ExternalAuthority, Lend, OperateError},
    need::{At, Fire, Mut, SequentialNeeds},
    nitori_hetero::{List, list, list_pat},
    structure::KeyAddress,
};
use sakuya_stream_v1::connection::CloseReason;
use snafu::Snafu;

/// Why the connection could not take a new selection.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum SelectionError {
    /// The handshake has not opened the next boundary.
    #[snafu(display("the connection has no pending application selection"))]
    NotRequested,
    /// A stream frame can arrive at the next poll.
    #[snafu(display("an incoming stream requires a selected stream set"))]
    MissingStreams,
    /// An extension can receive data at the next poll.
    #[snafu(display("the extension needs an application component"))]
    MissingExtension,
    /// The connection cannot send again.
    #[snafu(display("the connection has stopped sending"))]
    Closed,
    /// The driver ended or a previous operation panicked.
    #[snafu(display("cannot select application components"))]
    Driver {
        /// The driver's failure.
        source: OperateError,
    },
}

/// The failed selection and all the inputs needed to try again.
#[derive(Snafu)]
#[snafu(display("cannot continue the connection with these components"))]
pub struct ContinueError<R, S, D> {
    /// The unchanged running connection.
    pub running: R,
    /// The proposed stream selection.
    pub streams: S,
    /// The proposed extension selection.
    pub datagrams: D,
    /// The reason the selection could not be applied.
    pub source: SelectionError,
}
impl<R, S, D> fmt::Debug for ContinueError<R, S, D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContinueError")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

struct Current<C: ConnectionComposition, S, D>
where
    Application<S, D>: Layer<C>,
{
    // Empty only during the consuming transfer to the next owner.
    attached: Option<Attached<Application<S, D>>>,
    composition: PhantomData<fn() -> C>,
}

impl<C: ConnectionComposition, S, D> Current<C, S, D>
where
    Application<S, D>: Layer<C>,
{
    fn new(streams: S, datagrams: D) -> Self {
        Self {
            attached: Some(Attached(Application::new(streams, datagrams))),
            composition: PhantomData,
        }
    }
    fn live(&mut self) -> &mut Attached<Application<S, D>> {
        self.attached
            .as_mut()
            .expect("only the consuming handoff can take the layer")
    }
}

impl<C: ConnectionComposition, S, D> Drop for Current<C, S, D>
where
    Application<S, D>: Layer<C>,
{
    fn drop(&mut self) {
        if let Some(layer) = &mut self.attached {
            <Application<S, D> as Layer<C>>::ended(&mut layer.0);
        }
    }
}

/// The task that owns a connection until the next application choice or
/// connection end. It retains the transport itself between choices, so
/// queued input, a send being awaited and timer calls are not restarted.
#[must_use = "the owner must continue polling the connection"]
pub struct Running<R: ConnectionState, S = InDriver, D = InDriver>
where
    Application<S, D>: Layer<R::Composition>,
{
    // End the tree before notifying components on cancellation.
    pub(super) owner: ConnectionDriver<R>,
    current: Current<R::Composition, S, D>,
    stage: Option<Selection>,
}

impl<R: ConnectionState> Running<R>
where
    Application<InDriver, InDriver>: Layer<R::Composition>,
{
    /// Borrow the original transport for tests of in-tree components.
    #[cfg(feature = "test-util")]
    pub fn test_driver(&mut self) -> &mut ConnectionDriver<R> {
        &mut self.owner
    }

    /// Keep the driver while the external handshake is in progress.
    /// No stream set or queue implementation is supplied yet.
    pub fn new(owner: ConnectionDriver<R>) -> Self {
        Self {
            owner,
            current: Current::new(InDriver, InDriver),
            stage: None,
        }
    }
}

impl<R: ConnectionState, S, D> Running<R, S, D>
where
    Application<S, D>: Layer<R::Composition>,
{
    /// The most recent selection made by this owner, if any.
    pub fn stage(&self) -> Option<Selection> {
        self.stage
    }

    /// Own cleanup for a direct operation. A shared application instead
    /// creates this batch outside its slot borrow and passes it down.
    pub(super) fn with_deferred<O>(
        &mut self,
        op: impl FnOnce(&mut Self, &mut Cleanup<<R::Composition as ConnectionComposition>::Driver>) -> O,
    ) -> O {
        use crate::v1::streams::delivery;

        let _links = crate::protocol::LinkLoan::enter();
        delivery::within(delivery::connection_scope::<R::Composition>(), || {
            let mut deferred = Cleanup::default();
            op(self, &mut deferred)
        })
    }

    /// Borrow the connection, for example to advance the external handshake.
    pub fn with_driver<O>(
        &mut self,
        op: impl FnOnce(&mut ConnectionEntry<'_, '_, '_, R::Composition>) -> O,
    ) -> O {
        let mut op = Some(op);
        self.with_deferred(|running, deferred| {
            running.with_layer(deferred, |driver, _| {
                op.take().expect("one driver borrow")(driver)
            })
        })
    }

    /// Run `op` on the connection and its components, with the
    /// notifications of the layer applied before and after it. Once the
    /// layer's publisher is gone, the components are told the end after the
    /// connection is let go. The retained records are final even if the
    /// discarded tree has yet to run its own end hooks.
    pub(super) fn with_layer<O>(
        &mut self,
        deferred: &mut Cleanup<<R::Composition as ConnectionComposition>::Driver>,
        op: impl FnOnce(
            &mut ConnectionEntry<'_, '_, '_, R::Composition>,
            &mut Attached<Application<S, D>>,
        ) -> O,
    ) -> O {
        let layer = self.current.live();
        let done = self.owner.with_driver_deferred(deferred, |driver| {
            if !layer.0.flush(driver) {
                return Err(op);
            }
            let out = op(driver, layer);
            Ok((out, layer.0.flush(driver)))
        });
        match done {
            Ok((out, live)) => {
                if !live {
                    layer.0.ended();
                }
                out
            }
            Err(op) => {
                layer.0.ended();
                let out = self
                    .owner
                    .with_driver_deferred(deferred, |driver| op(driver, layer));
                layer.0.ended();
                out
            }
        }
    }

    /// Lend a selected extension to its author for one operation, under
    /// the same authority as on a shared application handle. The stream
    /// component is never part of the loan. A panic in `op` ends the
    /// connection, and the extension is not lent again.
    #[doc(hidden)]
    pub fn with_extension<O>(
        &mut self,
        _proof: D::Authority,
        op: impl FnOnce(&mut ConnectionEntry<'_, '_, '_, R::Composition>, &mut D) -> O,
    ) -> Option<O>
    where
        D: ExternalAuthority,
    {
        let mut op = Some(op);
        self.with_deferred(|running, deferred| {
            running.with_components(deferred, |driver, layer| {
                op.take().expect("one extension borrow")(driver, &mut layer.datagrams)
            })
        })
    }

    /// Borrow unread records left by the extension when its layer ended.
    /// No application operation can start a new queue through this loan.
    #[doc(hidden)]
    pub fn with_extension_records<O>(
        &mut self,
        _proof: D::Authority,
        op: impl FnOnce(&mut <Application<S, D> as Layer<R::Composition>>::ExtensionRecords) -> O,
    ) -> Option<O>
    where
        D: ExternalAuthority,
    {
        self.with_deferred(|running, deferred| running.extension_records(deferred).map(op))
    }

    pub(super) fn extension_records(
        &mut self,
        deferred: &mut Cleanup<<R::Composition as ConnectionComposition>::Driver>,
    ) -> Option<&mut <Application<S, D> as Layer<R::Composition>>::ExtensionRecords> {
        self.with_layer(deferred, |_, _| ());
        <Application<S, D> as Layer<R::Composition>>::records_mut(&mut self.current.live().0)
    }

    pub(super) fn release(
        &mut self,
        deferred: &mut Cleanup<<R::Composition as ConnectionComposition>::Driver>,
    ) -> Option<<Application<S, D> as Layer<R::Composition>>::ExtensionRecords> {
        // Stop the tree before reading the component's last notifications.
        // This also handles cancellation before another transport poll.
        self.owner.stop_deferred(deferred);
        let layer = &mut self.current.live().0;
        <Application<S, D> as Layer<R::Composition>>::ended(layer);
        <Application<S, D> as Layer<R::Composition>>::take_records(layer)
    }

    /// Borrow the currently selected components only while that selection
    /// applies to the application layer. Component authors must preserve
    /// this layer's state and the identity of each active component.
    pub(super) fn with_components<O>(
        &mut self,
        deferred: &mut Cleanup<<R::Composition as ConnectionComposition>::Driver>,
        op: impl FnOnce(&mut ConnectionEntry<'_, '_, '_, R::Composition>, &mut Application<S, D>) -> O,
    ) -> Option<O> {
        self.with_layer(deferred, |driver, layer| {
            (matches!(driver.attachment(), Attachment::Selected) && !driver.is_stopped())
                .then(|| op(driver, &mut layer.0))
        })
    }
}

/// The extension proves access to its component. The connection owns the
/// publisher loan and sends the change notification after releasing it.
pub(super) type ComponentNeeds<T, P, X> = SequentialNeeds<
    List![
        List![Mut<X>, Mut<SendStrategyPublisher<PublisherOf<T, P>>>],
        At<DatagramAcceptance, Fire<SendIntentsChanged>>,
    ],
>;

impl<R, C, T, P, S, D> Running<R, S, D>
where
    R: ConnectionState<Composition = C>,
    C: ConnectionComposition<Choices = T, Protocol = P>,
    Application<S, D>: Layer<C>,
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + crate::error::ConnectionErrorsOf + 'static,
{
    /// Borrow the selected extension alongside its own component.
    /// The extension and component must share the caller's authority.
    #[doc(hidden)]
    pub fn with_extension_state<X, O>(
        &mut self,
        proof: D::Authority,
        op: impl FnOnce(&mut D, &mut X, &mut PublisherOf<T, P>) -> Option<O>,
    ) -> Option<O>
    where
        D: ExternalAuthority,
        X: ExternalAuthority<Authority = D::Authority> + 'static,
        SendTypes<T, P>: HostSendStrategyTypes,
        PublisherOf<T, P>: 'static,
        C::Driver: Lend<kind::Established<T, P>, ComponentNeeds<T, P, X>>,
    {
        let mut op = Some(op);
        self.with_deferred(|running, deferred| {
            running.with_component::<X, _>(deferred, proof, |application, state, publisher| {
                op.take().expect("one extension borrow")(
                    &mut application.datagrams,
                    state,
                    publisher,
                )
            })
        })
    }

    pub(super) fn with_component<X, O>(
        &mut self,
        deferred: &mut Cleanup<C::Driver>,
        proof: X::Authority,
        op: impl FnOnce(&mut Application<S, D>, &mut X, &mut PublisherOf<T, P>) -> Option<O>,
    ) -> Option<O>
    where
        X: ExternalAuthority + 'static,
        SendTypes<T, P>: HostSendStrategyTypes,
        PublisherOf<T, P>: 'static,
        C::Driver: Lend<kind::Established<T, P>, ComponentNeeds<T, P, X>>,
    {
        self.with_components(deferred, |driver, application| {
            driver
                .lend_authorized::<_, ComponentNeeds<T, P, X>, _>(
                    &kind::Established::<T, P>::at(),
                    list![list![proof, SAKUYA_AUTH], SAKUYA_AUTH],
                    |steps| {
                        let ((output, changed), notify) =
                            steps.next(|list_pat![state, publisher]| {
                                let output = op(application, state, publisher.publisher_mut());
                                (output, publisher.take_changed().is_some())
                            });
                        if changed {
                            notify.next(|mut firing| firing.fire(()));
                        }
                        output
                    },
                )
                .ok()
                .flatten()
                .flatten()
        })
        .flatten()
    }

    /// Drive until the next choice, or return the connection's close reason.
    /// Repeated polls at a choice observe the same outstanding work unless
    /// the handshake advances or the connection closes.
    pub fn poll_step(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Selection, CloseReason<CloseCauseOf<T, P>>>>
    where
        Attached<Application<S, D>>: Respond<C::Driver>,
    {
        // The transport and selected components can each retain the driver
        // task. Its callbacks must also wait for an outer application slot.
        let task =
            crate::shared::DeferredWakes(self.owner.writers().clone()).wrap(cx.waker().clone());
        self.with_deferred(|running, deferred| running.poll_prepared(task, deferred))
    }

    pub(super) fn poll_prepared(
        &mut self,
        task: core::task::Waker,
        deferred: &mut Cleanup<C::Driver>,
    ) -> Poll<Result<Selection, CloseReason<CloseCauseOf<T, P>>>>
    where
        Attached<Application<S, D>>: Respond<C::Driver>,
    {
        self.owner
            .poll_attached(task, self.current.live(), deferred)
    }

    /// Continue with the implementations selected for this layer. A
    /// rejected 0-RTT layer never becomes an input to the successor.
    ///
    /// # Errors
    ///
    /// Returns the driver and both selections when the connection is not
    /// ready, has ended, or a required receive component is missing.
    #[allow(
        clippy::result_large_err,
        reason = "the caller gets its live transport back"
    )]
    #[expect(
        clippy::type_complexity,
        reason = "the successor names the two new types and the error returns every original input"
    )]
    pub fn select<J, K>(
        mut self,
        streams: J,
        datagrams: K,
    ) -> Result<Running<R, J::Next, K::Next>, ContinueError<Self, J, K>>
    where
        SendTypes<T, P>: HostSendStrategyTypes,
        C::Driver: Lend<kind::BeforeDraining<T, P>, Mut<SendStrategyCore<SendStrategyOf<T, P>>>>,
        SendStrategyOf<T, P>: 'static,
        S: Participant<T, P>,
        D: Participant<T, P>,
        J: ContinueFrom<T, P, S>,
        K: ContinueFrom<T, P, D>,
        Application<J::Next, K::Next>: Layer<C>,
        Attached<Application<J::Next, K::Next>>: Respond<C::Driver>,
    {
        let mut inputs = Some(Application::new(streams, datagrams));
        self.with_driver(|_| ());
        let result = self.owner.with_driver(|driver| {
            let Attachment::Choosing(change) = driver.attachment() else {
                return Err(SelectionError::NotRequested);
            };
            use crate::v1::application_handles::atomic_caps::RecordCloseCap;
            let open = driver
                .lend::<_, nitori_driver::need::Cap<RecordCloseCap<T, P>>, _>(
                    &KeyAddress::here(),
                    |close| !close.closing(),
                )
                .map_err(|source| SelectionError::Driver { source })?;
            if open != Some(true) {
                return Err(SelectionError::Closed);
            }
            if !matches!(change, Change::EarlyWrite) {
                if <PlacementOf<T> as Placement>::SELECT_AT_HANDOFF && !J::Next::SELECTED {
                    return Err(SelectionError::MissingStreams);
                }
                if <P::ApplicationPlacement as Placement>::SELECT_AT_HANDOFF && !K::Next::SELECTED {
                    return Err(SelectionError::MissingExtension);
                }
            }
            let inherit = !matches!(change, Change::Rejected);
            let next = driver
                .lend_authorized::<_, Mut<SendStrategyCore<SendStrategyOf<T, P>>>, _>(
                    &KeyAddress::child::<kind::BeforeDraining<T, P>, _>(()),
                    SAKUYA_AUTH,
                    |core| {
                        let input = inputs.take().expect("a single construction borrow");
                        let previous = self.current.attached.take().expect("one active layer").0;
                        let mut start = Start {
                            strategy: core.strategy_mut(),
                        };
                        let streams = input.streams.continue_from(
                            (inherit && S::SELECTED).then_some(previous.streams),
                            &mut start,
                        );
                        let datagrams = input.datagrams.continue_from(
                            (inherit && D::SELECTED).then_some(previous.datagrams),
                            &mut start,
                        );
                        Current::new(streams, datagrams)
                    },
                )
                .map_err(|source| SelectionError::Driver { source })?
                .ok_or(SelectionError::Closed)?;
            driver.set_attachment(Attachment::Selected);
            driver.wake_driver();
            Ok((next, change.selection()))
        });
        match result {
            Ok((current, stage)) => Ok(Running {
                stage: Some(stage),
                owner: self.owner,
                current,
            }),
            Err(source) => {
                let Application {
                    streams, datagrams, ..
                } = inputs.expect("no construction loan was made on failure");
                Err(ContinueError {
                    running: self,
                    streams,
                    datagrams,
                    source,
                })
            }
        }
    }
}
