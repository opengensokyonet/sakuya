//! Moving a live transport between the components selected for its layers.

use super::{Attachment, Change, ContinueFrom, DriverOwner, Layer, Participant, Selection, Start};
use crate::{
    connection_driver::{ConnectionComposition, ConnectionDriver, EndedNodesOf},
    kind,
    share::LogicalPathKeys,
    start::PartStarts,
    v1::{
        Choices, CloseCauseOf,
        packet_service::{Application, Attached, Placement},
        send::SendTypes,
        send_planning::{HostSendStrategyTypes, SendStrategyCore, SendStrategyOf},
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
    need::Mut,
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
pub struct Running<R: DriverOwner, S = InDriver, D = InDriver>
where
    Application<S, D>: Layer<R::Composition>,
{
    // End the tree before notifying components on cancellation.
    owner: R,
    pub(super) writers: crate::shared::writer_wakes::Queue,
    current: Current<R::Composition, S, D>,
    stage: Option<Selection>,
    /// The nodes that ended and are not dropped yet.
    ended: EndedNodesOf<R::Composition>,
    /// Whether whoever borrowed this owner drops the nodes that ended.
    keeping: bool,
}

impl<R: DriverOwner> Running<R>
where
    Application<InDriver, InDriver>: Layer<R::Composition>,
{
    /// Keep the driver while the external handshake is in progress.
    /// No stream set or queue implementation is supplied yet.
    pub fn new(mut owner: R) -> Self {
        Self {
            writers: owner.with_driver(|driver| driver.writers.clone()),
            owner,
            current: Current::new(InDriver, InDriver),
            stage: None,
            ended: EndedNodesOf::<R::Composition>::new(),
            keeping: false,
        }
    }
}

impl<R: DriverOwner, S, D> Running<R, S, D>
where
    Application<S, D>: Layer<R::Composition>,
{
    /// The most recent selection made by this owner, if any.
    pub fn stage(&self) -> Option<Selection> {
        self.stage
    }

    /// Borrow the connection, for example to advance the external handshake.
    pub fn with_driver<O>(
        &mut self,
        op: impl FnOnce(&mut ConnectionDriver<R::Composition>) -> O,
    ) -> O {
        self.with_layer(|driver, _| op(driver))
    }

    /// Run `op` with this owner borrowed from other storage. The nodes that
    /// ended meanwhile are added to `ended`, also when `op` unwinds, for the
    /// caller to drop once the storage is let go too: a drop may use an
    /// application handle, which borrows it. They have ended, so the
    /// components were told all they hear from them.
    pub(super) fn keeping_ended<O>(
        &mut self,
        ended: &mut EndedNodesOf<R::Composition>,
        op: impl FnOnce(&mut Self) -> O,
    ) -> O {
        struct Keeping<'a, R: DriverOwner, S, D>
        where
            Application<S, D>: Layer<R::Composition>,
        {
            running: &'a mut Running<R, S, D>,
            ended: &'a mut EndedNodesOf<R::Composition>,
        }

        impl<R: DriverOwner, S, D> Drop for Keeping<'_, R, S, D>
        where
            Application<S, D>: Layer<R::Composition>,
        {
            fn drop(&mut self) {
                self.running.keeping = false;
                self.ended.append(&mut self.running.ended);
            }
        }

        self.keeping = true;
        let keeping = Keeping {
            running: self,
            ended,
        };
        op(&mut *keeping.running)
    }

    /// Drop the nodes that ended, unless whoever borrowed this owner does.
    fn drop_ended(&mut self) {
        if !self.keeping {
            self.ended.clear();
        }
    }

    /// Run `op` on the connection and its components, with the
    /// notifications of the layer applied before and after it. Once the
    /// layer's publisher is gone, the components are told the end after the
    /// connection is let go: a tree that was given up tells the end only
    /// then, as it is ended or, after a panic in it, dropped.
    fn with_layer<O>(
        &mut self,
        op: impl FnOnce(&mut ConnectionDriver<R::Composition>, &mut Attached<Application<S, D>>) -> O,
    ) -> O {
        let layer = self.current.live();
        let done = self.owner.with_driver_keeping(&mut self.ended, |driver| {
            if !layer.0.flush(driver) {
                return Err(op);
            }
            let out = op(driver, layer);
            Ok((out, layer.0.flush(driver)))
        });
        let out = match done {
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
                    .with_driver_keeping(&mut self.ended, |driver| op(driver, layer));
                layer.0.ended();
                out
            }
        };
        self.drop_ended();
        out
    }

    /// Lend a selected extension to its author for one operation, under
    /// the same authority as on a shared application handle. The stream
    /// component is never part of the loan. A panic in `op` ends the
    /// connection, and the extension is not lent again.
    #[doc(hidden)]
    pub fn with_extension<O>(
        &mut self,
        _proof: D::Authority,
        op: impl FnOnce(&mut ConnectionDriver<R::Composition>, &mut D) -> O,
    ) -> Option<O>
    where
        D: ExternalAuthority,
    {
        self.with_components(|driver, layer| op(driver, &mut layer.datagrams))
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
        self.with_layer(|_, _| ());
        let layer = &mut self.current.live().0;
        <Application<S, D> as Layer<R::Composition>>::records_mut(layer).map(op)
    }

    pub(super) fn release(
        &mut self,
    ) -> Option<<Application<S, D> as Layer<R::Composition>>::ExtensionRecords> {
        // Stop the tree before reading the component's last notifications.
        // This also handles cancellation before another transport poll.
        self.owner
            .with_driver_keeping(&mut self.ended, ConnectionDriver::abandon);
        let layer = &mut self.current.live().0;
        <Application<S, D> as Layer<R::Composition>>::ended(layer);
        <Application<S, D> as Layer<R::Composition>>::take_records(layer)
    }

    /// Borrow the currently selected components only while that selection
    /// applies to the application layer. Component authors must preserve
    /// this layer's state and the identity of each active component.
    pub(super) fn with_components<O>(
        &mut self,
        op: impl FnOnce(&mut ConnectionDriver<R::Composition>, &mut Application<S, D>) -> O,
    ) -> Option<O> {
        self.with_layer(|driver, layer| {
            (matches!(driver.attachment, Attachment::Selected) && !driver.is_stopped())
                .then(|| driver.with_selected(|driver| op(driver, &mut layer.0)))
        })
    }
}

impl<R, C, T, P, S, D> Running<R, S, D>
where
    R: DriverOwner<Composition = C>,
    C: ConnectionComposition<Choices = T, Protocol = P>,
    Application<S, D>: Layer<C>,
    T: Choices,
    P: LogicalPathKeys + PartStarts<T, P> + crate::error::ConnectionErrorsOf + 'static,
{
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
        let task = crate::shared::DeferredWakes(self.writers.clone()).wrap(cx.waker().clone());
        self.poll_prepared(&task)
    }

    pub(super) fn poll_prepared(
        &mut self,
        task: &core::task::Waker,
    ) -> Poll<Result<Selection, CloseReason<CloseCauseOf<T, P>>>>
    where
        Attached<Application<S, D>>: Respond<C::Driver>,
    {
        let cx = &mut Context::from_waker(task);
        self.with_layer(|driver, layer| {
            // What the components are notified of from here on is applied
            // before this poll returns, or wakes `cx`. After a panic they are
            // not lent again, and this poll ends the connection.
            // Lock order: `with_layer` borrows `SharedConnection` while any
            // surrounding `ApplicationSlot` is already borrowed
            // (`ApplicationSlot` -> `SharedConnection`). Even a dormant
            // participant may replace its previous task during registration.
            if !driver.is_stopped() {
                driver.with_selected(|_| {
                    <Application<S, D> as Layer<C>>::register(&mut layer.0, task);
                });
            }
            match driver.poll_attached(cx, layer) {
                Poll::Ready(reason) => Poll::Ready(Err(reason)),
                Poll::Pending => driver
                    .selection()
                    .map_or(Poll::Pending, |choice| Poll::Ready(Ok(choice))),
            }
        })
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
        self.with_layer(|_, _| ());
        let result = self.owner.with_driver(|driver| {
            let Attachment::Choosing(change) = driver.attachment else {
                return Err(SelectionError::NotRequested);
            };
            use crate::v1::application_handles::atomic_caps::RecordCloseCap;
            let open = driver
                .lend_public::<_, nitori_driver::need::Cap<RecordCloseCap<T, P>>, _>(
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
                .lend::<_, Mut<SendStrategyCore<SendStrategyOf<T, P>>>, _>(
                    &KeyAddress::child::<kind::BeforeDraining<T, P>, _>(()),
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
            driver.attachment = Attachment::Selected;
            driver.wake_driver();
            Ok((next, change.selection()))
        });
        match result {
            Ok((current, stage)) => Ok(Running {
                stage: Some(stage),
                owner: self.owner,
                writers: self.writers,
                current,
                ended: self.ended,
                keeping: false,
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
