//! Share the selected application layer without transferring the power
//! to poll the transport or to choose another implementation.

use super::{DriverOwner, Layer, Running, Selection};
use crate::{
    connection_driver::{ConnectionComposition, ConnectionDriver, EndedNodesOf},
    v1::{
        CloseCauseOf,
        packet_service::{Application, Attached},
    },
};
use core::{
    fmt,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use nitori_driver::{call::Respond, driver::ExternalAuthority};
use nitori_sync::SharedState;
use sakuya_stream_v1::connection::CloseReason;
use snafu::Snafu;

/// The driver releases its live transport and keeps only the records of
/// an extension that started. Only the shared slot can initiate this step.
#[doc(hidden)]
pub trait ApplicationOwner {
    type Records;
    /// The nodes of the connection's tree that ended and are to be dropped.
    type Ended;
    fn finish(&mut self, permit: Finish) -> Option<Self::Records>;
    /// Run `op`, and give what ended meanwhile, to be dropped once the slot
    /// is let go.
    fn keeping_ended<O>(&mut self, op: impl FnOnce(&mut Self) -> O) -> Kept<O, Self::Ended>;
}

/// What an operation in a slot gave, with what ended meanwhile.
#[must_use = "what ended is dropped once the slot is let go"]
pub struct Kept<O, E> {
    pub(super) out: O,
    pub(super) ended: E,
}

impl<O, E> Kept<O, E> {
    /// Drop what ended, with the slot let go.
    fn settle(self) -> O {
        let Self { out, ended } = self;
        drop(ended);
        out
    }
}

pub struct Finish(());

impl<R: DriverOwner, S, D> ApplicationOwner for Running<R, S, D>
where
    Application<S, D>: Layer<R::Composition>,
{
    type Records = <Application<S, D> as Layer<R::Composition>>::ExtensionRecords;
    type Ended = EndedNodesOf<R::Composition>;
    fn finish(&mut self, _: Finish) -> Option<Self::Records> {
        self.release()
    }
    fn keeping_ended<O>(&mut self, op: impl FnOnce(&mut Self) -> O) -> Kept<O, Self::Ended> {
        Running::keeping_ended(self, op)
    }
}

enum State<D: ApplicationOwner> {
    Live(D),
    Ended(Option<D::Records>),
}

/// Storage for the final driver. Choose a shared-state wrapper suitable
/// for the tasks that will use the application handle.
pub struct ApplicationSlot<D: ApplicationOwner> {
    state: State<D>,
}

impl<D: ApplicationOwner> ApplicationSlot<D> {
    fn running(&mut self) -> Option<&mut D> {
        match &mut self.state {
            State::Live(driver) => Some(driver),
            State::Ended(_) => None,
        }
    }

    fn end(&mut self) -> Option<D> {
        let records = self.running()?.finish(Finish(()));
        // Publish the records before releasing the lock. A woken reader
        // must see either the live driver or the final records.
        match core::mem::replace(&mut self.state, State::Ended(records)) {
            State::Live(driver) => Some(driver),
            State::Ended(_) => unreachable!("the slot was just borrowed live"),
        }
    }
}

/// Storage chosen by the owner of the shared driver.
#[doc(hidden)]
pub trait ApplicationStorage: SharedState<State = ApplicationSlot<Self::Driver>> {
    type Driver: ApplicationOwner;
}
impl<H, D: ApplicationOwner> ApplicationStorage for H
where
    H: SharedState<State = ApplicationSlot<D>>,
{
    type Driver = D;
}

/// An application handle and its unique driving task.
pub struct SharedApplication<H, D: ApplicationOwner>
where
    H: SharedState<State = ApplicationSlot<D>>,
{
    /// Give a clone of this handle to each application task.
    pub handle: ApplicationHandle<H>,
    /// Keep polling this driver until the transport ends.
    pub driver: ApplicationDriver<H, D>,
}

/// An application handle issued after the final selection.
///
/// Each operation borrows the connection briefly. Do not reenter the
/// wrapper or the connection during an operation.
#[derive(Clone)]
pub struct ApplicationHandle<H> {
    state: H,
}

/// The unique future driving a shared application. Dropping it ends the
/// connection even if other tasks still hold application handles.
#[must_use = "a shared connection still needs a task driving it"]
pub struct ApplicationDriver<H, D: ApplicationOwner>
where
    H: SharedState<State = ApplicationSlot<D>>,
{
    state: H,
}

/// The external handshake has not yet handed this driver its final
/// application components. Keep driving it or make its outstanding choice.
#[derive(Snafu)]
#[snafu(display("the application layer has not been established"))]
pub struct NotEstablishedError<R> {
    /// The unchanged owner, with its current components.
    pub running: R,
}
impl<R> fmt::Debug for NotEstablishedError<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotEstablishedError")
            .finish_non_exhaustive()
    }
}

impl<R: DriverOwner, S, D> Running<R, S, D>
where
    Application<S, D>: Layer<R::Composition>,
{
    /// Issue the application handle and a driver. Taking the handle does
    /// not start a stream set or allocate queues. The original connection
    /// handle can still observe the handshake and request closure.
    ///
    /// # Errors
    ///
    /// Returns the owner unchanged at an early layer or while a component
    /// choice is still outstanding.
    #[allow(
        clippy::result_large_err,
        reason = "the running connection is returned intact"
    )]
    pub fn share_established<H>(
        self,
        wrap: impl FnOnce(ApplicationSlot<Self>) -> H,
    ) -> Result<SharedApplication<H, Self>, NotEstablishedError<Self>>
    where
        H: SharedState<State = ApplicationSlot<Self>> + Clone,
    {
        if self.stage() != Some(Selection::Established) {
            return Err(NotEstablishedError { running: self });
        }
        let state = wrap(ApplicationSlot {
            state: State::Live(self),
        });
        Ok(SharedApplication {
            handle: ApplicationHandle {
                state: state.clone(),
            },
            driver: ApplicationDriver { state },
        })
    }
}

impl<H, X: ApplicationOwner> ApplicationHandle<H>
where
    H: SharedState<State = ApplicationSlot<X>>,
{
    pub(super) fn with_current<O>(&self, op: impl FnOnce(&mut X) -> O) -> Option<O> {
        self.state
            .with(|slot| slot.running().map(|running| running.keeping_ended(op)))
            .map(Kept::settle)
    }
}

impl<H, R: DriverOwner, S, D> ApplicationHandle<H>
where
    H: SharedState<State = ApplicationSlot<Running<R, S, D>>>,
    Application<S, D>: Layer<R::Composition>,
    D: ExternalAuthority,
{
    /// The same extension proof grants access to records after the live
    /// driver has ended. Cloning the handle never duplicates these records.
    #[doc(hidden)]
    pub fn with_extension_records<O>(
        &self,
        proof: D::Authority,
        op: impl FnOnce(&mut <Application<S, D> as Layer<R::Composition>>::ExtensionRecords) -> O,
    ) -> Option<O> {
        self.state
            .with(|slot| match &mut slot.state {
                State::Live(driver) => {
                    let Kept { out, ended } =
                        driver.keeping_ended(|driver| driver.with_extension_records(proof, op));
                    Kept {
                        out,
                        ended: Some(ended),
                    }
                }
                State::Ended(records) => Kept {
                    out: records.as_mut().map(op),
                    ended: None,
                },
            })
            .settle()
    }

    /// The selected extension can lend its component using its own proof.
    #[doc(hidden)]
    pub fn with_extension<O>(
        &self,
        _proof: D::Authority,
        op: impl FnOnce(&mut Running<R, S, D>) -> O,
    ) -> Option<O> {
        self.with_current(op)
    }
}

impl<H, D: ApplicationOwner> Unpin for ApplicationDriver<H, D> where
    H: SharedState<State = ApplicationSlot<D>>
{
}

impl<H, R: DriverOwner, S, D> ApplicationDriver<H, Running<R, S, D>>
where
    H: SharedState<State = ApplicationSlot<Running<R, S, D>>>,
    Application<S, D>: Layer<R::Composition>,
{
    /// Short direct borrow for the remaining external handshake work, for
    /// example the client's receipt of session tickets.
    pub fn with_driver<O>(
        &mut self,
        op: impl FnOnce(&mut ConnectionDriver<R::Composition>) -> O,
    ) -> Option<O> {
        self.state
            .with_mut(|slot| {
                slot.running()
                    .map(|running| running.keeping_ended(|running| running.with_driver(op)))
            })
            .map(Kept::settle)
    }
}

impl<H, R: DriverOwner, S, D> Future for ApplicationDriver<H, Running<R, S, D>>
where
    H: SharedState<State = ApplicationSlot<Running<R, S, D>>>,
    Application<S, D>: Layer<R::Composition>,
    Attached<Application<S, D>>: Respond<<R::Composition as ConnectionComposition>::Driver>,
{
    type Output = CloseReason<
        CloseCauseOf<
            <R::Composition as ConnectionComposition>::Choices,
            <R::Composition as ConnectionComposition>::Protocol,
        >,
    >;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let (result, ended, finished) = self.get_mut().state.with_mut(|slot| {
            let running = slot
                .running()
                .expect("a completed application driver cannot be polled");
            let Kept { out: step, ended } = running.keeping_ended(|running| running.poll_step(cx));
            match step {
                Poll::Ready(Err(reason)) => (Poll::Ready(reason), ended, slot.end()),
                Poll::Pending => (Poll::Pending, ended, None),
                // The transport only requests choices while advancing its
                // unique handshake, which completed before this handoff.
                Poll::Ready(Ok(_)) => unreachable!("the final layer was already selected"),
            }
        });
        drop(ended);
        drop(finished);
        result
    }
}

impl<H, D: ApplicationOwner> Drop for ApplicationDriver<H, D>
where
    H: SharedState<State = ApplicationSlot<D>>,
{
    fn drop(&mut self) {
        drop(self.state.with_mut(ApplicationSlot::end));
    }
}
