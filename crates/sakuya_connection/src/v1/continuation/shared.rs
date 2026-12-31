//! Share the selected application layer without transferring the power
//! to poll the transport or to choose another implementation.
//!
//! # Lock order
//!
//! Operations that need both the application and its connection borrow
//! [`ApplicationSlot`] first and the connection second. The connection tree
//! never borrows its application slot. A single cleanup batch holds nodes,
//! detached trees and notifications past both borrows, even on cancellation
//! or unwind. The writer queue follows the connection across selections.

use super::{Layer, Running, Selection, running::ComponentNeeds};
use crate::connection_driver::Cleanup;
use crate::{
    connection_driver::{ConnectionComposition, ConnectionEntry, ConnectionState},
    shared::writer_wakes::Queue,
    v1::{
        CloseCauseOf,
        packet_service::{Application, Attached},
        send::SendTypes,
        send_planning::{HostSendStrategyTypes, PublisherOf},
    },
};
use core::{
    fmt,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use nitori_driver::{
    call::Respond,
    driver::{ExternalAuthority, Lend},
};
use nitori_sync::SharedState;
use sakuya_stream_v1::connection::CloseReason;
use snafu::Snafu;

/// The driver releases its live transport and keeps only the records of
/// an extension that started. Only the shared slot can initiate this step.
#[doc(hidden)]
pub trait ApplicationOwner {
    type Records;
    /// Held outside the application slot throughout each operation.
    type Cleanup: Default;
    /// Keep component cleanup outside the storage borrow.
    fn with_cleanup<O>(op: impl FnOnce(&mut Self::Cleanup) -> O) -> O {
        op(&mut Self::Cleanup::default())
    }
    /// Attach writer notifications to `deferred` when it already schedules
    /// cleanup, returning `true` if `deferred` owns the hold.
    fn attach_writers(_deferred: &mut Self::Cleanup, _queue: &Queue) -> bool {
        false
    }
    fn finish(&mut self, permit: Finish, deferred: &mut Self::Cleanup) -> Option<Self::Records>;
}

pub struct Finish(());

impl<R: ConnectionState, S, D> ApplicationOwner for Running<R, S, D>
where
    Application<S, D>: Layer<R::Composition>,
{
    type Records = <Application<S, D> as Layer<R::Composition>>::ExtensionRecords;
    type Cleanup = Cleanup<<R::Composition as ConnectionComposition>::Driver>;
    fn with_cleanup<O>(op: impl FnOnce(&mut Self::Cleanup) -> O) -> O {
        Cleanup::run(op)
    }
    fn attach_writers(deferred: &mut Self::Cleanup, queue: &Queue) -> bool {
        deferred.hold_writers(queue);
        true
    }
    fn finish(&mut self, _: Finish, deferred: &mut Self::Cleanup) -> Option<Self::Records> {
        self.release(deferred)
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
    fn borrow<O>(
        state: &impl SharedState<State = Self>,
        queue: &Queue,
        op: impl FnOnce(&mut Self, &mut D::Cleanup) -> O,
    ) -> O {
        D::with_cleanup(|deferred| {
            let mut writers = None;
            state.with(|slot| {
                if !D::attach_writers(deferred, queue) {
                    writers = Some(queue.hold());
                }
                op(slot, deferred)
            })
        })
    }

    fn running(&mut self) -> Option<&mut D> {
        match &mut self.state {
            State::Live(driver) => Some(driver),
            State::Ended(_) => None,
        }
    }

    fn end(&mut self, deferred: &mut D::Cleanup, finished: &mut Option<D>) {
        if !matches!(self.state, State::Live(_)) {
            return;
        }
        // Leave the slot ended before running `finish`: if finishing or taking
        // the extension's records unwinds, the slot stays `State::Ended(None)`
        // (so `with_extension_records` returns `None`, indistinguishable from
        // having no records), the finished owner and ended nodes drop once the
        // slot is let go, and a later drop of the driver does not run `finish`
        // again.
        let State::Live(driver) = core::mem::replace(&mut self.state, State::Ended(None)) else {
            unreachable!("the slot was just checked live");
        };
        let driver = finished.insert(driver);
        let records = driver.finish(Finish(()), deferred);
        // Publish the records before releasing the lock. A woken reader
        // must see either the live driver or the final records.
        self.state = State::Ended(records);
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
#[must_use = "dropping the application also drops its connection driver"]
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
    writers: Queue,
}

/// The unique future driving a shared application. Dropping it ends the
/// connection even if other tasks still hold application handles.
#[must_use = "a shared connection still needs a task driving it"]
pub struct ApplicationDriver<H, D: ApplicationOwner>
where
    H: SharedState<State = ApplicationSlot<D>>,
{
    state: H,
    writers: Queue,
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

impl<R: ConnectionState, S, D> Running<R, S, D>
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
        let writers = self.owner.writers().clone();
        let state = wrap(ApplicationSlot {
            state: State::Live(self),
        });
        Ok(SharedApplication {
            handle: ApplicationHandle {
                state: state.clone(),
                writers: writers.clone(),
            },
            driver: ApplicationDriver { state, writers },
        })
    }
}

impl<H, X: ApplicationOwner> ApplicationHandle<H>
where
    H: SharedState<State = ApplicationSlot<X>>,
{
    pub(super) fn with_current<O>(
        &self,
        op: impl FnOnce(&mut X, &mut X::Cleanup) -> O,
    ) -> Option<O> {
        let mut op = Some(op);
        ApplicationSlot::borrow(&self.state, &self.writers, |slot, deferred| {
            slot.running()
                .map(|running| op.take().expect("one application borrow")(running, deferred))
        })
    }
}

impl<H, R: ConnectionState, S, D> ApplicationHandle<H>
where
    H: SharedState<State = ApplicationSlot<Running<R, S, D>>>,
    Application<S, D>: Layer<R::Composition>,
    D: ExternalAuthority,
{
    /// The same extension proof grants access to records after the live
    /// driver has ended. Cloning the handle never duplicates these records.
    /// If finishing the driver panicked before storing them, this returns
    /// `None`, indistinguishable from having no records.
    #[doc(hidden)]
    pub fn with_extension_records<O>(
        &self,
        _proof: D::Authority,
        op: impl FnOnce(&mut <Application<S, D> as Layer<R::Composition>>::ExtensionRecords) -> O,
    ) -> Option<O> {
        let mut op = Some(op);
        ApplicationSlot::borrow(&self.state, &self.writers, |slot, deferred| {
            let records = match &mut slot.state {
                State::Live(driver) => driver.extension_records(deferred),
                State::Ended(records) => records.as_mut(),
            };
            records.map(|records| op.take().expect("one extension borrow")(records))
        })
    }

    /// The selected extension can lend its component using its own proof.
    #[doc(hidden)]
    pub fn with_extension<O>(
        &self,
        _proof: D::Authority,
        op: impl FnOnce(&mut ConnectionEntry<'_, '_, '_, R::Composition>, &mut D) -> O,
    ) -> Option<O> {
        let mut op = Some(op);
        self.with_current(|running, deferred| {
            running.with_components(deferred, |driver, application| {
                op.take().expect("one extension borrow")(driver, &mut application.datagrams)
            })
        })
        .flatten()
    }
}

impl<H, R, S, D, C, T, P> ApplicationHandle<H>
where
    H: SharedState<State = ApplicationSlot<Running<R, S, D>>>,
    R: ConnectionState<Composition = C>,
    C: ConnectionComposition<Choices = T, Protocol = P>,
    T: crate::v1::Choices,
    P: crate::share::LogicalPathKeys
        + crate::start::PartStarts<T, P>
        + crate::error::ConnectionErrorsOf
        + 'static,
    Application<S, D>: Layer<C>,
    D: ExternalAuthority,
    SendTypes<T, P>: HostSendStrategyTypes,
    PublisherOf<T, P>: 'static,
{
    /// The shared counterpart of [`Running::with_extension_state`].
    #[doc(hidden)]
    pub fn with_extension_state<X, O>(
        &self,
        proof: D::Authority,
        op: impl FnOnce(&mut D, &mut X, &mut PublisherOf<T, P>) -> Option<O>,
    ) -> Option<O>
    where
        X: ExternalAuthority<Authority = D::Authority> + 'static,
        C::Driver: Lend<crate::kind::Established<T, P>, ComponentNeeds<T, P, X>>,
    {
        let mut op = Some(op);
        self.with_current(|running, deferred| {
            running.with_component::<X, _>(deferred, proof, |application, state, publisher| {
                op.take().expect("one extension borrow")(
                    &mut application.datagrams,
                    state,
                    publisher,
                )
            })
        })
        .flatten()
    }
}

impl<H, D: ApplicationOwner> Unpin for ApplicationDriver<H, D> where
    H: SharedState<State = ApplicationSlot<D>>
{
}

impl<H, R: ConnectionState, S, D> ApplicationDriver<H, Running<R, S, D>>
where
    H: SharedState<State = ApplicationSlot<Running<R, S, D>>>,
    Application<S, D>: Layer<R::Composition>,
{
    /// Short direct borrow for the remaining external handshake work, for
    /// example the client's receipt of session tickets.
    pub fn with_driver<O>(
        &mut self,
        op: impl FnOnce(&mut ConnectionEntry<'_, '_, '_, R::Composition>) -> O,
    ) -> Option<O> {
        let mut op = Some(op);
        ApplicationSlot::borrow(&self.state, &self.writers, |slot, deferred| {
            slot.running().map(|running| {
                running.with_layer(deferred, |driver, _| {
                    op.take().expect("one driver borrow")(driver)
                })
            })
        })
    }
}

impl<H, D: ApplicationOwner> ApplicationDriver<H, D>
where
    H: SharedState<State = ApplicationSlot<D>>,
{
    /// A poll or cancellation may detach the owner. Release deferred work
    /// first, then the detached owner, then writer notifications, all after
    /// the slot borrow ends, including when polling or finishing unwinds.
    fn with_owner<O>(
        &mut self,
        op: impl FnOnce(&mut ApplicationSlot<D>, &mut D::Cleanup, &mut Option<D>) -> O,
    ) -> O {
        let mut writers = None;
        let mut finished = None;
        D::with_cleanup(|deferred| {
            self.state.with_mut(|slot| {
                writers = Some(self.writers.hold());
                op(slot, deferred, &mut finished)
            })
        })
    }
}

impl<H, R: ConnectionState, S, D> Future for ApplicationDriver<H, Running<R, S, D>>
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

    /// Polls the connection, with the slot borrowed while it runs.
    ///
    /// # Panics
    ///
    /// When polled again after it completed, or after the poll that was to
    /// complete it unwound as the tree was dropped. The connection's handles
    /// still give its close reason.
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let task = crate::shared::DeferredWakes(this.writers.clone()).wrap(cx.waker().clone());
        this.with_owner(|slot, deferred, finished| {
            let running = slot
                .running()
                .expect("a completed application driver cannot be polled");
            match running.poll_prepared(task, deferred) {
                Poll::Ready(Err(reason)) => {
                    slot.end(deferred, finished);
                    Poll::Ready(reason)
                }
                Poll::Pending => Poll::Pending,
                // The final handoff already completed the unique handshake.
                Poll::Ready(Ok(_)) => unreachable!("the final layer was already selected"),
            }
        })
    }
}

impl<H, D: ApplicationOwner> Drop for ApplicationDriver<H, D>
where
    H: SharedState<State = ApplicationSlot<D>>,
{
    fn drop(&mut self) {
        self.with_owner(ApplicationSlot::end);
    }
}

/// Interleave two real handle borrows, pausing each after unlocking but
/// before returning to its caller. At least one guard is live throughout.
#[test]
fn a_waiting_handle_cannot_keep_the_previous_borrows_notifications() {
    use std::{
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
            mpsc::{Receiver, RecvTimeoutError, Sender, channel},
        },
        task::{Wake, Waker},
        thread,
        time::{Duration, Instant},
    };

    struct Owner;
    impl ApplicationOwner for Owner {
        type Records = ();
        type Cleanup = ();
        fn finish(&mut self, _: Finish, _: &mut ()) -> Option<()> {
            None
        }
    }

    #[derive(Debug, PartialEq)]
    enum Step {
        Waiting,
        Inside,
        Unlocked,
        Done(usize, usize),
    }

    fn recv_within<T>(
        rx: &Receiver<T>,
        deadline: Instant,
        context: &str,
    ) -> Result<T, RecvTimeoutError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        rx.recv_timeout(remaining).inspect_err(|&err| {
            if matches!(err, RecvTimeoutError::Timeout) {
                panic!("interleaved borrow test timed out while {context}");
            }
        })
    }

    struct Storage {
        slot: Arc<Mutex<ApplicationSlot<Owner>>>,
        step: Sender<Step>,
        resume: Receiver<()>,
        deadline: Instant,
        worker: usize,
        round: Arc<AtomicUsize>,
    }
    impl nitori_sync::MutState for Storage {
        type State = ApplicationSlot<Owner>;

        fn with_mut<R>(&mut self, op: impl FnOnce(&mut Self::State) -> R) -> R {
            nitori_sync::SharedState::with(self, op)
        }
    }

    impl SharedState for Storage {
        fn with<R>(&self, op: impl FnOnce(&mut Self::State) -> R) -> R {
            let round = self.round.load(Ordering::Relaxed);
            let _ = self.step.send(Step::Waiting);
            let out = op(&mut self.slot.lock().unwrap());
            let _ = self.step.send(Step::Unlocked);
            let _ = recv_within(
                &self.resume,
                self.deadline,
                &format!(
                    "worker {} round {} waiting to resume after Unlocked",
                    self.worker, round
                ),
            );
            out
        }
    }
    struct Task(AtomicUsize);
    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    const TURNS: usize = 32;
    let deadline = Instant::now() + Duration::from_secs(10);
    let slot = Arc::new(Mutex::new(ApplicationSlot {
        state: State::Live(Owner),
    }));
    let writers = Queue::default();
    thread::scope(|scope| {
        let start = |worker: usize| {
            let (step, observe) = channel();
            let (resume, commands) = channel();
            let round = Arc::new(AtomicUsize::new(0));
            let handle = ApplicationHandle {
                state: Storage {
                    slot: slot.clone(),
                    step,
                    resume: commands,
                    deadline,
                    worker,
                    round: round.clone(),
                },
                writers: writers.clone(),
            };
            scope.spawn(move || {
                for r in 0..TURNS / 2 {
                    round.store(r, Ordering::Relaxed);
                    let task = Arc::new(Task(AtomicUsize::new(0)));
                    let mut disconnected = false;
                    let mut registration = None;
                    let result = handle.with_current(|_, _| {
                        if handle.state.step.send(Step::Inside).is_err() {
                            disconnected = true;
                            return;
                        }
                        if recv_within(
                            &handle.state.resume,
                            deadline,
                            &format!("worker {worker} round {r} waiting to resume from Inside"),
                        )
                        .is_err()
                        {
                            disconnected = true;
                            return;
                        }
                        handle.writers.wake(Waker::from(task.clone()));
                        handle.writers.release(Waker::from(task.clone()));
                        assert_eq!(task.0.load(Ordering::Relaxed), 0);
                        let wakes = crate::shared::DeferredWakes(handle.writers.clone());
                        let wrap = || wakes.wrap(Waker::from(task.clone()));
                        wakes.release(wrap());
                        let batch = sakuya_stream_v1::waker_registration::WakerRegistry::default();
                        registration = Some(batch.register(&wrap()));
                        wakes.broadcast(batch);
                        crate::v1::streams::owner::reclaim_for_test(
                            handle.writers.clone(),
                            &wrap(),
                        );
                        assert_eq!(Arc::strong_count(&task), 6);
                    });
                    result.unwrap();
                    if disconnected {
                        return;
                    }
                    if handle
                        .state
                        .step
                        .send(Step::Done(
                            task.0.load(Ordering::Relaxed),
                            Arc::strong_count(&task),
                        ))
                        .is_err()
                    {
                        return;
                    }
                }
            });
            (resume, observe)
        };
        let first = start(0);
        assert_eq!(
            recv_within(&first.1, deadline, "initial worker 0 Waiting").unwrap(),
            Step::Waiting
        );
        assert_eq!(
            recv_within(&first.1, deadline, "initial worker 0 Inside").unwrap(),
            Step::Inside
        );
        let pair = [first, start(1)];
        for turn in 0..TURNS {
            let active = turn % 2;
            let waiting = 1 - active;
            let (resume, steps) = &pair[active];
            let other = &pair[waiting].1;
            let more = turn + 1 < TURNS;
            if more {
                assert_eq!(
                    recv_within(
                        other,
                        deadline,
                        &format!("turn {turn} waiting for worker {waiting} Waiting")
                    )
                    .unwrap(),
                    Step::Waiting
                );
            }
            resume.send(()).unwrap();
            assert_eq!(
                recv_within(
                    steps,
                    deadline,
                    &format!("turn {turn} waiting for worker {active} Unlocked")
                )
                .unwrap(),
                Step::Unlocked
            );
            if more {
                assert_eq!(
                    recv_within(
                        other,
                        deadline,
                        &format!("turn {turn} waiting for worker {waiting} Inside")
                    )
                    .unwrap(),
                    Step::Inside
                );
            }
            resume.send(()).unwrap();
            assert_eq!(
                recv_within(
                    steps,
                    deadline,
                    &format!("turn {turn} waiting for worker {active} Done")
                )
                .unwrap(),
                Step::Done(4, 1)
            );
        }
    });
}
