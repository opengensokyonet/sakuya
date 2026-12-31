//! Share the selected application layer without transferring the power
//! to poll the transport or to choose another implementation.
//!
//! # Lock order
//!
//! When an operation borrows both an [`ApplicationSlot`] and a
//! [`SharedConnection`](crate::shared::SharedConnection), it always borrows the
//! [`ApplicationSlot`] first and the
//! [`SharedConnection`](crate::shared::SharedConnection) second (through
//! [`DriverOwner::with_driver_keeping`]). Neither [`ConnectionDriver`] nor the
//! connection tree holds or borrows an [`ApplicationSlot`], so no library path
//! takes the two wrappers in the reverse order. Callbacks and wakers running
//! while either wrapper is borrowed must not reenter the other. Writer
//! notifications are held outside both wrappers, including on cancellation
//! and unwind. The queue follows the connection across selections.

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
    const STREAM_EVENTS: bool = false;
    type Records;
    /// The nodes of the connection's tree that ended and are to be dropped.
    type Ended: Default;
    fn finish(&mut self, permit: Finish) -> Option<Self::Records>;
    /// Run `op`, and add what ended meanwhile to `ended`, also when `op`
    /// unwinds. The caller declares `ended` before it borrows the slot, so
    /// that it is dropped once the slot is let go.
    fn keeping_ended<O>(&mut self, ended: &mut Self::Ended, op: impl FnOnce(&mut Self) -> O) -> O;
}

pub struct Finish(());

impl<R: DriverOwner, S, D> ApplicationOwner for Running<R, S, D>
where
    Application<S, D>: Layer<R::Composition>,
{
    const STREAM_EVENTS: bool = <crate::v1::SharedEventsOf<
        <R::Composition as ConnectionComposition>::Choices,
        <R::Composition as ConnectionComposition>::Protocol,
    > as crate::v1::events::SharedEvents>::ENABLED;
    type Records = <Application<S, D> as Layer<R::Composition>>::ExtensionRecords;
    type Ended = EndedNodesOf<R::Composition>;
    fn finish(&mut self, _: Finish) -> Option<Self::Records> {
        self.release()
    }
    fn keeping_ended<O>(&mut self, ended: &mut Self::Ended, op: impl FnOnce(&mut Self) -> O) -> O {
        Running::keeping_ended(self, ended, op)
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

    fn end(&mut self, ended: &mut D::Ended, finished: &mut Option<D>) {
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
        let records = driver.keeping_ended(ended, |driver| driver.finish(Finish(())));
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
    writers: crate::shared::writer_wakes::Queue,
}

/// The unique future driving a shared application. Dropping it ends the
/// connection even if other tasks still hold application handles.
#[must_use = "a shared connection still needs a task driving it"]
pub struct ApplicationDriver<H, D: ApplicationOwner>
where
    H: SharedState<State = ApplicationSlot<D>>,
{
    state: H,
    writers: crate::shared::writer_wakes::Queue,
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
        let writers = self.writers.clone();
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
    pub(super) fn with_current<O>(&self, op: impl FnOnce(&mut X) -> O) -> Option<O> {
        let _links = crate::protocol::LinkLoan::enter();
        crate::v1::streams::delivery::within(
            X::STREAM_EVENTS.then(crate::v1::streams::delivery::scope),
            || {
                let mut writers = None;
                let mut ended = X::Ended::default();
                self.state.with(|slot| {
                    writers = Some(self.writers.hold());
                    slot.running()
                        .map(|running| running.keeping_ended(&mut ended, op))
                })
            },
        )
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
    /// If finishing the driver panicked before storing them, this returns
    /// `None`, indistinguishable from having no records.
    #[doc(hidden)]
    pub fn with_extension_records<O>(
        &self,
        proof: D::Authority,
        op: impl FnOnce(&mut <Application<S, D> as Layer<R::Composition>>::ExtensionRecords) -> O,
    ) -> Option<O> {
        let _links = crate::protocol::LinkLoan::enter();
        crate::v1::streams::delivery::within(
            crate::v1::streams::delivery::connection_scope::<R::Composition>(),
            || {
                let mut writers = None;
                let mut ended = EndedNodesOf::<R::Composition>::new();
                self.state.with(|slot| {
                    writers = Some(self.writers.hold());
                    match &mut slot.state {
                        State::Live(driver) => driver.keeping_ended(&mut ended, |driver| {
                            driver.with_extension_records(proof, op)
                        }),
                        State::Ended(records) => records.as_mut().map(op),
                    }
                })
            },
        )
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
        let _links = crate::protocol::LinkLoan::enter();
        crate::v1::streams::delivery::within(
            crate::v1::streams::delivery::connection_scope::<R::Composition>(),
            || {
                let mut writers = None;
                let mut ended = EndedNodesOf::<R::Composition>::new();
                self.state.with_mut(|slot| {
                    writers = Some(self.writers.hold());
                    slot.running().map(|running| {
                        running.keeping_ended(&mut ended, |running| running.with_driver(op))
                    })
                })
            },
        )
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

    /// Polls the connection, with the slot borrowed while it runs.
    ///
    /// # Panics
    ///
    /// When polled again after it completed, or after the poll that was to
    /// complete it unwound as the tree was dropped. The connection's handles
    /// still give its close reason.
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Declared in reverse drop order: `ended` drops before `finished`,
        // both after the slot is let go, also when `poll_step` or `end`
        // unwinds.
        let _links = crate::protocol::LinkLoan::enter();
        crate::v1::streams::delivery::within(
            crate::v1::streams::delivery::connection_scope::<R::Composition>(),
            || {
                let mut writers = None;
                let mut finished = None;
                let mut ended = EndedNodesOf::<R::Composition>::new();
                let this = self.get_mut();
                let task =
                    crate::shared::DeferredWakes(this.writers.clone()).wrap(cx.waker().clone());
                let result = this.state.with_mut(|slot| {
                    writers = Some(this.writers.hold());
                    let running = slot
                        .running()
                        .expect("a completed application driver cannot be polled");
                    match running.keeping_ended(&mut ended, |running| running.poll_prepared(&task))
                    {
                        Poll::Ready(Err(reason)) => {
                            slot.end(&mut ended, &mut finished);
                            Poll::Ready(reason)
                        }
                        Poll::Pending => Poll::Pending,
                        // The transport only requests choices while advancing its
                        // unique handshake, which completed before this handoff.
                        Poll::Ready(Ok(_)) => unreachable!("the final layer was already selected"),
                    }
                });
                drop(ended);
                drop(finished);
                result
            },
        )
    }
}

impl<H, D: ApplicationOwner> Drop for ApplicationDriver<H, D>
where
    H: SharedState<State = ApplicationSlot<D>>,
{
    fn drop(&mut self) {
        // Declared in reverse drop order: `ended` drops before `finished`,
        // both after the slot is let go, also when `end` unwinds.
        let _links = crate::protocol::LinkLoan::enter();
        crate::v1::streams::delivery::within(
            D::STREAM_EVENTS.then(crate::v1::streams::delivery::scope),
            || {
                let mut writers = None;
                let mut finished = None;
                let mut ended = D::Ended::default();
                self.state.with_mut(|slot| {
                    writers = Some(self.writers.hold());
                    slot.end(&mut ended, &mut finished);
                });
                drop(ended);
                drop(finished);
            },
        )
    }
}

/// Interleave two real handle borrows, pausing each after unlocking but
/// before returning to its caller. At least one guard is live throughout.
#[test]
fn a_waiting_handle_cannot_keep_the_previous_borrows_notifications() {
    use crate::shared::writer_wakes::Queue;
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
        type Ended = ();
        fn finish(&mut self, _: Finish) -> Option<()> {
            None
        }
        fn keeping_ended<O>(&mut self, _: &mut (), op: impl FnOnce(&mut Self) -> O) -> O {
            op(self)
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
                    let result = handle.with_current(|_| {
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
