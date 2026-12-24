//! Run kasen with the transport of a single QUIC connection.
//!
//! Keep polling the connection separately. The handshake can move to
//! another task, including after the client has begun reading tickets.
//! It holds no copy of the shared connection. Each transport operation
//! releases the connection before kasen continues.
//!
//! # Receive windows
//!
//! An engine reads a whole message at once, so the CRYPTO window of each
//! level must hold the largest message the engine reads there within its
//! limits. The first poll of a flow checks this before it reads or writes
//! anything. A connection's own configuration does not know the engine, and
//! accepts any window from QUIC's minimum up. These functions give the sizes
//! to choose:
//!
//! - Initial: [`InitialWindow::client_message_requirement`] and
//!   [`InitialWindow::server_message_requirement`];
//! - Handshake: [`HandshakeWindow::client_message_requirement`] and
//!   [`HandshakeWindow::server_message_requirement`];
//! - 1-RTT, for a client: [`OneRttWindow::client_message_requirement`].
//!
//! After the check failed, give larger windows with `set_windows` and poll the
//! same flow again. This holds for a level that is not open yet and for one
//! the connection opened as it was made. A window is only ever raised: where
//! the connection has a larger one than the flow is given, it stays. The flow
//! raises Initial at once, and a later level as it installs the keys of that
//! level.
//!
//! A server's flow cannot tell whether its engine asks for a client
//! certificate, and checks the Handshake window for the client's Finished
//! only. A host whose engine asks for one gives the level what
//! [`HandshakeWindow::server_message_requirement`] says for it. A certificate
//! that does not fit closes the connection with CRYPTO_BUFFER_EXCEEDED in the
//! middle of the handshake.

use alloc::{boxed::Box, rc::Rc};
use core::{
    cell::RefCell,
    future::poll_fn,
    mem,
    pin::{Pin, pin},
    task::{Context, Poll},
};

use kasen_handshake::{
    engine::{CryptoLevel, HandshakeError, ResumptionScope},
    message::MessageLimits,
    schedule::Exporter,
};
use nitori_call::LentCall;
use sakuya_connection::{
    connection_driver::{ConnectionComposition, ConnectionDriver},
    error::ConnectionErrorOf,
    shared::SharedConnection,
    v1::{
        application_handles::connection::ConnectionHandle,
        common_choices::{CommonSide, V1Choices},
        crypto::{
            CryptoCapacityError, CryptoWindowError, CryptoWindowState, HandshakeWindow,
            InitialWindow, OneRttWindow,
        },
        handshake::{
            Handshake, HandshakeAccessError, HandshakeConnection,
            transport::{HandshakeOperationError, ReceiveQueueGrowthError, Transport},
            version::VersionExchangeError,
        },
    },
};
use snafu::{ResultExt as _, Snafu};

use self::io::{Host, View};

type SideOf<C> = <<C as ConnectionComposition>::Choices as V1Choices>::Side;
type Alert<C> = <SideOf<C> as CommonSide>::AlertError;
type ProtocolError<C> = ConnectionErrorOf<<C as ConnectionComposition>::Protocol>;
type Failure<C> = HandshakeRunError<ProtocolError<C>>;
type Call<C, S, D, O> = Pin<Box<LentCall<Host<C, S, D>, O>>>;

/// Why the handshake could not enlarge its connection's datagram queue.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ResizeError {
    /// The connection could not be borrowed.
    #[snafu(display("cannot reach the handshake's connection"))]
    Access {
        /// The instance or lifetime check that prevented the loan.
        source: HandshakeAccessError,
    },
    /// The active connection cannot accommodate the requested change.
    #[snafu(display("cannot enlarge the initial path's receive area"))]
    Growth {
        /// The failed check on this connection.
        source: ReceiveQueueGrowthError,
    },
}

/// The engine has begun its work, or the flow has ended.
#[derive(Debug, Snafu)]
#[snafu(display("the handshake has already started"))]
pub struct HandshakeAlreadyStartedError;

/// Why the host could not continue the handshake.
#[derive(Debug, Snafu)]
#[snafu(module(run_error))]
pub enum HandshakeRunError<E> {
    /// The supplied driver or handle could not be used.
    #[snafu(display("cannot access the handshake connection"))]
    Access {
        /// The failed access.
        source: HandshakeAccessError,
    },
    /// A required window was not supplied to the flow or to the receiver.
    /// `set_windows` can still supply it.
    #[snafu(display("missing an open {level:?} CRYPTO window ({state:?})"))]
    MissingWindow {
        /// The level the engine needs.
        level: CryptoLevel,
        /// The current receive state.
        state: CryptoWindowState,
    },
    /// A receive window cannot hold the messages the engine reads within its
    /// limits. Nothing was read or written. `set_windows` can still
    /// [raise it](self#receive-windows).
    #[snafu(display("a CRYPTO receive window is too small for the handshake"))]
    Capacity {
        /// The level with its window and what it needs.
        source: CryptoCapacityError,
    },
    /// The host read the client's first message before it made the
    /// connection and did not record it, so the handshake would wait for it
    /// forever. Nothing was read or written.
    #[snafu(display("the first ClientHello was read before the handshake and not recorded"))]
    FirstMessageReadElsewhere,
    /// The operation does not apply to the current transport state.
    #[snafu(display("cannot apply a handshake operation"))]
    Operation {
        /// The rejected operation's failure.
        source: HandshakeOperationError<E>,
    },
    /// QUIC received the original engine or peer protocol error. Inspect
    /// the connection's close reason for the original source.
    #[snafu(display("handshake failure reported to the connection"))]
    Reported,
}

/// The window the level `level`, now in `state`, will have: the larger of the
/// one it is open with and `grant`. No grant helps a level the reader left or
/// the role never reads.
fn raised<E>(
    state: CryptoWindowState,
    level: CryptoLevel,
    grant: Option<usize>,
) -> Result<usize, HandshakeRunError<E>> {
    match state {
        CryptoWindowState::Open { capacity } => Ok(capacity.max(grant.unwrap_or(0))),
        CryptoWindowState::Pending => {
            grant.ok_or(HandshakeRunError::MissingWindow { level, state })
        }
        CryptoWindowState::Left => Err(window_error(CryptoWindowError::Left { level })),
        CryptoWindowState::Refused => Err(window_error(CryptoWindowError::Refused)),
    }
}

fn window_error<E>(source: CryptoWindowError) -> HandshakeRunError<E> {
    HandshakeRunError::Operation {
        source: HandshakeOperationError::Window { source },
    }
}

/// Checks that the Initial window, enlarged by `grant`, holds a message of
/// `minimum` bytes, and then enlarges it.
fn initial<E>(
    transport: &mut impl Transport,
    grant: Option<InitialWindow>,
    minimum: usize,
) -> Result<(), HandshakeRunError<E>> {
    let granted = grant.map(InitialWindow::capacity);
    let window = raised(
        transport.window_state(CryptoLevel::Initial),
        CryptoLevel::Initial,
        granted,
    )?;
    InitialWindow::check(window, minimum).context(run_error::CapacitySnafu)?;
    if let Some(window) = grant {
        transport
            .ensure_initial_window(window)
            .map_err(window_error)?;
    }
    Ok(())
}

enum Target<'a, C: HandshakeConnection, S> {
    Direct(&'a mut ConnectionDriver<C>),
    Shared(&'a ConnectionHandle<S>),
}

impl<C: HandshakeConnection, S: SharedConnection<Composition = C>> Target<'_, C, S> {
    fn borrow(&mut self) -> Target<'_, C, S> {
        match self {
            Self::Direct(driver) => Target::Direct(driver),
            Self::Shared(handle) => Target::Shared(handle),
        }
    }

    fn interact<R>(
        &mut self,
        handshake: &mut Handshake<C>,
        op: impl for<'a, 'v> FnOnce(&mut C::Interaction<'a, 'v>) -> R,
    ) -> Result<R, HandshakeAccessError> {
        match self {
            Self::Direct(driver) => C::interact(handshake, driver, op),
            Self::Shared(handle) => C::interact_shared(handshake, handle, op),
        }
    }

    fn resize(&mut self, handshake: &mut Handshake<C>, bytes: usize) -> Result<bool, ResizeError> {
        self.interact(handshake, |transport| {
            transport.ensure_receive_queue_byte_capacity(bytes)
        })
        .context(resize_error::AccessSnafu)?
        .context(resize_error::GrowthSnafu)
    }

    fn report(
        &mut self,
        handshake: &mut Handshake<C>,
        error: HandshakeError<Alert<C>, Failure<C>>,
    ) -> Result<(), Failure<C>> {
        let cause = match error {
            HandshakeError::Alert { source } => HandshakeError::Alert { source },
            HandshakeError::ProtocolViolation { source } => {
                HandshakeError::ProtocolViolation { source }
            }
            HandshakeError::Transport { source } => match source {
                HandshakeRunError::Operation {
                    source:
                        HandshakeOperationError::Protocol { source }
                        | HandshakeOperationError::Version {
                            source: VersionExchangeError::Transport { source },
                        },
                } => HandshakeError::Transport { source },
                HandshakeRunError::Access {
                    source: HandshakeAccessError::Closed,
                } => return Ok(()),
                other => return Err(other),
            },
        };
        match self.interact(handshake, |transport| transport.fail(cause)) {
            Ok(()) => Err(HandshakeRunError::Reported),
            Err(HandshakeAccessError::Closed) => Ok(()),
            Err(source) => Err(HandshakeRunError::Access { source }),
        }
    }
}

enum Phase<E, W, D, H, T> {
    Start {
        settings: W,
        engine: E,
        limits: MessageLimits,
    },
    Running {
        data: D,
        work: Work<H, T>,
    },
    Ended,
}

enum Work<H, T> {
    Handshake(H),
    Tickets(T),
}

// Both roles lend the same view for one poll. The two operations have
// different concrete future types and different ticket completion types.
macro_rules! drive {
    ($side:ident) => {
        /// Whether the connection has published the authenticated result.
        /// The client must continue reading tickets afterwards.
        pub fn is_complete(&self) -> bool {
            self.handshake.is_complete()
        }

        /// Enlarge the initial path's receive area during this handshake.
        /// Returns whether the capacity increased. Subsequent paths inherit
        /// at least the new limit. Other existing paths retain their limits.
        ///
        /// # Errors
        ///
        /// Returns [`ResizeError`] for another connection, a closed or ended
        /// handshake, an absent receiver or an excessive byte count.
        pub fn ensure_receive_queue_byte_capacity(
            &mut self,
            driver: &mut ConnectionDriver<C>,
            bytes: usize,
        ) -> Result<bool, ResizeError> {
            Target::<C, S>::Direct(driver).resize(&mut self.handshake, bytes)
        }

        /// Grow the same queue via a short loan of a shared driver.
        ///
        /// # Errors
        ///
        /// As for [`Self::ensure_receive_queue_byte_capacity`].
        pub fn ensure_receive_queue_byte_capacity_shared(
            &mut self,
            handle: &ConnectionHandle<S>,
            bytes: usize,
        ) -> Result<bool, ResizeError> {
            Target::Shared(handle).resize(&mut self.handshake, bytes)
        }

        /// Advance alongside a directly held driver until stopped, or until
        /// the server has issued its tickets. The first poll checks that the
        /// receive windows hold the messages the engine reads, before it
        /// reads or writes anything. After an error of that check,
        /// [raise the window](super#receive-windows) with
        /// [`Self::set_windows`] before retrying this flow. Otherwise stop
        /// polling on readiness.
        ///
        /// # Errors
        ///
        /// Returns a host error or reports that QUIC received a failure.
        pub fn poll(
            &mut self,
            driver: &mut ConnectionDriver<C>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Failure<C>>> {
            self.advance(Target::Direct(driver), cx)
        }

        /// Use a shared handle for this poll only. The same retry rules
        /// apply as for [`Self::poll`].
        ///
        /// # Errors
        ///
        /// As for [`Self::poll`], including passing a different connection.
        pub fn poll_shared(
            &mut self,
            handle: &ConnectionHandle<S>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Failure<C>>> {
            self.advance(Target::Shared(handle), cx)
        }

        /// Run alongside the shared connection driver. Cancelling this
        /// borrow leaves all progress in the movable handshake.
        ///
        /// # Errors
        ///
        /// Returns the failure from [`Self::poll_shared`].
        pub async fn run_shared(&mut self, handle: &ConnectionHandle<S>) -> Result<(), Failure<C>> {
            poll_fn(|cx| self.poll_shared(handle, cx)).await
        }

        fn advance(
            &mut self,
            mut target: Target<'_, C, S>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Failure<C>>> {
            loop {
                if matches!(self.phase, Phase::Ended) || self.handshake.poll_stopped(cx).is_ready()
                {
                    self.phase = Phase::Ended;
                    return Poll::Ready(Ok(()));
                }
                // Validate the handle even while kasen is waiting on an
                // external service and might perform no transport operation.
                let first = Self::check_first_message(&self.handshake);
                let setup = target.interact(&mut self.handshake, |transport| match &self.phase {
                    Phase::Start {
                        settings, limits, ..
                    } => {
                        // no window helps a handshake that cannot go on
                        first?;
                        Self::prepare(transport, settings, limits).map(Some)
                    }
                    _ => Ok(None),
                });
                match setup {
                    Err(HandshakeAccessError::Closed) => {
                        self.phase = Phase::Ended;
                        return Poll::Ready(Ok(()));
                    }
                    Err(source) => return Poll::Ready(Err(HandshakeRunError::Access { source })),
                    // Window preparation precedes parameter publication and
                    // engine work. Keep the engine for a corrected grant.
                    Ok(Err(
                        source @ (HandshakeRunError::FirstMessageReadElsewhere
                        | HandshakeRunError::MissingWindow { .. }
                        | HandshakeRunError::Capacity { .. }
                        | HandshakeRunError::Operation {
                            source: HandshakeOperationError::Window { .. },
                        }),
                    )) => return Poll::Ready(Err(source)),
                    Ok(Err(source)) => {
                        self.phase = Phase::Ended;
                        return Poll::Ready(
                            target
                                .report(&mut self.handshake, HandshakeError::Transport { source }),
                        );
                    }
                    Ok(Ok(Some(data))) => {
                        self.phase = match mem::replace(&mut self.phase, Phase::Ended) {
                            Phase::Start { engine, limits, .. } => Phase::Running {
                                data,
                                work: Work::Handshake(Self::begin(
                                    &mut self.handshake,
                                    engine,
                                    limits,
                                )),
                            },
                            phase => phase,
                        };
                    }
                    Ok(Ok(None)) => {}
                }
                let Phase::Running { data, work } = &mut self.phase else {
                    continue;
                };
                let mut deferred = None;
                let view = View {
                    handshake: &mut self.handshake,
                    target: target.borrow(),
                    data,
                    deferred: &mut deferred,
                };
                let result = match work {
                    Work::Handshake(call) => call
                        .as_mut()
                        .poll_return_with_views(pin!(view), cx)
                        .map(|r| r.map(Some)),
                    Work::Tickets(call) => call
                        .as_mut()
                        .poll_return_with_views(pin!(view), cx)
                        .map(|r| r.map(|_| None)),
                };
                if let Some(source) = deferred {
                    self.phase = Phase::Ended;
                    return Poll::Ready(match source {
                        HandshakeAccessError::Closed => Ok(()),
                        source => Err(HandshakeRunError::Access { source }),
                    });
                }
                match result {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => {
                        self.phase = Phase::Ended;
                        return Poll::Ready(target.report(&mut self.handshake, error));
                    }
                    Poll::Ready(Ok(None)) => {
                        self.phase = Phase::Ended;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Ok(Some(state))) => {
                        *work =
                            Work::Tickets(Box::pin(LentCall::new($side::Tickets::<E>::new(state))));
                    }
                }
            }
        }
    };
}

mod client_flow;
mod io;
mod server_flow;

pub use client_flow::ClientHandshake;
pub use server_flow::ServerHandshake;

#[cfg(test)]
mod tests {
    use super::*;

    type Raised = Result<usize, HandshakeRunError<()>>;

    /// Whatever is granted, a level that cannot be opened any more is told as
    /// such, not as one that a larger window would do for.
    #[test]
    fn no_window_is_asked_for_a_level_that_is_not_read_any_more() {
        let level = CryptoLevel::Handshake;
        for grant in [None, Some(1), Some(1 << 20)] {
            let left: Raised = raised(CryptoWindowState::Left, level, grant);
            assert!(matches!(
                left,
                Err(HandshakeRunError::Operation {
                    source: HandshakeOperationError::Window {
                        source: CryptoWindowError::Left {
                            level: CryptoLevel::Handshake
                        }
                    }
                })
            ));
            let refused: Raised = raised(CryptoWindowState::Refused, CryptoLevel::OneRtt, grant);
            assert!(matches!(
                refused,
                Err(HandshakeRunError::Operation {
                    source: HandshakeOperationError::Window {
                        source: CryptoWindowError::Refused
                    }
                })
            ));
        }
    }

    #[test]
    fn a_window_is_only_raised_and_a_missing_one_asked_for() {
        let level = CryptoLevel::Handshake;
        let open = CryptoWindowState::Open { capacity: 10 };
        for (grant, window) in [(None, 10), (Some(5), 10), (Some(20), 20)] {
            let raised: Raised = raised(open, level, grant);
            assert!(matches!(raised, Ok(capacity) if capacity == window));
        }
        let pending = CryptoWindowState::Pending;
        let granted: Raised = raised(pending, level, Some(5));
        assert!(matches!(granted, Ok(5)));
        let missing: Raised = raised(pending, level, None);
        assert!(matches!(
            missing,
            Err(HandshakeRunError::MissingWindow {
                level: CryptoLevel::Handshake,
                state: CryptoWindowState::Pending
            })
        ));
    }
}
