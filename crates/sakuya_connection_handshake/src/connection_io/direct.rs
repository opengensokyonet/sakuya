//! A handshake function on a connection whose host holds the driver.

use alloc::boxed::Box;
use core::{
    pin::{Pin, pin},
    task::{Context, Poll, ready},
};

use kasen_handshake::handshake::{ReturnedHandshakeError, RunHandshakeError};
use nitori_call::{LentCall, LentSlot, Operation, Start};
use sakuya_connection::v1::handshake::{HandshakeConnection, HandshakeDriver};

use super::{ConnectionFamily, HandshakeConnectionErrorOf, HandshakeIo};

/// A handshake function on a connection that is not shared: its host holds the
/// driver, and lends it for each poll.
///
/// `O` is the function as an operation: one of
/// [`operations`](super::operations), or one like it that the
/// [`call`](macro@nitori_call::call) macro makes of the host's own function.
/// Dropping this closes the connection, unless a server's handshake completed:
/// a client keeps reading tickets.
#[must_use = "dropping unfinished handshake work requests connection closure"]
pub struct DirectHandshake<C, O>
where
    C: HandshakeConnection,
    O: Operation<ConnectionFamily<C>> + for<'s> Start<'s, LentSlot<'s, ConnectionFamily<C>>>,
{
    /// `None` once the function ended.
    running: Option<Running<C, O>>,
}

struct Running<C, O>
where
    C: HandshakeConnection,
    O: Operation<ConnectionFamily<C>> + for<'s> Start<'s, LentSlot<'s, ConnectionFamily<C>>>,
{
    io: HandshakeIo<C>,
    call: Pin<Box<LentCall<ConnectionFamily<C>, O>>>,
}

impl<C, O> DirectHandshake<C, O>
where
    C: HandshakeConnection,
    O: Operation<ConnectionFamily<C>> + for<'s> Start<'s, LentSlot<'s, ConnectionFamily<C>>>,
{
    /// Runs `operation` for the handshake of `io`.
    pub fn new(io: HandshakeIo<C>, operation: O) -> Self {
        Self {
            running: Some(Running {
                io,
                call: Box::pin(LentCall::new(operation)),
            }),
        }
    }

    /// Advances the function with the connection state, its driver, or
    /// an existing connection entry. The host also polls the driver.
    ///
    /// The functions of [`operations`](super::operations) end with the
    /// connection, also while they wait for something else, such as a
    /// signature: with `Ok(())` when the handshake had completed, and with the
    /// reason the connection closed for otherwise.
    ///
    /// # Errors
    ///
    /// As the function's. A mistake in the configuration gives the handshake
    /// back beside the configuration, for another [`DirectHandshake`].
    ///
    /// # Panics
    ///
    /// Like a future, it is not polled again once it returned a result.
    #[expect(
        clippy::type_complexity,
        reason = "the result is that of a handshake function, written out"
    )]
    pub fn poll<G, Q, F>(
        &mut self,
        driver: &mut dyn HandshakeDriver<C>,
        cx: &mut Context<'_>,
    ) -> Poll<
        Result<
            (),
            RunHandshakeError<
                ReturnedHandshakeError<HandshakeIo<C>, G, Q>,
                F,
                HandshakeConnectionErrorOf<C>,
            >,
        >,
    >
    where
        O: Operation<
                ConnectionFamily<C>,
                Output = Result<
                    (),
                    RunHandshakeError<
                        ReturnedHandshakeError<(), G, Q>,
                        F,
                        HandshakeConnectionErrorOf<C>,
                    >,
                >,
            >,
    {
        let Running { io, call } = self
            .running
            .as_mut()
            .expect("a handshake function is not polled after it ended");
        let result = {
            let view = pin!(io.with_driver(driver));
            ready!(call.as_mut().poll_return_with_views(view, cx))
        };
        let ended = self.running.take();
        Poll::Ready(result.map_err(|error| match error {
            RunHandshakeError::Configuration { source } => RunHandshakeError::Configuration {
                source: ReturnedHandshakeError {
                    // invariant: it was borrowed above.
                    io: ended.expect("the handshake has just ended").io,
                    config: source.config,
                    source: source.source,
                },
            },
            RunHandshakeError::Handshake { source } => RunHandshakeError::Handshake { source },
        }))
    }
}
