//! The connection for one visit, and the capabilities of both sides.

use core::{
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::{Buf, BufMut};
use kasen_handshake::{
    crypto_stream::{CryptoInput, CryptoLevel, CryptoOutput},
    handshake::HandshakeError,
    resumption::ResumptionScope,
};
use nitori_io::{Read, ReadSegment, Write, WriteSegment};
use sakuya_connection::{
    shared::{ConnectionState, SharedState},
    v1::{
        application_handles::connection::ConnectionHandle,
        handshake::{
            Handshake, HandshakeAccessError, HandshakeConnection, HandshakeDriver,
            transport::Transport,
        },
    },
};
use sakuya_stream_v1::connection::ConnectionClosedError;

use super::{
    AlertOf, ConnectionFamily, HandshakeConnectionError, HandshakeConnectionErrorOf, HandshakeIo,
    ProtocolErrorOf,
    closing::{ClosingTasks, ClosingWait},
    error::OperationFailure,
};

/// A handshake with its connection, for one visit.
///
/// A handshake function uses it through the capabilities of
/// [`ConnectionFamily`]. [`interact`](Self::interact) is for what those do not
/// provide, such as completing with an exporter that is not of kasen. Such a
/// function asks [`closed`](Self::closed) and
/// [`poll_closing`](Self::poll_closing) for the connection's close.
///
/// A direct visit borrows its driver, state or existing entry for the visit.
/// A shared handle borrows the connection for each operation, so between
/// operations the function may use another handle of the same connection.
pub struct HandshakeView<'v, C: HandshakeConnection> {
    io: &'v mut HandshakeIo<C>,
    connection: Connection<'v, C>,
}

/// How a view reaches the connection.
enum Connection<'v, C: HandshakeConnection> {
    Driver(&'v mut dyn HandshakeDriver<C>),
    Shared(&'v dyn HandshakeHandle<C>),
}

/// A handle of a shared connection of the composition `C`.
///
/// This erases what the connection is shared in. The family of the views
/// names the composition alone, so that a connection whose host holds the
/// driver, and which is not shared, has the same family and the same errors.
pub(super) trait HandshakeHandle<C: HandshakeConnection> {
    /// Runs `op` once on the connection, borrowed meanwhile, or not at all
    /// when this fails.
    fn interact(
        &self,
        handshake: &mut Handshake<C>,
        op: &mut dyn for<'a, 'b> FnMut(&mut C::Interaction<'a, 'b>),
    ) -> Result<(), HandshakeAccessError>;
}

impl<C, S> HandshakeHandle<C> for ConnectionHandle<S>
where
    C: HandshakeConnection,
    S: SharedState + ConnectionState<Composition = C>,
{
    fn interact(
        &self,
        handshake: &mut Handshake<C>,
        op: &mut dyn for<'a, 'b> FnMut(&mut C::Interaction<'a, 'b>),
    ) -> Result<(), HandshakeAccessError> {
        C::interact_shared(handshake, self, |transport| op(transport))
    }
}

impl<'v, C: HandshakeConnection> HandshakeView<'v, C> {
    pub(super) fn on_driver(
        io: &'v mut HandshakeIo<C>,
        driver: &'v mut dyn HandshakeDriver<C>,
    ) -> Self {
        Self {
            io,
            connection: Connection::Driver(driver),
        }
    }

    pub(super) fn on_shared(
        io: &'v mut HandshakeIo<C>,
        handle: &'v dyn HandshakeHandle<C>,
    ) -> Self {
        Self {
            io,
            connection: Connection::Shared(handle),
        }
    }

    pub(super) fn io(&mut self) -> &mut HandshakeIo<C> {
        self.io
    }

    /// One operation on the connection, which is let go afterwards.
    ///
    /// # Errors
    ///
    /// As [`Handshake::interact`].
    pub fn interact<R>(
        &mut self,
        op: impl for<'a, 'b> FnOnce(&mut C::Interaction<'a, 'b>) -> R,
    ) -> Result<R, HandshakeAccessError> {
        let handshake = &mut self.io.handshake;
        match &mut self.connection {
            Connection::Driver(driver) => C::interact(handshake, *driver, op),
            Connection::Shared(handle) => {
                let mut op = Some(op);
                let mut result = None;
                handle.interact(handshake, &mut |transport| {
                    if let Some(op) = op.take() {
                        result = Some(op(transport));
                    }
                })?;
                // invariant: an access that did not fail ran the operation
                Ok(result.expect("the operation ran on the connection"))
            }
        }
    }

    /// The connection's error once it takes no more operations: it has a
    /// reason to close, whoever gave it, or the handshake was given up and its
    /// driver is still to write that reason.
    ///
    /// The reason is read from the handshake, so it is that of the handshake's
    /// own connection also when the view was made with another one.
    pub fn closed(&mut self) -> Option<HandshakeConnectionErrorOf<C>> {
        self.close_reason().or_else(|| match self.interact(|_| ()) {
            // Another connection tells nothing about this one.
            Ok(()) | Err(HandshakeAccessError::DifferentConnection) => None,
            // A driver that panicked writes its reason as it is asked.
            Err(source) => Some(self.access_error(source)),
        })
    }

    /// The error with the reason to close, once one is written.
    fn close_reason(&self) -> Option<HandshakeConnectionErrorOf<C>> {
        self.io
            .handshake
            .close_reason()
            .map(|reason| HandshakeConnectionError::Closed {
                source: ConnectionClosedError::new(reason),
            })
    }

    /// The error of [`closed`](Self::closed) once there is one. Until then the
    /// task of the latest call is woken when the connection stops, which its
    /// driver sees to once there is a reason to close. A read that waits in
    /// another task is woken as well.
    pub fn poll_closing(&mut self, cx: &mut Context<'_>) -> Poll<HandshakeConnectionErrorOf<C>> {
        if let Some(error) = self.closed() {
            return Poll::Ready(error);
        }
        self.poll_stopped(ClosingWait::Closing, cx)
    }

    /// The connection's error once it has stopped. Until then the task that
    /// `wait`s is woken when it does, and that of the other wait as well.
    fn poll_stopped(
        &mut self,
        wait: ClosingWait,
        cx: &mut Context<'_>,
    ) -> Poll<HandshakeConnectionErrorOf<C>> {
        let waker = self.io.closing.waker(wait, cx.waker());
        ready!(
            self.io
                .handshake
                .poll_stopped(&mut Context::from_waker(&waker))
        );
        self.io.closing = ClosingTasks::default();
        Poll::Ready(self.access_error(HandshakeAccessError::Closed))
    }

    /// Lets go of the task of a read, which waits no more.
    fn end_read_wait(&mut self) {
        if let Some(waker) = self.io.closing.end_read() {
            // What the connection keeps for the read is replaced. If it
            // stopped meanwhile, the next operation tells.
            let _ = self
                .io
                .handshake
                .poll_stopped(&mut Context::from_waker(&waker));
        }
    }

    /// The error of a connection that cannot be used for `source`: the reason
    /// it closed for, when it has one.
    fn access_error(&self, source: HandshakeAccessError) -> HandshakeConnectionErrorOf<C> {
        self.close_reason()
            .unwrap_or(HandshakeConnectionError::Access { source })
    }

    /// An operation that may fail. For an error of its own the connection
    /// closes at once: here the error is owned, and the reason shares it.
    pub(super) fn apply<R>(
        &mut self,
        op: impl for<'a, 'b> FnOnce(
            &mut C::Interaction<'a, 'b>,
        ) -> Result<R, OperationFailure<ProtocolErrorOf<C>>>,
    ) -> Result<R, HandshakeConnectionErrorOf<C>> {
        if let Some(error) = self.io.deferred.take() {
            return Err(error);
        }
        let result = self.interact(|transport| {
            op(transport).map_err(|failure| match failure {
                OperationFailure::Host(failure) => Some(failure),
                OperationFailure::Connection(source) => {
                    transport.fail(HandshakeError::Transport { source });
                    None
                }
            })
        });
        match result {
            Ok(Ok(result)) => Ok(result),
            Ok(Err(Some(failure))) => Err(failure.into()),
            Ok(Err(None)) => Err(self.access_error(HandshakeAccessError::Closed)),
            Err(source) => Err(self.access_error(source)),
        }
    }

    /// Keeps `error` for the next operation that can fail.
    pub(super) fn defer(&mut self, error: HandshakeConnectionErrorOf<C>) {
        self.io.deferred.get_or_insert(error);
    }

    /// The scope of the tickets for the connection as it is now. When the
    /// connection cannot be reached it is empty, and the next operation that
    /// can fail reports that.
    pub(super) fn resumption_scope(&mut self) -> ResumptionScope {
        match self.interact(|transport| transport.resumption_scope()) {
            Ok(scope) => scope,
            Err(source) => {
                let error = self.access_error(source);
                self.defer(error);
                ResumptionScope::empty()
            }
        }
    }

    /// Closes the open connection for `error`.
    pub(super) fn fail<F>(&mut self, error: &HandshakeError<F, HandshakeConnectionErrorOf<C>>)
    where
        F: Clone + Into<AlertOf<C>>,
    {
        let cause = match error {
            HandshakeError::Alert { source } => HandshakeError::Alert {
                source: source.clone().into(),
            },
            HandshakeError::ProtocolViolation { source } => {
                HandshakeError::ProtocolViolation { source: *source }
            }
            // An error of the connection's own closed it where it occurred,
            // and no close reason describes a mistake of the host.
            HandshakeError::Transport { .. } => {
                self.io.handshake.abandon();
                return;
            }
        };
        if self.interact(|transport| transport.fail(cause)).is_err() {
            // The connection closed meanwhile and keeps its first reason, or
            // the view was made with another one.
            self.io.handshake.abandon();
        }
    }
}

impl<C: HandshakeConnection> Read for ConnectionFamily<C> {
    type Error = HandshakeConnectionErrorOf<C>;
    type Metadata = ();

    fn poll_read<'v, B: BufMut + ?Sized>(
        view: Pin<&mut HandshakeView<'v, C>>,
        cx: &mut Context<'_>,
        output: &mut B,
    ) -> Poll<Result<Option<ReadSegment<()>>, Self::Error>>
    where
        Self: 'v,
    {
        let view = view.get_mut();
        match view.apply(|transport| Ok(transport.poll_read(cx, output)))? {
            Poll::Ready(count) => {
                view.end_read_wait();
                Poll::Ready(Ok(NonZeroUsize::new(count).map(|count| ReadSegment {
                    count,
                    metadata: (),
                })))
            }
            // A wait for CRYPTO bytes ends with the connection.
            Poll::Pending => view.poll_stopped(ClosingWait::Read, cx).map(Err),
        }
    }
}

impl<C: HandshakeConnection> CryptoInput for ConnectionFamily<C> {
    type LevelError = HandshakeConnectionErrorOf<C>;

    fn move_input_to<'v>(
        view: Pin<&mut HandshakeView<'v, C>>,
        level: CryptoLevel,
    ) -> Result<(), Self::LevelError>
    where
        Self: 'v,
    {
        view.get_mut().apply(|transport| {
            transport
                .move_input_to(level)
                .map_err(OperationFailure::Connection)
        })
    }
}

impl<C: HandshakeConnection> Write<()> for ConnectionFamily<C> {
    type Error = HandshakeConnectionErrorOf<C>;
    type Report = ();

    fn poll_write<'v, B: Buf + ?Sized>(
        view: Pin<&mut HandshakeView<'v, C>>,
        _: &mut Context<'_>,
        input: &mut B,
        _: &(),
    ) -> Poll<Result<Option<WriteSegment<()>>, Self::Error>>
    where
        Self: 'v,
    {
        let count = view
            .get_mut()
            .apply(|transport| transport.write(input).map_err(OperationFailure::Connection))?;
        Poll::Ready(Ok(
            NonZeroUsize::new(count).map(|count| WriteSegment { count, report: () })
        ))
    }
}

impl<C: HandshakeConnection> CryptoOutput for ConnectionFamily<C> {
    fn move_output_to<'v>(view: Pin<&mut HandshakeView<'v, C>>, level: CryptoLevel)
    where
        Self: 'v,
    {
        let view = view.get_mut();
        if let Err(source) = view.interact(|transport| transport.move_output_to(level)) {
            let error = view.access_error(source);
            view.defer(error);
        }
    }
}
