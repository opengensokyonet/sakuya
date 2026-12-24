//! The receive windows the levels are open with, or open with next.

use core::pin::Pin;

use kasen_handshake::{engine::CryptoLevel, handshake::CryptoReceiveWindow};
use sakuya_connection::v1::{
    crypto::{CryptoWindowError, CryptoWindowState, HandshakeWindow, InitialWindow, OneRttWindow},
    handshake::{HandshakeAccessError, HandshakeConnection, transport::Transport},
};
use snafu::{ResultExt as _, Snafu};

use super::{ConnectionFamily, HandshakeView};

/// A receive window that is not large enough, or is not provided for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub(crate) enum ReceiveWindowError {
    /// The level is not open, and the host gave no window to open it with.
    #[snafu(display("no receive window for the {level:?} level"))]
    NotProvided {
        /// The level.
        level: CryptoLevel,
    },
    /// The window is smaller than the handshake needs, or the connection does
    /// not open the level with it.
    #[snafu(transparent)]
    Window {
        /// Why not.
        source: CryptoWindowError,
    },
}

/// How an operation on the receive windows of a connection fails, where `E`
/// is what may be wrong with the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub(crate) enum ReceiveWindowOperationError<E: core::error::Error + 'static> {
    /// The window does not do.
    #[snafu(transparent)]
    Window {
        /// Why not.
        source: E,
    },
    /// The connection cannot be reached.
    #[snafu(display("cannot reach the connection of the handshake"))]
    Access {
        /// Why not.
        source: HandshakeAccessError,
    },
}

/// The capacity `level`, now in `state`, will have: the larger of the one it
/// is open with and `given`. No window helps a level that was left, or that
/// the role never reads.
fn capacity(
    state: CryptoWindowState,
    level: CryptoLevel,
    given: Option<usize>,
) -> Result<usize, ReceiveWindowError> {
    match state {
        CryptoWindowState::Open { capacity } => Ok(capacity.max(given.unwrap_or(0))),
        CryptoWindowState::Pending => given.ok_or(ReceiveWindowError::NotProvided { level }),
        CryptoWindowState::Left => Err(CryptoWindowError::Left { level }.into()),
        CryptoWindowState::Refused => Err(CryptoWindowError::Refused.into()),
    }
}

/// Checks that the Initial level is open with `required` bytes.
fn check_initial_window(
    transport: &mut impl Transport,
    required: usize,
) -> Result<(), ReceiveWindowError> {
    let capacity = capacity(
        transport.window_state(CryptoLevel::Initial),
        CryptoLevel::Initial,
        None,
    )?;
    InitialWindow::check(capacity, required).map_err(CryptoWindowError::from)?;
    Ok(())
}

/// The window to open the Handshake level with, or to raise it to, of at least
/// `required` bytes: `given`, or the one it is open with where that is larger.
pub(super) fn handshake_window(
    transport: &mut impl Transport,
    given: Option<HandshakeWindow>,
    required: usize,
) -> Result<HandshakeWindow, ReceiveWindowError> {
    let given = given.map(HandshakeWindow::capacity);
    let capacity = capacity(
        transport.window_state(CryptoLevel::Handshake),
        CryptoLevel::Handshake,
        given,
    )?;
    let window = HandshakeWindow::check(capacity, required).map_err(CryptoWindowError::from)?;
    transport.check_handshake_window(window)?;
    Ok(window)
}

/// The window to open the 1-RTT level with, or to raise it to, of at least
/// `required` bytes: `given`, or the one it is open with where that is larger.
pub(super) fn one_rtt_window(
    transport: &mut impl Transport,
    given: Option<OneRttWindow>,
    required: usize,
) -> Result<OneRttWindow, ReceiveWindowError> {
    let given = given.map(OneRttWindow::capacity);
    let capacity = capacity(
        transport.window_state(CryptoLevel::OneRtt),
        CryptoLevel::OneRtt,
        given,
    )?;
    let window = OneRttWindow::check(capacity, required).map_err(CryptoWindowError::from)?;
    transport.check_one_rtt_window(window)?;
    Ok(window)
}

impl<C: HandshakeConnection> HandshakeView<'_, C> {
    /// Enlarges the Initial window at once. Returns whether it grew.
    ///
    /// # Errors
    ///
    /// [`ReceiveWindowOperationError`], when the connection cannot be reached
    /// or left the level.
    pub(crate) fn ensure_initial_window(
        &mut self,
        window: InitialWindow,
    ) -> Result<bool, ReceiveWindowOperationError<CryptoWindowError>> {
        let grew = self
            .interact(|transport| transport.ensure_initial_window(window))
            .context(receive_window_operation_error::AccessSnafu)??;
        Ok(grew)
    }
}

impl<C: HandshakeConnection> CryptoReceiveWindow for ConnectionFamily<C> {
    type WindowError = ReceiveWindowOperationError<ReceiveWindowError>;

    fn check_receive_window<'v>(
        view: Pin<&mut HandshakeView<'v, C>>,
        level: CryptoLevel,
        required: usize,
    ) -> Result<(), Self::WindowError>
    where
        Self: 'v,
    {
        let view = view.get_mut();
        let (handshake, one_rtt) = (view.io().handshake_window, view.io().one_rtt_window);
        let checked = view.interact(|transport| match level {
            CryptoLevel::Initial => check_initial_window(transport, required),
            CryptoLevel::Handshake => handshake_window(transport, handshake, required).map(drop),
            CryptoLevel::OneRtt => one_rtt_window(transport, one_rtt, required).map(drop),
        });
        match checked {
            Ok(checked) => Ok(checked?),
            // A connection that closed meanwhile is no mistake of the host.
            // The next operation reports it.
            Err(_) if view.closed().is_some() => Ok(()),
            Err(source) => Err(ReceiveWindowOperationError::Access { source }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whatever is given, a level that cannot be opened any more is told as
    /// such, not as one that a larger window would do for.
    #[test]
    fn no_window_is_asked_for_a_level_that_is_not_read_any_more() {
        for given in [None, Some(1), Some(1 << 20)] {
            let level = CryptoLevel::Handshake;
            assert_eq!(
                capacity(CryptoWindowState::Left, level, given),
                Err(CryptoWindowError::Left { level }.into())
            );
            assert_eq!(
                capacity(CryptoWindowState::Refused, CryptoLevel::OneRtt, given),
                Err(CryptoWindowError::Refused.into())
            );
        }
    }

    #[test]
    fn a_window_is_only_raised_and_a_missing_one_asked_for() {
        let level = CryptoLevel::Handshake;
        let open = CryptoWindowState::Open { capacity: 10 };
        for (given, window) in [(None, 10), (Some(5), 10), (Some(20), 20)] {
            assert_eq!(capacity(open, level, given), Ok(window));
        }
        let pending = CryptoWindowState::Pending;
        assert_eq!(capacity(pending, level, Some(5)), Ok(5));
        assert_eq!(
            capacity(pending, level, None),
            Err(ReceiveWindowError::NotProvided { level })
        );
    }
}
