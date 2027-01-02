//! Call the handshake functions of kasen as a host does that looks at what
//! they return. `spawn_connection!` panics on a mistake in the configuration.

use futures_util::FutureExt as _;
use kasen_handshake::{
    client::handshake::ClientHandshakeConfigurationError,
    crypto_stream::CryptoLevel,
    handshake::{ReturnedHandshakeError, RunHandshakeError},
    server::handshake::ServerHandshakeConfigurationError,
};
use sakuya_connection::v1::crypto::CryptoWindowError;
use sakuya_connection_handshake::connection_io::{ReceiveWindowError, ReceiveWindowOperationError};

use super::*;
use sakuya_connection::connection_driver::{Connection, ConnectionComposition, ConnectionDriver};
use sakuya_test_support::driving::{Local, LocalDriver};

pub(super) struct Claimed<C: ConnectionComposition> {
    pub(super) handle: ConnectionHandle<Local<C>>,
    pub(super) driver: LocalDriver<C>,
}

pub(super) fn claim<C: ConnectionComposition>(connection: Connection<C>) -> Claimed<C> {
    let state = Rc::new(RefCell::new(connection));
    let driver = ConnectionDriver::new(Rc::clone(&state)).unwrap();
    let handle = ConnectionHandle::new(state).unwrap();
    Claimed { handle, driver }
}

/// Run `$function`, which has a handle of `$connection`, beside the transport.
/// Gives a handle of the connection and the task, which panics when the
/// function fails.
macro_rules! spawn_beside_transport {
    ($connection:expr, $function:expr) => {{
        let connection = $connection;
        let transport = connection.driver;
        let function = $function;
        let task = tokio::task::spawn_local(async move {
            let (_, result) = futures_util::future::join(transport, function).await;
            result.unwrap();
        });
        (connection.handle, task)
    }};
}
pub(super) use spawn_beside_transport;

/// What a handshake function gives back at once for a mistake of the host.
pub(super) fn mistake<A, G, H, F, C>(
    function: impl Future<Output = Result<(), RunHandshakeError<ReturnedHandshakeError<A, G, H>, F, C>>>,
) -> ReturnedHandshakeError<A, G, H> {
    let Some(Err(RunHandshakeError::Configuration { source })) = function.now_or_never() else {
        panic!("the configuration has a mistake");
    };
    source
}

type WindowError = ReceiveWindowOperationError<ReceiveWindowError>;

/// A mistake about the window of a level.
pub(super) trait WindowMistake {
    /// The level, and the connection's answer.
    fn window(self) -> (CryptoLevel, WindowError);
}

impl WindowMistake for ClientHandshakeConfigurationError<WindowError> {
    fn window(self) -> (CryptoLevel, WindowError) {
        match self {
            Self::InitialWindow { source } => (CryptoLevel::Initial, source),
            Self::HandshakeWindow { source } => (CryptoLevel::Handshake, source),
            Self::OneRttWindow { source } => (CryptoLevel::OneRtt, source),
            Self::Offer { source } => panic!("the offer has a mistake: {source}"),
        }
    }
}

impl WindowMistake for ServerHandshakeConfigurationError<WindowError> {
    fn window(self) -> (CryptoLevel, WindowError) {
        match self {
            Self::InitialWindow { source } => (CryptoLevel::Initial, source),
            Self::HandshakeWindow { source } => (CryptoLevel::Handshake, source),
            Self::FirstMessageReadElsewhere => panic!("the first message was read elsewhere"),
        }
    }
}

/// Checks the failing level and both window sizes reported by the connection.
#[track_caller]
pub(super) fn assert_short(
    mistake: impl WindowMistake,
    level: CryptoLevel,
    capacity: usize,
    minimum: usize,
) {
    let (reported, error) = mistake.window();
    assert_eq!(reported, level);
    let WindowError::Window {
        source:
            ReceiveWindowError::Window {
                source: CryptoWindowError::Insufficient { source },
            },
    } = error
    else {
        panic!("expected an insufficient CRYPTO window, got {error:?}");
    };
    assert_eq!(
        (source.level(), source.capacity(), source.minimum()),
        (level, capacity, minimum)
    );
}
