//! The handshake functions of kasen, by the configuration a test has.

use std::{
    error::Error,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use kasen_handshake::{
    alert::CallsForAlert,
    client::{
        self,
        engine::ClientTransport,
        handshake::{ClientConnection, ClientHandshakeConfiguration, SharedClientAlertError},
        identity::ClientCertificateSelection,
        offering::Offering,
        ticket::ClientTicketStore,
    },
    clock::Clock,
    crypto::TlsCrypto,
    handshake::{
        CryptoReceiveWindow, ProtocolConfiguration, ReturnedHandshakeError, RunHandshakeError,
    },
    key_log::KeyLog,
    server::{
        self,
        choice::ParameterChoice,
        engine::ServerTransport,
        handshake::{
            ServerConnection, ServerHandshakeConfiguration, SharedServerAlertError,
            TicketIssueFailureObserver,
        },
        identity::CertificateSelection,
        layers::HelloLayers,
        peer::PeerAuthentication,
        targets::TargetSelection,
        ticket::{Issuing, TicketPolicy, TicketSlot},
    },
    verify::CertificateVerifier,
};
use sakuya_connection::{
    connection_driver::ConnectionDriver, shared::SharedConnection,
    v1::handshake::HandshakeConnection,
};
use sakuya_connection_handshake::connection_io::{
    ConnectionFamily, DirectHandshake, HandshakeConnectionErrorOf, HandshakeIo, SharedHandshakeIo,
    operations::{RunClient, RunServer},
};

use crate::tls::{
    ClientConfiguration, KasenClientConfiguration, KasenServerConfiguration, ServerConfiguration,
};

/// A handshake function that borrows the driver for each poll.
pub type DirectFunction<C> = Box<dyn FnMut(&mut ConnectionDriver<C>, &mut Context<'_>) -> Poll<()>>;

/// A handshake function that has a shared connection.
pub type SharedFunction = Pin<Box<dyn Future<Output = ()>>>;

/// What a test runs the handshakes of the connections of `C` with.
///
/// The functions end without a result: how the connection closed tells a
/// failed handshake. They panic when the configuration cannot be used.
pub trait TestHandshake<C: HandshakeConnection> {
    /// The handshake of a connection whose driver the test has.
    fn run_direct(self, io: HandshakeIo<C>) -> DirectFunction<C>;

    /// The handshake of a connection the test shares.
    fn run_shared<S: SharedConnection<Composition = C> + 'static>(
        self,
        io: SharedHandshakeIo<S>,
    ) -> SharedFunction;
}

type HandshakeFailure<I, G, Q, F, E> = RunHandshakeError<ReturnedHandshakeError<I, G, Q>, F, E>;

fn ended<I, G, Q: Error + 'static, F, E>(result: Result<(), HandshakeFailure<I, G, Q, F, E>>) {
    if let Err(RunHandshakeError::Configuration { source }) = result {
        panic!(
            "cannot run the test handshake: {}",
            snafu::Report::from_error(source.source)
        );
    }
}

impl<C, B, N, K, L, S, P, Q, Z, G, O, U> TestHandshake<C>
    for ServerHandshakeConfiguration<B, N, K, L, S, P, Q, Z, G, O, U>
where
    C: HandshakeConnection + 'static,
    ConnectionFamily<C>: ServerConnection<B, S::Target, SharedServerAlertError<L, S, P>>
        + ServerTransport<S::Target, Error = HandshakeConnectionErrorOf<C>>
        + CryptoReceiveWindow<WindowError: Error + 'static>,
    B: TlsCrypto + Clone + 'static,
    N: ParameterChoice<B, S::Target> + 'static,
    K: TicketPolicy<S::Target> + 'static,
    L: HelloLayers<Error: CallsForAlert> + 'static,
    S: TargetSelection<Target: Clone + PartialEq, Error: CallsForAlert> + 'static,
    P: CertificateSelection<S::Target> + 'static,
    Q: PeerAuthentication<S::Target, Request = !> + 'static,
    Z: Clock + 'static,
    G: KeyLog + 'static,
    O: TicketIssueFailureObserver<<<K::Issuing as Issuing>::Slot as TicketSlot>::Error> + 'static,
    U: ProtocolConfiguration<ConnectionFamily<C>, HandshakeConnectionErrorOf<C>> + 'static,
{
    fn run_direct(self, io: HandshakeIo<C>) -> DirectFunction<C> {
        let mut handshake = DirectHandshake::new(io, RunServer::new(self));
        Box::new(move |driver, cx| handshake.poll(driver, cx).map(ended))
    }

    fn run_shared<T: SharedConnection<Composition = C> + 'static>(
        self,
        io: SharedHandshakeIo<T>,
    ) -> SharedFunction {
        Box::pin(async move { ended(server::handshake(io, self).await) })
    }
}

impl<C, B, F, K, V, P, Z, G, U> TestHandshake<C>
    for ClientHandshakeConfiguration<B, F, K, V, P, Z, G, U>
where
    C: HandshakeConnection + 'static,
    ConnectionFamily<C>: ClientConnection<B, SharedClientAlertError<V>>
        + ClientTransport<Error = HandshakeConnectionErrorOf<C>>
        + CryptoReceiveWindow<WindowError: Error + 'static>,
    B: TlsCrypto + Clone + 'static,
    F: Offering<B> + 'static,
    K: ClientTicketStore + 'static,
    V: CertificateVerifier<Error: CallsForAlert> + 'static,
    P: ClientCertificateSelection<Presented = !> + 'static,
    Z: Clock + 'static,
    G: KeyLog + 'static,
    U: ProtocolConfiguration<ConnectionFamily<C>, <ConnectionFamily<C> as ClientTransport>::Error>
        + 'static,
{
    fn run_direct(self, io: HandshakeIo<C>) -> DirectFunction<C> {
        let mut handshake = DirectHandshake::new(io, RunClient::new(self));
        Box::new(move |driver, cx| handshake.poll(driver, cx).map(ended))
    }

    fn run_shared<T: SharedConnection<Composition = C> + 'static>(
        self,
        io: SharedHandshakeIo<T>,
    ) -> SharedFunction {
        Box::pin(async move { ended(client::handshake(io, self).await) })
    }
}

macro_rules! test_handshake {
    ($configuration:ident, $kasen:ident) => {
        impl<C: HandshakeConnection> TestHandshake<C> for $configuration
        where
            $kasen: TestHandshake<C>,
        {
            fn run_direct(self, io: HandshakeIo<C>) -> DirectFunction<C> {
                self.0.run_direct(io)
            }

            fn run_shared<S: SharedConnection<Composition = C> + 'static>(
                self,
                io: SharedHandshakeIo<S>,
            ) -> SharedFunction {
                self.0.run_shared(io)
            }
        }
    };
}
test_handshake!(ServerConfiguration, KasenServerConfiguration);
test_handshake!(ClientConfiguration, KasenClientConfiguration);
