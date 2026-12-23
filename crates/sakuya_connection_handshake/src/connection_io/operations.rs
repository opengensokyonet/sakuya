use kasen_handshake::{
    alert::CallsForAlert,
    client::{
        self,
        engine::ClientTransport,
        handshake::{
            ClientConnection, ClientHandshakeConfiguration, ClientHandshakeConfigurationError,
            SharedClientAlertError,
        },
        identity::ClientCertificateSelection,
        offering::Offering,
        ticket::ClientTicketStore,
    },
    clock::Clock,
    crypto::TlsCrypto,
    handshake::{ProtocolConfiguration, ReturnedHandshakeError, RunHandshakeError},
    key_log::KeyLog,
    server::{
        self,
        choice::ParameterChoice,
        engine::ServerTransport,
        handshake::{
            ServerConnection, ServerHandshakeConfiguration, ServerHandshakeConfigurationError,
            SharedServerAlertError, TicketIssueFailureObserver,
        },
        identity::CertificateSelection,
        layers::HelloLayers,
        peer::PeerAuthentication,
        targets::TargetSelection,
        ticket::{Issuing, TicketPolicy, TicketSlot},
    },
    verify::CertificateVerifier,
};
use nitori_call::{LentAccess, call};

/// A function's failure without the connection, which the host has.
fn without_io<I, G, Q, F, E>(
    error: RunHandshakeError<ReturnedHandshakeError<I, G, Q>, F, E>,
) -> RunHandshakeError<ReturnedHandshakeError<(), G, Q>, F, E> {
    match error {
        RunHandshakeError::Configuration { source } => RunHandshakeError::Configuration {
            source: ReturnedHandshakeError {
                io: (),
                config: source.config,
                source: source.source,
            },
        },
        RunHandshakeError::Handshake { source } => RunHandshakeError::Handshake { source },
    }
}

/// Runs [`server::handshake`](fn@server::handshake) on a connection its host
/// lends.
///
/// # Errors
///
/// As the function's, without the connection, which the host has.
#[call]
#[allow(
    clippy::type_complexity,
    reason = "the result names what the function takes"
)]
pub async fn run_server<W, B, N, K, L, S, P, Q, Z, G, O, U>(
    io: &mut impl LentAccess<Family = W>,
    config: ServerHandshakeConfiguration<B, N, K, L, S, P, Q, Z, G, O, U>,
) -> Result<
    (),
    RunHandshakeError<
        ReturnedHandshakeError<
            (),
            ServerHandshakeConfiguration<B, N, K, L, S, P, Q, Z, G, O, U>,
            ServerHandshakeConfigurationError<W::WindowError>,
        >,
        SharedServerAlertError<L, S, P>,
        <W as ServerTransport<S::Target>>::Error,
    >,
>
where
    W: ServerConnection<B, S::Target, SharedServerAlertError<L, S, P>>,
    B: TlsCrypto + Clone,
    N: ParameterChoice<B, S::Target>,
    K: TicketPolicy<S::Target>,
    L: HelloLayers<Error: CallsForAlert>,
    S: TargetSelection<Target: Clone + PartialEq, Error: CallsForAlert>,
    P: CertificateSelection<S::Target>,
    Q: PeerAuthentication<S::Target, Request = !>,
    Z: Clock,
    G: KeyLog,
    O: TicketIssueFailureObserver<<<K::Issuing as Issuing>::Slot as TicketSlot>::Error>,
    U: ProtocolConfiguration<W, <W as ServerTransport<S::Target>>::Error>,
{
    server::handshake(&mut *io, config)
        .await
        .map_err(without_io)
}

/// Runs [`client::handshake`](fn@client::handshake) on a connection its host
/// lends.
///
/// # Errors
///
/// As the function's, without the connection, which the host has.
#[call]
#[allow(
    clippy::type_complexity,
    reason = "the result names what the function takes"
)]
pub async fn run_client<W, B, F, K, V, P, Z, G, U>(
    io: &mut impl LentAccess<Family = W>,
    config: ClientHandshakeConfiguration<B, F, K, V, P, Z, G, U>,
) -> Result<
    (),
    RunHandshakeError<
        ReturnedHandshakeError<
            (),
            ClientHandshakeConfiguration<B, F, K, V, P, Z, G, U>,
            ClientHandshakeConfigurationError<W::WindowError>,
        >,
        SharedClientAlertError<V>,
        <W as ClientTransport>::Error,
    >,
>
where
    W: ClientConnection<B, SharedClientAlertError<V>>,
    B: TlsCrypto + Clone,
    F: Offering<B>,
    K: ClientTicketStore,
    V: CertificateVerifier<Error: CallsForAlert>,
    P: ClientCertificateSelection<Presented = !>,
    Z: Clock,
    G: KeyLog,
    U: ProtocolConfiguration<W, <W as ClientTransport>::Error>,
{
    client::handshake(&mut *io, config)
        .await
        .map_err(without_io)
}
