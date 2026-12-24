//! Server negotiation, traffic keys and ticket issuance.

use kasen_handshake::{
    schedule::OneRttSendTrafficSecret,
    server::{
        engine::{
            Negotiated, ServerHandshakeCompleted, ServerHandshakeSteps, ServerHelloWritten,
            ServerTransport,
        },
        handshake::FirstMessage,
        targets::SelectedTarget,
        ticket::TicketState,
    },
};
use nitori_crypto::AeadAlgorithm;
use sakuya_connection::v1::{
    ServerSide,
    application_handles::connection::ServerHandshakeFacts,
    handshake::transport::{ServerEarlyLayer, ServerTransport as ServerQuic},
};

use super::*;
use crate::server;

struct Windows {
    initial: InitialWindow,
    handshake: HandshakeWindow,
    early: ServerEarlyLayer,
}

struct ServerData {
    scope: ResumptionScope,
    handshake: HandshakeWindow,
    early: ServerEarlyLayer,
}

type ServerPhase<C, E, S> =
    Phase<E, Option<Windows>, ServerData, ServerCall<C, E, S>, TicketCall<C, E, S>>;
type ServerCall<C, E, S> = Call<C, S, ServerData, server::Handshake<E>>;
type TicketCall<C, E, S> = Call<C, S, ServerData, server::Tickets<E>>;

/// The movable server handshake with its engine `E`. This work ends after
/// issuing tickets or when the connection stops. The transport driver runs
/// independently.
#[must_use = "dropping the unfinished server handshake requests connection closure"]
pub struct ServerHandshake<C, E, S = Rc<RefCell<ConnectionDriver<C>>>>
where
    C: HandshakeConnection,
    S: SharedConnection<Composition = C> + 'static,
    E: ServerHandshakeSteps<AlertError = Alert<C>> + 'static,
    for<'a, 'v> C::Interaction<'a, 'v>:
        ServerQuic<Target = E::Target, Exporter = Exporter<E::Crypto>>,
{
    handshake: Handshake<C>,
    phase: ServerPhase<C, E, S>,
}

impl<C, E, S> ServerHandshake<C, E, S>
where
    C: HandshakeConnection,
    SideOf<C>: ServerSide,
    S: SharedConnection<Composition = C> + 'static,
    E: ServerHandshakeSteps<AlertError = Alert<C>> + 'static,
    for<'a, 'v> C::Interaction<'a, 'v>:
        ServerQuic<Target = E::Target, Exporter = Exporter<E::Crypto>>,
{
    /// Run `engine`, which reads messages within `limits`. Use the
    /// receiver's open windows and enable the early application layer even
    /// when the client did not send early data.
    ///
    /// The first poll checks the windows against `limits`: Initial for a
    /// ClientHello and Handshake for the client's Finished. After it found one
    /// too small, [`Self::set_windows`] can [raise it](super#receive-windows)
    /// on the same connection.
    ///
    /// The engine does not tell here whether it asks for a client
    /// certificate, so nothing checks the room for one. If it does, give the
    /// Handshake level
    /// [what that needs](HandshakeWindow::server_message_requirement).
    pub fn new(handshake: Handshake<C>, engine: E, limits: MessageLimits) -> Self {
        Self::start(handshake, engine, limits, None)
    }

    /// Supply checked windows and a policy for opening the early layer.
    /// Accepted early data always enables that layer.
    ///
    /// The first poll checks the later grants against the live connection
    /// before growing Initial or advancing TLS. A Handshake level the
    /// connection has already opened has its window
    /// [raised](super#receive-windows) to the grant, and keeps a larger one.
    /// [`Self::set_windows`] corrects the grants on the same connection.
    ///
    /// As for [`Self::new`], `handshake_window` is not checked for a client
    /// certificate: if the engine asks for one, give
    /// [what that needs](HandshakeWindow::server_message_requirement).
    pub fn with_windows(
        handshake: Handshake<C>,
        engine: E,
        limits: MessageLimits,
        initial: InitialWindow,
        handshake_window: HandshakeWindow,
        early: ServerEarlyLayer,
    ) -> Self {
        Self::start(
            handshake,
            engine,
            limits,
            Some(Windows {
                initial,
                handshake: handshake_window,
                early,
            }),
        )
    }

    /// Replace the settings before the first successful preparation.
    /// This also works if a flow built by [`Self::new`] lacks a window. The next
    /// poll checks the replacement against the same connection.
    ///
    /// They open the Handshake level if it is not open yet and
    /// [raise the windows](super#receive-windows) that are, never lowering
    /// one.
    ///
    /// As for [`Self::new`], `handshake_window` is not checked for a client
    /// certificate: if the engine asks for one, give
    /// [what that needs](HandshakeWindow::server_message_requirement).
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeAlreadyStartedError`] if the engine has begun work
    /// or this flow has ended.
    pub fn set_windows(
        &mut self,
        initial: InitialWindow,
        handshake_window: HandshakeWindow,
        early: ServerEarlyLayer,
    ) -> Result<(), HandshakeAlreadyStartedError> {
        let Phase::Start { settings, .. } = &mut self.phase else {
            return Err(HandshakeAlreadyStartedError);
        };
        *settings = Some(Windows {
            initial,
            handshake: handshake_window,
            early,
        });
        Ok(())
    }

    fn start(
        handshake: Handshake<C>,
        engine: E,
        limits: MessageLimits,
        settings: Option<Windows>,
    ) -> Self {
        Self {
            handshake,
            phase: Phase::Start {
                settings,
                engine,
                limits,
            },
        }
    }

    fn prepare(
        transport: &mut C::Interaction<'_, '_>,
        settings: &Option<Windows>,
        limits: &MessageLimits,
    ) -> Result<ServerData, Failure<C>> {
        let handshake = raised(
            transport.window_state(CryptoLevel::Handshake),
            CryptoLevel::Handshake,
            settings.as_ref().map(|w| w.handshake.capacity()),
        )?;
        let early = settings
            .as_ref()
            .map_or(ServerEarlyLayer::Enable, |w| w.early);
        let handshake = HandshakeWindow::check(
            handshake,
            HandshakeWindow::server_message_requirement(limits, false),
        )
        .context(run_error::CapacitySnafu)?;
        transport
            .check_handshake_window(handshake)
            .map_err(window_error)?;
        initial(
            transport,
            settings.as_ref().map(|w| w.initial),
            InitialWindow::server_message_requirement(limits),
        )?;
        Ok(ServerData {
            handshake,
            early,
            scope: transport.resumption_scope(),
        })
    }

    fn check_first_message(handshake: &Handshake<C>) -> Result<(), Failure<C>> {
        if handshake.first_message_read_elsewhere() {
            return Err(HandshakeRunError::FirstMessageReadElsewhere);
        }
        Ok(())
    }

    fn begin(
        handshake: &mut Handshake<C>,
        engine: E,
        limits: MessageLimits,
    ) -> ServerCall<C, E, S> {
        let first = match handshake.take_first_message() {
            FirstMessage::Read(first) => Some(first),
            FirstMessage::NotRead | FirstMessage::ReadElsewhere => None,
        };
        Box::pin(LentCall::new(server::Handshake::new(engine, first, limits)))
    }

    drive!(server);
}

type ServerView<'a, 'v, C, S> = Pin<&'a mut View<'v, C, S, ServerData>>;

impl<C, S, T> ServerTransport<T> for Host<C, S, ServerData>
where
    C: HandshakeConnection,
    S: SharedConnection<Composition = C>,
    for<'a, 'v> C::Interaction<'a, 'v>: ServerQuic<Target = T>,
{
    type Error = Failure<C>;

    fn resumption_scope<'v>(view: ServerView<'_, 'v, C, S>) -> ResumptionScope
    where
        Self: 'v,
    {
        view.data.scope.clone()
    }

    fn negotiate<'v>(
        view: ServerView<'_, 'v, C, S>,
        peer: &[u8],
        selected: &SelectedTarget<T>,
        resumed: Option<&TicketState<T>>,
    ) -> Result<Negotiated, Failure<C>>
    where
        Self: 'v,
    {
        view.get_mut().apply(|transport| {
            transport.negotiate(
                peer,
                selected.application_protocol.as_ref(),
                resumed.map(|ticket| &ticket.resumable.transport_parameters),
            )
        })
    }
}

impl<C, S, E> server::ServerConnection<E> for Host<C, S, ServerData>
where
    C: HandshakeConnection,
    S: SharedConnection<Composition = C>,
    E: ServerHandshakeSteps,
    for<'a, 'v> C::Interaction<'a, 'v>:
        ServerQuic<Target = E::Target, Exporter = Exporter<E::Crypto>>,
{
    fn handshake_keys<'v>(
        view: ServerView<'_, 'v, C, S>,
        hello: ServerHelloWritten<E::Target>,
    ) -> Result<(), Failure<C>>
    where
        Self: 'v,
    {
        let data = view.data;
        view.get_mut().apply(|transport| {
            transport.enable_handshake(
                data.handshake,
                hello.aead,
                &hello.secrets,
                hello.selected,
                hello.zero_rtt,
                data.early,
            )
        })
    }

    fn one_rtt_send<'v>(
        view: ServerView<'_, 'v, C, S>,
        _: AeadAlgorithm,
        send: OneRttSendTrafficSecret,
    ) -> Result<(), Failure<C>>
    where
        Self: 'v,
    {
        view.get_mut()
            .apply(|transport| transport.enable_one_rtt_send(send))
    }

    fn complete<'v>(
        view: ServerView<'_, 'v, C, S>,
        completed: ServerHandshakeCompleted<E::Crypto, E::Target>,
    ) -> Result<(), Failure<C>>
    where
        Self: 'v,
    {
        let facts = ServerHandshakeFacts {
            selected: completed.selected,
            resumed: completed.resumed,
        };
        view.get_mut().apply(|transport| {
            transport.complete_server(completed.one_rtt_receive, completed.exporter, facts)
        })
    }
}
