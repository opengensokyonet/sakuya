//! Client transport parameter exchange, traffic keys and ticket reading.

use bytes::Bytes;
use kasen_handshake::{
    client::engine::{
        ClientHandshakeSteps, ClientTransport, EarlyDataOffered, EncryptedExtensionsRead,
        ServerFinishedRead, ServerHelloRead,
    },
    extension::OpaqueData,
};
use nitori_crypto::AeadAlgorithm;
use sakuya_connection::v1::{
    application_handles::connection::ClientHandshakeFacts,
    handshake::transport::ClientTransport as ClientQuic,
};

use super::*;
use crate::client;

struct Windows {
    initial: InitialWindow,
    handshake: HandshakeWindow,
    tickets: OneRttWindow,
}

struct ClientData {
    local: OpaqueData<Bytes>,
    scope: ResumptionScope,
    handshake: HandshakeWindow,
    tickets: OneRttWindow,
}

type ClientPhase<C, E, S> =
    Phase<E, Option<Windows>, ClientData, ClientCall<C, E, S>, TicketCall<C, E, S>>;
type ClientCall<C, E, S> = Call<C, S, ClientData, client::Handshake<E>>;
type TicketCall<C, E, S> = Call<C, S, ClientData, client::Tickets<E>>;

/// The movable client handshake with its engine `E`, and the subsequent
/// reader of server tickets.
/// The shared wrapper type selects the kind of handle accepted by
/// [`Self::poll_shared`]. No driver or handle is stored in the flow.
#[must_use = "dropping the client handshake also abandons post-handshake reading"]
pub struct ClientHandshake<C, E, S = Rc<RefCell<ConnectionDriver<C>>>>
where
    C: HandshakeConnection,
    S: SharedConnection<Composition = C> + 'static,
    E: ClientHandshakeSteps<AlertError = Alert<C>> + 'static,
    for<'a, 'v> C::Interaction<'a, 'v>: ClientQuic<Exporter = Exporter<E::Crypto>>,
{
    handshake: Handshake<C>,
    phase: ClientPhase<C, E, S>,
}

impl<C, E, S> ClientHandshake<C, E, S>
where
    C: HandshakeConnection,
    S: SharedConnection<Composition = C> + 'static,
    E: ClientHandshakeSteps<AlertError = Alert<C>> + 'static,
    for<'a, 'v> C::Interaction<'a, 'v>: ClientQuic<Exporter = Exporter<E::Crypto>>,
{
    /// Run `engine`, which reads messages within `limits`, with the windows
    /// the receiver has. The first poll checks each against `limits`. After it
    /// found one too small, [`Self::set_windows`] can
    /// [raise it](super#receive-windows) on the same connection.
    pub fn new(handshake: Handshake<C>, engine: E, limits: MessageLimits) -> Self {
        Self::start(handshake, engine, limits, None)
    }

    /// Provide checked budgets for this engine. Extend Initial on the
    /// first poll and enable later windows with the corresponding keys.
    ///
    /// The first poll checks the later grants against the live connection
    /// before growing Initial or advancing TLS. A level the connection has
    /// already opened has its window [raised](super#receive-windows) to the
    /// grant, and keeps a larger one. [`Self::set_windows`] corrects the
    /// grants on the same connection.
    pub fn with_windows(
        handshake: Handshake<C>,
        engine: E,
        limits: MessageLimits,
        initial: InitialWindow,
        handshake_window: HandshakeWindow,
        tickets: OneRttWindow,
    ) -> Self {
        Self::start(
            handshake,
            engine,
            limits,
            Some(Windows {
                initial,
                handshake: handshake_window,
                tickets,
            }),
        )
    }

    /// Replace the settings before the first successful preparation.
    /// This also works if a flow built by [`Self::new`] lacks a window. The next
    /// poll checks the replacement against the same connection.
    ///
    /// They open the levels that are not open yet and
    /// [raise the windows](super#receive-windows) of those that are, never
    /// lowering one.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeAlreadyStartedError`] if the engine has begun work
    /// or this flow has ended.
    pub fn set_windows(
        &mut self,
        initial: InitialWindow,
        handshake_window: HandshakeWindow,
        tickets: OneRttWindow,
    ) -> Result<(), HandshakeAlreadyStartedError> {
        let Phase::Start { settings, .. } = &mut self.phase else {
            return Err(HandshakeAlreadyStartedError);
        };
        *settings = Some(Windows {
            initial,
            handshake: handshake_window,
            tickets,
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
    ) -> Result<ClientData, Failure<C>> {
        let handshake = raised(
            transport.window_state(CryptoLevel::Handshake),
            CryptoLevel::Handshake,
            settings.as_ref().map(|w| w.handshake.capacity()),
        )?;
        let tickets = raised(
            transport.window_state(CryptoLevel::OneRtt),
            CryptoLevel::OneRtt,
            settings.as_ref().map(|w| w.tickets.capacity()),
        )?;
        let handshake = HandshakeWindow::check(
            handshake,
            HandshakeWindow::client_message_requirement(limits),
        )
        .context(run_error::CapacitySnafu)?;
        let tickets =
            OneRttWindow::check(tickets, OneRttWindow::client_message_requirement(limits))
                .context(run_error::CapacitySnafu)?;
        transport
            .check_handshake_window(handshake)
            .map_err(window_error)?;
        transport
            .check_one_rtt_window(tickets)
            .map_err(window_error)?;
        initial(
            transport,
            settings.as_ref().map(|w| w.initial),
            InitialWindow::client_message_requirement(limits),
        )?;
        Ok(ClientData {
            handshake,
            tickets,
            local: transport
                .client_parameters()
                .context(run_error::OperationSnafu)?,
            scope: transport.resumption_scope(),
        })
    }

    /// A client is the one that writes the first message.
    fn check_first_message(_: &Handshake<C>) -> Result<(), Failure<C>> {
        Ok(())
    }

    fn begin(_: &mut Handshake<C>, engine: E, _: MessageLimits) -> ClientCall<C, E, S> {
        Box::pin(LentCall::new(client::Handshake::new(engine)))
    }

    drive!(client);
}

type ClientView<'a, 'v, C, S> = Pin<&'a mut View<'v, C, S, ClientData>>;

impl<C, S> ClientTransport for Host<C, S, ClientData>
where
    C: HandshakeConnection,
    S: SharedConnection<Composition = C>,
    for<'a, 'v> C::Interaction<'a, 'v>: ClientQuic,
{
    type Error = Failure<C>;

    fn local<'v>(view: ClientView<'_, 'v, C, S>) -> OpaqueData<Bytes>
    where
        Self: 'v,
    {
        view.data.local.clone()
    }

    fn resumption_scope<'v>(view: ClientView<'_, 'v, C, S>) -> ResumptionScope
    where
        Self: 'v,
    {
        view.data.scope.clone()
    }

    fn peer<'v>(view: ClientView<'_, 'v, C, S>, peer: &[u8]) -> Result<ResumptionScope, Failure<C>>
    where
        Self: 'v,
    {
        view.get_mut()
            .apply(|transport| transport.server_parameters(peer))
    }
}

impl<C, S, E> client::ClientConnection<E> for Host<C, S, ClientData>
where
    C: HandshakeConnection,
    S: SharedConnection<Composition = C>,
    E: ClientHandshakeSteps,
    for<'a, 'v> C::Interaction<'a, 'v>: ClientQuic<Exporter = Exporter<E::Crypto>>,
{
    fn early_data<'v>(
        view: ClientView<'_, 'v, C, S>,
        offered: Option<EarlyDataOffered>,
    ) -> Result<(), Failure<C>>
    where
        Self: 'v,
    {
        view.get_mut()
            .apply(|transport| transport.early_data(offered))
    }

    fn stop_early_data<'v>(view: ClientView<'_, 'v, C, S>) -> Result<(), Failure<C>>
    where
        Self: 'v,
    {
        view.get_mut()
            .apply(|transport| transport.stop_early_data())
    }

    fn handshake_keys<'v>(
        view: ClientView<'_, 'v, C, S>,
        hello: ServerHelloRead,
    ) -> Result<(), Failure<C>>
    where
        Self: 'v,
    {
        let window = view.data.handshake;
        view.get_mut()
            .apply(|transport| transport.enable_handshake(window, hello.aead, &hello.secrets))
    }

    fn complete<'v>(
        view: ClientView<'_, 'v, C, S>,
        _: AeadAlgorithm,
        extensions: EncryptedExtensionsRead,
        finished: ServerFinishedRead<E::Crypto>,
    ) -> Result<(), Failure<C>>
    where
        Self: 'v,
    {
        let window = view.data.tickets;
        let facts = ClientHandshakeFacts {
            identity: finished.identity,
            application_protocol: extensions.application_protocol,
            early_data: extensions.early_data,
        };
        view.get_mut().apply(|transport| {
            transport.complete_client(window, finished.secrets, finished.exporter, facts)
        })
    }
}
