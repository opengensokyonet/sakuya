//! The server's capabilities.

use core::{
    pin::Pin,
    task::{Context, Poll},
};

use kasen_handshake::{
    crypto::TlsCrypto,
    handshake::HandshakeError,
    resumption::ResumptionScope,
    schedule::{Exporter, OneRttSendTrafficSecret},
    server::{
        handshake::{
            FirstMessage, FirstMessageSource, Negotiated, ServerConnection,
            ServerHandshakeCompleted, ServerHelloWritten, ServerTransport,
        },
        targets::SelectedTarget,
        ticket::TicketState,
    },
};
use nitori_crypto::AeadAlgorithm;
use sakuya_connection::v1::{
    ServerSide,
    application_handles::connection::ServerHandshakeFacts,
    common_choices::V1Choices,
    handshake::{HandshakeConnection, transport::ServerTransport as ServerQuic},
};

use super::{
    AlertOf, ConnectionFamily, HandshakeConnectionErrorOf, HandshakeView, closing::ClosingWait,
    window::handshake_window,
};

type View<'a, 'v, C> = Pin<&'a mut HandshakeView<'v, C>>;

impl<C> FirstMessageSource for ConnectionFamily<C>
where
    C: HandshakeConnection<Choices: V1Choices<Side: ServerSide>>,
{
    fn first_message_read_elsewhere<'v>(view: View<'_, 'v, C>) -> bool
    where
        Self: 'v,
    {
        view.get_mut().io().handshake.first_message_read_elsewhere()
    }

    fn take_first_message<'v>(view: View<'_, 'v, C>) -> FirstMessage
    where
        Self: 'v,
    {
        view.get_mut().io().handshake.take_first_message()
    }
}

impl<C, T> ServerTransport<T> for ConnectionFamily<C>
where
    C: HandshakeConnection,
    for<'a, 'b> C::Interaction<'a, 'b>: ServerQuic<Target = T>,
{
    type Error = HandshakeConnectionErrorOf<C>;

    fn resumption_scope<'v>(view: View<'_, 'v, C>) -> ResumptionScope
    where
        Self: 'v,
    {
        view.get_mut().resumption_scope()
    }

    fn negotiate<'v>(
        view: View<'_, 'v, C>,
        peer: &[u8],
        selected: &SelectedTarget<T>,
        resumed: Option<&TicketState<T>>,
    ) -> Result<Negotiated, HandshakeConnectionErrorOf<C>>
    where
        Self: 'v,
    {
        view.get_mut().apply(|transport| {
            Ok(transport.negotiate(
                peer,
                selected.application_protocol.as_ref(),
                resumed.map(|ticket| &ticket.resumable.transport_parameters),
            )?)
        })
    }
}

impl<B, C, T, F> ServerConnection<B, T, F> for ConnectionFamily<C>
where
    B: TlsCrypto,
    C: HandshakeConnection<Choices: V1Choices<Side: ServerSide>>,
    F: Clone + Into<AlertOf<C>>,
    for<'a, 'b> C::Interaction<'a, 'b>: ServerQuic<Target = T, Exporter = Exporter<B>>,
{
    fn handshake_keys<'v>(
        view: View<'_, 'v, C>,
        hello: ServerHelloWritten<T>,
        receive_window: usize,
    ) -> Result<(), HandshakeConnectionErrorOf<C>>
    where
        Self: 'v,
    {
        let view = view.get_mut();
        let (given, early_layer) = (view.io().handshake_window, view.io().early_layer);
        view.apply(|transport| {
            let window = handshake_window(transport, given, receive_window)?;
            Ok(transport.enable_handshake(
                window,
                hello.aead,
                &hello.secrets,
                hello.selected,
                hello.zero_rtt,
                early_layer,
            )?)
        })
    }

    fn one_rtt_send_key<'v>(
        view: View<'_, 'v, C>,
        _: AeadAlgorithm,
        secret: OneRttSendTrafficSecret,
    ) -> Result<(), HandshakeConnectionErrorOf<C>>
    where
        Self: 'v,
    {
        view.get_mut()
            .apply(|transport| Ok(transport.enable_one_rtt_send(secret)?))
    }

    fn complete<'v>(
        view: View<'_, 'v, C>,
        completed: ServerHandshakeCompleted<B, T>,
    ) -> Result<(), HandshakeConnectionErrorOf<C>>
    where
        Self: 'v,
    {
        let facts = ServerHandshakeFacts {
            selected: completed.selected,
            resumed: completed.resumed,
        };
        view.get_mut().apply(|transport| {
            Ok(transport.complete_server(completed.one_rtt_receive, completed.exporter, facts)?)
        })
    }

    fn closed<'v>(view: View<'_, 'v, C>) -> Option<HandshakeConnectionErrorOf<C>>
    where
        Self: 'v,
    {
        view.get_mut().closed()
    }

    fn poll_closing<'v>(
        view: View<'_, 'v, C>,
        cx: &mut Context<'_>,
    ) -> Poll<HandshakeConnectionErrorOf<C>>
    where
        Self: 'v,
    {
        view.get_mut().poll_closing(ClosingWait::Closing, cx)
    }

    fn fail<'v>(view: View<'_, 'v, C>, error: &HandshakeError<F, HandshakeConnectionErrorOf<C>>)
    where
        Self: 'v,
    {
        view.get_mut().fail(error);
    }
}
