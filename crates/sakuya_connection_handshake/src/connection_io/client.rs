//! The client's capabilities.

use core::{
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use kasen_handshake::{
    client::{
        checks::{client_hello::EarlyDataOffered, server_hello::ServerHelloRead},
        handshake::{
            ClientConnection, ClientTransport, EncryptedExtensionsRead, ServerFinishedRead,
        },
    },
    crypto::TlsCrypto,
    extension::OpaqueData,
    handshake::HandshakeError,
    resumption::ResumptionScope,
    schedule::Exporter,
};
use nitori_crypto::AeadAlgorithm;
use sakuya_connection::v1::{
    application_handles::connection::ClientHandshakeFacts,
    handshake::{HandshakeConnection, transport::ClientTransport as ClientQuic},
};

use super::{
    AlertOf, ConnectionFamily, HandshakeConnectionErrorOf, HandshakeView,
    closing::ClosingWait,
    window::{handshake_window, one_rtt_window},
};

type View<'a, 'v, C> = Pin<&'a mut HandshakeView<'v, C>>;

impl<C> ClientTransport for ConnectionFamily<C>
where
    C: HandshakeConnection,
    for<'a, 'b> C::Interaction<'a, 'b>: ClientQuic,
{
    type Error = HandshakeConnectionErrorOf<C>;

    fn local<'v>(view: View<'_, 'v, C>) -> OpaqueData<Bytes>
    where
        Self: 'v,
    {
        let view = view.get_mut();
        match view.apply(|transport| Ok(transport.client_parameters()?)) {
            Ok(parameters) => parameters,
            Err(error) => {
                view.defer(error);
                // invariant: no bytes are within the length limit.
                OpaqueData::new(Bytes::new()).expect("an empty extension")
            }
        }
    }

    fn resumption_scope<'v>(view: View<'_, 'v, C>) -> ResumptionScope
    where
        Self: 'v,
    {
        view.get_mut().resumption_scope()
    }

    fn peer<'v>(
        view: View<'_, 'v, C>,
        peer: &[u8],
    ) -> Result<ResumptionScope, HandshakeConnectionErrorOf<C>>
    where
        Self: 'v,
    {
        view.get_mut()
            .apply(|transport| Ok(transport.server_parameters(peer)?))
    }
}

impl<B, C, F> ClientConnection<B, F> for ConnectionFamily<C>
where
    B: TlsCrypto,
    C: HandshakeConnection,
    F: Clone + Into<AlertOf<C>>,
    for<'a, 'b> C::Interaction<'a, 'b>: ClientQuic<Exporter = Exporter<B>>,
{
    fn early_data<'v>(
        view: View<'_, 'v, C>,
        offered: Option<EarlyDataOffered>,
    ) -> Result<(), HandshakeConnectionErrorOf<C>>
    where
        Self: 'v,
    {
        view.get_mut()
            .apply(|transport| Ok(transport.early_data(offered)?))
    }

    fn reject_early_data<'v>(view: View<'_, 'v, C>) -> Result<(), HandshakeConnectionErrorOf<C>>
    where
        Self: 'v,
    {
        view.get_mut()
            .apply(|transport| Ok(transport.stop_early_data()?))
    }

    fn handshake_keys<'v>(
        view: View<'_, 'v, C>,
        hello: ServerHelloRead,
        receive_window: usize,
    ) -> Result<(), HandshakeConnectionErrorOf<C>>
    where
        Self: 'v,
    {
        let view = view.get_mut();
        let given = view.io().handshake_window;
        view.apply(|transport| {
            let window = handshake_window(transport, given, receive_window)?;
            Ok(transport.enable_handshake(window, hello.aead, &hello.secrets)?)
        })
    }

    fn complete<'v>(
        view: View<'_, 'v, C>,
        _: AeadAlgorithm,
        extensions: EncryptedExtensionsRead,
        finished: ServerFinishedRead<B>,
        receive_window: usize,
    ) -> Result<(), HandshakeConnectionErrorOf<C>>
    where
        Self: 'v,
    {
        let view = view.get_mut();
        let given = view.io().one_rtt_window;
        let facts = ClientHandshakeFacts {
            identity: finished.identity,
            application_protocol: extensions.application_protocol,
            early_data: extensions.early_data,
        };
        view.apply(|transport| {
            let window = one_rtt_window(transport, given, receive_window)?;
            Ok(transport.complete_client(window, finished.secrets, finished.exporter, facts)?)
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
