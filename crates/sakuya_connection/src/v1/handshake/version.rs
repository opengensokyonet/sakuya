//! Version-specific checks made as part of the transport parameter exchange.
//! A fixed version requires no extra parameters.

use super::*;
use sakuya_wire_v1::transport_parameters::TransportParameterSlots;

/// The version information kept with the external handshake.
pub type VersionParameters<P> =
    <crate::protocol::VersionSpecOf<P> as crate::protocol::PacketVersionSpec>::HandshakeParameters;

/// A version exchange failed during an interaction.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum VersionExchangeError<E> {
    /// The version suite rejected a peer parameter.
    #[snafu(display("the peer's version information was rejected"))]
    Transport {
        /// The protocol part's error.
        source: E,
    },
    /// The handshake node has already ended.
    #[snafu(display("the version exchange is over"))]
    Ended,
    /// The supplied configuration is for the other role.
    #[snafu(display("the connection has the other role's version settings"))]
    WrongRole,
}

/// An exchange selected by the connection's packet version specification.
/// Only a composition supplies this policy. A caller of the handshake
/// cannot omit version checks or substitute another connection's settings.
///
/// The connection gives
/// [`version_information`](crate::v1::events::ConnectionEvents::version_information)
/// at its first poll as its
/// [`StartVersions`](crate::v1::StartVersions) say. What the exchange
/// settles after that, the implementation gives.
pub trait VersionExchange<T, P>
where
    T: Choices,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
{
    /// The data the server writes after accepting the client's parameters.
    type Response;

    /// Fill in the client's version parameter.
    fn client_local(
        &self,
        local: &mut TransportParameterSlots<P>,
    ) -> Result<(), VersionExchangeError<ConnectionErrorOf<P>>>;

    /// Lock the version before installing Handshake keys. An implementation
    /// gives `version_information` again here when the version is no longer
    /// that of the client's first Initial packet.
    fn client_handshake(
        &self,
        fields: &mut impl HandshakeInputs<T, P>,
    ) -> Result<(), VersionExchangeError<ConnectionErrorOf<P>>>;

    /// Check the version authenticated by the server.
    fn client_peer(
        &self,
        fields: &mut impl HandshakeInputs<T, P>,
        peer: &TransportParameterSlots<P>,
    ) -> Result<(), VersionExchangeError<ConnectionErrorOf<P>>>;

    /// Select the server version, install its Initial keys and notify the
    /// sender if this changes its output. For a connection that started with
    /// [`StartVersions::AtExchange`](crate::v1::StartVersions::AtExchange),
    /// an implementation gives `version_information` here, also before it
    /// returns [`VersionExchangeError::Transport`].
    fn server_peer(
        &self,
        fields: &mut impl HandshakeInputs<T, P>,
        peer: &TransportParameterSlots<P>,
    ) -> Result<Self::Response, VersionExchangeError<ConnectionErrorOf<P>>>;

    /// Fill in the server's response parameter.
    fn server_local(response: Self::Response, local: &mut TransportParameterSlots<P>);
}

impl<T, P> VersionExchange<T, P> for ()
where
    T: Choices,
    P: ProtocolList
        + LogicalPathKeys
        + PartStarts<T, P>
        + ConnectionErrorsOf
        + ParametersOf<TransportParameterSpace>
        + 'static,
    VersionOf<P>: VersionProtection<T::Crypto>,
{
    type Response = ();

    fn client_local(
        &self,
        _: &mut TransportParameterSlots<P>,
    ) -> Result<(), VersionExchangeError<ConnectionErrorOf<P>>> {
        Ok(())
    }

    fn client_handshake(
        &self,
        _: &mut impl HandshakeInputs<T, P>,
    ) -> Result<(), VersionExchangeError<ConnectionErrorOf<P>>> {
        Ok(())
    }

    fn client_peer(
        &self,
        _: &mut impl HandshakeInputs<T, P>,
        _: &TransportParameterSlots<P>,
    ) -> Result<(), VersionExchangeError<ConnectionErrorOf<P>>> {
        Ok(())
    }

    fn server_peer(
        &self,
        _: &mut impl HandshakeInputs<T, P>,
        _: &TransportParameterSlots<P>,
    ) -> Result<Self::Response, VersionExchangeError<ConnectionErrorOf<P>>> {
        Ok(())
    }

    fn server_local((): Self::Response, _: &mut TransportParameterSlots<P>) {}
}
