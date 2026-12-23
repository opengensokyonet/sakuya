//! The types that handshakes with a configuration of kasen have.

use kasen_handshake::{
    client::handshake::{ClientHandshakeConfiguration, SharedClientAlertError},
    crypto::TlsCrypto,
    schedule::Exporter,
    server::{
        handshake::{ServerHandshakeConfiguration, SharedServerAlertError},
        identity::CertificateSelection,
        layers::HelloLayers,
        targets::TargetSelection,
    },
    verify::CertificateVerifier,
};

/// The types of a server's handshake with a configuration, for
/// [`handshake_types`](crate::handshake_types).
pub trait ServerTypesSource {
    /// The exporter.
    type Exporter;
    /// The failure that calls for an alert.
    type AlertError;
    /// The target.
    type Target;
}

impl<B, N, K, L, S, P, Q, Z, G, O, U> ServerTypesSource
    for ServerHandshakeConfiguration<B, N, K, L, S, P, Q, Z, G, O, U>
where
    B: TlsCrypto,
    L: HelloLayers,
    S: TargetSelection,
    P: CertificateSelection<S::Target>,
{
    type Exporter = Exporter<B>;
    type AlertError = SharedServerAlertError<L, S, P>;
    type Target = S::Target;
}

/// The types of a client's handshake with a configuration, for
/// [`handshake_types`](crate::handshake_types).
pub trait ClientTypesSource {
    /// The exporter.
    type Exporter;
    /// The failure that calls for an alert.
    type AlertError;
}

impl<B, F, K, V, P, Z, G, U> ClientTypesSource
    for ClientHandshakeConfiguration<B, F, K, V, P, Z, G, U>
where
    B: TlsCrypto,
    V: CertificateVerifier,
{
    type Exporter = Exporter<B>;
    type AlertError = SharedClientAlertError<V>;
}

/// Names the types of the handshakes of the connections whose host is
/// `$host`: those of the kasen configurations the test runs them with.
#[macro_export]
macro_rules! handshake_types {
    ($host:ty $(, server $server:ty)? $(, client $client:ty)?) => {
        $(
            impl ::sakuya_connection::v1::common_choices::ServerHandshakeTypes for $host {
                type Exporter =
                    <$server as $crate::tls::ServerTypesSource>::Exporter;
                type AlertError =
                    <$server as $crate::tls::ServerTypesSource>::AlertError;
                type Target = <$server as $crate::tls::ServerTypesSource>::Target;
            }
        )?
        $(
            impl ::sakuya_connection::v1::common_choices::ClientHandshakeTypes for $host {
                type Exporter =
                    <$client as $crate::tls::ClientTypesSource>::Exporter;
                type AlertError =
                    <$client as $crate::tls::ClientTypesSource>::AlertError;
            }
        )?
    };
}
