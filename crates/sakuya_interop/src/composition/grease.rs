//! Dedicated RFC 9287 composition. Baseline cases never install this part.
use super::*;
pub(crate) use super::{Udp, endpoint_config, routing};
use sakuya_connection_grease_quic_bit as bit;
pub(crate) struct ServerHost;
pub(crate) struct ClientHost;
sakuya_connection_defaults::host_choices!(impl for ServerHost {
 common {type ApplicationError=HqCloseError; type Events<L> = QlogWriter<QlogWriterParts<ServerChoices>,TokioClock>;}
});
sakuya_connection_defaults::host_choices!(impl for ClientHost {
 common {type ApplicationError=HqCloseError; type Events<L> = QlogWriter<QlogWriterParts<ClientChoices>,TokioClock>;}
});
impl v1::common_choices::ServerHandshakeTypes for ServerHost {
    type Exporter = Exporter<AwsLcBackend>;
    type AlertError =
        SharedServerAlertError<PassThroughLayers, SniTargets<Files>, CertifiedKey<SharedKey>>;
    type Target = Files;
}

impl v1::common_choices::ClientHandshakeTypes for ClientHost {
    type Exporter = Exporter<AwsLcBackend>;
    type AlertError = SharedClientAlertError<LeafKeyVerifier>;
}

/// The choices of the server's connections.
pub(crate) type ServerChoices =
    ServerConnectionChoices<Udp, ServerHost, AeadNewTokenIssuer<AwsLcBackend>>;
/// The choices of the client's connections.
pub(crate) type ClientChoices =
    ClientConnectionChoices<Udp, ClientHost, ClientTokens, ContinueOnRetry>;

pub(crate) type Parts<T> = List![
    v1::Part,
    datagram::Part,
    reset_stream_at::Part,
    bit::Part<T>
];
/// The endpoint's parts for [`Parts`]: version 1 and three extensions,
/// configured with what their connections are given.
pub(crate) type EndpointParts<T> = List![
    v1::Part,
    PassThroughPart<datagram::Part>,
    PassThroughPart<reset_stream_at::Part>,
    PassThroughPart<bit::Part<T>>
];
/// The parts of qlog's writer for [`Parts`]: version 1 and three
/// extensions.
pub(crate) type QlogWriterParts<T> = List![
    v1::Part,
    sakuya_connection_datagram::qlog::Part,
    sakuya_connection_reset_stream_at::qlog::Part,
    bit::qlog::Part<T>
];
pub(crate) struct ServerComposition;
pub(crate) struct ClientComposition;

sakuya_connection::composition!(impl Send for ServerComposition: server ServerChoices, [v1::Part, datagram::Part, reset_stream_at::Part, bit::Part<ServerChoices>]);
sakuya_connection::composition!(impl Send for ClientComposition: client ClientChoices, [v1::Part, datagram::Part, reset_stream_at::Part, bit::Part<ClientChoices>]);

pub(crate) type Server =
    AcceptingServer<ServerComposition, EndpointParts<ServerChoices>, ServerTokens>;

pub(crate) type Client = ConnectingClient<
    ClientComposition,
    EndpointParts<ClientChoices>,
    ClientTokens,
    ContinueOnRetry,
>;

connection_configs!(
    Parts<ServerChoices>,
    EndpointParts<ServerChoices>,
    Parts<ClientChoices>,
    EndpointParts<ClientChoices>,
    core::convert::identity,
    core::convert::identity,
    bit::GreaseQuicBitConnectionArgs::enabled()
);
