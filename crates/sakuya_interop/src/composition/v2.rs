//! The runner's compatible upgrade from v1 to v2 (RFC 9368 and RFC 9369).
use super::*;
use sakuya_connection_v2::{CompatibleV1V2, CompatibleV1V2Part, CompatibleV1V2QlogPart};
use sakuya_endpoint_v1::{
    unmatched::RoutingConfig,
    v1::ConnectionConfig,
    version_negotiation_part::{
        VersionNegotiationClientConfig, VersionNegotiationPart, VersionNegotiationServerConfig,
    },
};
use sakuya_packet_protection_v2::{V1OrV2, V1OrV2Recognizer};
use sakuya_wire_v1::header::LongHeaderVersion as _;

udp_endpoint!(V1OrV2Recognizer);
hq_composition!(
    CompatibleV1V2Part,
    VersionNegotiationPart<CompatibleV1V2>,
    CompatibleV1V2QlogPart
);

pub(crate) fn routing() -> RoutingConfig {
    // The server advertises its deployment independently of the versions
    // it offers in a Version Negotiation packet.
    let versions = vec![V1OrV2::V2.version(), V1OrV2::V1.version()];
    RoutingConfig {
        offered_versions: versions.clone(),
        fully_deployed_versions: Some(versions),
        ..Default::default()
    }
}

fn server_root(
    base: ConnectionConfig<ServerChoices, Parts>,
) -> VersionNegotiationServerConfig<ServerChoices, Parts, CompatibleV1V2> {
    // The suite prefers v2 when the client's version_information allows it.
    VersionNegotiationServerConfig::new(base, Default::default())
}

fn client_root(
    base: ConnectionConfig<ClientChoices, Parts>,
) -> VersionNegotiationClientConfig<ClientChoices, Parts, CompatibleV1V2> {
    // The suite starts with a v1 Initial and offers v2 and v1.
    VersionNegotiationClientConfig::new(base, Default::default())
}

connection_configs!(
    Parts,
    EndpointParts,
    Parts,
    EndpointParts,
    server_root,
    client_root
);
