//! `[only v2, multipath]`: both ends handshake in version 2 alone, which is
//! the version of every long header they send, and negotiate multipath;
//! then path one's 1-RTT packets are protected with the keys of version 2
//! and opened by the peer (see [`version_paths`]). Both ends keep their
//! streams in the locked set; the other combinations use the set without
//! locks.
//!
//! The parts end with the external part the claims of paths need; see
//! [`fixture`].

use sakuya_connection::v1::{self, streams::locked::LockedStreamSetFamily};
use sakuya_connection_multipath as multipath;
use sakuya_connection_v2::{OnlyV2, OnlyV2ClientArgs, OnlyV2Part, OnlyV2ServerArgs};
use sakuya_connection_version_negotiation::{FullyDeployedVersions, VnConnectionArgs};
use sakuya_packet_protection_v2::V2;
use sakuya_wire::parts::List;
use sakuya_wire_v1::{connection_id::ConnectionId, encryption_level::EncryptionLevel, role::Role};
use sakuya_wire_v2::VERSION as V2_VERSION;

use self::{
    fixture::{PATH_ONE, Wire},
    version_paths::{Seen, long_headers, seen},
};
use crate::{
    Routing, TestReceiver, common,
    ext_fixture::{ExtChoices, ServerRole, mock_ext},
    fixtures::ClientConfiguration,
};
use sakuya_connection_multipath::application::ReadPathStatuses as _;

#[allow(
    clippy::duplicate_mod,
    reason = "each combination runs the tests of the versions on the types of its own"
)]
#[path = "version_paths.rs"]
mod version_paths;

type ClientChoices = ExtChoices<
    v1::Client<ClientConfiguration, common::TestTokenSink, v1::retry::ContinueOnRetry>,
    common::events::RecordingEvents,
    LockedStreamSetFamily,
>;
type ServerChoices = ExtChoices<ServerRole, common::events::RecordingEvents, LockedStreamSetFamily>;

type Parts = List![OnlyV2Part, multipath::Part, mock_ext::Part];

struct ClientComp;
sakuya_connection::composition!(
    impl for ClientComp: client ClientChoices,
    [OnlyV2Part, multipath::Part, mock_ext::Part]
);
struct ServerComp;
sakuya_connection::composition!(
    impl for ServerComp: server ServerChoices,
    [OnlyV2Part, multipath::Part, mock_ext::Part]
);

/// The version of the packet protection.
type Version = V2;
/// What recognizes the versions of long headers.
type Recognizer = V2;

/// A routing domain for `ids`, over connection IDs of the `lengths`, that
/// matches the long headers of version 2 alone.
fn routing(ids: &[ConnectionId], lengths: &[usize]) -> (Routing<Recognizer>, TestReceiver) {
    Routing::with_recognizer(ids, lengths, V2, [V2_VERSION])
}

/// The client's first arguments: those of version 1, and the client's of
/// the version negotiation of version 2 alone.
fn client_head(
    base: v1::ConnectionArgs<ClientChoices, Parts, Version>,
) -> VnConnectionArgs<ClientChoices, Parts, OnlyV2> {
    VnConnectionArgs::client(base, OnlyV2ClientArgs::new())
}

/// The server's first arguments: those of version 1, and the server's of
/// the version negotiation of version 2 alone, for a client that began in
/// version 2.
fn server_head(
    base: v1::ConnectionArgs<ServerChoices, Parts, Version>,
) -> VnConnectionArgs<ServerChoices, Parts, OnlyV2> {
    VnConnectionArgs::server(
        base,
        V2,
        OnlyV2ServerArgs,
        FullyDeployedVersions::new(vec![V2_VERSION]).unwrap(),
    )
}

/// The argument list: those of the version and of multipath, and those of
/// the external part.
macro_rules! arguments {
    ($head:expr, $multipath:expr, $role:expr) => {
        nitori_driver::nitori_hetero::list![$head, $multipath, ()]
    };
}

#[allow(
    clippy::duplicate_mod,
    reason = "each combination runs the fixture on the types of its own"
)]
#[path = "fixture.rs"]
mod fixture;

/// Both ends negotiated version 2 and multipath: every packet with a long
/// header that either end sent is of version 2, from the client's first
/// Initial packet on, and each sent such packets of the Initial and of the
/// Handshake level; and path one is open, so that multipath was negotiated.
#[test]
fn both_ends_handshake_in_version_two_alone_and_negotiate_multipath() {
    let wire = Wire::open(8);
    assert!(wire.net.client.path_statuses(PATH_ONE).is_ok());
    assert!(wire.net.server.path_statuses(PATH_ONE).is_ok());
    for role in [Role::Client, Role::Server] {
        let long_headers = long_headers(role);
        for level in [EncryptionLevel::Initial, EncryptionLevel::Handshake] {
            assert!(
                long_headers.contains(&(level, V2_VERSION.get())),
                "{role:?} sent no {level:?} packet of version 2: {long_headers:?}"
            );
        }
        assert!(
            long_headers
                .iter()
                .all(|(_, version)| *version == V2_VERSION.get()),
            "{role:?} sent a long header of another version: {long_headers:?}"
        );
    }
}
