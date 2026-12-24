//! QUIC v2 handshakes with conforming and malformed peers.
#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "2048"]

mod common;
#[path = "v2/handshake_versions.rs"]
mod handshake_versions;
#[path = "v2/protocol_boundaries.rs"]
mod protocol_boundaries;
mod vn_pair;

use sakuya_connection_version_negotiation as vn;
use sakuya_wire::parts::List;

use common::{ClientChoices, ServerChoices};
use protocol_boundaries::FaultyV2;

struct OnlyV2ClientHost;
struct OnlyV2ServerHost;
type OnlyV2Protocol = List![vn::Part<FaultyV2>];

sakuya_connection::composition!(impl for OnlyV2ClientHost: client ClientChoices, [vn::Part<FaultyV2>]);
sakuya_connection::composition!(impl for OnlyV2ServerHost: server ServerChoices, [vn::Part<FaultyV2>]);
