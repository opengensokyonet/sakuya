//! The client shared by the connection's legacy handshake and native driver tests.
//!
//! This fixture follows the legacy `ConnectionDriver` until its removal.

#[macro_use]
#[path = "../../sakuya_connection/tests/common/handshake.rs"]
#[allow(
    missing_docs,
    unused_imports,
    unused_macros,
    clippy::arc_with_non_send_sync,
    reason = "the same fixture also defines the integration tests’ local server and routing harness"
)]
mod fixtures;

use crate::common::{self, TestClock, TestLink, TestReceiver};
use fixtures::PATH;
use sakuya_connection::{
    clock::ConnectionChoices,
    driver::LendNode,
    layer::{LinkPathArgs, LogicalPathArgs},
    role::LinkPathRole,
    shared::DrivenFromOutside,
    v1::{self, retry::ContinueOnRetry},
};
use sakuya_link::LinkId;
use sakuya_packet_protection_ring::RingBackend;

pub use crate::handshake_state::{NOTED, Noted, noted};
pub(crate) use fixtures::{ClientEngine, ServerEngine};

/// The handshake watch and its controls.
pub mod watch {
    pub use super::fixtures::watch::Part;
    pub use crate::handshake_state::{panic_client, set_client_role};
}

choices!(
    #[doc = "The client choices of the legacy handshake fixture."]
    pub ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    common::events::RecordingEvents,
    common::ending::IntentEndingSendStrategy<I>
);

/// The version 1 part and the handshake watch.
pub type Parts = sakuya_wire::parts::List![v1::Part, watch::Part];
sakuya_connection::composition!(impl for ClientChoices: ClientChoices, Parts);

#[doc(hidden)]
#[derive(nitori_driver::id::Numbered)]
pub struct HandshakeWatchNumber;

impl nitori_driver::id::Numbered for watch::Part {
    type Number = <HandshakeWatchNumber as nitori_driver::id::Numbered>::Number;
}

/// The client connection whose watch records the handshake's state.
pub type ClientConnection = impl DrivenFromOutside + LendNode<ClientChoices, Parts> + 'static;

/// Make the client's connection over the supplied link.
#[define_opaque(ClientConnection)]
pub fn client_connection(
    args: v1::ConnectionArgs<ClientChoices, Parts>,
    link: LinkId<(), ()>,
) -> ClientConnection {
    connection!(
        ClientChoices,
        args,
        link,
        [][common::nothing::<watch::Part>()]
    )
}
