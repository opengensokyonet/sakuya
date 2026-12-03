//! The client shared by the connection's legacy handshake and native driver tests.
//!
//! This fixture follows the legacy `ConnectionDriver` until its removal.

#[path = "../../sakuya_connection/tests/common/handshake_watch.rs"]
mod handshake_watch;
#[path = "../../sakuya_connection/tests/common/tls_types.rs"]
mod tls_types;

use crate::common::{self, TestClock, TestLink, TestReceiver};
use sakuya_connection::{
    clock::ConnectionChoices,
    driver::LendNode,
    layer::{LinkPathArgs, LogicalPathArgs},
    role::LinkPathRole,
    share::SoleLogicalPath,
    shared::DrivenFromOutside,
    v1::{self, retry::ContinueOnRetry},
};
use sakuya_link::LinkId;
use sakuya_packet_protection_ring::RingBackend;

pub use crate::handshake_state::{NOTED, Noted, noted};
pub(crate) use tls_types::{ClientEngine, ServerEngine};

/// The handshake watch and its controls.
pub mod watch {
    pub use super::handshake_watch::Part;
    pub use crate::handshake_state::{panic_client, set_client_role};
}

include!("../../sakuya_connection/tests/common/choices.rs");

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

/// Build the client's connection over the supplied link with the caller's
/// handshake arguments.
#[define_opaque(ClientConnection)]
pub fn client_connection(
    args: v1::ConnectionArgs<ClientChoices, Parts>,
    link: LinkId<(), ()>,
) -> ClientConnection {
    <ClientChoices as sakuya_connection::composition::Composition<ClientChoices, Parts>>::connection(
        TestClock,
        sakuya_wire::parts::list![args, common::nothing::<watch::Part>()],
        LogicalPathArgs { path: SoleLogicalPath },
        LinkPathArgs {
            path: SoleLogicalPath,
            link: TestLink(link),
            role: LinkPathRole::Active,
            peer_switched_local_id: false,
        },
    )
    .0
}
