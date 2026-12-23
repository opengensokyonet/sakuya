#![recursion_limit = "1024"]
//! A handshake start value can supply its role's types independently of
//! how the application advances the handshake.

use sakuya_test_support::common;
#[path = "handshake_types/external.rs"]
mod external;
#[path = "common/handshake_native.rs"]
mod fixtures;
#[path = "handshake_types/raised_window.rs"]
mod raised_window;

use kasen_handshake::server::targets::SelectedTarget;
use sakuya_connection::v1::{
    Client, Server, Side,
    application_handles::connection::{ClientHandshakeFacts, ServerHandshakeFacts},
    common_choices::{ClientHandshakeTypes, CommonSide, ServerHandshakeTypes},
    retry::ContinueOnRetry,
};

struct Start;
struct Target;
struct ApplicationExporter;

impl ClientHandshakeTypes for Start {
    type Exporter = ApplicationExporter;
    type AlertError = !;
}

impl ServerHandshakeTypes for Start {
    type Exporter = ApplicationExporter;
    type AlertError = !;
    type Target = Target;
}

#[test]
fn both_roles_accept_a_start_value_without_step_interfaces() {
    fn client<S>()
    where
        S: Side
            + CommonSide<
                Exporter = ApplicationExporter,
                AlertError = !,
                HandshakeFacts = ClientHandshakeFacts,
            >,
    {
    }

    fn server<S>()
    where
        S: Side
            + CommonSide<
                Exporter = ApplicationExporter,
                AlertError = !,
                HandshakeFacts = ServerHandshakeFacts<Target>,
                LayerSelection = SelectedTarget<Target>,
            >,
    {
    }

    client::<Client<Start, (), ContinueOnRetry>>();
    server::<Server<Start, ()>>();
}
