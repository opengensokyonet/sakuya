//! Compositions shared by the connection integration tests.

use nitori_driver as driver;
use sakuya_connection::{
    clock::ConnectionChoices,
    kind::{Connection, ConnectionPriority},
    part::DriverPart,
    v1::{self, retry::ContinueOnRetry},
};
use sakuya_packet_protection_ring::RingBackend;
use sakuya_wire::parts::HList;

use crate::common::{self, TestClock, TestLink, TestReceiver};

#[path = "../../sakuya_connection/tests/common/tls_types.rs"]
mod tls_types;
use tls_types::{ClientEngine, ServerEngine};

include!("../../sakuya_connection/tests/common/choices.rs");

/// Observations of link ceiling changes.
pub mod ceilings;
/// Observations used by the routed receive tests.
pub mod receive;

choices!(
    #[doc = "Connection choices for the shared native client."]
    pub ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    common::events::RecordingEvents
);
choices!(
    #[doc = "Connection choices for the shared native server."]
    pub ServerChoices,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    common::events::RecordingEvents
);

type Parts = HList![v1::Part];
type ServerParts = HList![
    DriverPart<v1::Part, ServerChoices, Parts>,
    ceilings::ObserveCeilings,
    nitori_driver_timer::Part<ServerDriver>,
];
type ClientRoot = Connection<ClientChoices, Parts>;
type ClientParts = HList![
    DriverPart<v1::Part, ClientChoices, Parts>,
    receive::ObserveReceive,
    nitori_driver_timer::Part<ClientDriver>,
];

/// Native client with a ranked send strategy and recorded events.
pub struct ClientDriver;
/// Native server with a ranked send strategy and recorded events.
pub struct ServerDriver;

driver::composition!(impl for ClientDriver: ClientRoot, ClientParts, TestClock, ConnectionPriority);
driver::composition!(impl for ServerDriver: Connection<ServerChoices, Parts>, ServerParts, TestClock, ConnectionPriority);
