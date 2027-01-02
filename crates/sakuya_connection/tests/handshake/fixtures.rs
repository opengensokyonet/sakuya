include!("fixture_imports.rs");


use sakuya_test_support::connection_driver::{
    ClientChoices as FirstFlightClientChoices, ClientDriver,
};

choices!(
    pub ServerChoices,
    v1::Server<ServerConfiguration, common::TestNewTokenIssuer>,
    common::events::RecordingEvents
);
// the client's strategy plans as the ranked one does, and ends the intents
// a test marks when its link path's role next changes
choices!(
    pub ClientChoices,
    v1::Client<ClientConfiguration, common::TestTokenSink, ContinueOnRetry>,
    common::events::RecordingEvents,
    common::ending::IntentEndingSendStrategy<I>
);

/// The parts of the tests' connections: version 1, and the part that notes
/// what the tests look at.
type Parts = sakuya_wire::parts::List![v1::Part, watch::Part];

/// Assigns the handshake observer its part number.
#[derive(nitori_driver::id::Numbered)]
pub struct HandshakeWatchNumber;

impl nitori_driver::id::Numbered for watch::Part {
    type Number = <HandshakeWatchNumber as nitori_driver::id::Numbered>::Number;
}

/// Construct a native client with the first-flight inputs used by the server
/// driver tests.
fn first_flight_client(
    clock: &Arc<ManualClock<TlsSynchronization>>,
    routing: &Routing,
    receiver: TestReceiver,
) -> sakuya_test_support::driving::Direct<ClientDriver> {
    type Protocol = sakuya_wire::parts::List![v1::Part];
    let (start, args) = args::<FirstFlightClientChoices, Protocol>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    sakuya_test_support::driving::Direct::new(sakuya_connection::connection_driver::Connection::<ClientDriver>::start(
        TestClock,
        nitori_hetero::list![start],
        nitori_hetero::list![args, (), ()],
        PATH,
        TestLink(link()),
    ), client_configuration(clock, 1))
}
