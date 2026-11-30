include!("fixture_imports.rs");

choices!(
    ServerChoices,
    v1::Server<ServerEngine, common::TestNewTokenIssuer>,
    common::events::RecordingEvents
);
// the client's strategy plans as the ranked one does, and ends the intents
// a test marks when its link path's role next changes
choices!(
    ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    common::events::RecordingEvents,
    common::ending::IntentEndingSendStrategy<I>
);

/// The parts of the tests' connections: version 1, and the part that notes
/// what the tests look at.
type Parts = HList![v1::Part, watch::Part];
sakuya_connection::composition!(impl for ServerChoices: ServerChoices, Parts);
sakuya_connection::composition!(impl for ClientChoices: ClientChoices, Parts);

harness!(server: [HNil], client: [HNil]);

#[derive(nitori_driver::id::Numbered)]
pub struct HandshakeWatchNumber;

impl nitori_driver::id::Numbered for watch::Part {
    type Number = <HandshakeWatchNumber as nitori_driver::id::Numbered>::Number;
}
