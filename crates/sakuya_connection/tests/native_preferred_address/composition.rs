//! Native v1 driver composition for the migration connector.

use super::{
    ConnectionPriority, ContinueOnRetry, MigrationChoices, MigrationClient, Parts, TestClock,
    TestConnector, TestLinkId, common,
};

type Q = MigrationChoices;
type Choices = MigrationClient;
type Protocol = Parts;

include!("../common/formal_client.rs");

formal_client! {
    connector [TestConnector];
    scoped {
        [QueuePaths] on [kind::Connection<Choices, Protocol>] needs [
            Requests<NodeRequest<
                kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>,
            >>
        ];
        [LearnPeerParameters] on [kind::Connection<Choices, Protocol>] needs [SequentialNeeds<List![
            Mut<PeerTransportParameters<TransportParameterSlots<Protocol>>>,
            Fire<PeerTransportParametersKnown>,
        ]>];
        [ConfirmHandshake] on [kind::Connection<Choices, Protocol>] needs [SequentialNeeds<List![
            Mut<HandshakeConfirmation>,
            Fire<HandshakeConfirmed>,
        ]>];
        [RecordClose] on [kind::Connection<Choices, Protocol>] needs [SequentialNeeds<List![
            Mut<CloseReasonRecord<CloseCauseOf<Choices, Protocol>>>,
            Fire<CloseReasonWritten>,
        ]>];
        [InspectLinkPath] on [kind::LinkPath<Choices, Protocol>] needs [List![
            Ref<LinkPathRole<InstantOf<Choices>>>,
            Ref<PathValidationOf<Choices>>,
            Ref<LinkPathMigrationOf<Choices>>,
        ]];
        [InspectConnectionIds] on [kind::LogicalPath<Choices, Protocol>] needs [
            Ref<ConnectionIdsOf<Choices>>
        ];
    }
}
