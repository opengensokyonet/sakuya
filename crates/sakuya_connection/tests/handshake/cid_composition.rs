//! Native v1 client with connection ID and preferred-address test inputs.

use super::{
    ClientChoices, ClientDriver, ConnectionPriority, ContinueOnRetry, ProtocolParts, TestClock,
    common,
};
use common::TestLinkId;

type Q = ClientDriver;
type Choices = ClientChoices;
type Protocol = ProtocolParts;

include!("../common/formal_client.rs");

formal_client! {
    connector [()];
    scoped {
        [InspectInitialLocalParameters] on [kind::Connection<Choices, Protocol>] needs [List![
            Ref<FirstLocalConnectionId>,
            Mut<LocalConnectionIdIssuer<<Choices as StateMakerChoices>::ConnectionIdIssuer>>,
            Ref<LocalTransportParameters<Part>>,
        ]];
    }
}
