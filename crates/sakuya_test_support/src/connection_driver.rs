//! Compositions shared by the connection integration tests.

use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    clock::ConnectionChoices,
    kind::ConnectionPriority,
    v1::{self, retry::ContinueOnRetry},
};
use sakuya_wire::parts::List;

use crate::common::{self, TestClock, TestLink, TestReceiver};
use tls_types::{ClientConfiguration, ServerConfiguration};

#[path = "../../sakuya_connection/tests/common/tls_types.rs"]
mod tls_types;

include!("../../sakuya_connection/tests/common/choices.rs");

/// Asking a connection to close as the application's handle does.
pub mod application_close;
/// Observations of link ceiling changes.
pub mod ceilings;
/// How a connection ended, read through the connection's entry.
pub mod ended;
/// Entries of the shared drivers with every type given, to compile them once.
pub mod instances;
/// Observations used by the routed receive tests.
pub mod receive;

choices!(
    #[doc = "Connection choices for the shared native client."]
    pub ClientChoices,
    v1::Client<ClientConfiguration, common::TestTokenSink, ContinueOnRetry>,
    common::events::RecordingEvents
);
choices!(
    #[doc = "Connection choices for the shared native server."]
    pub ServerChoices,
    v1::Server<ServerConfiguration, common::TestNewTokenIssuer>,
    common::events::RecordingEvents
);

type Parts = List![v1::Part];

/// Native client with a ranked send strategy and recorded events.
pub type ClientDriver = sakuya_v1_test_client::Composition<receive::ObservedClient>;
/// Native server with a ranked send strategy and recorded events.
pub struct ServerDriver;

#[allow(
    clippy::type_complexity,
    clippy::too_many_arguments,
    reason = "composition! generates the constructors and concrete loan types"
)]
mod server {
    #[nitori_driver::reexport_declarations(Reaction, part)]
    use ceilings::ObserveCeilings;
    #[nitori_driver::reexport_declarations(Build, Component)]
    use ceilings::SeenCeilings;
    use nitori_driver::nitori_hetero::list::Append as _;
    #[nitori_driver::reexport_declarations(Reaction)]
    use receive::ObserveServerCrypto;
    use sakuya_connection::{
        clock::ConnectionChoices,
        connection_driver::{ConnectionComposition, ConnectionDriver},
        kind,
        role::{ActiveLinkPathChanged, LinkPathExpiryChanged, driver::LinkPathExpiry},
        start::{ConnectionArgsOf, PartStarts},
        v1::{
            driver_declarations::*, handshake_done::HandshakeDoneSource, keys::ZeroRttReceiving,
            new_token::NewTokenSource,
        },
    };
    use sakuya_wire_v1::transport_parameters::TransportParameterSlots;

    use super::*;
    use crate::common::TestLinkId;

    type Q = ServerDriver;
    type Choices = ServerChoices;
    type Protocol = Parts;

    impl ConnectionComposition for ServerDriver {
        type Choices = Choices;
        type Protocol = Protocol;
        type Driver = Self;

        fn connection(
            clock: <Choices as ConnectionChoices>::Clock,
            connection: ConnectionArgsOf<Choices, Protocol>,
            path: PathKey<Protocol>,
            link: <Choices as ConnectionChoices>::Link,
        ) -> sakuya_connection::v1::handshake::Started<Self> {
            let (starts, args) =
                <Protocol as PartStarts<Choices, Protocol>>::split_inputs(connection);
            let args = args.append(false).append(());
            ConnectionDriver::<Self>::start(clock, starts, args, path, link)
        }

        fn drop_driver(
            driver: core::mem::ManuallyDrop<nitori_driver::driver::Driver<Self::Driver>>,
        ) {
            drop(core::mem::ManuallyDrop::into_inner(driver));
        }
    }

    sakuya_connection::stream_access!(impl for ServerDriver);

    sakuya_connection::__v1_native_calls! {
        for [Q, Choices, Protocol, TestClock, TestLinkId];
        side server [NewTokenSource<common::TestNewTokenIssuer>];
        extra_parts [ObserveCeilings];

        scoped {
            set_link_expiry [SetLinkExpiry] on [kind::LinkPath<Choices, Protocol>] needs [
                SequentialNeeds<List![
                    Mut<LinkPathExpiry<InstantOf<Choices>>>,
                    Fire<LinkPathExpiryChanged>,
                ]>
            ];
            [EnqueueInitialPath] on [kind::Connection<Choices, Protocol>] needs [List![
                Requests<NodeRequest<
                    kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>,
                >>,
                Requests<NodeRequest<
                    kind::Connection<Choices, Protocol>, kind::LinkPath<Choices, Protocol>,
                >>,
            ]];
            publish_peer_parameters [PublishPeerParameters]
                on [kind::Open<Choices, Protocol>] needs [
                    SequentialNeeds<List![
                        List![
                            Mut<PeerTransportParameters<TransportParameterSlots<Protocol>>>,
                            Mut<RecoveryPeerLimits>,
                        ],
                        Fire<PeerTransportParametersKnown>,
                    ]>
                ];
            handshake_keys_installed [HandshakeKeysInstalled]
                on [kind::Connection<Choices, Protocol>] needs [Fire<KeysInstalled<Handshake>>];
            one_rtt_keys_installed [OneRttKeysInstalled]
                on [kind::Connection<Choices, Protocol>] needs [Fire<KeysInstalled<OneRtt>>];
            early_keys_discarded [EarlyKeysDiscarded]
                on [kind::Connection<Choices, Protocol>] needs [Fire<KeysDiscarded<ZeroRtt>>];
            [ReceiveFirstFlight] on [kind::Open<Choices, Protocol>] needs [List![
                Mut<CryptoReceiver<CryptoReceiveBufferOf<Choices>>>,
                Requests<NodeRequest<
                    kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>,
                >>,
            ]];
        }
    }

    sakuya_v1_test_client::call_loan! {
        /// Borrows what receiving on a logical path borrows.
        pub struct ReceiveBatch;
        impl [] for Q, kind::LogicalPath<Choices, Protocol>,
            ReceiveLogicalPathWithNeeds<
                Choices, Protocol, BasePartIndex, BasePartIndex,
                V1ReceiveCapability<
                    Choices, Protocol, HandshakeDoneSource,
                    NewTokenSource<common::TestNewTokenIssuer>,
                    ZeroRttReceiving<
                        <Choices as StateMakerChoices>::Crypto, InstantOf<Choices>, VersionOf<Protocol>,
                    >,
                    FrameDispatchCapability, FrameFeedbackCapability,
                >,
            >;
    }
}

pub use sakuya_v1_test_client::{
    ApplyApplicationClose, ClosingPathPlan, ConfirmHandshake, EnqueueInitialPath, ReceiveBatch,
    UpdateHandshakeOutput,
};
pub use server::{
    EnqueueInitialPath as ServerEnqueueInitialPath, ReceiveBatch as ServerReceiveBatch,
    ReceiveFirstFlight, SetLinkExpiry,
};
