//! Compositions shared by the connection integration tests.

use sakuya_connection::{
    clock::ConnectionChoices,
    kind::ConnectionPriority,
    v1::{self, retry::ContinueOnRetry},
};
use sakuya_packet_protection_ring::RingBackend;
use sakuya_wire::parts::List;

use crate::{
    common::{self, TestClock, TestLink, TestReceiver},
    legacy_handshake::{ClientEngine, ServerEngine},
};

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

type Parts = List![v1::Part];

/// Native client with a ranked send strategy and recorded events.
pub struct ClientDriver;
/// Native server with a ranked send strategy and recorded events.
pub struct ServerDriver;

#[allow(
    clippy::type_complexity,
    clippy::too_many_arguments,
    reason = "composition! generates the constructors and concrete loan types"
)]
mod client {
    use nitori_driver::{
        capability::Capability,
        need::{EmptyPos, Members as _},
        nitori_hetero::list_pat,
    };
    use sakuya_connection::{
        kind,
        v1::{
            component_events::CryptoOutputChanged,
            driver_declarations::*,
            feedback::{
                __nitori_Capability_ReturnSurvivingFeedback,
                __nitori_Contribute_ReturnFrameFeedback, ReturnSurvivingFeedback,
            },
            send_planning::SendKeysChanged,
        },
    };

    use super::*;
    use crate::common::TestLinkId;
    use receive::{
        __nitori_Reaction_ObserveCloseBeforeStream, __nitori_Reaction_ObserveConfirmation,
        __nitori_part_ObserveReceive, ObserveCloseBeforeStream, ObserveConfirmation,
        ObserveReceive,
    };

    type Q = ClientDriver;
    type Choices = ClientChoices;
    type Protocol = Parts;

    sakuya_connection::__v1_native_calls! {
        for [Q, Choices, Protocol, TestClock, TestLinkId];
        side client [ClientOnlyState<common::TestTokenSink, ContinueOnRetry, ()>];
        extra_parts [ObserveReceive];

        scoped {
            [EnqueueInitialPath] on [kind::Connection<Choices, Protocol>] needs [List![
                Requests<NodeRequest<
                    kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>,
                >>,
                Requests<NodeRequest<
                    kind::Connection<Choices, Protocol>, kind::LinkPath<Choices, Protocol>,
                >>,
            ]];
            [ReceiveBatch] on [kind::LogicalPath<Choices, Protocol>]
                needs [Cap<ReceiveCapability>];
            [ConfirmHandshake] on [kind::Connection<Choices, Protocol>] needs [
                SequentialNeeds<List![Mut<HandshakeConfirmation>, Fire<HandshakeConfirmed>]>
            ];
            [UpdateHandshakeOutput] on [kind::Connection<Choices, Protocol>] needs [
                SequentialNeeds<List![
                    Mut<CryptoSender<CryptoSendBufferOf<Choices>>>,
                    Fire<CryptoOutputChanged>,
                    Mut<HandshakeKeys<<Choices as StateMakerChoices>::Crypto>>,
                    Fire<SendKeysChanged>,
                ]>
            ];
            [ApplyApplicationClose] on [kind::Connection<Choices, Protocol>] needs [
                SequentialNeeds<List![
                    Ref<CloseRequestCell<ApplicationErrorOf<Choices>>>,
                    Cap<CloseConnection<Choices, Protocol>>,
                ]>
            ];
            [ClosingPathPlan] on [kind::LogicalPath<Choices, Protocol>] needs [EachChild<
                PacketNumbers,
                ClosePacket,
                SequentialNeeds<List![
                    List![Ref<LinkPathRole<InstantOf<Choices>>>, Mut<ClosePacket>],
                    Fire<ClosePacketChanged>,
                ]>,
            >];
        }
    }
}

#[allow(
    clippy::type_complexity,
    clippy::too_many_arguments,
    reason = "composition! generates the constructors and concrete loan types"
)]
mod server {
    use ceilings::{
        __nitori_Build_SeenCeilings, __nitori_Component_SeenCeilings,
        __nitori_Reaction_ObserveCeilings, __nitori_part_ObserveCeilings, ObserveCeilings,
        SeenCeilings,
    };
    use nitori_driver::{
        capability::Capability,
        need::{EmptyPos, Members as _},
        nitori_hetero::list_pat,
    };
    use sakuya_connection::{
        kind,
        v1::{
            driver_declarations::*,
            feedback::{
                __nitori_Capability_ReturnSurvivingFeedback,
                __nitori_Contribute_ReturnFrameFeedback, ReturnSurvivingFeedback,
            },
            handshake_done::HandshakeDoneSource,
            keys::ZeroRttReceiving,
            new_token::NewTokenSource,
        },
    };
    use sakuya_wire_v1::transport_parameters::TransportParameterSlots;

    use super::*;
    use crate::common::TestLinkId;

    type Q = ServerDriver;
    type Choices = ServerChoices;
    type Protocol = Parts;

    sakuya_connection::__v1_native_calls! {
        for [Q, Choices, Protocol, TestClock, TestLinkId];
        side server [NewTokenSource<common::TestNewTokenIssuer>];
        extra_parts [ObserveCeilings];

        scoped {
            [EnqueueInitialPath] on [kind::Connection<Choices, Protocol>] needs [List![
                Requests<NodeRequest<
                    kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>,
                >>,
                Requests<NodeRequest<
                    kind::Connection<Choices, Protocol>, kind::LinkPath<Choices, Protocol>,
                >>,
            ]];
            [ReceiveBatch] on [kind::LogicalPath<Choices, Protocol>]
                needs [Cap<ReceiveCapability>];
            publish_peer_parameters [PublishPeerParameters]
                on [kind::Connection<Choices, Protocol>] needs [
                    SequentialNeeds<List![
                        List![
                            Mut<PeerTransportParameters<TransportParameterSlots<Protocol>>>,
                            Mut<RecoveryPeerLimits>,
                        ],
                        Fire<PeerTransportParametersKnown>,
                    ]>
                ];
            [ReceiveFirstFlight] on [kind::Connection<Choices, Protocol>] needs [List![
                Mut<CryptoReceiver<CryptoReceiveBufferOf<Choices>>>,
                Mut<FirstFlightStart<Choices>>,
                Requests<NodeRequest<
                    kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>,
                >>,
            ]];
        }
    }
}

pub use client::{
    ApplyApplicationClose, ClosingPathPlan, ConfirmHandshake, EnqueueInitialPath, ReceiveBatch,
    UpdateHandshakeOutput,
};
pub use server::{
    EnqueueInitialPath as ServerEnqueueInitialPath, ReceiveBatch as ServerReceiveBatch,
    ReceiveFirstFlight,
};
