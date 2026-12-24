//! Compile-time: the handshake functions are `Send` with connections whose
//! handles are on several threads.

use std::{
    hash::RandomState,
    sync::{Arc, Mutex},
};

use bytes::BytesMut;
use kasen_handshake::{
    schedule::Exporter,
    server::{
        choice::PreferenceTable,
        handshake::{ServerHandshakeConfiguration, SharedServerAlertError},
        identity::CertifiedKey,
        layers::PassThroughLayers,
        peer::NoCertificateRequest,
        targets::SniTargets,
        ticket::ZeroRttOnceTicketTable,
    },
};
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::ConnectionDriver,
    send_strategy::{SendStrategyTypes, ranked::RankedSendStrategy},
    v1::{
        self,
        common_choices::{CommonHostChoices, ServerHandshakeTypes, V1Choices},
        crypto::send::OffsetMapCryptoSendBuffer,
        retry::ContinueOnRetry,
        state_choices::{StateHostChoices, StateMakerChoices},
        stateless_reset::StatelessResetSignal,
        streams::owned::OwnedStreamSetFamily,
    },
};
use sakuya_datagram_routing_v1::claim::finish::ReleaseUnclaimed;
use sakuya_link::ReceivedDatagram;
use sakuya_sync_std::{queue::MutexDatagramDeliveryQueue, route::DashMapStatelessResetTokens};

use super::{
    super::{
        DirectHandshake, HandshakeIo, SharedHandshakeIo,
        operations::{RunClient, RunServer},
    },
    fixtures::{TlsClock, TlsSynchronization},
    host::{ClientConfiguration, Functions, GatedKey},
};
use crate::common::{self, TestClock, TestLink};

/// The target of a server, of a type of its own: with a borrowed one the
/// compiler does not see that the function's future is `Send`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Site;

/// Names the types of the server function's results. There is no value of it.
enum ServerFunctions {}

impl ServerHandshakeTypes for ServerFunctions {
    type Exporter = Exporter<AwsLcBackend>;
    type AlertError =
        SharedServerAlertError<PassThroughLayers, SniTargets<Site>, CertifiedKey<GatedKey>>;
    type Target = Site;
}

type ServerConfiguration = ServerHandshakeConfiguration<
    AwsLcBackend,
    PreferenceTable,
    ZeroRttOnceTicketTable<Site, AwsLcBackend, TlsClock, TlsSynchronization, RandomState>,
    PassThroughLayers,
    SniTargets<Site>,
    CertifiedKey<GatedKey>,
    NoCertificateRequest,
    TlsClock,
    (),
    (),
    (),
>;

/// The choices of the tests, with a receiver and a token table that threads
/// can share.
macro_rules! shared_choices {
    ($name:ident, $side:ty) => {
        struct $name;

        impl ConnectionChoices for $name {
            type Clock = TestClock;
            type Link = TestLink;
        }
        impl V1Choices for $name {
            type Side = $side;
            type Host = Self;
        }
        impl StateMakerChoices for $name {
            type Crypto = AwsLcBackend;
            type ResetTokenRegistry =
                DashMapStatelessResetTokens<common::TestPeer, Arc<StatelessResetSignal>>;
            type ConnectionIdIssuer = common::TestConnectionIdIssuer;
        }
        impl v1::MakerChoices for $name {
            type Receiver = MutexDatagramDeliveryQueue<
                ReceivedDatagram<BytesMut, TestLink>,
                TestLink,
                ReleaseUnclaimed,
            >;
        }
        impl CommonHostChoices<$name> for $name {
            type ApplicationError = common::AppClose;
            type SendStrategy<I: SendStrategyTypes> = RankedSendStrategy<I>;
            type ImmediateClosePolicy = common::TestImmediateClosePolicy;
            type Events<L> = common::events::RecordingEvents;
            type Streams = OwnedStreamSetFamily;
        }
        impl StateHostChoices<$name> for $name {
            type CryptoSendBuffer = OffsetMapCryptoSendBuffer;
            type ConnectionIdFactory = common::TestConnectionIdFactory;
            type MigrationPolicy = common::TestMigrationPolicy;
        }
    };
}

shared_choices!(
    ClientChoices,
    v1::Client<Functions, common::TestTokenSink, ContinueOnRetry>
);
shared_choices!(
    ServerChoices,
    v1::Server<ServerFunctions, common::TestNewTokenIssuer>
);
struct Client;
struct Server;
sakuya_connection::composition!(impl Send for Client: ClientChoices => sakuya_v1_test_client);
sakuya_connection::composition!(impl Send for Server: ServerChoices => sakuya_v1_test_server);

/// The connection of a host on several threads. A view erases the handle, and
/// is not `Send`; the function's future holds no view while it waits.
type SharedAccess<C> = SharedHandshakeIo<Arc<Mutex<ConnectionDriver<C>>>>;

const _: () = {
    fn task<T: Future + Send + 'static>(_: &T) {}
    fn send<T: Send + 'static>(_: &T) {}

    fn client(access: SharedAccess<Client>, configuration: ClientConfiguration) {
        task(&kasen_handshake::client::handshake(access, configuration));
    }

    fn server(access: SharedAccess<Server>, configuration: ServerConfiguration) {
        task(&kasen_handshake::server::handshake(access, configuration));
    }

    // The host moves what it lends its driver to together with the driver.
    fn direct_client(io: HandshakeIo<Client>, configuration: ClientConfiguration) {
        send(&DirectHandshake::new(io, RunClient::new(configuration)));
    }

    fn direct_server(io: HandshakeIo<Server>, configuration: ServerConfiguration) {
        send(&DirectHandshake::new(io, RunServer::new(configuration)));
    }

    let _ = client;
    let _ = server;
    let _ = direct_client;
    let _ = direct_server;
};
