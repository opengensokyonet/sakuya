#![allow(dead_code)]

mod tls;
mod wire;

#[allow(unused_imports)]
pub use tls::{
    ClientConfiguration, ClientHandshakes, ClientTickets, ServerConfiguration, ServerTickets,
    TicketOp, TlsClock, client_configuration, client_configuration_with_large_hello,
    client_configuration_with_tickets, client_tickets, server_configuration,
    server_configuration_with_tickets, server_tickets, tls_clock,
};
#[allow(unused_imports)]
pub use wire::WirePacketKind;
#[allow(unused_imports)]
pub use wire::{
    build_dummy_handshake_packet, build_retry_packet, build_sealed_initial_packet,
    build_sealed_initial_with_frames, build_version_negotiation, inspect_datagram,
    server_initial_response,
};

use std::{
    cell::RefCell,
    future::Future,
    hash::RandomState,
    num::NonZeroUsize,
    pin::pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use bytes::{Bytes, BytesMut};
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_connection::v1::close::LocalCloseCause;
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_id::sequence_map::SequenceMapDestinationConnectionIdStrategyConfig,
    send_strategy::{SendStrategyTypes, ranked::RankedSendStrategy},
    share::LogicalPathKeys,
    v1::{
        self, Choices,
        amplification::{AddressValidation, AntiAmplificationFactor},
        application_handles::connection::ConnectionHandle,
        common_choices::{CommonHostChoices, V1Choices},
        connection_ids::FirstLocalConnectionId,
        crypto::{CryptoReceiveCapacities, send::OffsetMapCryptoSendBuffer},
        events::NoPartEvents,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        input::InitialPathReceiver,
        link::LinkFacts,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
        state_choices::{StateHostChoices, StateMakerChoices},
        streams::owned::OwnedStreamSetFamily,
    },
};
use sakuya_connection_datagram::DatagramChoices;
use sakuya_datagram_routing_v1::{
    claim::{
        candidate::DatagramClaimCandidate,
        deliverer::DatagramDeliverer,
        erased::ErasedDatagramDeliverer,
        finish::ReleaseUnclaimed,
        queue::{
            DatagramDeliveryPoster, DatagramDeliveryQueue as _, RefCellDatagramDeliveryPoster,
            RefCellDatagramDeliveryQueue,
        },
    },
    route::{
        association::{MatchAssociation, PacketForms, RouteMatcher},
        index::{HashMapRouteEntryRegistration, HashMapRouteIndex, RouteIndex},
        recognizer::ConnectionIdLengths,
        reset::StatelessResetTokens,
        router::DatagramRouter,
    },
};
use sakuya_link::{ArrivalFacts, BindingId, LinkId, ReceivedDatagram};
use sakuya_packet_protection_v1::version::VersionProtection;
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_stream_v1::connection::{CloseReason, ImmediateClose};
pub use sakuya_test_support::common as test_common;
use sakuya_test_support::common::{
    TestClock, TestLink, TestLinkId, TestLocal, TestReceiver, ms, now,
};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{
    connection_id::{ConnectionId, ConnectionIdLength, NonEmptyCid, StatelessResetToken},
    header::VERSION as V1_VERSION,
    stream_count::StreamCount,
    transport_error::TransportErrorCode,
    transport_parameters::{
        TransportParameters,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamsBidi, MaxIdleTimeout,
        },
    },
};
use sakuya_wire_v2::{V1OrV2Recognizer, VERSION as V2_VERSION};

pub const CLIENT_DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
pub const CLIENT_CID: [u8; 8] = [0xc1, 0xc1, 0xc1, 0xc1, 0x01, 0x02, 0x03, 0x04];
pub const SERVER_CID: [u8; 8] = [0x5e, 0x5e, 0x5e, 0x5e, 0x01, 0x02, 0x03, 0x04];
pub const RETRY_SCID: [u8; 8] = [0x7e, 0x7e, 0x7e, 0x7e, 0x01, 0x02, 0x03, 0x04];
pub const DEADLINE_MILLIS: u64 = 400;

pub fn cid(bytes: &[u8; 8]) -> ConnectionId {
    ConnectionId::new(bytes).expect("eight bytes")
}

pub fn first_local(bytes: &[u8; 8], token: u8) -> FirstLocalConnectionId {
    FirstLocalConnectionId::Issued {
        id: NonEmptyCid::new(cid(bytes)).expect("not empty"),
        reset_token: StatelessResetToken::new([token; 16]),
    }
}

pub fn link() -> TestLinkId {
    LinkId::new::<()>(
        0,
        sakuya_test_support::common::no_address(),
        &BindingId::new(),
    )
}

pub fn arrived(payload: Bytes, link: &TestLinkId) -> Datagram {
    ReceivedDatagram::new(
        BytesMut::from(&payload[..]),
        ArrivalFacts::new(TestLink(link.clone()), now(), None),
    )
}

pub fn poll_now<F: Future>(future: F) -> Poll<F::Output> {
    pin!(future).poll(&mut Context::from_waker(Waker::noop()))
}

macro_rules! define_choices {
    ($name:ident, $side:ty, $events:ty) => {
        /// Connection choices for one endpoint of the test pair.
        pub struct $name;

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
            type ResetTokenRegistry = test_common::TestResetTokenRegistry;
            type ConnectionIdIssuer = test_common::TestConnectionIdIssuer;
        }

        impl v1::MakerChoices for $name {
            type Receiver = TestReceiver;
        }

        impl CommonHostChoices<$name> for $name {
            type ApplicationError = test_common::AppClose;
            type SendStrategy<I: SendStrategyTypes> = RankedSendStrategy<I>;
            type ImmediateClosePolicy = test_common::TestImmediateClosePolicy;
            type Events<L> = $events;
            type Streams = OwnedStreamSetFamily;
        }

        impl StateHostChoices<$name> for $name {
            type CryptoSendBuffer = OffsetMapCryptoSendBuffer;
            type ConnectionIdFactory = test_common::TestConnectionIdFactory;
            type MigrationPolicy = test_common::TestMigrationPolicy;
        }

        impl DatagramChoices for $name {}
    };
}

define_choices!(
    ClientChoices,
    v1::Client<ClientHandshakes, test_common::TestTokenSink, ContinueOnRetry>,
    test_common::events::RecordingEvents<NoPartEvents>
);
define_choices!(
    ServerChoices,
    v1::Server<ServerConfiguration, test_common::TestNewTokenIssuer>,
    test_common::events::RecordingEvents<NoPartEvents>
);
define_choices!(
    DatagramClientChoices,
    v1::Client<ClientHandshakes, test_common::TestTokenSink, ContinueOnRetry>,
    test_common::events::RecordingEvents<sakuya_wire::parts::Sum![sakuya_connection_datagram::DatagramEvent]>
);
define_choices!(
    DatagramServerChoices,
    v1::Server<ServerConfiguration, test_common::TestNewTokenIssuer>,
    test_common::events::RecordingEvents<sakuya_wire::parts::Sum![sakuya_connection_datagram::DatagramEvent]>
);

pub type Datagram = ReceivedDatagram<BytesMut, TestLink>;
pub type Candidate = DatagramClaimCandidate<Datagram, TestLocal, ReleaseUnclaimed>;
pub type Target = dyn ErasedDatagramDeliverer<Datagram, TestLink>;

struct Posting(RefCellDatagramDeliveryPoster<Datagram, TestLink, ReleaseUnclaimed>);

impl DatagramDeliverer<Datagram, TestLink> for Posting {
    type Handoff = ReleaseUnclaimed;

    fn deliver(&self, datagram: &ReceivedDatagram<&[u8], TestLink>, candidate: Candidate) {
        let _ = self.0.post(datagram, candidate);
    }
}

pub type TestRouter = DatagramRouter<
    BytesMut,
    TestLink,
    HashMapRouteIndex<Target, TestLocal, RandomState>,
    ConnectionIdLengths,
    test_common::TestResetTokenRegistry,
    (),
    (),
    (),
    V1OrV2Recognizer,
>;

pub struct Routing {
    pub router: TestRouter,
    pub reset_tokens: test_common::TestResetTokenRegistry,
    _registrations: Vec<HashMapRouteEntryRegistration<Target, TestLocal, RandomState>>,
}

impl Routing {
    #[allow(clippy::arc_with_non_send_sync)]
    pub fn new(ids: &[ConnectionId]) -> (Self, TestReceiver) {
        Self::with_clear_quic_bit(ids, false)
    }

    #[allow(clippy::arc_with_non_send_sync)]
    pub fn with_clear_quic_bit(ids: &[ConnectionId], accepts_clear: bool) -> (Self, TestReceiver) {
        let queue = RefCellDatagramDeliveryQueue::new(64 * 1024).expect("valid queue capacity");
        let index = HashMapRouteIndex::<Target, TestLocal, RandomState>::new();
        let mut registrations = Vec::new();
        for id in ids {
            let non_empty = NonEmptyCid::new(*id).expect("non-empty cid");
            registrations.push(
                index.register(
                    RouteMatcher::for_versions(
                        MatchAssociation::LocalCid(non_empty),
                        PacketForms::ALL,
                        [V1_VERSION, V2_VERSION],
                    )
                    .with_clear_quic_bit(accepts_clear),
                    Arc::new(Posting(queue.poster())) as Arc<Target>,
                ),
            );
        }
        let reset_tokens = test_common::TestResetTokenRegistry::new();
        let router = DatagramRouter::with_recognizer(
            index,
            ConnectionIdLengths::new([ConnectionIdLength::new(8).expect("8 bytes")]),
            V1OrV2Recognizer,
        )
        .with_stateless_reset(reset_tokens.clone());
        (
            Self {
                router,
                reset_tokens,
                _registrations: registrations,
            },
            queue,
        )
    }

    pub fn deliver(&self, payload: Bytes, link: &TestLinkId) {
        self.router.route(ReceivedDatagram::new(
            &payload[..],
            ArrivalFacts::new(TestLink(link.clone()), now(), None),
        ));
    }
}

#[allow(clippy::too_many_arguments)]
pub fn base_args<T, P, V>(
    side: <T::Side as v1::Side>::Start,
    validation: AddressValidation,
    crypto_receive: CryptoReceiveCapacities,
    first_flight: FirstFlight<T, V>,
    receiver: TestReceiver,
    routing: &Routing,
    first_local_connection_id: FirstLocalConnectionId,
    client_dcid: ConnectionId,
    original_destination_connection_id: Option<ConnectionId>,
) -> v1::ConnectionArgs<T, P, V>
where
    T: Choices<
            Crypto = AwsLcBackend,
            Link = TestLink,
            Receiver = TestReceiver,
            ResetTokenRegistry = test_common::TestResetTokenRegistry,
            ConnectionIdIssuer = test_common::TestConnectionIdIssuer,
            Host: v1::HostChoices<
                T,
                ConnectionIdFactory = test_common::TestConnectionIdFactory,
                ImmediateClosePolicy = test_common::TestImmediateClosePolicy,
                ResumedParametersPolicy = v1::parameters::UseConfiguredParameters,
                ApplicationError = test_common::AppClose,
            >,
        >,
    P: LogicalPathKeys,
    V: VersionProtection<AwsLcBackend>,
    v1::recovery::RecoveryConfigOf<T, P>: Default,
{
    let mut parameters = TransportParameters::<Vec<u8>>::new();
    parameters.set(MaxIdleTimeout::new(VarInt::from_u32(30_000)));
    parameters.set(InitialMaxData::new(VarInt::from_u32(65_536)));
    parameters.set(InitialMaxStreamDataBidiLocal::new(VarInt::from_u32(16_384)));
    parameters.set(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(
        16_384,
    )));
    parameters.set(InitialMaxStreamsBidi::new(
        StreamCount::new(4).expect("stream count"),
    ));
    parameters.set(ActiveConnectionIdLimit::new(VarInt::from_u32(4)).expect("at least 2"));

    v1::ConnectionArgs {
        common: v1::common_args::CommonConnectionArgs {
            client_dcid,
            original_destination_connection_id,
            anti_amplification: AntiAmplificationFactor::new(3).expect("3"),
            transport_parameters: parameters.known,
            first_link: LinkFacts { validation },
            resumed_parameters_policy: v1::parameters::UseConfiguredParameters,
            stream_set: Default::default(),
            events: Default::default(),
        },
        state: v1::state_args::StateConnectionArgs {
            crypto: AwsLcBackend,
            recovery: Default::default(),
            loss_thresholds: LossThresholds::recommended(ms(1)).expect("1ms"),
            max_ack_ranges: MaxAckRanges::DEFAULT,
            key_update: Default::default(),
            crypto_receive,
            connection_id_factory: SequenceMapDestinationConnectionIdStrategyConfig::new(8),
            reset_token_registry: routing.reset_tokens.clone(),
            local_connection_id_issuer: test_common::local_connection_id_issuer(
                &first_local_connection_id,
            ),
            first_local_connection_id,
        },
        side,
        first_flight,
        initial_receiver: InitialPathReceiver::new(receiver),
        initial_destination_registration: None,
        max_datagrams_per_poll: NonZeroUsize::new(16).expect("non-zero"),
        max_held_inputs: 16,
        max_held_input_bytes: 64 << 10,
        max_datagrams_per_send: NonZeroUsize::new(16).expect("non-zero"),
        immediate_close_policy: test_common::TestImmediateClosePolicy,
    }
}

pub fn client_base_args<C, P, V>(
    receiver: TestReceiver,
    routing: &Routing,
) -> v1::ConnectionArgs<C, P, V>
where
    C: Choices<
            Crypto = AwsLcBackend,
            Link = TestLink,
            Receiver = TestReceiver,
            ResetTokenRegistry = test_common::TestResetTokenRegistry,
            ConnectionIdIssuer = test_common::TestConnectionIdIssuer,
            Side = v1::Client<ClientHandshakes, test_common::TestTokenSink, ContinueOnRetry>,
            Host: v1::HostChoices<
                C,
                ConnectionIdFactory = test_common::TestConnectionIdFactory,
                ImmediateClosePolicy = test_common::TestImmediateClosePolicy,
                ResumedParametersPolicy = v1::parameters::UseConfiguredParameters,
                ApplicationError = test_common::AppClose,
            >,
        >,
    P: LogicalPathKeys,
    V: VersionProtection<AwsLcBackend>,
    v1::recovery::RecoveryConfigOf<C, P>: Default,
{
    let capacities = CryptoReceiveCapacities::client(
        MessageLimits::default(),
        16 * 1024 + 4,
        64 * 1024 + 4,
        16 * 1024 + 4,
    )
    .expect("valid client capacities");
    base_args(
        ClientOnlyStart::new(Bytes::new(), test_common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        capacities,
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        routing,
        first_local(&CLIENT_CID, 0xc1),
        cid(&CLIENT_DCID),
        None,
    )
}

pub fn server_base_args<S, P, V>(
    first_flight: Vec<Bytes>,
    receiver: TestReceiver,
    routing: &Routing,
    link: &TestLinkId,
    client_dcid: ConnectionId,
    odcid: Option<ConnectionId>,
) -> v1::ConnectionArgs<S, P, V>
where
    S: Choices<
            Crypto = AwsLcBackend,
            Link = TestLink,
            Receiver = TestReceiver,
            ResetTokenRegistry = test_common::TestResetTokenRegistry,
            ConnectionIdIssuer = test_common::TestConnectionIdIssuer,
            Side = v1::Server<ServerConfiguration, test_common::TestNewTokenIssuer>,
            Host: v1::HostChoices<
                S,
                ConnectionIdFactory = test_common::TestConnectionIdFactory,
                ImmediateClosePolicy = test_common::TestImmediateClosePolicy,
                ResumedParametersPolicy = v1::parameters::UseConfiguredParameters,
                ApplicationError = test_common::AppClose,
            >,
        >,
    P: LogicalPathKeys,
    V: VersionProtection<AwsLcBackend>,
    v1::recovery::RecoveryConfigOf<S, P>: Default,
{
    let capacities =
        CryptoReceiveCapacities::server(MessageLimits::default(), false, 16 * 1024 + 4, 4096)
            .expect("valid server capacities");
    let first_flight = FirstFlight::Datagrams(
        first_flight
            .into_iter()
            .map(|payload| arrived(payload, link))
            .collect(),
    );
    base_args(
        ServerOnlyStart::new(test_common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        capacities,
        first_flight,
        receiver,
        routing,
        first_local(&SERVER_CID, 0x5e),
        client_dcid,
        odcid,
    )
}

use kasen_handshake::message::MessageLimits;
use sakuya_connection::v1::handshake::{HandshakeConnection, Started};
use sakuya_test_support::driving::{Direct, TestHandshake};

pub struct Endpoint<Q: HandshakeConnection> {
    pub driver: Direct<Q>,
    pub outer: test_common::Outer,
    pub routing: Routing,
    pub link: TestLinkId,
}

impl<Q: HandshakeConnection> Endpoint<Q> {
    pub fn new(
        started: Started<Q>,
        configuration: impl TestHandshake<Q>,
        routing: Routing,
        link: TestLinkId,
    ) -> Self {
        Self {
            driver: Direct::new(started, configuration),
            outer: test_common::Outer::new(),
            routing,
            link,
        }
    }

    pub fn poll_outbound(&mut self) -> Vec<Bytes>
    where
        Direct<Q>: core::future::Future,
    {
        let _ = self.outer.poll(&mut self.driver);
        test_common::take_sent()
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect()
    }

    pub fn deliver(&self, datagram: Bytes) {
        self.routing.deliver(datagram, &self.link);
    }
}

/// Checks whether the endpoint has completed its handshake.
#[macro_export]
macro_rules! handshake_complete {
    ($endpoint:expr, $choices:ty, $protocol:ty) => {{
        let root = nitori_driver::structure::KeyAddress::<
            sakuya_connection::kind::Connection<$choices, $protocol>,
            sakuya_connection::kind::Connection<$choices, $protocol>,
        >::here();
        let driver = &mut $endpoint.driver;
        let confirmation = driver
            .lend::<
                _,
                sakuya_connection::v1::driver_declarations::Cap<
                    sakuya_connection::v1::confirmation::HandshakeConfirmation,
                >,
                _,
            >(&root, |state| state)
            .unwrap()
            .expect("connection root exists");
        let has_exporter = driver
            .operate(
                &sakuya_connection::kind::Open::<$choices, $protocol>::at(),
                |view| {
                    nitori_driver::driver::ViewField::<
                        sakuya_connection::v1::advancing::ConnectionExporter<
                            sakuya_connection::v1::application_handles::connection::ExporterOf<$choices>,
                        >,
                    >::into_field(view)
                        .exporter()
                        .is_some()
                },
            )
            .unwrap()
            .unwrap_or(false);
        driver
            .operate(&root, |view| {
                let nitori_driver::nitori_hetero::list_pat![keys, close] =
                    view.into_fields::<nitori_driver::nitori_hetero::List![
                        sakuya_connection::v1::keys::OneRttKeys<
                            nitori_crypto_aws_lc::AwsLcBackend,
                            std::time::Duration,
                            sakuya_connection::protocol::VersionOf<$protocol>,
                            sakuya_connection::protocol::OneRttKeyOf<
                                nitori_crypto_aws_lc::AwsLcBackend,
                                $protocol,
                            >,
                        >,
                        sakuya_connection::v1::close::CloseReasonRecord<
                            sakuya_connection::v1::CloseCauseOf<$choices, $protocol>,
                        >,
                    ]>();
                assert!(
                    !close.is_written(),
                    "connection closed unexpectedly: {:?}",
                    close.reason()
                );
                matches!(keys, sakuya_connection::v1::keys::OneRttKeys::Live(_))
                    && has_exporter
                    && confirmation
                        == sakuya_connection::v1::confirmation::HandshakeConfirmation::Confirmed
            })
            .unwrap()
            .expect("connection root exists")
    }};
}

/// Reads the endpoint's close reason.
#[macro_export]
macro_rules! close_reason_of {
    ($endpoint:expr, $choices:ty, $protocol:ty) => {{
        let root = nitori_driver::structure::KeyAddress::<
            sakuya_connection::kind::Connection<$choices, $protocol>,
            sakuya_connection::kind::Connection<$choices, $protocol>,
        >::here();
        $endpoint
            .driver
            .operate(&root, |view| {
                nitori_driver::driver::ViewField::<
                    sakuya_connection::v1::close::CloseReasonRecord<
                        sakuya_connection::v1::CloseCauseOf<$choices, $protocol>,
                    >,
                >::into_field(view)
                .reason()
                .cloned()
            })
            .unwrap()
            .expect("connection root exists")
    }};
}

/// Drives both endpoints through the handshake.
#[macro_export]
macro_rules! complete_pair_with {
    ($client:expr, $server:expr, $c2s:expr, $s2c:expr, $cc:ty, $sc:ty, $cp:ty, $sp:ty) => {{
        let mut done = false;
        for _ in 0..$crate::common::DEADLINE_MILLIS {
            $crate::common::step_pair($client, $server, $c2s, $s2c);
            if $crate::handshake_complete!($client, $cc, $cp)
                && $crate::handshake_complete!($server, $sc, $sp)
            {
                done = true;
                break;
            }
        }
        assert!(
            done,
            "handshake did not complete within {} ms: client={:?}, server={:?}",
            $crate::common::DEADLINE_MILLIS,
            $crate::common::test_common::events::recorded(sakuya_wire_v1::role::Role::Client),
            $crate::common::test_common::events::recorded(sakuya_wire_v1::role::Role::Server),
        );
    }};
}

pub fn reset_test_env() {
    test_common::reset_links();
    test_common::events::reset();
    test_common::advance_to(ms(0));
}

pub fn step_pair<CQ, SQ>(
    client: &mut Endpoint<CQ>,
    server: &mut Endpoint<SQ>,
    c2s_log: &mut Vec<Bytes>,
    s2c_log: &mut Vec<Bytes>,
) where
    CQ: HandshakeConnection,
    SQ: HandshakeConnection,
    Direct<CQ>: core::future::Future,
    Direct<SQ>: core::future::Future,
{
    test_common::advance_to(now() + ms(1));
    for d in server.poll_outbound() {
        s2c_log.push(d.clone());
        client.deliver(d);
    }
    for d in client.poll_outbound() {
        c2s_log.push(d.clone());
        server.deliver(d);
    }
}

pub struct SharedEndpoint<Q: HandshakeConnection>(pub Rc<RefCell<Endpoint<Q>>>);

impl<Q: HandshakeConnection> Clone for SharedEndpoint<Q> {
    fn clone(&self) -> Self {
        Self(Rc::clone(&self.0))
    }
}

impl<Q: HandshakeConnection> nitori_sync::MutState for SharedEndpoint<Q> {
    type State = sakuya_connection::connection_driver::Connection<Q>;

    fn with_mut<R>(&mut self, op: impl FnOnce(&mut Self::State) -> R) -> R {
        nitori_sync::SharedState::with(self, op)
    }
}

impl<Q: HandshakeConnection> nitori_sync::SharedState for SharedEndpoint<Q> {
    fn with<R>(&self, op: impl FnOnce(&mut Self::State) -> R) -> R {
        op(&mut self.0.borrow().driver.connection().borrow_mut())
    }
}

pub fn step_rc_pair<CQ, SQ>(
    client: &Rc<RefCell<Endpoint<CQ>>>,
    server: &Rc<RefCell<Endpoint<SQ>>>,
    c2s_log: &mut Vec<Bytes>,
    s2c_log: &mut Vec<Bytes>,
) where
    CQ: HandshakeConnection,
    SQ: HandshakeConnection,
    Direct<CQ>: core::future::Future,
    Direct<SQ>: core::future::Future,
{
    test_common::advance_to(now() + ms(1));
    let s_out = server.borrow_mut().poll_outbound();
    for d in s_out {
        s2c_log.push(d.clone());
        client.borrow().deliver(d);
    }
    let c_out = client.borrow_mut().poll_outbound();
    for d in c_out {
        c2s_log.push(d.clone());
        server.borrow().deliver(d);
    }
}

pub fn assert_transport_close<E, H, A, R>(
    reason: &CloseReason<LocalCloseCause<E, H, A, R>>,
    expected: TransportErrorCode,
) where
    E: v1::close::TransportClose + core::fmt::Debug,
    H: v1::close::TransportClose + core::fmt::Debug,
    A: v1::close::ApplicationClose + core::fmt::Debug,
    R: core::fmt::Debug,
{
    let CloseReason::Local(cause) = reason else {
        panic!("expected local close, got {reason:?}");
    };
    let Some(ImmediateClose::Transport(close)) = cause.immediate_close() else {
        panic!("expected transport immediate close, got {cause:?}");
    };
    assert_eq!(close.code, expected, "unexpected close cause: {cause:?}");
}

pub fn handle_for<Q>(endpoint: &Rc<RefCell<Endpoint<Q>>>) -> ConnectionHandle<SharedEndpoint<Q>>
where
    Q: HandshakeConnection,
{
    ConnectionHandle::new(SharedEndpoint(Rc::clone(endpoint))).unwrap()
}
