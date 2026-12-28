//! The handshake tests' configurations, argument samples, routing and wait helpers.
#![allow(
    dead_code,
    reason = "each handshake target uses a subset of the fixtures"
)]

use std::{
    future::Future,
    num::NonZeroUsize,
    pin::pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use crate::common::{self, TestLink, TestReceiver, ms, now};
use bytes::{Bytes, BytesMut};
use kasen_handshake::message::MessageLimits;
use sakuya_connection::{
    share::SoleLogicalPath,
    v1::{
        self, Side,
        amplification::{AddressValidation, AntiAmplificationFactor},
        connection_ids::FirstLocalConnectionId,
        crypto::CryptoReceiveCapacities,
        first_flight::FirstFlight,
        input::InitialPathReceiver,
        link::LinkFacts,
    },
};
use sakuya_datagram_routing_v1::{
    claim::{
        candidate::DatagramClaimCandidate,
        deliverer::DatagramDeliverer,
        erased::ErasedDatagramDeliverer,
        finish::ReleaseUnclaimed,
        queue::{
            DatagramDeliveryPoster, DatagramDeliveryQueue, RefCellDatagramDeliveryPoster,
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
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_stream_v1::connection::{AbortCause, CloseReason, LayerEnd};
#[allow(
    unused_imports,
    reason = "a test that starts connections without a handshake needs no configuration of one"
)]
pub(crate) use sakuya_test_support::tls::*;
use sakuya_var_int::VarInt;
use sakuya_wire::version::Version;
use sakuya_wire_v1::{
    connection_id::{ConnectionId, ConnectionIdLength, NonEmptyCid, StatelessResetToken},
    header::VERSION,
    stream_count::StreamCount,
    transport_parameters::{
        TransportParameters,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamsBidi, MaxIdleTimeout,
        },
    },
};

pub(crate) const PATH: SoleLogicalPath = SoleLogicalPath;

/// The Destination Connection ID of the client's first Initial packet.
pub(crate) const CLIENT_DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
/// The client's own connection ID.
pub(crate) const CLIENT_CID: [u8; 8] = [0xc1, 0xc1, 0xc1, 0xc1, 0x01, 0x02, 0x03, 0x04];
/// The server's own connection ID.
pub(crate) const SERVER_CID: [u8; 8] = [0x5e, 0x5e, 0x5e, 0x5e, 0x01, 0x02, 0x03, 0x04];

pub(crate) fn cid(bytes: &[u8; 8]) -> ConnectionId {
    // invariant: eight bytes is a valid connection ID length
    ConnectionId::new(bytes).expect("eight bytes")
}

pub(crate) fn first_local(bytes: &[u8; 8], token: u8) -> FirstLocalConnectionId {
    FirstLocalConnectionId::Issued {
        id: NonEmptyCid::new(cid(bytes)).expect("not empty"),
        reset_token: StatelessResetToken::new([token; 16]),
    }
}

/// The output of a future that is ready at once.
pub(crate) fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("future not ready"),
    }
}

// ---- the network ----

/// A datagram of the tests, as it arrived.
pub(crate) type Datagram = ReceivedDatagram<BytesMut, TestLink>;
/// The candidate routing gives a deliverer of the tests with each datagram.
pub(crate) type Candidate = DatagramClaimCandidate<Datagram, common::TestLocal, ReleaseUnclaimed>;
/// The deliverers of the tests' routing domains.
pub(crate) type Target = dyn ErasedDatagramDeliverer<Datagram, TestLink>;

/// A deliverer that copies each datagram into a connection's receiver.
pub(crate) struct Posting(
    pub(crate) RefCellDatagramDeliveryPoster<Datagram, TestLink, ReleaseUnclaimed>,
);
impl DatagramDeliverer<Datagram, TestLink> for Posting {
    type Handoff = ReleaseUnclaimed;

    fn deliver(&self, datagram: &ReceivedDatagram<&[u8], TestLink>, candidate: Candidate) {
        let _ = self.0.post(datagram, candidate);
    }
}

/// The bytes the receive area of a receiver of the tests allocates at most.
pub(crate) const RECEIVE_AREA_BYTES: usize = 64 * 1024;

/// The router of a routing domain, which reads long headers with `R`.
pub(crate) type TestRouter<R> = DatagramRouter<
    BytesMut,
    TestLink,
    HashMapRouteIndex<Target, common::TestLocal, std::hash::RandomState>,
    ConnectionIdLengths,
    common::TestResetTokenRegistry,
    (),
    (),
    (),
    R,
>;

/// The routing domain of one side: an entry for each of its connection
/// IDs, posting to the receiver of its connection's first logical path.
/// `R` recognizes the versions of long headers; version 1 by default.
pub(crate) struct Routing<R = sakuya_wire_v1::header::V1> {
    pub(crate) router: TestRouter<R>,
    pub(crate) reset_tokens: common::TestResetTokenRegistry,
    pub(crate) _registrations:
        Vec<HashMapRouteEntryRegistration<Target, common::TestLocal, std::hash::RandomState>>,
    /// The versions whose long headers the entries of this domain match.
    pub(crate) versions: Vec<Version>,
}

impl Routing {
    /// A routing domain for `ids`, and the receiver it posts to. The
    /// zero-length one stands for the links of [`link`].
    pub(crate) fn new(ids: &[ConnectionId]) -> (Self, TestReceiver) {
        Self::with_id_lengths(ids, &[8])
    }

    /// As [`Routing::new`], for connection IDs of the lengths `lengths`.
    pub(crate) fn with_id_lengths(ids: &[ConnectionId], lengths: &[usize]) -> (Self, TestReceiver) {
        Self::with_recognizer(ids, lengths, sakuya_wire_v1::header::V1, [VERSION])
    }
}

impl<R> Routing<R> {
    /// As [`Routing::with_id_lengths`], for the long headers of `versions`,
    /// which `recognizer` recognizes.
    pub(crate) fn with_recognizer(
        ids: &[ConnectionId],
        lengths: &[usize],
        recognizer: R,
        versions: impl IntoIterator<Item = Version>,
    ) -> (Self, TestReceiver) {
        Self::with_reception(ids, lengths, recognizer, versions, false)
    }

    #[allow(
        clippy::arc_with_non_send_sync,
        reason = "the in-memory routing domain runs on the test thread"
    )]
    pub(crate) fn with_reception(
        ids: &[ConnectionId],
        lengths: &[usize],
        recognizer: R,
        versions: impl IntoIterator<Item = Version>,
        accepts_clear: bool,
    ) -> (Self, TestReceiver) {
        let versions: Vec<Version> = versions.into_iter().collect();
        let queue = RefCellDatagramDeliveryQueue::new(RECEIVE_AREA_BYTES)
            .expect("a capacity a queue can have");
        let index = HashMapRouteIndex::<Target, common::TestLocal, std::hash::RandomState>::new();
        let registrations = ids
            .iter()
            .map(|id| {
                index.register(
                    RouteMatcher::for_versions(
                        // the links of the tests have the same local address
                        NonEmptyCid::new(*id)
                            .map_or(MatchAssociation::ZeroCid(0), MatchAssociation::LocalCid),
                        PacketForms::ALL,
                        versions.iter().copied(),
                    )
                    .with_clear_quic_bit(accepts_clear),
                    Arc::new(Posting(queue.poster())) as Arc<Target>,
                )
            })
            .collect();
        let reset_tokens = common::TestResetTokenRegistry::new();
        let router = DatagramRouter::with_recognizer(
            index,
            ConnectionIdLengths::new(
                lengths
                    .iter()
                    .map(|length| ConnectionIdLength::new(*length).expect("a length")),
            ),
            recognizer,
        )
        .with_stateless_reset(reset_tokens.clone());
        (
            Self {
                router,
                reset_tokens,
                _registrations: registrations,
                versions,
            },
            queue,
        )
    }
}

impl<R: sakuya_wire_v1::header::VersionRecognizer> Routing<R> {
    /// Route `payload`, arrived over `link` now, lent as a link lends it.
    pub(crate) fn deliver(&self, payload: Bytes, link: &common::TestLinkId) {
        self.router.route(ReceivedDatagram::new(
            &payload[..],
            ArrivalFacts::new(TestLink(link.clone()), now(), None),
        ));
    }
}

pub(crate) fn arrived(payload: Bytes, link: &common::TestLinkId) -> Datagram {
    ReceivedDatagram::new(
        BytesMut::from(&payload[..]),
        ArrivalFacts::new(TestLink(link.clone()), now(), None),
    )
}

pub(crate) fn compatible_link() -> common::TestLinkId {
    LinkId::new::<()>(u8::MAX, common::no_address(), &BindingId::new())
}

pub(crate) fn link() -> common::TestLinkId {
    LinkId::new::<()>(0, common::no_address(), &BindingId::new())
}

/// A new link identity whose peer is the socket address `address`.
pub(crate) fn link_to(address: std::net::SocketAddr) -> common::TestLinkId {
    LinkId::new::<()>(0, common::address(address), &BindingId::new())
}

/// The capacities of the CRYPTO data a server receives: the least the
/// default message limits allow.
pub(crate) fn server_capacities() -> CryptoReceiveCapacities {
    CryptoReceiveCapacities::server(MessageLimits::default(), false, 16 * 1024 + 4, 4096)
        .expect("the least capacities the limits allow")
}

/// The capacities of the CRYPTO data a client receives.
pub(crate) fn client_capacities() -> CryptoReceiveCapacities {
    CryptoReceiveCapacities::client(
        MessageLimits::default(),
        16 * 1024 + 4,
        64 * 1024 + 4,
        16 * 1024 + 4,
    )
    .expect("the least capacities the limits allow")
}

/// Whether `datagram` starts with an Initial packet.
pub(crate) fn starts_with_initial(datagram: &[u8]) -> bool {
    datagram
        .first()
        .is_some_and(|&byte| byte & 0x80 != 0 && (byte >> 4) & 0b11 == 0)
}

macro_rules! handshake_args {
    ($($vis:tt)*) => {
/// Version 1's facts for a connection of the choices `T`.
#[allow(clippy::too_many_arguments)]
$($vis)* fn args<T, P: sakuya_connection::share::LogicalPathKeys>(
    side: <T::Side as Side>::Start,
    validation: AddressValidation,
    crypto_receive: CryptoReceiveCapacities,
    first_flight: FirstFlight<T>,
    receiver: TestReceiver,
    routing: &Routing,
    first_local_connection_id: FirstLocalConnectionId,
) -> v1::ConnectionArgs<T, P>
where
    T: v1::Choices<
            Crypto: Default,
            Link = TestLink,
            Receiver = TestReceiver,
            ResetTokenRegistry = common::TestResetTokenRegistry,
            ConnectionIdIssuer = common::TestConnectionIdIssuer,
            Host: v1::HostChoices<
                T,
                ConnectionIdFactory: sakuya_connection::connection_id::factory::ConnectionIdFactory<
                    Config = sakuya_connection::connection_id::sequence_map::SequenceMapDestinationConnectionIdStrategyConfig,
                >,
                ImmediateClosePolicy = common::TestImmediateClosePolicy,
                ResumedParametersPolicy = v1::parameters::UseConfiguredParameters,
                ApplicationError = common::AppClose,
            >,
        >,
    v1::recovery::RecoveryConfigOf<T, P>: Default,
{
    let mut parameters = TransportParameters::<Vec<u8>>::new();
    parameters.set(MaxIdleTimeout::new(VarInt::from_u32(30_000)));
    // each side lets the other open a few bidirectional streams and send
    // a little on them
    parameters.set(InitialMaxData::new(VarInt::from_u32(65_536)));
    parameters.set(InitialMaxStreamDataBidiLocal::new(VarInt::from_u32(16_384)));
    parameters.set(InitialMaxStreamDataBidiRemote::new(VarInt::from_u32(
        16_384,
    )));
    parameters.set(InitialMaxStreamsBidi::new(
        StreamCount::new(4).expect("a stream count"),
    ));
    // each side takes as many of the other's connection IDs as sakuya's
    // local connection ID strategy keeps issued
    parameters.set(
        ActiveConnectionIdLimit::new(VarInt::from_u32(4)).expect("at least 2"),
    );
    v1::ConnectionArgs {
        common: v1::common_args::CommonConnectionArgs {
            client_dcid: cid(&CLIENT_DCID),
            original_destination_connection_id: None,
            anti_amplification: AntiAmplificationFactor::new(3).expect("3 is a factor"),
            transport_parameters: parameters.known,
            first_link: LinkFacts { validation },
            resumed_parameters_policy: v1::parameters::UseConfiguredParameters,
            stream_set: Default::default(),
            events: Default::default(),
        },
        state: v1::state_args::StateConnectionArgs {
            crypto: Default::default(),
            // the recommended values for timers that fire to the millisecond
            recovery: Default::default(),
            loss_thresholds: LossThresholds::recommended(ms(1))
            .expect("the test clock's timers fire to the millisecond"),
            max_ack_ranges: MaxAckRanges::DEFAULT,
            key_update: Default::default(),
            crypto_receive,
            connection_id_factory:
            sakuya_connection::connection_id::sequence_map::SequenceMapDestinationConnectionIdStrategyConfig::new(8),
            reset_token_registry: routing.reset_tokens.clone(),
            local_connection_id_issuer: common::local_connection_id_issuer(&first_local_connection_id),
            first_local_connection_id,
        },
        side,
        first_flight,
        initial_receiver: InitialPathReceiver::new(receiver),
        initial_destination_registration: None,
        max_datagrams_per_poll: NonZeroUsize::new(16).expect("not zero"),
        max_held_inputs: 16,
        max_held_input_bytes: 64 << 10,
        max_datagrams_per_send: NonZeroUsize::new(16).expect("not zero"),
        immediate_close_policy: common::TestImmediateClosePolicy,
    }
}

    };
}

handshake_args!(pub(crate));

/// The output of `future` if it is ready on its first poll.
pub(crate) fn poll_now<F: Future>(future: F) -> Poll<F::Output> {
    pin!(future).poll(&mut Context::from_waker(Waker::noop()))
}

/// A waker that counts how often it was woken.
#[derive(Default)]
pub(crate) struct Wakes(std::sync::atomic::AtomicUsize);

impl std::task::Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A future kept across the harness's calls, polled with a waker of its
/// own that counts its wakes.
pub(crate) struct Waiting<F: Future> {
    pub(crate) future: core::pin::Pin<Box<F>>,
    pub(crate) wakes: Arc<Wakes>,
}

impl<F: Future> Waiting<F> {
    pub(crate) fn new(future: F) -> Self {
        Self {
            future: Box::pin(future),
            wakes: Arc::default(),
        }
    }

    pub(crate) fn poll(&mut self) -> Poll<F::Output> {
        let waker = Waker::from(Arc::clone(&self.wakes));
        self.future.as_mut().poll(&mut Context::from_waker(&waker))
    }

    /// How often its waker was woken.
    pub(crate) fn wakes(&self) -> usize {
        self.wakes.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Whether `end` is the end of a layer whose driver panicked.
pub(crate) fn panicked<C>(end: &LayerEnd<C>) -> bool {
    matches!(
        end,
        LayerEnd::ConnectionClosed(CloseReason::Aborted(AbortCause::Panicked))
    )
}
