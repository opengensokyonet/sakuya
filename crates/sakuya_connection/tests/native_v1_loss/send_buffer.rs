//! The stream set's send buffer limit follows the congestion window of the
//! active link path as each ACK leaves it, and a window a loss timer changes
//! only from the next ACK on. The server's controller reports the window the
//! test sets; the default limit is twice it, at least 32 KiB.

use std::{
    cell::{Cell, RefCell},
    fmt::Debug,
    rc::Rc,
    task::{Context, Poll, Waker},
    time::Duration,
};

use bytes::{Buf, Bytes};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_hetero::list;
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_driver::{ConnectionComposition, ConnectionDriver},
    prelude::*,
    share::SoleLogicalPath,
    v1::{
        self, MakerChoices,
        amplification::AddressValidation,
        application_handles::{
            connection::ConnectionHandle, established_layer::OpenStreams, stream::StreamWrite,
        },
        common_choices::{CommonHostChoices, V1Choices},
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
        state_choices::{StateHostChoices, StateMakerChoices},
    },
};
use sakuya_link::EcnMarking;
use sakuya_recovery_v1::{
    congestion::{
        CongestionContext, CongestionController, InFlightPacket, RemovedPacket, SealedPacket,
        SpuriouslyLostPacket,
    },
    ecn::{EcnContext, EcnPolicy},
    factory::{
        LendCongestion, NewRenoRecoveryFactory, NewRenoRecoveryFactoryConfig, PacedNewReno,
        RecoveryFactory,
    },
    pacing::{Pacer, PacingInput},
    pto::{PtoAction, PtoExpiry, PtoPolicy},
};
use sakuya_stream_v1::{
    send::flow_control::SharedSendBufferBudget, send_options::destination::AnyActiveLinkPath,
};
use sakuya_test_support::connection_driver::{ClientChoices, ClientDriver};

use crate::{
    common::{self, Outer, TestClock, TestLink, TestLinkId, TestReceiver, advance_to, ms, now},
    fixtures::{
        CLIENT_CID, CLIENT_DCID, Routing, SERVER_CID, ServerConfiguration, args, arrived, cid,
        client_capacities, client_configuration, first_local, link, poll_now, server_capacities,
        server_configuration, tls_clock,
    },
};

/// The default send buffer limit before any ACK, and while twice the window
/// stays below it.
const FLOOR: usize = 32 * 1024;
/// The data the client lets the server send on each of its bidirectional
/// streams, of which it allows four.
const STREAM_CREDIT: usize = 16_384;
/// What each piece of data kept counts beside its bytes.
const PIECE_OVERHEAD: usize = SharedSendBufferBudget::PIECE_OVERHEAD;

thread_local! {
    /// The window the server's controller reports, if the test sets one.
    static WINDOW: Cell<Option<usize>> = const { Cell::new(None) };
    /// The window the server's controller reports once it hears of a loss.
    static WINDOW_AFTER_LOSS: Cell<Option<usize>> = const { Cell::new(None) };
    /// The losses the server's controller heard of.
    static LOSSES: Cell<usize> = const { Cell::new(0) };
}

fn reset_window(window: usize, after_loss: Option<usize>) {
    WINDOW.set(Some(window));
    WINDOW_AFTER_LOSS.set(after_loss);
    LOSSES.set(0);
}

/// NewReno, its window reported as the test sets it.
pub struct SetWindowRecovery<V>(NewRenoRecoveryFactory<V>);

impl<V> RecoveryFactory<TestLink> for SetWindowRecovery<V> {
    type Config = NewRenoRecoveryFactoryConfig;
    type Via = V;
    type Rtt = <NewRenoRecoveryFactory<V> as RecoveryFactory<TestLink>>::Rtt;
    type CongestionPart = PacedNewReno<Duration>;
    type Pmtu = <NewRenoRecoveryFactory<V> as RecoveryFactory<TestLink>>::Pmtu;

    fn new(config: &Self::Config) -> Self {
        Self(RecoveryFactory::<TestLink>::new(config))
    }

    fn create(
        &mut self,
        link: &TestLink,
        initial_rtt: Option<Duration>,
    ) -> (Self::Rtt, Self::CongestionPart, Self::Pmtu) {
        self.0.create(link, initial_rtt)
    }
}

impl<V, Others> LendCongestion<Duration, Others> for SetWindowRecovery<V> {
    type Part = PacedNewReno<Duration>;
    type SentState = ();
    type LossState = ();
    type Access<'a>
        = SetWindow<'a>
    where
        Self: 'a,
        Others: 'a;

    fn lend<'a>(&'a mut self, current: &'a mut Self::Part, _: &'a Others) -> Self::Access<'a> {
        SetWindow(current)
    }

    fn next_deadline(&self, current: &Self::Part) -> Option<Duration> {
        LendCongestion::<Duration, Others>::next_deadline(&self.0, current)
    }
}

/// What [`SetWindowRecovery`] lends.
pub struct SetWindow<'a>(&'a mut PacedNewReno<Duration>);

impl CongestionController<Duration> for SetWindow<'_> {
    type SentState = ();
    type LossState = ();

    fn window(&self) -> usize {
        WINDOW.get().unwrap_or_else(|| self.0.window())
    }

    fn on_packet_sealed(&mut self, packet: &SealedPacket<Duration>) {
        self.0.on_packet_sealed(packet);
    }

    fn on_spurious_loss(
        &mut self,
        loss: (),
        packets: impl Iterator<Item = SpuriouslyLostPacket<Duration>>,
        context: &CongestionContext<Duration>,
    ) {
        self.0.on_spurious_loss(loss, packets, context);
    }

    fn on_ce(&mut self, increase: u64, sent_at: Duration, context: &CongestionContext<Duration>) {
        self.0.on_ce(increase, sent_at, context);
    }

    fn on_lost(
        &mut self,
        packets: impl Iterator<Item = InFlightPacket<Duration, ()>>,
        context: &CongestionContext<Duration>,
    ) {
        LOSSES.set(LOSSES.get() + 1);
        if let Some(window) = WINDOW_AFTER_LOSS.take() {
            WINDOW.set(Some(window));
        }
        self.0.on_lost(packets, context);
    }

    fn on_persistent_congestion(&mut self, context: &CongestionContext<Duration>) {
        self.0.on_persistent_congestion(context);
    }

    fn wants_recovery_send(&mut self) -> bool {
        self.0.wants_recovery_send()
    }

    fn on_acked(
        &mut self,
        packets: impl Iterator<Item = InFlightPacket<Duration, ()>>,
        context: &CongestionContext<Duration>,
    ) {
        self.0.on_acked(packets, context);
    }

    fn on_removed(
        &mut self,
        packets: impl Iterator<Item = RemovedPacket<()>>,
        context: &CongestionContext<Duration>,
    ) {
        self.0.on_removed(packets, context);
    }

    fn on_max_datagram_size_changed(
        &mut self,
        size: usize,
        confirmed: bool,
        context: &CongestionContext<Duration>,
    ) {
        self.0
            .on_max_datagram_size_changed(size, confirmed, context);
    }
}

impl Pacer<Duration> for SetWindow<'_> {
    fn next_release(&self) -> Option<Duration> {
        self.0.next_release()
    }

    fn allowance(&self) -> usize {
        self.0.allowance()
    }

    fn refill(&mut self, at: Duration, input: PacingInput) -> bool {
        self.0.refill(at, input)
    }

    fn on_charged(&mut self, bytes: usize) {
        self.0.on_charged(bytes);
    }
}

impl PtoPolicy<Duration> for SetWindow<'_> {
    fn on_pto_expired(&mut self, expiry: &PtoExpiry<Duration>) -> PtoAction {
        self.0.on_pto_expired(expiry)
    }

    fn on_duplicate_initial_crypto(&mut self) -> bool {
        self.0.on_duplicate_initial_crypto()
    }
}

impl EcnPolicy<Duration> for SetWindow<'_> {
    fn marking(&mut self, context: &EcnContext<Duration>) -> EcnMarking {
        self.0.marking(context)
    }

    fn wants_revalidation(&mut self, context: &EcnContext<Duration>) -> bool {
        self.0.wants_revalidation(context)
    }
}

/// The server's choices: the shared native server's, with
/// [`SetWindowRecovery`] and the stream set without locks.
pub struct ServerChoices;

impl ConnectionChoices for ServerChoices {
    type Clock = TestClock;
    type Link = TestLink;
}

impl V1Choices for ServerChoices {
    type Side = v1::Server<ServerConfiguration, common::TestNewTokenIssuer>;
    type Host = Self;
}

impl StateMakerChoices for ServerChoices {
    type Crypto = AwsLcBackend;
    type ResetTokenRegistry = common::TestResetTokenRegistry;
    type ConnectionIdIssuer = common::TestConnectionIdIssuer;
}

impl MakerChoices for ServerChoices {
    type Receiver = TestReceiver;
}

impl CommonHostChoices<Self> for ServerChoices {
    type ApplicationError = common::AppClose;
    type Streams = sakuya_connection::v1::streams::owned::OwnedStreamSetFamily;
    type ImmediateClosePolicy = common::TestImmediateClosePolicy;
    type Events<L> = common::events::RecordingEvents;
}

impl StateHostChoices<Self> for ServerChoices {
    type Recovery<V: Clone + Eq + Debug + 'static> = SetWindowRecovery<V>;
    type ConnectionIdFactory = common::TestConnectionIdFactory;
    type MigrationPolicy = common::TestMigrationPolicy;
}

type Parts = sakuya_wire::parts::List![v1::Part];
struct Host;
sakuya_connection::composition!(impl for Host: ServerChoices => sakuya_v1_test_server);
type ServerDriver = Host;
type ServerShared = Rc<RefCell<ConnectionDriver<ServerDriver>>>;

/// A client and a server over routed in-memory links, each datagram handed
/// over only as a test says.
struct Pair {
    client: sakuya_test_support::driving::Direct<ClientDriver>,
    client_routing: Routing,
    client_link: TestLinkId,
    server: sakuya_test_support::driving::Shared<ServerShared>,
    server_handle: ConnectionHandle<ServerShared>,
    server_routing: Routing,
    server_link: TestLinkId,
    outer: Outer,
}

impl Pair {
    /// Completes the handshake and lets the two exchange until 100 ms, well
    /// past the client's acknowledgment of the server's last packet.
    fn connected() -> Self {
        common::reset_links();
        common::events::reset();
        advance_to(ms(0));
        let clock = tls_clock();
        let (client_link, server_link) = (link(), link());
        let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
        let client_args = args::<ClientChoices, Parts>(
            ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
            AddressValidation::Validated,
            client_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            client_receiver,
            &client_routing,
            first_local(&CLIENT_CID, 0xc1),
        );
        let (start, client_args) = client_args.into_driver_inputs();
        let mut client = sakuya_test_support::driving::Direct::new(
            ConnectionDriver::<ClientDriver>::start(
                TestClock,
                list![start],
                list![client_args, (), ()],
                SoleLogicalPath,
                TestLink(client_link.clone()),
            ),
            client_configuration(&clock, 1),
        );
        let outer = Outer::new();
        assert!(outer.poll(&mut client).is_pending());
        let flight = common::take_sent()
            .into_iter()
            .map(|(_, payload)| arrived(payload, &server_link))
            .collect();
        let (server_routing, server_receiver) =
            Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        let server_args = args::<ServerChoices, Parts>(
            ServerOnlyStart::new(common::TestNewTokenIssuer),
            AddressValidation::NotValidated,
            server_capacities(),
            FirstFlight::Datagrams(flight),
            server_receiver,
            &server_routing,
            first_local(&SERVER_CID, 0x5e),
        );
        let started = <Host as ConnectionComposition>::connection(
            TestClock,
            list![server_args],
            SoleLogicalPath,
            TestLink(server_link.clone()),
        );
        let sakuya_test_support::driving::SharedStart {
            connection: server,
            driver,
        } = sakuya_test_support::driving::share(started, server_configuration(&clock), |driver| {
            Rc::new(RefCell::new(driver))
        });
        let mut pair = Self {
            client,
            client_routing,
            client_link,
            server_handle: ConnectionHandle::new(server.clone()),
            server: driver,
            server_routing,
            server_link,
            outer,
        };
        pair.exchange_until(ms(100));
        pair
    }

    /// Polls the server now and takes what it sent.
    fn poll_server(&mut self) -> Vec<Bytes> {
        assert!(self.outer.poll(&mut self.server).is_pending());
        sent()
    }

    /// Polls the client now and takes what it sent.
    fn poll_client(&mut self) -> Vec<Bytes> {
        assert!(self.outer.poll(&mut self.client).is_pending());
        sent()
    }

    fn to_client(&self, datagrams: Vec<Bytes>) {
        for datagram in datagrams {
            self.client_routing.deliver(datagram, &self.client_link);
        }
    }

    fn to_server(&self, datagrams: Vec<Bytes>) {
        for datagram in datagrams {
            self.server_routing.deliver(datagram, &self.server_link);
        }
    }

    /// Hands over everything either side sends, at each millisecond up to
    /// `until`.
    fn exchange_until(&mut self, until: Duration) {
        let mut at = now();
        while at <= until {
            advance_to(at);
            loop {
                let from_server = self.poll_server();
                let moved = !from_server.is_empty();
                self.to_client(from_server);
                let from_client = self.poll_client();
                if !moved && from_client.is_empty() {
                    break;
                }
                self.to_server(from_client);
            }
            at += ms(1);
        }
    }

    /// The server's bidirectional streams, as many as the client allows.
    fn open_streams(
        &self,
    ) -> Vec<impl StreamWrite<Parameters: Default, Destination: From<AnyActiveLinkPath>> + use<>>
    {
        let Poll::Ready(Ok(layer)) = poll_now(self.server_handle.established()) else {
            panic!("the server's handshake completed");
        };
        (0..4)
            .map(|_| {
                let (writer, _reader) = layer
                    .try_open_bi()
                    .expect("the client allows four bidirectional streams");
                writer
            })
            .collect()
    }
}

fn sent() -> Vec<Bytes> {
    common::take_sent()
        .into_iter()
        .map(|(_, payload)| payload)
        .collect()
}

/// Offers `len` bytes to `writer` once; the bytes it took, `None` if it
/// waits.
fn offer<W>(writer: &mut W, len: usize) -> Option<usize>
where
    W: StreamWrite<Parameters: Default, Destination: From<AnyActiveLinkPath>>,
{
    let mut input = Bytes::from(vec![0; len]);
    match writer.poll_write_with(
        &mut Context::from_waker(Waker::noop()),
        &mut input,
        &Default::default(),
        &AnyActiveLinkPath.into(),
    ) {
        Poll::Ready(Ok(_)) => Some(len - input.remaining()),
        Poll::Pending => None,
        Poll::Ready(Err(_)) => panic!("the stream is writable"),
    }
}

/// What each of the server's four streams takes of a write of its whole
/// credit, offered one after another with nothing sent in between.
fn fill(window: usize) -> Vec<Option<usize>> {
    reset_window(window, None);
    let pair = Pair::connected();
    let mut streams = pair.open_streams();
    streams
        .iter_mut()
        .map(|writer| offer(writer, STREAM_CREDIT))
        .collect()
}

/// Requirement 4: once an ACK settles, the stream set takes the active link
/// path's window, and the limit becomes twice it.
#[test]
fn the_send_buffer_limit_is_twice_the_window_an_ack_left() {
    let window = 20_000;
    let taken = fill(window);
    assert_eq!(
        taken,
        [
            Some(STREAM_CREDIT),
            Some(STREAM_CREDIT),
            Some(2 * window - 2 * STREAM_CREDIT - 3 * PIECE_OVERHEAD),
            None,
        ]
    );
}

/// Requirement 4, the floor: twice a window below 16 KiB leaves the limit at
/// 32 KiB.
#[test]
fn the_send_buffer_limit_stays_at_the_floor_while_twice_the_window_is_below_it() {
    const WINDOW: usize = 10_000;
    const { assert!(2 * WINDOW < FLOOR) };
    let taken = fill(WINDOW);
    assert_eq!(
        taken,
        [
            Some(STREAM_CREDIT),
            Some(FLOOR - STREAM_CREDIT - 2 * PIECE_OVERHEAD),
            None,
            None
        ]
    );
}

/// Requirement 5: a loss timer that leaves a smaller window does not change
/// the limit; the next ACK does.
#[test]
fn a_window_a_loss_timer_shrinks_reaches_the_send_buffer_limit_with_the_next_ack() {
    let (window, after_loss) = (20_000, 10_000);
    reset_window(window, Some(after_loss));
    let mut pair = Pair::connected();
    let mut streams = pair.open_streams();
    let probe = 100;

    // Stream 0's data goes in one datagram, lost; stream 1's in the next,
    // acknowledged at once.
    assert_eq!(offer(&mut streams[0], probe), Some(probe));
    let lost = pair.poll_server();
    assert_eq!(lost.len(), 1);
    assert_eq!(offer(&mut streams[1], probe), Some(probe));
    let delivered = pair.poll_server();
    assert_eq!(delivered.len(), 1);
    pair.to_client(delivered);
    let ack = pair.poll_client();
    assert!(
        !ack.is_empty(),
        "the client acknowledges out of order at once"
    );
    pair.to_server(ack);
    let mut retransmitted = pair.poll_server();
    assert_eq!(LOSSES.get(), 0, "the ACK leaves the loss to the timer");

    // The loss timer declares the first datagram lost; the controller's
    // window halves, and nothing reaches the server in the meantime.
    let mut at = now();
    while LOSSES.get() == 0 {
        at += ms(1);
        assert!(at < ms(200), "the loss timer fires");
        advance_to(at);
        retransmitted.extend(pair.poll_server());
    }
    assert_eq!(WINDOW.get(), Some(after_loss));

    // Stream 0's lost data still holds its place: the limit is still twice
    // the window the ACK left.
    let room = 2 * window - probe - 4 * PIECE_OVERHEAD;
    let taken: Vec<_> = [2, 3, 0, 1]
        .into_iter()
        .map(|index| offer(&mut streams[index], STREAM_CREDIT).unwrap_or(0))
        .collect();
    assert_eq!(taken.iter().sum::<usize>(), room);

    // The next ACK, of the retransmission alone, frees stream 0's lost data
    // and brings the smaller limit, below what the streams hold.
    assert!(!retransmitted.is_empty(), "the lost data is sent again");
    pair.to_client(retransmitted);
    let ack = pair.poll_client();
    assert!(!ack.is_empty());
    pair.to_server(ack);
    let _ = pair.poll_server();
    assert_eq!(offer(&mut streams[1], 1), None);
}
