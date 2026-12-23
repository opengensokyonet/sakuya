//! Run the two kasen engines with a fresh loan on each poll. Transfer CRYPTO
//! bytes directly and record the order of the results supplied to QUIC.

use alloc::{boxed::Box, sync::Arc, task::Wake, vec, vec::Vec};
use bytes::{Buf, BufMut, Bytes};
use core::{
    cell::RefCell,
    num::NonZeroUsize,
    pin::{Pin, pin},
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
};
use std::hash::RandomState;

use kasen_handshake::{
    client::{
        engine::{
            ClientHandshake, ClientHandshakeSteps, ClientTransport, EarlyDataOffered,
            EarlyDataOutcome, EncryptedExtensionsRead, ServerFinishedRead, ServerHelloRead,
            ServerIdentity,
        },
        identity::NoClientCertificate,
        offering::PreferenceOffering,
    },
    engine::{CryptoInput, CryptoLevel, CryptoOutput, ResumptionScope},
    extension::OpaqueData,
    message::{MessageLimits, new_session_ticket::TicketLifetime},
    schedule::OneRttSendTrafficSecret,
    server::{
        choice::PreferenceTable,
        engine::{
            Negotiated, ReadFirstClientHello, ServerHandshake, ServerHandshakeCompleted,
            ServerHandshakeSteps, ServerHelloWritten, ServerTransport,
        },
        identity::CertifiedKey,
        layers::PassThroughLayers,
        peer::NoCertificateRequest,
        targets::{SelectedTarget, SniTargets},
        ticket::TicketState,
    },
};
use nitori_call::{LentCall, Receiver, ReceiverFamily};
use nitori_crypto::AeadAlgorithm;
use nitori_crypto_aws_lc::{AwsLcBackend, Ed25519SigningKey};
use nitori_io::{Read, ReadSegment, Write, WriteSegment};
use sakuya_connection::v1::crypto::{
    CryptoReceiveCapacities, CryptoReceiver, FragmentedCryptoReceiveBuffer,
};
use sakuya_test_support::tls::{self, ClientConfiguration, ServerConfiguration};
use sakuya_var_int::VarInt;

use super::{client, server};

// What the stepped operations run, made from the configurations of the tests.
type ClientEngine = ClientHandshake<
    AwsLcBackend,
    PreferenceOffering<tls::TlsSynchronization, RandomState>,
    tls::ClientTickets,
    tls::Verifier,
    NoClientCertificate,
    tls::TlsClock,
    (),
>;
type ServerEngine<K = Ed25519SigningKey> = ServerHandshake<
    AwsLcBackend,
    PreferenceTable,
    tls::ServerTickets,
    PassThroughLayers,
    SniTargets<&'static str>,
    CertifiedKey<K>,
    NoCertificateRequest,
    tls::TlsClock,
    (),
>;

fn client_engine(ClientConfiguration(configuration): ClientConfiguration) -> ClientEngine {
    ClientHandshake::new(
        configuration.backend,
        configuration.offering,
        configuration.tickets,
        configuration.verifier,
        configuration.identity,
        configuration.clock,
        (),
        configuration.target,
        configuration.application_protocols,
        configuration.settings,
    )
}

fn server_engine(ServerConfiguration(configuration): ServerConfiguration) -> ServerEngine {
    ServerHandshake::new(
        configuration.backend,
        configuration.choice,
        configuration.tickets,
        configuration.layers,
        configuration.targets,
        configuration.identity,
        configuration.peer,
        configuration.clock,
        (),
        configuration.settings,
    )
}

#[derive(Debug, Eq, PartialEq)]
enum Event {
    ClientHello {
        offered_early: bool,
    },
    ServerParameters,
    Negotiated {
        resumed: bool,
    },
    HandshakeKeys,
    ServerCanSend,
    StopEarly,
    ClientComplete {
        early: EarlyDataOutcome,
        resumed: bool,
    },
    ServerComplete {
        resumed: bool,
    },
}

struct Side {
    input: CryptoReceiver<FragmentedCryptoReceiveBuffer>,
    output_level: CryptoLevel,
    output: Vec<(CryptoLevel, Bytes)>,
    received: [usize; 3],
    initial_read: usize,
    one_rtt_read: usize,
    events: Vec<Event>,
    accept_early: bool,
}

impl Side {
    fn new(capacities: CryptoReceiveCapacities) -> Self {
        Self {
            input: CryptoReceiver::new(&capacities),
            output_level: CryptoLevel::Initial,
            output: Vec::new(),
            received: [0; 3],
            initial_read: 0,
            one_rtt_read: 0,
            events: Vec::new(),
            accept_early: false,
        }
    }

    fn deliver(&mut self, other: &mut Self) {
        assert!(!self.output.is_empty());
        for (level, bytes) in self.output.drain(..) {
            other.receive(level, &bytes);
        }
    }

    fn receive(&mut self, level: CryptoLevel, bytes: &[u8]) {
        let offset = &mut self.received[match level {
            CryptoLevel::Initial => 0,
            CryptoLevel::Handshake => 1,
            CryptoLevel::OneRtt => 2,
        }];
        self.input
            .receive_frame(level, VarInt::try_from(*offset).unwrap(), bytes)
            .unwrap();
        *offset += bytes.len();
    }
}

impl ReceiverFamily for Side {
    type ReceiverView<'v> = SideView<'v>;
}

// The view lasts for one poll. Only a QUIC operation borrows shared state.
enum SideView<'v> {
    Direct(&'v mut Side),
    Shared(&'v RefCell<Side>),
}

impl SideView<'_> {
    fn with<R>(self: Pin<&mut Self>, visit: impl FnOnce(&mut Side) -> R) -> R {
        match self.get_mut() {
            Self::Direct(side) => visit(side),
            Self::Shared(side) => visit(&mut side.borrow_mut()),
        }
    }

    fn record(self: Pin<&mut Self>, event: Event) {
        self.with(|side| side.events.push(event));
    }
}

type View<'a, 'v> = Pin<&'a mut SideView<'v>>;

impl Read for Side {
    type Metadata = ();
    type Error = !;

    fn poll_read<'v, B: BufMut + ?Sized>(
        view: View<'_, 'v>,
        cx: &mut Context<'_>,
        output: &mut B,
    ) -> Poll<Result<Option<ReadSegment<()>>, !>>
    where
        Self: 'v,
    {
        view.with(|side| {
            let level = side.input.reading();
            let receiver = pin!(Pin::new(&mut side.input).view());
            let result = <CryptoReceiver<FragmentedCryptoReceiveBuffer> as Read>::poll_read(
                receiver, cx, output,
            );
            if let Poll::Ready(Ok(Some(segment))) = &result {
                match level {
                    CryptoLevel::Initial => side.initial_read += segment.count.get(),
                    CryptoLevel::Handshake => {}
                    CryptoLevel::OneRtt => side.one_rtt_read += segment.count.get(),
                }
            }
            result
        })
    }
}

impl CryptoInput for Side {
    type LevelError = !;

    fn move_input_to<'v>(view: View<'_, 'v>, level: CryptoLevel) -> Result<(), !>
    where
        Self: 'v,
    {
        view.with(|side| side.input.move_input_to(level).unwrap());
        Ok(())
    }
}

impl Write<()> for Side {
    type Report = ();
    type Error = !;

    fn poll_write<'v, B: Buf + ?Sized>(
        view: View<'_, 'v>,
        _: &mut Context<'_>,
        input: &mut B,
        _: &(),
    ) -> Poll<Result<Option<WriteSegment<()>>, !>>
    where
        Self: 'v,
    {
        view.with(|side| {
            Poll::Ready(Ok(NonZeroUsize::new(input.remaining()).map(|count| {
                if side.output_level == CryptoLevel::Initial
                    && matches!(
                        side.events.first(),
                        Some(Event::ClientHello {
                            offered_early: true
                        })
                    )
                {
                    // The first ClientHello was already written when this
                    // offer was reported. This write starts or continues the next.
                    assert_eq!(side.events.last(), Some(&Event::StopEarly));
                }
                side.output
                    .push((side.output_level, input.copy_to_bytes(count.get())));
                WriteSegment { count, report: () }
            })))
        })
    }
}

impl CryptoOutput for Side {
    fn move_output_to<'v>(view: View<'_, 'v>, level: CryptoLevel)
    where
        Self: 'v,
    {
        view.with(|side| side.output_level = level);
    }
}

const CLIENT_PARAMETERS: &[u8] = b"client";
const SERVER_PARAMETERS: &[u8] = b"server";

impl ClientTransport for Side {
    type Error = !;

    fn local<'v>(_: View<'_, 'v>) -> OpaqueData<Bytes>
    where
        Self: 'v,
    {
        OpaqueData::new(Bytes::from_static(CLIENT_PARAMETERS)).unwrap()
    }

    fn resumption_scope<'v>(_: View<'_, 'v>) -> ResumptionScope
    where
        Self: 'v,
    {
        ResumptionScope::empty()
    }

    fn peer<'v>(view: View<'_, 'v>, peer: &[u8]) -> Result<ResumptionScope, !>
    where
        Self: 'v,
    {
        assert_eq!(peer, SERVER_PARAMETERS);
        view.record(Event::ServerParameters);
        Ok(ResumptionScope::empty())
    }
}

impl ServerTransport<&'static str> for Side {
    type Error = !;

    fn resumption_scope<'v>(_: View<'_, 'v>) -> ResumptionScope
    where
        Self: 'v,
    {
        ResumptionScope::empty()
    }

    fn negotiate<'v>(
        view: View<'_, 'v>,
        peer: &[u8],
        selected: &SelectedTarget<&'static str>,
        resumed: Option<&TicketState<&'static str>>,
    ) -> Result<Negotiated, !>
    where
        Self: 'v,
    {
        assert_eq!(peer, CLIENT_PARAMETERS);
        assert_eq!(selected.target, "web");
        view.with(|side| {
            side.events.push(Event::Negotiated {
                resumed: resumed.is_some(),
            });
            let compatible = resumed
                .is_some_and(|state| state.resumable.transport_parameters == SERVER_PARAMETERS);
            Ok(Negotiated {
                local: OpaqueData::new(Bytes::from_static(SERVER_PARAMETERS)).unwrap(),
                early_data: compatible && side.accept_early,
                resumption_scope: ResumptionScope::empty(),
            })
        })
    }
}

impl client::ClientConnection<ClientEngine> for Side {
    fn early_data<'v>(view: View<'_, 'v>, offered: Option<EarlyDataOffered>) -> Result<(), !>
    where
        Self: 'v,
    {
        if let Some(early) = &offered {
            assert_eq!(early.transport_parameters, SERVER_PARAMETERS);
        }
        view.record(Event::ClientHello {
            offered_early: offered.is_some(),
        });
        Ok(())
    }

    fn stop_early_data<'v>(view: View<'_, 'v>) -> Result<(), !>
    where
        Self: 'v,
    {
        view.record(Event::StopEarly);
        Ok(())
    }

    fn handshake_keys<'v>(view: View<'_, 'v>, _: ServerHelloRead) -> Result<(), !>
    where
        Self: 'v,
    {
        view.record(Event::HandshakeKeys);
        Ok(())
    }

    fn complete<'v>(
        view: View<'_, 'v>,
        _: AeadAlgorithm,
        extensions: EncryptedExtensionsRead,
        finished: ServerFinishedRead<<ClientEngine as ClientHandshakeSteps>::Crypto>,
    ) -> Result<(), !>
    where
        Self: 'v,
    {
        assert_eq!(extensions.application_protocol, Some(tls::h3()));
        view.record(Event::ClientComplete {
            early: extensions.early_data,
            resumed: matches!(finished.identity, ServerIdentity::Resumed(_)),
        });
        Ok(())
    }
}

impl<E> server::ServerConnection<E> for Side
where
    E: ServerHandshakeSteps<
            Target = &'static str,
            Crypto = <ServerEngine as ServerHandshakeSteps>::Crypto,
        >,
{
    fn handshake_keys<'v>(
        view: View<'_, 'v>,
        hello: ServerHelloWritten<&'static str>,
    ) -> Result<(), !>
    where
        Self: 'v,
    {
        view.with(|side| {
            assert_eq!(hello.zero_rtt.is_some(), side.accept_early);
            side.events.push(Event::HandshakeKeys);
            Ok(())
        })
    }

    fn one_rtt_send<'v>(
        view: View<'_, 'v>,
        _: AeadAlgorithm,
        _: OneRttSendTrafficSecret,
    ) -> Result<(), !>
    where
        Self: 'v,
    {
        view.record(Event::ServerCanSend);
        Ok(())
    }

    fn complete<'v>(
        view: View<'_, 'v>,
        completed: ServerHandshakeCompleted<
            <ServerEngine as ServerHandshakeSteps>::Crypto,
            &'static str,
        >,
    ) -> Result<(), !>
    where
        Self: 'v,
    {
        assert_eq!(completed.selected.application_protocol, Some(tls::h3()));
        view.record(Event::ServerComplete {
            resumed: completed.resumed,
        });
        Ok(())
    }
}

macro_rules! poll {
    ($call:expr, $side:expr) => {
        poll!($call, $side, Waker::noop())
    };
    ($call:expr, $side:expr, $waker:expr) => {{
        let view = pin!(SideView::Direct(&mut $side));
        $call
            .as_mut()
            .poll_return_with_views(view, &mut Context::from_waker($waker))
    }};
}

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClientHello {
    ReadDuringHandshake,
    AlreadyRead,
    ReadOnly,
    RequestAnother,
}

enum Tickets {
    Issued,
    TableFull,
}

fn exchange(
    client_configuration: ClientConfiguration,
    server_configuration: ServerConfiguration,
    hello: ClientHello,
    early: EarlyDataOutcome,
    tickets: Tickets,
) {
    let limits = MessageLimits::default();
    let mut client =
        Side::new(CryptoReceiveCapacities::client(limits, 20_000, 70_000, 20_000).unwrap());
    let mut server =
        Side::new(CryptoReceiveCapacities::server(limits, false, 20_000, 4096).unwrap());
    let resumed = early != EarlyDataOutcome::NotOffered;
    server.accept_early = early == EarlyDataOutcome::Accepted;
    let mut client_work = pin!(LentCall::<Side, _>::new(client::Handshake::new(
        client_engine(client_configuration),
    )));
    assert!(poll!(client_work, client).is_pending());
    assert_eq!(
        client.events,
        [Event::ClientHello {
            offered_early: resumed
        }]
    );
    let first = if hello == ClientHello::ReadOnly {
        Some(read_only::preread(&mut client, &mut server, limits))
    } else {
        client.deliver(&mut server);
        (hello == ClientHello::AlreadyRead).then(|| {
            let mut reading = pin!(LentCall::<Side, _>::new(ReadFirstClientHello::new(limits)));
            let Poll::Ready(first) = poll!(reading, server) else {
                panic!("ClientHello was delivered")
            };
            first.unwrap()
        })
    };
    let mut server_work = pin!(LentCall::<Side, _>::new(server::Handshake::new(
        server_engine(server_configuration),
        first,
        limits,
    )));
    assert!(poll!(server_work, server).is_pending());
    let mut expected = vec![Event::ClientHello {
        offered_early: resumed,
    }];
    if hello == ClientHello::RequestAnother {
        assert!(server.events.is_empty());
        server.deliver(&mut client);
        assert!(poll!(client_work, client).is_pending());
        if resumed {
            expected.push(Event::StopEarly);
        }
        assert_eq!(client.events, expected);
        client.deliver(&mut server);
        assert!(poll!(server_work, server).is_pending());
    }
    assert_eq!(
        server.events,
        [
            Event::Negotiated { resumed },
            Event::HandshakeKeys,
            Event::ServerCanSend
        ]
    );
    // Withhold the last byte of Finished. A client that learned that the
    // server refused early data must stop sending it before that byte arrives.
    let (level, mut last) = server.output.pop().unwrap();
    assert_eq!(level, CryptoLevel::Handshake);
    if last.len() > 1 {
        server
            .output
            .push((level, last.copy_to_bytes(last.len() - 1)));
    }
    server.deliver(&mut client);
    assert!(poll!(client_work, client).is_pending());
    expected.extend([Event::HandshakeKeys, Event::ServerParameters]);
    if early == EarlyDataOutcome::Rejected && hello != ClientHello::RequestAnother {
        expected.push(Event::StopEarly);
    }
    assert_eq!(client.events, expected);
    server.output.push((level, last));
    server.deliver(&mut client);
    let Poll::Ready(finished) = poll!(client_work, client) else {
        panic!("the client received the complete server flight")
    };
    expected.push(Event::ClientComplete { early, resumed });
    assert_eq!(client.events, expected);
    let mut read = Box::pin(LentCall::<Side, _>::new(
        client::Tickets::<ClientEngine>::new(finished.unwrap()),
    ));
    assert!(poll!(read, client).is_pending());

    client.deliver(&mut server);
    let Poll::Ready(finished) = poll!(server_work, server) else {
        panic!("the server received the client Finished")
    };
    assert_eq!(
        server.events.last(),
        Some(&Event::ServerComplete { resumed })
    );
    if hello == ClientHello::ReadOnly {
        assert_eq!(server.initial_read, server.received[0]);
    }
    let mut write = pin!(LentCall::<Side, _>::new(
        server::Tickets::<ServerEngine>::new(finished.unwrap()),
    ));
    let before_tickets = server.events.len();
    assert!(matches!(poll!(write, server), Poll::Ready(Ok(()))));
    assert_eq!(server.events.len(), before_tickets);
    if matches!(tickets, Tickets::TableFull) {
        // The only ticket could not be issued, so nothing was written.
        assert!(server.output.is_empty());
        assert!(poll!(read, client).is_pending());
        assert_eq!(client.events, expected);
        return;
    }
    assert!(!server.output.is_empty());
    assert!(
        server
            .output
            .iter()
            .all(|(level, _)| *level == CryptoLevel::OneRtt)
    );
    // Hand the reader to another task with just the first byte of the
    // first NewSessionTicket consumed. Only the new reader may be woken
    // by the rest. Resuming in the next exchange needs the whole ticket.
    let ticket_bytes: usize = server.output.iter().map(|(_, bytes)| bytes.len()).sum();
    let prefix = server.output[0].1.split_to(1);
    client.receive(CryptoLevel::OneRtt, &prefix);
    let former = Arc::new(Wakes::default());
    assert!(poll!(read, client, &Waker::from(Arc::clone(&former))).is_pending());
    assert_eq!(client.one_rtt_read, 1);
    assert!(Arc::strong_count(&former) > 1);

    let shared = RefCell::new(client);
    continue_ticket_read(read, &shared, &mut server, &former);
    let client = shared.into_inner();
    assert_eq!(client.received[2], ticket_bytes);
    assert_eq!(client.one_rtt_read, ticket_bytes);
    assert_eq!(client.events, expected);
}

// The new owner takes the pinned operation itself, with no loan from the
// original caller. Each poll borrows the same connection through a fresh view.
fn continue_ticket_read(
    mut read: Pin<Box<LentCall<Side, client::Tickets<ClientEngine>>>>,
    shared: &RefCell<Side>,
    server: &mut Side,
    former: &Arc<Wakes>,
) {
    let current = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&current));
    let mut poll_reader = || {
        let view = pin!(SideView::Shared(shared));
        read.as_mut()
            .poll_return_with_views(view, &mut Context::from_waker(&waker))
    };
    assert!(poll_reader().is_pending());
    assert_eq!(shared.borrow().one_rtt_read, 1);
    assert_eq!(Arc::strong_count(former), 1);
    assert_eq!(current.0.load(Ordering::Relaxed), 0);
    server.deliver(&mut shared.borrow_mut());
    assert_eq!(former.0.load(Ordering::Relaxed), 0);
    assert!(current.0.load(Ordering::Relaxed) > 0);
    assert!(poll_reader().is_pending());
}

fn one_ticket(clock: &tls::TlsClock, capacity: usize) -> tls::ServerTickets {
    tls::ServerTickets::new(
        Default::default(),
        Arc::clone(clock),
        1,
        TicketLifetime::new(3600).unwrap(),
        true,
        capacity,
    )
}

#[test]
fn a_full_ticket_table_does_not_fail_the_completed_handshake() {
    let clock = tls::tls_clock();
    exchange(
        tls::client_configuration(&clock, 1),
        tls::server_configuration_with_tickets(&clock, one_ticket(&clock, 0)),
        ClientHello::ReadDuringHandshake,
        EarlyDataOutcome::NotOffered,
        Tickets::TableFull,
    );
}

#[test]
fn the_client_keeps_reading_tickets_and_can_resume_with_or_without_early_data() {
    for early in [EarlyDataOutcome::Accepted, EarlyDataOutcome::Rejected] {
        let clock = tls::tls_clock();
        let client = tls::client_tickets(&clock);
        let server = one_ticket(&clock, 2);
        for (hello, expected) in [
            (
                ClientHello::ReadDuringHandshake,
                EarlyDataOutcome::NotOffered,
            ),
            (ClientHello::AlreadyRead, early),
        ] {
            exchange(
                tls::client_configuration_with_tickets(&clock, 1, client.clone()),
                tls::server_configuration_with_tickets(&clock, server.clone()),
                hello,
                expected,
                Tickets::Issued,
            );
        }
    }
}

fn require_second_hello(clock: &tls::TlsClock, tickets: tls::ServerTickets) -> ServerConfiguration {
    use kasen_handshake::{cipher_suite::CipherSuite, server::choice::GroupPreference};
    use nitori_crypto::NamedGroup;

    // The test client offers just X25519 in the first flight. Asking for
    // its other supported group makes it write a second ClientHello.
    let mut configuration = tls::server_configuration_with_tickets(clock, tickets);
    configuration.choice = PreferenceTable::new(
        vec![CipherSuite::TLS_AES_128_GCM_SHA256],
        vec![NamedGroup::SECP256R1],
        GroupPreference::KeyShareFirst,
    );
    configuration
}

#[test]
fn hello_retry_request_stops_early_sending_once_before_the_next_client_hello() {
    let clock = tls::tls_clock();
    let client = tls::client_tickets(&clock);
    let server = tls::server_tickets(&clock);
    for outcome in [EarlyDataOutcome::NotOffered, EarlyDataOutcome::Rejected] {
        exchange(
            tls::client_configuration_with_tickets(&clock, 1, client.clone()),
            require_second_hello(&clock, server.clone()),
            ClientHello::RequestAnother,
            outcome,
            Tickets::Issued,
        );
    }
}

#[test]
fn authentication_failure_reaches_the_caller_without_completing_either_side() {
    use kasen_handshake::{
        client::{checks::certificate::VerifyServerCertificateError, engine::ClientAlertError},
        engine::HandshakeError,
    };

    let clock = tls::tls_clock();
    let limits = MessageLimits::default();
    let mut client =
        Side::new(CryptoReceiveCapacities::client(limits, 20_000, 70_000, 20_000).unwrap());
    let mut server =
        Side::new(CryptoReceiveCapacities::server(limits, false, 20_000, 4096).unwrap());
    // The server certificate is signed by root 1. This client trusts only root 3.
    let mut client_work = pin!(LentCall::<Side, _>::new(client::Handshake::new(
        client_engine(tls::client_configuration(&clock, 3)),
    )));
    assert!(poll!(client_work, client).is_pending());
    client.deliver(&mut server);
    let mut server_work = pin!(LentCall::<Side, _>::new(server::Handshake::new(
        server_engine(tls::server_configuration(&clock)),
        None,
        limits,
    )));
    assert!(poll!(server_work, server).is_pending());
    server.deliver(&mut client);
    assert!(matches!(
        poll!(client_work, client),
        Poll::Ready(Err(HandshakeError::Alert {
            source: ClientAlertError::Certificate {
                source: VerifyServerCertificateError::Verify { .. },
            },
        }))
    ));
    assert_eq!(client.events.last(), Some(&Event::ServerParameters));
    assert_eq!(server.events.last(), Some(&Event::ServerCanSend));
    assert!(client.output.is_empty());
}

mod read_only;
mod shared_signer;
