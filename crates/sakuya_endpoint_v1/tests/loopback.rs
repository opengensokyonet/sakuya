//! A server endpoint and a client endpoint on UDP sockets of the loopback
//! interface: the client and server start I/O, the handshake
//! completes, the client closes, and both endpoints shut down.
//!
//! The server presents an Ed25519 certificate for example.com, issued by an
//! Ed25519 root that the client's verifier trusts; both come from
//! `sakuya_test_support::pki`.

#![cfg(target_os = "linux")]
#![recursion_limit = "512"]

mod common;

use common::loopback::*;

struct ServerComposition;
struct ClientComposition;
sakuya_connection::composition!(impl Send for ServerComposition: ServerChoices => sakuya_v1_test_server);
sakuya_connection::composition!(impl Send for ClientComposition: ClientChoices => sakuya_v1_test_client);

type Server = AcceptingServer<ServerComposition, Parts, AeadAddressTokens<AwsLcBackend>>;
type Client = ConnectingClient<ClientComposition, Parts, ClientTokens, ContinueOnRetry>;

/// What the client's connections choose where they send NEW_CONNECTION_ID
/// in 0-RTT: as [`Mine`], with a local connection ID strategy that issues
/// as soon as it is told a limit ([`EagerConnectionIds`]).
struct Eager;
sakuya_test_support::handshake_types!(Eager, client ClientConfiguration);

impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T> for Eager {
    type ApplicationError = AppClose;
}
impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T> for Eager {
    type ConnectionIdFactory = EagerConnectionIdFactory;
}

/// The choices of the client's connections with [`Eager`].
type EagerClientChoices = ClientConnectionChoices<Udp, Eager, ClientTokens, ContinueOnRetry>;
sakuya_connection::composition!(impl Send for Eager: EagerClientChoices => sakuya_v1_test_client);
type EagerClient = ConnectingClient<Eager, Parts, ClientTokens, ContinueOnRetry>;

/// What the client's [`EagerConnectionIds`] did, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Disclosed {
    /// It was told it may issue up to this many.
    Issuable(u64),
    /// It was told the server rejected 0-RTT, with this connection's limit.
    Rejected(u64),
    /// The NEW_CONNECTION_ID frame of this sequence number was written.
    Written(u64),
    /// A packet with it was acknowledged.
    Delivered(u64),
    /// Its frame came back as lost.
    Lost(u64),
}

thread_local! {
    /// What the client's [`EagerConnectionIds`] of this thread did since it
    /// was last taken.
    static DISCLOSED: RefCell<Vec<Disclosed>> = const { RefCell::new(Vec::new()) };
}

/// What the client's [`EagerConnectionIds`] did since the last call.
fn take_disclosed() -> Vec<Disclosed> {
    DISCLOSED.with(|disclosed| std::mem::take(&mut *disclosed.borrow_mut()))
}

fn disclose(what: Disclosed) {
    DISCLOSED.with(|disclosed| disclosed.borrow_mut().push(what));
}

use sakuya_connection::connection_id::{
    factory::{
        ConnectionIdFactory, DestinationConnectionIdFactory, LocalConnectionIdFactory,
        LocalConnectionIdStart, SequenceMapConnectionIdFactory,
    },
    reset_token::ResetTokenRegistrar,
};

/// A custom local strategy with the sequence map for the peer's IDs.
struct EagerConnectionIdFactory(SequenceMapConnectionIdFactory);

impl ConnectionIdFactory for EagerConnectionIdFactory {
    type Config = <SequenceMapConnectionIdFactory as ConnectionIdFactory>::Config;
    fn new(config: &Self::Config) -> Self {
        Self(SequenceMapConnectionIdFactory::new(config))
    }
}

impl<Id: Clone + PartialEq + 'static, I, R: ResetTokenRegistrar + 'static>
    DestinationConnectionIdFactory<Id, I, R> for EagerConnectionIdFactory
{
    type Destination =
        <SequenceMapConnectionIdFactory as DestinationConnectionIdFactory<Id, I, R>>::Destination;

    fn create_destination(
        &mut self,
        limit: sakuya_wire_v1::transport_parameters::integer::ActiveConnectionIdLimit,
    ) -> Self::Destination {
        DestinationConnectionIdFactory::<Id, I, R>::create_destination(&mut self.0, limit)
    }
}

impl<Id, R: 'static, I: Ord + Copy + core::ops::Add<Duration, Output = I> + 'static>
    LocalConnectionIdFactory<Id, I, R> for EagerConnectionIdFactory
{
    type Local = EagerConnectionIds<R, I>;
    fn create_local(&mut self, start: LocalConnectionIdStart<R>) -> Self::Local {
        EagerConnectionIds(LocalConnectionIdFactory::<Id, I, R>::create_local(
            &mut self.0,
            start,
        ))
    }
}

/// sakuya's local connection ID strategy, but told the handshake is
/// confirmed as soon as it is told a limit: a client that sends 0-RTT
/// issues connection IDs at once, up to the remembered limit, and sends
/// their NEW_CONNECTION_ID frames in 0-RTT packets, as RFC 9000 allows
/// (§12.5, §7.4.1); sakuya's own waits for the confirmation. It notes what
/// it does ([`take_disclosed`]).
#[derive(Debug)]
struct EagerConnectionIds<R, I>(SequenceMapLocalConnectionIdStrategy<R, I>);

impl<Id, R, I> LocalConnectionIdStrategy<Id, I, R> for EagerConnectionIds<R, I>
where
    I: Ord + Copy + core::ops::Add<Duration, Output = I>,
{
    fn on_issuable<C>(&mut self, issuer: &mut C, peer_limit: u64) -> bool
    where
        C: ConnectionIdIssuer<Registration = R>,
    {
        disclose(Disclosed::Issuable(peer_limit));
        let confirmed =
            LocalConnectionIdStrategy::<Id, I, R>::on_handshake_confirmed(&mut self.0, issuer);
        LocalConnectionIdStrategy::<Id, I, R>::on_issuable(&mut self.0, issuer, peer_limit)
            || confirmed
    }

    fn on_zero_rtt_rejected<C>(&mut self, issuer: &mut C, peer_limit: u64) -> bool
    where
        C: ConnectionIdIssuer<Registration = R>,
    {
        disclose(Disclosed::Rejected(peer_limit));
        LocalConnectionIdStrategy::<Id, I, R>::on_zero_rtt_rejected(&mut self.0, issuer, peer_limit)
    }

    fn on_handshake_confirmed<C>(&mut self, issuer: &mut C) -> bool
    where
        C: ConnectionIdIssuer<Registration = R>,
    {
        LocalConnectionIdStrategy::<Id, I, R>::on_handshake_confirmed(&mut self.0, issuer)
    }

    fn on_retired_by_peer<C>(
        &mut self,
        issuer: &mut C,
        sequence: u64,
        packet_destination: &ConnectionId,
        now: I,
        pto: Duration,
    ) -> Result<bool, RetiredByPeerViolationError>
    where
        C: ConnectionIdIssuer<Registration = R>,
    {
        LocalConnectionIdStrategy::<Id, I, R>::on_retired_by_peer(
            &mut self.0,
            issuer,
            sequence,
            packet_destination,
            now,
            pto,
        )
    }

    fn next_deadline(&self) -> Option<I> {
        LocalConnectionIdStrategy::<Id, I, R>::next_deadline(&self.0)
    }

    fn on_deadline<C>(&mut self, issuer: &mut C, now: I) -> bool
    where
        C: ConnectionIdIssuer<Registration = R>,
    {
        LocalConnectionIdStrategy::<Id, I, R>::on_deadline(&mut self.0, issuer, now)
    }

    fn waiting_disclosures(&self) -> impl Iterator<Item = NewConnectionIdIntent> + '_ {
        LocalConnectionIdStrategy::<Id, I, R>::waiting_disclosures(&self.0)
    }
}

impl<R, I> FrameSource for EagerConnectionIds<R, I> {
    type Summary = NewConnectionIdSummary;
    type Class = InFlightClass;
    type Item<'a> = u64;

    fn supply<W, P, Idx>(
        &mut self,
        item: u64,
        packet: OpenPacket<W, InFlightClass, P>,
    ) -> Supplied<W, InFlightClass, P>
    where
        W: PacketWriting,
        SummaryOf<W>: InjectSummary<NewConnectionIdSummary, Idx>,
        P: PacketPosition,
    {
        let before = packet.remaining();
        let supplied = self.0.supply::<W, P, Idx>(item, packet);
        let written = match &supplied {
            Supplied::Open(packet) => packet.remaining() < before,
            Supplied::Closed(_) => true,
        };
        if written {
            disclose(Disclosed::Written(item));
        }
        supplied
    }

    fn delivered(&mut self, space: PacketNumberSpaceKind, summary: NewConnectionIdSummary) {
        disclose(Disclosed::Delivered(summary.sequence));
        self.0.delivered(space, summary);
    }

    fn lost(&mut self, space: PacketNumberSpaceKind, summary: &NewConnectionIdSummary) {
        disclose(Disclosed::Lost(summary.sequence));
        self.0.lost(space, summary);
    }

    fn unfulfilled(&mut self, item: u64, cause: Unfulfilled) {
        self.0.unfulfilled(item, cause);
    }
}

/// A client as [`resuming_client_config`] makes it, whose connections
/// issue their connection IDs at once ([`Eager`]).
fn eager_resuming_client_config(
    starts: ClientStarts,
) -> Configured<ClientConfig<EagerClientChoices, Parts, ClientTokens, ContinueOnRetry>, ClientStarts>
{
    Configured::new(
        starts,
        ClientConfig::new(
            ClientCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 64 * 1024 + 4,
                one_rtt: 16 * 1024 + 4,
            },
            thresholds(),
            list![v1_config_flowing!(EagerClientChoices, 16 << 20)],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap(),
    )
}

#[test]
fn a_client_and_a_server_endpoint_handshake_on_the_loopback_interface() {
    run(async {
        let Listening {
            endpoint: server,
            connection,
            attempts: mut incoming,
            service,
        } = listen(endpoint_config(), server_config());
        let server_service = tokio::task::spawn_local(service);
        let server_socket = bind();
        let server_address = server_socket.local_address();
        let (_server_handle, server_driver) = server
            .add_accepting_binding(server_socket, BindingDeclarations::default())
            .unwrap();
        let server_driver = tokio::task::spawn_local(server_driver);

        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = client_config(&labels);
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        let outgoing = within(
            "the client takes a link",
            client_handle.connect_link(server_address),
        )
        .await
        .unwrap()
        .configure::<Client>(
            settings.clone(),
            ServerTarget::from_host_name("example.com").unwrap(),
        );
        let (client_conn, client_connection) =
            spawn_connection!(outgoing.start().unwrap(), client_tls!(settings));

        let input = ready(&mut incoming).await;
        assert!(!input.facts().born_from_zero_rtt);
        let (server_conn, server_connection) = spawn_connection!(
            input.start::<Server>(connection.clone()).unwrap(),
            server_tls!(connection)
        );

        // The connection handles the endpoint gave see the handshake
        // complete on both sides.
        within(
            "the client's handshake completes",
            client_conn.handshake_completed(),
        )
        .await
        .expect("the client's handshake completed");
        within(
            "the server's handshake completes",
            server_conn.handshake_completed(),
        )
        .await
        .expect("the server's handshake completed");
        assert!(labels.has(KeyLogLabel::ClientTrafficSecret0));
        // The client's Initial and Handshake packets sent to the server's
        // connection ID belong to the connection: none of them makes
        // another incoming connection.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), incoming.recv())
                .await
                .is_err(),
            "the client's later packets make no other incoming connection"
        );

        client_conn.close(AppClose(7));
        let CloseReason::Local(cause) = within("the client's close", client_conn.closed()).await
        else {
            panic!("the client closes for its own reason");
        };
        assert!(matches!(*cause, LocalCloseCause::Application(AppClose(7))));
        // the reasons of an endpoint's connections show as errors, the end
        // of a link among them
        let _: &dyn std::error::Error = &*cause;
        let CloseReason::Peer(ImmediateClose::Application(close)) =
            within("the server's close", server_conn.closed()).await
        else {
            panic!("the server closes for the client's reason");
        };
        assert_eq!(close.code.get(), VarInt::from_u32(7));
        within("the client's connection ends", client_connection)
            .await
            .unwrap();
        within("the server's connection ends", server_connection)
            .await
            .unwrap();

        drop(incoming);
        server.close();
        client.close();
        within("the server's binding driver ends", server_driver)
            .await
            .unwrap();
        within("the server's admission and reply tasks end", server_service)
            .await
            .unwrap();
        within("the client's binding driver ends", client_driver)
            .await
            .unwrap();
    });
}

#[test]
fn a_refused_connection_ends_on_the_client_without_a_handshake() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = client_config(&labels);
        let (handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);
        let outgoing = within(
            "the client takes a link",
            handle.connect_link(server.address),
        )
        .await
        .unwrap()
        .configure::<Client>(
            settings.clone(),
            ServerTarget::from_host_name("example.com").unwrap(),
        );
        let connection = tokio::task::spawn_local(Direct::new(
            outgoing.start().unwrap(),
            client_tls!(settings),
        ));

        let input = ready(&mut incoming).await;
        let refused = input.refuse(TransportImmediateClose {
            code: TransportErrorCode::CONNECTION_REFUSED,
            frame_type: None,
            reason_phrase: Bytes::from_static(b"not now"),
        });
        assert!(within("the refusal is sent", refused).await.is_ok());

        // The client ends on the close, long before its idle timeout.
        within("the client's connection ends", connection)
            .await
            .unwrap();
        assert!(!labels.has(KeyLogLabel::ClientTrafficSecret0));

        client.close();
        server.endpoint.close();
        assert!(
            within("the registration channel closes", incoming.recv())
                .await
                .is_none()
        );
        let (server_service, server_driver) = server.drivers;
        within("the server's admission and reply tasks end", server_service)
            .await
            .unwrap();
        within("the server's binding driver ends", server_driver)
            .await
            .unwrap();
        within("the client's binding driver ends", client_driver)
            .await
            .unwrap();
    });
}

#[test]
fn a_closed_endpoint_makes_no_connection() {
    run(async {
        let server = server();
        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = client_config(&labels);
        let (handle, _client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();

        server.endpoint.close();
        server.endpoint.close();
        let mut incoming = server.attempts;
        assert!(incoming.recv().await.is_none());
        assert!(matches!(
            server
                .endpoint
                .add_accepting_binding(bind(), BindingDeclarations::default()),
            Err(AddBindingError::EndpointClosed { .. })
        ));

        let outgoing = within(
            "the client takes a link",
            handle.connect_link(server.address),
        )
        .await
        .unwrap()
        .configure::<Client>(
            settings.config,
            ServerTarget::from_host_name("example.com").unwrap(),
        );
        client.close();
        let Err(StartOutgoingError::EndpointClosed { input, .. }) = outgoing.start() else {
            panic!("a closed endpoint starts no connection");
        };
        assert!(matches!(
            input.start(),
            Err(StartOutgoingError::EndpointClosed { .. })
        ));
        assert!(matches!(
            handle.connect_link(server.address).await,
            Err(BindingHandleConnectError::EndpointClosed(_))
        ));
        let (server_service, server_driver) = server.drivers;
        within("the server's admission and reply tasks end", server_service)
            .await
            .unwrap();
        within("the server's binding driver ends", server_driver)
            .await
            .unwrap();
    });
}

#[test]
fn thresholds_finer_than_the_clock_give_the_outgoing_connection_back() {
    run(async {
        let server = server();
        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = client_config(&labels);
        let (handle, _client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let mut outgoing = within(
            "the client takes a link",
            handle.connect_link(server.address),
        )
        .await
        .unwrap()
        .configure::<Client>(
            settings.config,
            ServerTarget::from_host_name("example.com").unwrap(),
        );

        // Made against a clock finer than the endpoint's, of 1 ms.
        let fine = Duration::from_micros(100);
        let fine = LossThresholds::new(
            PacketThreshold::RECOMMENDED,
            RECOMMENDED_TIME_THRESHOLD,
            fine,
            fine,
        )
        .unwrap();
        *outgoing.config_mut() = client_config_with(&labels, fine).config;
        let Err(StartOutgoingError::TimerGranularity { mut input, source }) = outgoing.start()
        else {
            panic!("thresholds finer than the clock start no connection");
        };
        assert_eq!(source.clock_granularity(), Duration::from_millis(1));

        *input.config_mut() = client_config(&labels).config;
        assert!(input.start().is_ok());
    });
}

#[test]
fn a_datagram_of_an_unknown_version_gets_a_version_negotiation_packet() {
    run(async {
        let server = server();
        let peer = bind();
        let link = within("a link to the server", peer.connect(server.address))
            .await
            .unwrap();
        // A long header of version 0x1a2a3a4a, with an eight-byte destination
        // and a four-byte source connection ID, padded to 1200 bytes.
        let mut datagram = vec![0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8];
        datagram.extend([0xd1; 8]);
        datagram.push(4);
        datagram.extend([0x5c; 4]);
        datagram.resize(1200, 0);
        let batch = [OutgoingDatagram {
            payload: &datagram,
            ecn: EcnMarking::NotEct,
        }];
        within("the datagram is sent", link.send(&batch))
            .await
            .unwrap();

        let answer = within("an answer arrives", link.recv()).await.unwrap();
        let answer = answer.payload();
        assert_eq!(answer[0] & 0xc0, 0xc0, "a long header with the 0x40 bit");
        assert_eq!(
            &answer[1..5],
            &[0, 0, 0, 0],
            "version 0: Version Negotiation"
        );
        assert_eq!(answer[5], 4);
        assert_eq!(
            &answer[6..10],
            &[0x5c; 4],
            "the client's source connection ID"
        );
        assert_eq!(answer[10], 8);
        assert_eq!(&answer[11..19], &[0xd1; 8]);
        let versions: Vec<u32> = answer[19..]
            .chunks(4)
            .map(|v| u32::from_be_bytes(v.try_into().unwrap()))
            .collect();
        assert_eq!(versions[0], 1, "version 1 is offered");
        assert_eq!(versions.len(), 2, "with one reserved version");
        assert_eq!(versions[1] & 0x0f0f_0f0f, 0x0a0a_0a0a);
    });
}

/// A long header packet of version 1 that fills a datagram of `len` bytes:
/// an Initial with an empty token when `initial`, otherwise 0-RTT; its
/// protected fields are made up.
fn long_packet(initial: bool, dcid: &[u8], scid: &[u8], len: usize) -> Bytes {
    let mut packet = vec![if initial { 0xc0 } else { 0xd0 }, 0, 0, 0, 1];
    packet.push(dcid.len() as u8);
    packet.extend_from_slice(dcid);
    packet.push(scid.len() as u8);
    packet.extend_from_slice(scid);
    if initial {
        packet.push(0);
    }
    let rest = len - packet.len() - 2;
    packet.extend([0x40 | (rest >> 8) as u8, rest as u8]);
    packet.resize(len, 0x2c);
    Bytes::from(packet)
}

#[test]
fn an_incoming_connection_born_from_zero_rtt_waits_for_its_initial() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let peer = bind();
        let link = within("a link to the server", peer.connect(server.address))
            .await
            .unwrap();
        let dcid = [0x0d; 8];
        send_on(&link, long_packet(false, &dcid, &[0x5c; 4], 100)).await;
        let input = registered(&mut incoming).await;
        assert!(input.facts().born_from_zero_rtt);
        let mut arrived = pin!(input.initial_arrived());

        // An Initial with another source connection ID belongs to another
        // attempt: it makes an incoming connection of its own.
        send_on(&link, long_packet(true, &dcid, &[0x77; 4], 1200)).await;
        let other = within(
            "another incoming connection",
            futures_util::future::select(arrived.as_mut(), Box::pin(incoming.recv())),
        )
        .await;
        let futures_util::future::Either::Right((Some(other), _)) = other else {
            panic!("the Initial of another attempt completed the wait");
        };
        assert!(!other.facts().born_from_zero_rtt);

        // The client's Initial, too small, is dropped; at 1200 bytes it
        // arrives.
        send_on(&link, long_packet(true, &dcid, &[0x5c; 4], 600)).await;
        send_on(&link, long_packet(true, &dcid, &[0x5c; 4], 1200)).await;
        let input = within("the Initial arrives", arrived).await.unwrap();
        assert_eq!(
            input.facts().token,
            sakuya_endpoint_v1::stateless_check::ReturnedToken::Absent
        );
        assert_eq!(server.endpoint.dropped_input_counts(), Default::default());
        drop((input, other));
    });
}

/// A version 1 Initial that fills a datagram of `len` bytes and carries
/// `token`; its protected fields are made up.
fn initial_with_token(dcid: &[u8], scid: &[u8], token: &[u8], len: usize) -> Bytes {
    let mut packet = vec![0xc0, 0, 0, 0, 1];
    packet.push(dcid.len() as u8);
    packet.extend_from_slice(dcid);
    packet.push(scid.len() as u8);
    packet.extend_from_slice(scid);
    // A two-byte variable-length integer (RFC 9000 §16).
    packet.extend([0x40 | (token.len() >> 8) as u8, token.len() as u8]);
    packet.extend_from_slice(token);
    let rest = len - packet.len() - 2;
    packet.extend([0x40 | (rest >> 8) as u8, rest as u8]);
    packet.resize(len, 0x2c);
    Bytes::from(packet)
}

/// The destination and source connection IDs and the token of the Retry
/// `packet`, whose integrity tag is checked against `original_dcid`.
fn read_retry(packet: &[u8], original_dcid: &ConnectionId) -> (ConnectionId, ConnectionId, Bytes) {
    use sakuya_wire::header::codec::read_long_header;
    use sakuya_wire_v1::header::{LongPacketType, TypeFields, codec::read_long_packet};
    verify_retry_integrity_tag(&AwsLcBackend, original_dcid, packet)
        .expect("the integrity tag binds the original destination connection ID");
    let mut input = packet;
    let header = read_long_header(&mut input).unwrap();
    let read = read_long_packet(&mut input, header).unwrap();
    assert_eq!(read.packet_type(), LongPacketType::Retry);
    let TypeFields::Retry { token, .. } = read.fields() else {
        panic!("expected Retry fields, got {:?}", read.fields());
    };
    (*read.dcid(), *read.scid(), Bytes::copy_from_slice(token))
}

#[test]
fn a_retried_connection_comes_back_with_its_token() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let peer = bind();
        let link = within("a link to the server", peer.connect(server.address))
            .await
            .unwrap();
        let dcid = [0x0d; 8];
        let original_dcid = ConnectionId::new(&dcid).unwrap();
        send_on(&link, long_packet(true, &dcid, &[0x5c; 4], 1200)).await;
        let input = ready(&mut incoming).await;
        assert_eq!(input.facts().token, ReturnedToken::Absent);
        assert!(within("the Retry is sent", input.retry()).await.is_ok());

        let answer = within("the Retry arrives", link.recv()).await.unwrap();
        let (retry_dcid, retry_scid, token) = read_retry(answer.payload(), &original_dcid);
        assert_eq!(retry_dcid, ConnectionId::new(&[0x5c; 4]).unwrap());
        assert_ne!(retry_scid, original_dcid);
        assert!(!token.is_empty());

        // The client's next Initial, to the Retry's source connection ID and
        // with its token, makes another incoming connection.
        send_on(
            &link,
            initial_with_token(retry_scid.as_bytes(), &[0x5c; 4], &token, 1200),
        )
        .await;
        let retried = ready(&mut incoming).await;
        assert_eq!(
            retried.facts().token,
            ReturnedToken::Retry {
                original_dcid,
                retry_scid,
            }
        );
        let Err(RetryError::AlreadyRetried(retried)) =
            within("the second Retry is refused", retried.retry()).await
        else {
            panic!("a client that returned a Retry token is retried again");
        };
        drop(retried);
    });
}

#[test]
fn a_client_goes_on_after_a_retry_and_completes_its_handshake() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;

        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = client_config(&labels);
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);
        let outgoing = within(
            "the client takes a link",
            client_handle.connect_link(server.address),
        )
        .await
        .unwrap()
        .configure::<Client>(
            settings.clone(),
            ServerTarget::from_host_name("example.com").unwrap(),
        );
        let (client_conn, client_connection) =
            spawn_connection!(outgoing.start().unwrap(), client_tls!(settings));

        let input = ready(&mut incoming).await;
        assert!(within("the Retry is sent", input.retry()).await.is_ok());
        // The client sends its ClientHello again, to the Retry's source
        // connection ID and with its token.
        let retried = ready(&mut incoming).await;
        assert!(matches!(retried.facts().token, ReturnedToken::Retry { .. }));
        let (server_conn, server_connection) = spawn_connection!(
            retried.start::<Server>(server.connection.clone()).unwrap(),
            server_tls!(server.connection)
        );

        // The server's transport parameters state the Retry, which the
        // client checks.
        within(
            "the client's handshake completes",
            client_conn.handshake_completed(),
        )
        .await
        .expect("the client's handshake completed");
        within(
            "the server's handshake completes",
            server_conn.handshake_completed(),
        )
        .await
        .expect("the server's handshake completed");

        client_conn.close(AppClose(7));
        within("the client's close", client_conn.closed()).await;
        within("the server's close", server_conn.closed()).await;
        within("the client's connection ends", client_connection)
            .await
            .unwrap();
        within("the server's connection ends", server_connection)
            .await
            .unwrap();
        drop(incoming);
        server.endpoint.close();
        client.close();
        let (service, driver) = server.drivers;
        within("the server's drivers end", async {
            service.await.unwrap();
            driver.await.unwrap();
        })
        .await;
        within("the client's binding driver ends", client_driver)
            .await
            .unwrap();
    });
}

#[test]
fn a_client_answered_by_version_negotiation_ends_with_the_versions_listed() {
    run(async {
        // a server of no version this client supports, on a plain socket
        let socket = std::net::UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        socket.set_nonblocking(true).unwrap();
        let address = socket.local_addr().unwrap();

        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = client_config(&labels);
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);
        let outgoing = within(
            "the client takes a link",
            client_handle.connect_link(address),
        )
        .await
        .unwrap()
        .configure::<Client>(
            settings.clone(),
            ServerTarget::from_host_name("example.com").unwrap(),
        );
        let (client_conn, client_connection) =
            spawn_connection!(outgoing.start().unwrap(), client_tls!(settings));

        let mut buffer = [0; 2048];
        let (_, from) = within("the client's Initial", async {
            loop {
                match socket.recv_from(&mut buffer) {
                    Ok(received) => break received,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    Err(error) => panic!("{error}"),
                }
            }
        })
        .await;
        let dcid_len = usize::from(buffer[5]);
        let dcid = buffer[6..6 + dcid_len].to_vec();
        let scid_len = usize::from(buffer[6 + dcid_len]);
        let scid = buffer[7 + dcid_len..7 + dcid_len + scid_len].to_vec();
        // the connection IDs echoed (RFC 9000 §17.2.1), and two versions
        // that are not 1
        let mut answer = vec![0xc0, 0, 0, 0, 0, u8::try_from(scid_len).unwrap()];
        answer.extend_from_slice(&scid);
        answer.push(u8::try_from(dcid_len).unwrap());
        answer.extend_from_slice(&dcid);
        answer.extend_from_slice(&[0x6b, 0x33, 0x43, 0xcf, 0x0a, 0x1a, 0x2a, 0x3a]);
        socket.send_to(&answer, from).unwrap();

        let CloseReason::VersionNegotiation { versions } =
            within("the client's end", client_conn.closed()).await
        else {
            panic!("the client ends for the Version Negotiation packet");
        };
        assert_eq!(
            versions
                .iter()
                .map(|version| version.get())
                .collect::<Vec<_>>(),
            [0x6b33_43cf, 0x0a1a_2a3a]
        );
        within("the client's connection ends", client_connection)
            .await
            .unwrap();
        client.close();
        within("the client's binding driver ends", client_driver)
            .await
            .unwrap();
    });
}

#[test]
fn a_connection_born_from_zero_rtt_is_retried_once_its_initial_arrived() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let peer = bind();
        let link = within("a link to the server", peer.connect(server.address))
            .await
            .unwrap();
        let dcid = [0x0d; 8];
        // Three times this datagram is less than a Retry.
        send_on(&link, long_packet(false, &dcid, &[0x5c; 4], 30)).await;
        let input = registered(&mut incoming).await;
        assert!(input.facts().born_from_zero_rtt);
        // Before an Initial there is nothing to retry.
        let mut arrived = pin!(input.initial_arrived());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(arrived.as_mut().poll(&mut cx).is_pending());
        assert!(pin!(link.recv()).poll(&mut cx).is_pending());
        send_on(&link, long_packet(true, &dcid, &[0x5c; 4], 1200)).await;
        let input = within("the Initial arrives", arrived).await.unwrap();
        assert!(within("the Retry is sent", input.retry()).await.is_ok());
        let answer = within("the Retry arrives", link.recv()).await.unwrap();
        read_retry(answer.payload(), &ConnectionId::new(&dcid).unwrap());
    });
}

#[test]
fn a_closed_endpoint_sends_no_retry() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let peer = bind();
        let link = within("a link to the server", peer.connect(server.address))
            .await
            .unwrap();
        send_on(&link, long_packet(true, &[0x0d; 8], &[0x5c; 4], 1200)).await;
        let input = ready(&mut incoming).await;
        server.endpoint.close();
        assert!(matches!(
            within("the Retry is refused", input.retry()).await,
            Err(RetryError::EndpointClosed { .. })
        ));
    });
}

/// The tokens of [`aead_tokens`] on an endpoint whose peers they cannot bind
/// a token to.
#[derive(Clone)]
struct UnbindingTokens(AeadAddressTokens<AwsLcBackend>);

impl<Peer: PeerAddressCodec + Eq> AddressTokens<Peer> for UnbindingTokens {
    type NewTokenIssuer = <AeadAddressTokens<AwsLcBackend> as AddressTokens<Peer>>::NewTokenIssuer;

    fn new_token_issuer(&self) -> Self::NewTokenIssuer {
        AddressTokens::<Peer>::new_token_issuer(&self.0)
    }

    fn binds(&self, _: &Peer) -> bool {
        false
    }

    fn issue_retry(
        &self,
        peer: &Peer,
        original_dcid: &ConnectionId,
        version: sakuya_wire::version::Version,
        now: UtcDateTime,
    ) -> Result<Bytes, nitori_crypto::RandomError> {
        self.0.issue_retry(peer, original_dcid, version, now)
    }

    fn validate(
        &self,
        token: &[u8],
        peer: &Peer,
        version: sakuya_wire::version::Version,
        now: UtcDateTime,
    ) -> TokenOutcome {
        self.0.validate(token, peer, version, now)
    }
}

type ServerWithTokens<Tk> = AcceptingServer<ServerComposition, Parts, Tk>;

/// A server endpoint on `tokens`, and the incoming connection that a client's
/// Initial makes on it; the endpoint and the client's link are kept alive
/// with it.
async fn incoming_on<Tk>(tokens: Tk) -> (Endpoint<Udp>, UdpLink<TokioClock>, ReadyInput<Udp, Tk>)
where
    Tk: AddressTokens<PeerOf<Udp>, NewTokenIssuer = AeadNewTokenIssuer<AwsLcBackend>>
        + Clone
        + 'static,
{
    let Listening {
        endpoint,
        mut attempts,
        service,
        ..
    } = listen(endpoint_config(), server_config_with(tokens));
    let _service = tokio::task::spawn_local(service);
    let socket = bind();
    let address = socket.local_address();
    let (_handle, driver) = endpoint
        .add_accepting_binding(socket, BindingDeclarations::default())
        .unwrap();
    let _driver = tokio::task::spawn_local(driver);
    let peer = bind();
    let link = within("a link to the server", peer.connect(address))
        .await
        .unwrap();
    send_on(&link, long_packet(true, &[0x0d; 8], &[0x5c; 4], 1200)).await;
    let input = ready(&mut attempts).await;
    (endpoint, link, input)
}

/// Refuses `input`, which shows that its registration is still there.
async fn assert_refusable<Tk: AddressTokens<PeerOf<Udp>>>(input: ReadyInput<Udp, Tk>) {
    assert_refused(input.refuse(not_now())).await;
}

/// The close the tests refuse an incoming connection with.
fn not_now() -> TransportImmediateClose {
    TransportImmediateClose {
        code: TransportErrorCode::CONNECTION_REFUSED,
        frame_type: None,
        reason_phrase: Bytes::from_static(b"not now"),
    }
}

async fn assert_refused<H, L>(refused: impl Future<Output = Result<(), RefuseError<H, L>>>) {
    assert!(within("the refusal is sent", refused).await.is_ok());
}

#[test]
fn a_peer_a_token_cannot_be_bound_to_gets_no_retry() {
    run(async {
        let (_endpoint, _link, input) = incoming_on(UnbindingTokens(aead_tokens())).await;
        assert!(matches!(
            within("the Retry is refused", input.retry()).await,
            Err(RetryError::UnbindablePeer(_))
        ));
    });
}

/// What [`FaultyTokens`] does instead of issuing a Retry token.
#[derive(Clone, Copy)]
enum Fault {
    /// The random source fails.
    Random,
    /// The token is empty.
    Empty,
}

/// The tokens of [`aead_tokens`], except that issuing a Retry token goes
/// wrong as `fault` says.
#[derive(Clone)]
struct FaultyTokens {
    inner: AeadAddressTokens<AwsLcBackend>,
    fault: Fault,
}

impl AddressTokens<PeerOf<Udp>> for FaultyTokens {
    type NewTokenIssuer =
        <AeadAddressTokens<AwsLcBackend> as AddressTokens<PeerOf<Udp>>>::NewTokenIssuer;

    fn new_token_issuer(&self) -> Self::NewTokenIssuer {
        AddressTokens::<PeerOf<Udp>>::new_token_issuer(&self.inner)
    }

    fn binds(&self, peer: &PeerOf<Udp>) -> bool {
        self.inner.binds(peer)
    }

    fn issue_retry(
        &self,
        _: &PeerOf<Udp>,
        _: &ConnectionId,
        _: sakuya_wire::version::Version,
        _: UtcDateTime,
    ) -> Result<Bytes, nitori_crypto::RandomError> {
        match self.fault {
            Fault::Random => Err(nitori_crypto::RandomError),
            Fault::Empty => Ok(Bytes::new()),
        }
    }

    fn validate(
        &self,
        token: &[u8],
        peer: &PeerOf<Udp>,
        version: sakuya_wire::version::Version,
        now: UtcDateTime,
    ) -> TokenOutcome {
        self.inner.validate(token, peer, version, now)
    }
}

/// A token source that fails to issue gets no Retry sent, and gives the
/// incoming connection back, which can still be refused.
#[test]
fn a_failing_random_source_gets_no_retry() {
    run(async {
        let tokens = FaultyTokens {
            inner: aead_tokens(),
            fault: Fault::Random,
        };
        let (_endpoint, _link, input) = incoming_on(tokens).await;
        let Err(RetryError::Random { input, .. }) =
            within("the Retry is refused", input.retry()).await
        else {
            panic!("a failing random source sends a Retry");
        };
        assert_refusable(input).await;
    });
}

/// An empty Retry token cannot be encoded: no Retry is sent, and the
/// incoming connection is given back, which can still be refused.
#[test]
fn an_empty_retry_token_gets_no_retry() {
    run(async {
        let tokens = FaultyTokens {
            inner: aead_tokens(),
            fault: Fault::Empty,
        };
        let (_endpoint, _link, input) = incoming_on(tokens).await;
        let Err(RetryError::Encode { input, source }) =
            within("the Retry is refused", input.retry()).await
        else {
            panic!("an empty token is encoded into a Retry");
        };
        assert!(matches!(source, EncodeStatelessRetryError::EmptyToken));
        assert_refusable(input).await;
    });
}

// ---- 0-RTT ----

#[test]
fn a_resuming_client_sends_a_request_in_0rtt_that_the_server_accepts() {
    run(async {
        let tickets = ServerStarts::new(true);
        let server = server_on(resuming_server_config(tickets, aead_tokens(), 16 << 20));
        let mut incoming = server.attempts;
        let labels = Arc::new(RecordedLabels::default());
        let starts = ClientStarts::new(&labels);
        let mut stored = starts.tickets.stored.subscribe();
        let client = client_endpoint(endpoint_config());
        let settings = resuming_client_config(starts);
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        first_connection!(Client, settings, client_handle, server, incoming, stored);

        // the second connection resumes
        let (client_conn, client_task) = connect!(Client, settings, client_handle, server.address);
        let early = within("the client's early layer", client_conn.early())
            .await
            .expect("the connection is open")
            .expect("the client offers 0-RTT");
        let client_exchange =
            tokio::task::spawn_local(async move { request_and_read_answer!(early) });

        let input = ready(&mut incoming).await;
        // the client's Initial came first, with its 0-RTT behind it
        assert!(!input.facts().born_from_zero_rtt);
        let (server_conn, server_task) = start_server!(input, server.connection);
        let server_early = within("the server's early layer", server_conn.early())
            .await
            .expect("the connection is open")
            .expect("the server accepts 0-RTT");
        let request = read_request_and_answer!(server_early);
        assert_eq!(request, EARLY_REQUEST);
        let answer = within("the client's exchange", client_exchange)
            .await
            .unwrap();
        assert_eq!(answer, EARLY_ANSWER);

        let facts = within(
            "the client's handshake completes",
            client_conn.handshake_completed(),
        )
        .await
        .expect("the client's handshake completed");
        assert_eq!(facts.early_data, EarlyDataOutcome::Accepted);
        let facts = within(
            "the server's handshake completes",
            server_conn.handshake_completed(),
        )
        .await
        .expect("the server's handshake completed");
        assert!(facts.resumed);

        client_conn.close(AppClose(7));
        within("the client's close", client_conn.closed()).await;
        within("the server's close", server_conn.closed()).await;
        within("the client's connection ends", client_task)
            .await
            .unwrap();
        within("the server's connection ends", server_task)
            .await
            .unwrap();

        drop(incoming);
        server.endpoint.close();
        client.close();
        let (service, driver) = server.drivers;
        within("the server's drivers end", async {
            service.await.unwrap();
            driver.await.unwrap();
        })
        .await;
        within("the client's binding driver ends", client_driver)
            .await
            .unwrap();
    });
}

#[test]
fn a_resuming_client_goes_on_with_its_0rtt_after_a_retry() {
    run(async {
        let tickets = ServerStarts::new(true);
        let server = server_on(resuming_server_config(tickets, aead_tokens(), 16 << 20));
        let mut incoming = server.attempts;
        let labels = Arc::new(RecordedLabels::default());
        let starts = ClientStarts::new(&labels);
        let mut stored = starts.tickets.stored.subscribe();
        let client = client_endpoint(endpoint_config());
        let settings = resuming_client_config(starts);
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        first_connection!(Client, settings, client_handle, server, incoming, stored);

        let (client_conn, client_task) = connect!(Client, settings, client_handle, server.address);
        let early = within("the client's early layer", client_conn.early())
            .await
            .expect("the connection is open")
            .expect("the client offers 0-RTT");
        let client_exchange =
            tokio::task::spawn_local(async move { request_and_read_answer!(early) });

        // the server retries the second connection
        let input = ready(&mut incoming).await;
        assert!(within("the Retry is sent", input.retry()).await.is_ok());
        // The client's 0-RTT packets to the connection ID it first used
        // may arrive after the Retry: each makes an incoming connection of
        // its own, which is dropped.
        let retried = loop {
            let next = registered(&mut incoming).await;
            if matches!(next.facts().token, ReturnedToken::Retry { .. }) {
                break within("the retried Initial arrives", next.initial_arrived())
                    .await
                    .unwrap();
            }
            assert!(next.facts().born_from_zero_rtt, "{:?}", next.facts());
        };
        let (server_conn, server_task) = start_server!(retried, server.connection);
        let server_early = within("the server's early layer", server_conn.early())
            .await
            .expect("the connection is open")
            .expect("the server accepts 0-RTT");
        let request = read_request_and_answer!(server_early);
        assert_eq!(request, EARLY_REQUEST);
        let answer = within("the client's exchange", client_exchange)
            .await
            .unwrap();
        assert_eq!(answer, EARLY_ANSWER);

        let facts = within(
            "the client's handshake completes",
            client_conn.handshake_completed(),
        )
        .await
        .expect("the client's handshake completed");
        assert_eq!(facts.early_data, EarlyDataOutcome::Accepted);
        within(
            "the server's handshake completes",
            server_conn.handshake_completed(),
        )
        .await
        .expect("the server's handshake completed");

        client_conn.close(AppClose(7));
        within("the client's close", client_conn.closed()).await;
        within("the server's close", server_conn.closed()).await;
        within("the client's connection ends", client_task)
            .await
            .unwrap();
        within("the server's connection ends", server_task)
            .await
            .unwrap();

        drop(incoming);
        server.endpoint.close();
        client.close();
        let (service, driver) = server.drivers;
        within("the server's drivers end", async {
            service.await.unwrap();
            driver.await.unwrap();
        })
        .await;
        within("the client's binding driver ends", client_driver)
            .await
            .unwrap();
    });
}

#[test]
fn a_server_that_lowered_a_limit_rejects_0rtt_and_the_client_asks_again_on_a_new_layer() {
    run(async {
        let tokens = aead_tokens();
        // both servers resume from one table of tickets
        let tickets = ServerStarts::new(true);
        let first = server_on(resuming_server_config(
            tickets.clone(),
            tokens.clone(),
            16 << 20,
        ));
        let mut first_incoming = first.attempts;
        let lowered = server_on(resuming_server_config(tickets, tokens, 8 << 20));
        let mut incoming = lowered.attempts;
        let labels = Arc::new(RecordedLabels::default());
        let starts = ClientStarts::new(&labels);
        let mut stored = starts.tickets.stored.subscribe();
        let client = client_endpoint(endpoint_config());
        let settings = resuming_client_config(starts);
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        first_connection!(
            Client,
            settings,
            client_handle,
            first,
            first_incoming,
            stored
        );

        let (client_conn, client_task) = connect!(Client, settings, client_handle, lowered.address);
        let early = within("the client's early layer", client_conn.early())
            .await
            .expect("the connection is open")
            .expect("the client offers 0-RTT");
        // the request in 0-RTT fails once the early layer ends
        let ended = early.clone();
        let client_early = tokio::task::spawn_local(async move {
            let Ok((mut writer, _reader)) = early.open_bi().await else {
                return;
            };
            let _ = writer
                .write_all_unpin(Bytes::from_static(EARLY_REQUEST), ())
                .await;
            let _ = writer.close();
        });

        let input = ready(&mut incoming).await;
        let (server_conn, server_task) = start_server!(input, lowered.connection);

        let end = within("the client's early layer ends", ended.ended()).await;
        assert!(
            matches!(end, LayerEnd::ZeroRttRejected),
            "the early layer ended with {end:?}"
        );
        within("the client's request in 0-RTT", client_early)
            .await
            .unwrap();
        // the layer after the handshake is a new one, on which the request
        // goes again
        let layer = within("the client's layer", client_conn.established())
            .await
            .expect("the client's handshake completed");
        let client_exchange =
            tokio::task::spawn_local(async move { request_and_read_answer!(layer) });
        let server_layer = within("the server's layer", server_conn.established())
            .await
            .expect("the server's handshake completed");
        let request = read_request_and_answer!(server_layer);
        assert_eq!(request, EARLY_REQUEST);
        let answer = within("the client's exchange", client_exchange)
            .await
            .unwrap();
        assert_eq!(answer, EARLY_ANSWER);
        let facts = within(
            "the client's handshake completes",
            client_conn.handshake_completed(),
        )
        .await
        .expect("the client's handshake completed");
        assert_eq!(facts.early_data, EarlyDataOutcome::Rejected);

        client_conn.close(AppClose(7));
        within("the client's close", client_conn.closed()).await;
        within("the server's close", server_conn.closed()).await;
        within("the client's connection ends", client_task)
            .await
            .unwrap();
        within("the server's connection ends", server_task)
            .await
            .unwrap();

        drop((incoming, first_incoming));
        first.endpoint.close();
        lowered.endpoint.close();
        client.close();
        for (service, driver) in [first.drivers, lowered.drivers] {
            within("the server's drivers end", async {
                service.await.unwrap();
                driver.await.unwrap();
            })
            .await;
        }
        within("the client's binding driver ends", client_driver)
            .await
            .unwrap();
    });
}

/// How much the client writes in its early layer to a server that raised
/// its limit: more than the remembered `initial_max_data` lets through,
/// less than the raised one and the stream's.
const RAISED_WRITE: usize = 64 * 1024;

#[test]
fn a_server_that_raised_a_limit_accepts_0rtt_and_the_client_sends_to_the_new_limit() {
    run(async {
        let tokens = aead_tokens();
        // both servers resume from one table of tickets; the ticket is the
        // first one's, whose connection takes 1000 bytes
        let tickets = ServerStarts::new(true);
        let first = server_on(resuming_server_config(
            tickets.clone(),
            tokens.clone(),
            1000,
        ));
        let mut first_incoming = first.attempts;
        let raised = server_on(resuming_server_config(tickets, tokens, 16 << 20));
        let mut incoming = raised.attempts;
        let labels = Arc::new(RecordedLabels::default());
        let starts = ClientStarts::new(&labels);
        let mut stored = starts.tickets.stored.subscribe();
        let client = client_endpoint(endpoint_config());
        let settings = resuming_client_config(starts);
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        first_connection!(
            Client,
            settings,
            client_handle,
            first,
            first_incoming,
            stored
        );

        let (client_conn, client_task) = connect!(Client, settings, client_handle, raised.address);
        let early = within("the client's early layer", client_conn.early())
            .await
            .expect("the connection is open")
            .expect("the client offers 0-RTT");
        // the write ends only once the connection takes all of it: the
        // remembered limit holds it back until the server's of this
        // handshake are known, and the server reads nothing before
        let client_write = tokio::task::spawn_local(async move {
            let (mut writer, reader) = within("a stream opens", early.open_bi())
                .await
                .expect("the early layer opens a stream");
            within(
                "the client writes beyond the remembered limit",
                writer.write_all_unpin(Bytes::from(vec![7; RAISED_WRITE]), ()),
            )
            .await
            .expect("the data is written");
            writer.close().expect("the stream ends");
            (writer, reader)
        });

        let input = ready(&mut incoming).await;
        let (server_conn, server_task) = start_server!(input, raised.connection);
        let server_early = within("the server's early layer", server_conn.early())
            .await
            .expect("the connection is open")
            .expect("the server accepts 0-RTT");
        let facts = within(
            "the client's handshake completes",
            client_conn.handshake_completed(),
        )
        .await
        .expect("the client's handshake completed");
        assert_eq!(facts.early_data, EarlyDataOutcome::Accepted);
        let kept = within("the client's write", client_write).await.unwrap();
        let (_writer, mut reader) = within("a stream is accepted", server_early.accept_bi())
            .await
            .expect("the layer accepts a stream");
        let mut read = 0;
        while let Some(nitori_io::ChunkSegment {
            chunk,
            metadata: (),
        }) = within(
            "the data is read",
            reader.read_chunk_unpin(NonZeroUsize::new(16 * 1024).unwrap()),
        )
        .await
        .expect("the data is read")
        {
            read += chunk.len();
        }
        assert_eq!(read, RAISED_WRITE);
        drop(kept);

        client_conn.close(AppClose(7));
        within("the client's close", client_conn.closed()).await;
        within("the server's close", server_conn.closed()).await;
        within("the client's connection ends", client_task)
            .await
            .unwrap();
        within("the server's connection ends", server_task)
            .await
            .unwrap();

        drop((incoming, first_incoming));
        first.endpoint.close();
        raised.endpoint.close();
        client.close();
        for (service, driver) in [first.drivers, raised.drivers] {
            within("the server's drivers end", async {
                service.await.unwrap();
                driver.await.unwrap();
            })
            .await;
        }
        within("the client's binding driver ends", client_driver)
            .await
            .unwrap();
    });
}

// ---- NEW_CONNECTION_ID in 0-RTT ----

/// Takes what the client's [`EagerConnectionIds`] did into `log` until
/// `done` holds of it.
async fn disclosed_until(
    what: &str,
    log: &mut Vec<Disclosed>,
    done: impl Fn(&[Disclosed]) -> bool,
) {
    within(what, async {
        loop {
            log.extend(take_disclosed());
            if done(log) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

/// Where `what` first is in `log`.
fn first_at(log: &[Disclosed], what: Disclosed) -> Option<usize> {
    log.iter().position(|each| *each == what)
}

/// A client that issues its connection IDs at once sends their
/// NEW_CONNECTION_ID frames in 0-RTT, up to the remembered limit of 4, and
/// the server that accepts it acknowledges them.
#[test]
fn a_client_sends_new_connection_id_in_0rtt_that_the_server_accepts() {
    run(async {
        let tickets = ServerStarts::new(true);
        let server = server_on(resuming_server_config_with_limit(
            tickets,
            aead_tokens(),
            16 << 20,
            4,
        ));
        let mut incoming = server.attempts;
        let labels = Arc::new(RecordedLabels::default());
        let starts = ClientStarts::new(&labels);
        let mut stored = starts.tickets.stored.subscribe();
        let client = client_endpoint(endpoint_config());
        let settings = eager_resuming_client_config(starts);
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        first_connection!(
            EagerClient,
            settings,
            client_handle,
            server,
            incoming,
            stored
        );
        take_disclosed();

        let (client_conn, client_task) =
            connect!(EagerClient, settings, client_handle, server.address);
        let early = within("the client's early layer", client_conn.early())
            .await
            .expect("the connection is open")
            .expect("the client offers 0-RTT");
        let client_exchange =
            tokio::task::spawn_local(async move { request_and_read_answer!(early) });
        let input = ready(&mut incoming).await;
        let (server_conn, server_task) = start_server!(input, server.connection);
        let server_early = within("the server's early layer", server_conn.early())
            .await
            .expect("the connection is open")
            .expect("the server accepts 0-RTT");
        assert_eq!(read_request_and_answer!(server_early), EARLY_REQUEST);
        assert_eq!(
            within("the client's exchange", client_exchange)
                .await
                .unwrap(),
            EARLY_ANSWER
        );
        let facts = within(
            "the client's handshake completes",
            client_conn.handshake_completed(),
        )
        .await
        .expect("the client's handshake completed");
        assert_eq!(facts.early_data, EarlyDataOutcome::Accepted);

        let mut log = Vec::new();
        disclosed_until("the server acknowledges the three", &mut log, |log| {
            (1..=3).all(|sequence| first_at(log, Disclosed::Delivered(sequence)).is_some())
        })
        .await;
        // told the remembered limit first, and the known one once the
        // handshake completed: what was written before went in 0-RTT
        assert_eq!(log.first(), Some(&Disclosed::Issuable(4)), "{log:?}");
        let known = log
            .iter()
            .skip(1)
            .position(|each| *each == Disclosed::Issuable(4))
            .map(|at| at + 1)
            .expect("the known limit is told");
        for sequence in 1..=3 {
            let written = first_at(&log, Disclosed::Written(sequence)).expect("written");
            assert!(written < known, "{sequence} is written in 0-RTT: {log:?}");
        }
        assert!(
            !log.iter()
                .any(|each| matches!(each, Disclosed::Lost(_) | Disclosed::Rejected(_))),
            "{log:?}"
        );

        client_conn.close(AppClose(7));
        within("the client's close", client_conn.closed()).await;
        within("the server's close", server_conn.closed()).await;
        within("the client's connection ends", client_task)
            .await
            .unwrap();
        within("the server's connection ends", server_task)
            .await
            .unwrap();

        drop(incoming);
        server.endpoint.close();
        client.close();
        let (service, driver) = server.drivers;
        within("the server's drivers end", async {
            service.await.unwrap();
            driver.await.unwrap();
        })
        .await;
        within("the client's binding driver ends", client_driver)
            .await
            .unwrap();
    });
}

/// A server that lowered the client's connection ID limit to 2 rejects
/// 0-RTT: the NEW_CONNECTION_ID frames the client sent in 0-RTT come back,
/// the connection IDs beyond the new limit are withdrawn, and the one
/// within it goes again in 1-RTT, which the server acknowledges.
#[test]
fn a_rejected_client_sends_new_connection_id_again_within_the_new_limit() {
    run(async {
        let tokens = aead_tokens();
        let tickets = ServerStarts::new(true);
        let first = server_on(resuming_server_config_with_limit(
            tickets.clone(),
            tokens.clone(),
            16 << 20,
            4,
        ));
        let mut first_incoming = first.attempts;
        let lowered = server_on(resuming_server_config_with_limit(
            tickets,
            tokens,
            16 << 20,
            2,
        ));
        let mut incoming = lowered.attempts;
        let labels = Arc::new(RecordedLabels::default());
        let starts = ClientStarts::new(&labels);
        let mut stored = starts.tickets.stored.subscribe();
        let client = client_endpoint(endpoint_config());
        let settings = eager_resuming_client_config(starts);
        let (client_handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        first_connection!(
            EagerClient,
            settings,
            client_handle,
            first,
            first_incoming,
            stored
        );
        take_disclosed();

        let (client_conn, client_task) =
            connect!(EagerClient, settings, client_handle, lowered.address);
        let early = within("the client's early layer", client_conn.early())
            .await
            .expect("the connection is open")
            .expect("the client offers 0-RTT");
        let ended = early.clone();
        let client_early = tokio::task::spawn_local(async move {
            let Ok((mut writer, _reader)) = early.open_bi().await else {
                return;
            };
            let _ = writer
                .write_all_unpin(Bytes::from_static(EARLY_REQUEST), ())
                .await;
            let _ = writer.close();
        });
        let input = ready(&mut incoming).await;
        let (server_conn, server_task) = start_server!(input, lowered.connection);
        let end = within("the client's early layer ends", ended.ended()).await;
        assert!(matches!(end, LayerEnd::ZeroRttRejected), "{end:?}");
        within("the client's request in 0-RTT", client_early)
            .await
            .unwrap();
        // the connection goes on: an exchange on the layer built anew
        let layer = within("the client's layer", client_conn.established())
            .await
            .expect("the client's handshake completed");
        let client_exchange =
            tokio::task::spawn_local(async move { request_and_read_answer!(layer) });
        let server_layer = within("the server's layer", server_conn.established())
            .await
            .expect("the server's handshake completed");
        assert_eq!(read_request_and_answer!(server_layer), EARLY_REQUEST);
        assert_eq!(
            within("the client's exchange", client_exchange)
                .await
                .unwrap(),
            EARLY_ANSWER
        );

        let mut log = Vec::new();
        disclosed_until("the server acknowledges the one kept", &mut log, |log| {
            first_at(log, Disclosed::Delivered(1)).is_some()
        })
        .await;
        assert_eq!(log.first(), Some(&Disclosed::Issuable(4)), "{log:?}");
        let rejected = first_at(&log, Disclosed::Rejected(2)).expect("told of the rejection");
        for sequence in 1..=3 {
            let written = first_at(&log, Disclosed::Written(sequence)).expect("written");
            assert!(
                written < rejected,
                "{sequence} is written in 0-RTT: {log:?}"
            );
        }
        let after = &log[rejected..];
        let again = first_at(after, Disclosed::Written(1)).expect("1 goes again");
        let delivered = first_at(after, Disclosed::Delivered(1)).expect("1 is acknowledged");
        assert!(again < delivered, "1 goes again in 1-RTT: {log:?}");
        assert!(
            after
                .iter()
                .all(|each| !matches!(each, Disclosed::Written(2..) | Disclosed::Delivered(2..))),
            "nothing beyond the new limit: {log:?}"
        );
        assert!(
            !log.iter()
                .any(|each| matches!(each, Disclosed::Delivered(2..))),
            "{log:?}"
        );

        client_conn.close(AppClose(7));
        within("the client's close", client_conn.closed()).await;
        within("the server's close", server_conn.closed()).await;
        within("the client's connection ends", client_task)
            .await
            .unwrap();
        within("the server's connection ends", server_task)
            .await
            .unwrap();

        drop((incoming, first_incoming));
        first.endpoint.close();
        lowered.endpoint.close();
        client.close();
        for (service, driver) in [first.drivers, lowered.drivers] {
            within("the server's drivers end", async {
                service.await.unwrap();
                driver.await.unwrap();
            })
            .await;
        }
        within("the client's binding driver ends", client_driver)
            .await
            .unwrap();
    });
}

#[path = "loopback/incoming_attempts.rs"]
mod incoming_attempts;

#[path = "loopback/new_tokens.rs"]
mod new_tokens;

#[path = "loopback/byte_quotas.rs"]
mod byte_quotas;

#[path = "loopback/client_hello_preread.rs"]
mod client_hello_preread;

#[path = "loopback/early_data_first.rs"]
mod early_data_first;

#[path = "loopback/zero_rtt_initial_claims.rs"]
mod zero_rtt_initial_claims;

#[path = "loopback/preferred_address.rs"]
mod preferred_address;
#[path = "loopback/server_connection_config.rs"]
mod server_connection_config;

#[path = "loopback/zero_length_local_cid.rs"]
mod zero_length_local_cid;

#[path = "loopback/binding_connect.rs"]
mod binding_connect;

#[path = "loopback/staged_windows.rs"]
mod staged_windows;

#[path = "loopback/handshake_function.rs"]
mod handshake_function;

#[path = "loopback/altered_initials.rs"]
mod altered_initials;

#[path = "loopback/retry_events.rs"]
mod retry_events;
