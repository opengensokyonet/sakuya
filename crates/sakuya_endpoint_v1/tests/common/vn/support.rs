//! Shared observation, PKI, TLS handshake, ticket, and token store helpers.

use sakuya_connection::connection_id::local::ConnectionIdGenerationError;

use super::*;

// ---- connection events & version observation ----

#[derive(Clone, Debug, Default)]
pub struct ObservedEventsLog {
    pub sent_bits: Vec<(EncryptionLevel, bool, bool)>,
    pub received_bits: Vec<(EncryptionLevel, bool)>,
    pub local_vi: Vec<Option<VersionInformation>>,
    pub remote_vi: Vec<Option<VersionInformation>>,
    pub sent_long_packets: Vec<(EncryptionLevel, Version)>,
    pub received_long_packets: Vec<LongPacket>,
    pub versions: Vec<VersionRecord>,
}

/// One version_information event and what its connection had done by then.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionRecord {
    pub local: Vec<Version>,
    pub chosen: Version,
    /// Whether connection_started came before.
    pub started: bool,
    /// The long header packets the connection had sent.
    pub sent: Vec<(EncryptionLevel, Version)>,
}

/// The local and chosen versions of one client connection's events. The first
/// comes after connection_started and before anything is sent, a later one
/// after that and before any Handshake packet.
pub fn client_versions(records: &[VersionRecord]) -> Vec<(Vec<Version>, Version)> {
    for (index, record) in records.iter().enumerate() {
        assert_eq!(record.sent.is_empty(), index == 0, "{records:?}");
    }
    server_versions(records)
}

/// The local and chosen versions of server connections' events, each after
/// connection_started and before any Handshake packet.
pub fn server_versions(records: &[VersionRecord]) -> Vec<(Vec<Version>, Version)> {
    records
        .iter()
        .map(|record| {
            assert!(record.started, "{records:?}");
            assert!(
                record
                    .sent
                    .iter()
                    .all(|(level, _)| *level != EncryptionLevel::Handshake),
                "{records:?}"
            );
            (record.local.clone(), record.chosen)
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Content {
    AckOnly,
    Crypto,
    Other,
}

#[derive(Clone, Copy, Debug)]
pub struct LongPacket {
    pub level: EncryptionLevel,
    pub version: Version,
    pub content: Content,
    pub sent_before_receipt: usize,
}

fn initial_content(packet: &PlainPacket<'_>) -> Content {
    use sakuya_wire_v1::frame::{FrameRun, set::Frames};
    if packet.level != EncryptionLevel::Initial {
        return Content::Other;
    }
    let mut result = Content::Other;
    for run in Frames::new(packet.payload(), PhantomData::<PartsPureV1>) {
        match run.expect("valid Initial frames").extract() {
            FrameRun::Padding(_) => {}
            FrameRun::Ack(_) => result = Content::AckOnly,
            FrameRun::Crypto(_) => return Content::Crypto,
            _ => return Content::Other,
        }
    }
    result
}

impl ObservedEventsLog {
    pub fn new_handle() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self::default()))
    }
}

#[derive(Clone, Default)]
pub struct ObservedEventsConfig(pub Option<Arc<Mutex<ObservedEventsLog>>>);

pub struct ObservedEvents<L> {
    log: Option<Arc<Mutex<ObservedEventsLog>>>,
    started: bool,
    sent: Vec<(EncryptionLevel, Version)>,
    _marker: PhantomData<fn() -> L>,
}

pub trait ExtractVersionInfo: ParametersOf<TransportParameterSpace> {
    fn extract_vi(slots: &TransportParameterSlots<Self>) -> Option<VersionInformation>;
}

impl ExtractVersionInfo for List![v1::Part] {
    fn extract_vi(_: &TransportParameterSlots<Self>) -> Option<VersionInformation> {
        None
    }
}

impl<VS> ExtractVersionInfo for List![vn::Part<VS>]
where
    VS: vn::VersionSuite,
    List![vn::Part<VS>]: ParametersOf<TransportParameterSpace>
        + TransportParameterPosition<vn::Part<VS>, VersionInformation>,
    TransportParameterSlots<List![vn::Part<VS>]>: Lookup<
            Option<VersionInformation>,
            <List![vn::Part<VS>] as TransportParameterPosition<vn::Part<VS>, VersionInformation>>::Index,
        >,
{
    fn extract_vi(slots: &TransportParameterSlots<Self>) -> Option<VersionInformation> {
        <TransportParameterSlots<Self> as Lookup<
            Option<VersionInformation>,
            <Self as TransportParameterPosition<vn::Part<VS>, VersionInformation>>::Index,
        >>::get(slots)
        .clone()
    }
}

#[derive(Clone)]
pub struct ObservedShared;

impl SharedEvents for ObservedShared {
    const ENABLED: bool = false;
    fn enabled(&self) -> bool {
        false
    }
    fn stream_state(&self, _: StreamId, _: StreamStateChange, _: EventInitiator) {}
    fn stream_data_moved(&self, _: &StreamDataMoved) {}
    type PartEvents = NoPartEvents;
    fn part_event(&self, event: NoPartEvents) {
        match event {}
    }
}

impl<I, L> ConnectionEvents<I> for ObservedEvents<L> {
    const ENABLED: bool = true;
    type Config = ObservedEventsConfig;
    type Shared = ObservedShared;

    fn new(config: &Self::Config, _: &EventsStart) -> Self {
        Self {
            log: config.0.clone(),
            started: false,
            sent: Vec::new(),
            _marker: PhantomData,
        }
    }

    fn enabled(&self) -> bool {
        self.log.is_some()
    }

    fn shared(&self) -> ObservedShared {
        ObservedShared
    }

    fn connection_started(&mut self, _: I) {
        self.started = true;
    }
    fn packet_dropped(&mut self, _: I, _: Option<EncryptionLevel>, _: &DropReason) {}
    fn packet_lost(&mut self, _: I, _: &LostPacket) {}
    fn recovery_metrics(&mut self, _: I, _: &RecoveryMetrics) {}
    fn connection_closed(&mut self, _: I, _: &ConnectionClosed) {}
    fn connection_state(&mut self, _: I, _: ConnectionState) {}
    fn key_updated(&mut self, _: I, _: KeyChange) {}
    fn key_discarded(&mut self, _: I, _: KeyChange) {}
    fn version_information(&mut self, _: I, local: &[Version], chosen: Version) {
        if let Some(log) = &self.log {
            log.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .versions
                .push(VersionRecord {
                    local: local.to_vec(),
                    chosen,
                    started: self.started,
                    sent: self.sent.clone(),
                });
        }
    }
    fn alpn_information(&mut self, _: I, _: Option<&[u8]>) {}
    fn preferred_address_connect_failed(&mut self, _: I, _: SocketAddr, _: &dyn fmt::Display) {}
    fn preferred_address_issue_failed(&mut self, _: I, _: ConnectionIdGenerationError) {}
}

fn long_header_version(bytes: &[u8]) -> Option<Version> {
    if bytes.len() >= 5 && (bytes[0] & 0x80) != 0 {
        Some(Version::new(u32::from_be_bytes(
            bytes[1..5].try_into().ok()?,
        )))
    } else {
        None
    }
}

impl<I, L: ExtractVersionInfo> PacketEvents<I, L> for ObservedEvents<L> {
    fn packet_sent(&mut self, _: I, packet: &PlainPacket<'_>) {
        if let Some(log) = &self.log {
            let mut log = log.lock().unwrap();
            let received = !log.remote_vi.is_empty();
            log.sent_bits
                .push((packet.level, packet.bytes[0] & 0x40 != 0, received));
        }
        if let (Some(log), Some(version)) = (&self.log, long_header_version(packet.bytes)) {
            self.sent.push((packet.level, version));
            log.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .sent_long_packets
                .push((packet.level, version));
        }
    }

    fn parameters_set(
        &mut self,
        _: I,
        initiator: EventInitiator,
        parameters: &TransportParameterSlots<L>,
    ) where
        L: ParametersOf<TransportParameterSpace>,
    {
        if let Some(log) = &self.log {
            let vi = L::extract_vi(parameters);
            let mut guard = log.lock().unwrap_or_else(PoisonError::into_inner);
            match initiator {
                EventInitiator::Local => guard.local_vi.push(vi),
                EventInitiator::Remote => guard.remote_vi.push(vi),
            }
        }
    }

    fn packet_received(&mut self, _: I, packet: &PlainPacket<'_>) {
        if let Some(log) = &self.log {
            log.lock()
                .unwrap()
                .received_bits
                .push((packet.level, packet.bytes[0] & 0x40 != 0));
        }
        if let (Some(log), Some(version)) = (&self.log, long_header_version(packet.bytes)) {
            let mut log = log.lock().unwrap_or_else(PoisonError::into_inner);
            let sent_before_receipt = log.sent_long_packets.len();
            log.received_long_packets.push(LongPacket {
                level: packet.level,
                version,
                content: initial_content(packet),
                sent_before_receipt,
            });
        }
    }
}

/// What both ends choose: the events the tests observe, and the stream set
/// without locks.
pub struct ObservedHost;
sakuya_test_support::handshake_types!(ObservedHost, server ServerConfiguration, client ClientConfiguration);

impl<T: v1::state_choices::StateMakerChoices> CommonHostChoices<T> for ObservedHost {
    type ApplicationError = AppClose;
    type Events<L> = ObservedEvents<L>;
    type Streams = v1::streams::owned::OwnedStreamSetFamily;
}
impl<T: v1::state_choices::StateMakerChoices> StateHostChoices<T> for ObservedHost {}

// ---- PKI & TLS handshakes ----

pub type TlsSynchronization = sakuya_endpoint_v1::choices::SynchronizationOf<UdpV1V2>;

pub type Verifier = WebPkiVerifier<
    AwsLcBackend,
    AnchorStore<TlsSynchronization>,
    SpkiDistrustList<TlsSynchronization>,
    NoRevocationCheck,
    EmbeddedSctPolicy<TlsSynchronization>,
    SystemClock,
>;

mod pki {
    use super::*;
    use time::UtcDateTime;

    pub(super) fn leaf() -> Vec<u8> {
        shared_pki::leaf(2, 1, "example.com")
    }

    pub(super) fn key(seed: u8) -> Ed25519SigningKey {
        shared_pki::key(seed)
    }

    pub(super) fn verifier(root_seed: u8) -> Verifier {
        let transparency = EmbeddedSctPolicy::with_list_age(
            LogList::new(Vec::new(), UtcDateTime::UNIX_EPOCH),
            Duration::ZERO,
            StaleLogListAction::SkipCheck,
        );
        WebPkiVerifier::new(
            AwsLcBackend,
            AnchorStore::from_certificates([shared_pki::root(root_seed).as_slice()]).unwrap(),
            SpkiDistrustList::default(),
            NoRevocationCheck,
            transparency,
            SystemClock,
        )
    }
}

pub type ServerTickets = ZeroRttOnceTicketTable<
    &'static str,
    AwsLcBackend,
    SystemClock,
    TlsSynchronization,
    RandomState,
>;

pub type ServerConfiguration = ServerHandshakeConfiguration<
    AwsLcBackend,
    PreferenceTable,
    ServerTickets,
    PassThroughLayers,
    SniTargets<&'static str>,
    CertifiedKey<Ed25519SigningKey>,
    SystemClock,
    (),
    (),
    (),
>;

pub type ClientConfiguration = ClientHandshakeConfiguration<
    AwsLcBackend,
    PreferenceOffering<TlsSynchronization, RandomState>,
    Arc<WatchedTickets>,
    Verifier,
    SystemClock,
    (),
    (),
>;

fn h3() -> ProtocolName<Bytes> {
    ProtocolName::new(Bytes::from_static(b"h3")).unwrap()
}

#[derive(Clone)]
pub struct ServerStarts {
    tickets: ServerTickets,
}

impl ServerStarts {
    pub fn new(early_data: bool) -> Self {
        Self {
            tickets: ZeroRttOnceTicketTable::new(
                AwsLcBackend,
                SystemClock,
                2,
                TicketLifetime::new(3600).unwrap(),
                early_data,
                16,
            ),
        }
    }
}

impl ServerHandshakeConfig for ServerStarts {
    type Start = ServerConfiguration;

    fn start(&self) -> ServerConfiguration {
        let mut targets = SniTargets::new();
        targets.insert("example.com", "web", vec![h3()]);
        ServerHandshakeConfiguration {
            backend: AwsLcBackend,
            choice: PreferenceTable::new(
                vec![CipherSuite::TLS_AES_128_GCM_SHA256],
                vec![NamedGroup::X25519],
                GroupPreference::KeyShareFirst,
            ),
            tickets: self.tickets.clone(),
            layers: PassThroughLayers,
            targets,
            identity: CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap(),
            clock: SystemClock,
            key_log: (),
            ticket_issue_failures: (),
            protocol_configuration: (),
            settings: ServerHandshakeSettings::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketStoreOp {
    pub op: TicketOpKind,
    pub scope: ResumptionScope,
    pub hit: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketOpKind {
    Store,
    Take,
}

pub struct WatchedTickets {
    pub tickets: TakeOnceTicketMap<SystemClock, TlsSynchronization, RandomState>,
    pub stored: tokio::sync::watch::Sender<usize>,
    ops: Mutex<Vec<TicketStoreOp>>,
}

impl WatchedTickets {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            tickets: TakeOnceTicketMap::new(SystemClock, Duration::from_secs(86_400), 8),
            stored: tokio::sync::watch::Sender::new(0),
            ops: Mutex::new(Vec::new()),
        })
    }

    pub fn take_ops(&self) -> Vec<TicketStoreOp> {
        core::mem::take(&mut *self.ops.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl ClientTicketStore for WatchedTickets {
    fn take(&self, target: &ServerTarget, scope: &ResumptionScope) -> Option<StoredTicket> {
        let got = self.tickets.take(target, scope);
        self.ops
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(TicketStoreOp {
                op: TicketOpKind::Take,
                scope: scope.clone(),
                hit: got.is_some(),
            });
        got
    }

    fn store(&self, target: &ServerTarget, scope: &ResumptionScope, ticket: StoredTicket) {
        self.tickets.store(target, scope, ticket);
        self.ops
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(TicketStoreOp {
                op: TicketOpKind::Store,
                scope: scope.clone(),
                hit: true,
            });
        self.stored.send_modify(|stored| *stored += 1);
    }
}

#[derive(Clone)]
pub struct ClientStarts {
    pub tickets: Arc<WatchedTickets>,
}

impl ClientStarts {
    pub fn new() -> Self {
        Self {
            tickets: WatchedTickets::new(),
        }
    }
}

impl ClientHandshakeConfig for ClientStarts {
    type ServerName = ServerTarget;
    type Start = ClientConfiguration;

    fn start(&self, server_name: &ServerTarget) -> ClientConfiguration {
        ClientHandshakeConfiguration {
            backend: AwsLcBackend,
            offering: PreferenceOffering::new(
                vec![CipherSuite::TLS_AES_128_GCM_SHA256],
                vec![NamedGroup::X25519],
                vec![NamedGroup::X25519],
            )
            .unwrap(),
            tickets: Arc::clone(&self.tickets),
            verifier: pki::verifier(1),
            clock: SystemClock,
            key_log: (),
            target: server_name.clone(),
            application_protocols: Some(ProtocolNameList::new(vec![h3()]).unwrap()),
            protocol_configuration: (),
            settings: ClientHandshakeSettings {
                early_data: true,
                ..ClientHandshakeSettings::default()
            },
        }
    }
}

// ---- watched client address token store ----

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenStoreOp {
    pub op: TokenOpKind,
    pub version: Version,
    pub hit: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenOpKind {
    Insert,
    Take,
}

#[derive(Clone)]
pub struct WatchedAddressTokens {
    pub inner: BoundedAddressTokenStore<ServerTarget, UdpSynchronization>,
    pub inserted: tokio::sync::watch::Sender<usize>,
    ops: Arc<Mutex<Vec<TokenStoreOp>>>,
}

impl WatchedAddressTokens {
    pub fn new() -> Self {
        Self {
            inner: BoundedAddressTokenStore::new(),
            inserted: tokio::sync::watch::Sender::new(0),
            ops: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn take_ops(&self) -> Vec<TokenStoreOp> {
        core::mem::take(&mut *self.ops.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl AddressTokenStore for WatchedAddressTokens {
    type ServerName = ServerTarget;

    fn insert(&self, server_name: ServerTarget, version: Version, token: Bytes) {
        self.inner.insert(server_name, version, token);
        self.ops
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(TokenStoreOp {
                op: TokenOpKind::Insert,
                version,
                hit: true,
            });
        self.inserted.send_modify(|n| *n += 1);
    }

    fn take(&self, server_name: &ServerTarget, version: Version) -> Option<Bytes> {
        let got = self.inner.take(server_name, version);
        self.ops
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(TokenStoreOp {
                op: TokenOpKind::Take,
                version,
                hit: got.is_some(),
            });
        got
    }
}

// ---- retry policy ----

#[derive(Clone, Copy)]
pub enum TestRetryPolicy {
    Never,
    ForceUnlessValidated,
}

impl<Peer> StatelessRetryPolicy<Peer> for TestRetryPolicy {
    fn decide(&self, input: &StatelessRetryInput<'_, Peer>) -> StatelessRetryDecision {
        match self {
            Self::Never => StatelessRetryDecision::Continue,
            Self::ForceUnlessValidated => {
                if input.token == PresentedToken::NewToken(NewTokenAddress::Validated) {
                    StatelessRetryDecision::Continue
                } else {
                    StatelessRetryDecision::SendRetry
                }
            }
        }
    }
}
