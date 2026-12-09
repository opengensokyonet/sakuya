//! Shared fixtures: packets built from the version 1 header rules, a
//! recording deliverer, a receiver factory and a reflow queue

use std::borrow::Borrow;
use std::convert::Infallible;
use std::future::Pending;
use std::num::NonZeroUsize;
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sakuya_link::{
    ArrivalFacts, BindingId, Link, LinkId, MIN_DATAGRAM_SIZE, OutgoingDatagram, ReceivedDatagram,
    SendAcceptance,
};
use sakuya_var_int::{VarInt, codec::write_var_int};
use sakuya_wire::header::codec::{read_long_header, read_short_header};
use sakuya_wire::version::Version;
use sakuya_wire_v1::connection_id::ConnectionIdLength;
use sakuya_wire_v1::header::VERSION;
use sakuya_wire_v1::header::{
    self as v1, FIXED_BIT, LongPacketType, RETRY_INTEGRITY_TAG_LEN, codec::read_long_packet,
};

use crate::claim::candidate::DatagramClaimCandidate;
use crate::claim::deliverer::DatagramDeliverer;
use crate::claim::erased::ErasedDatagramDeliverer;
use crate::claim::queue::{RefCellItemPoster, RefCellItemQueue};
use crate::claim::route_match::DatagramRouteMatchInfo;
use crate::route::acceptance::{
    InitialAcceptance, InitialDatagramReceiver, InitialReceiverFactory, PreparedReceiver,
    ReflowHandoff, UnclaimedWork,
};
use crate::route::association::{MatchAssociation, PacketForms, RouteMatcher};
use crate::route::index::{HashMapRouteEntryRegistration, HashMapRouteIndex, RouteIndex};
use crate::route::interpretation::{FirstPacketInterpretation, RecognizedInitial};
use crate::route::recognizer::ConnectionIdLengths;
use crate::route::reset::{
    HashMapStatelessResetTokens, StatelessResetTarget, StatelessResetTokens,
};
use crate::route::router::{DatagramRouter, StatelessResetService, VersionService};

/// This side's end of a test link: a stand-in for a local address.
pub(super) type Local = u32;
/// The peer's end of a test link: a stand-in for a remote address.
pub(super) type Peer = u32;
pub(super) type TestLinkId = LinkId<Local, Peer>;
pub(super) type Datagram = ReceivedDatagram<Vec<u8>, TestLink>;
pub(super) type Work = UnclaimedWork<Vec<u8>, TestLink>;
pub(super) type Reflow = RefCellItemPoster<Work>;
pub(super) type Handoff = ReflowHandoff<Reflow, Local>;
pub(super) type Target = dyn ErasedDatagramDeliverer<Datagram, TestLink, Handoff>;
pub(super) type Index = HashMapRouteIndex<Target, Local, std::hash::RandomState>;
/// The registration of an entry of [`Index`].
pub(super) type Registration = HashMapRouteEntryRegistration<Target, Local, std::hash::RandomState>;
pub(super) type Resets = HashMapStatelessResetTokens<Peer, ResetProbe, std::hash::RandomState>;
pub(super) type Router = DatagramRouter<
    Vec<u8>,
    TestLink,
    Index,
    ConnectionIdLengths,
    Resets,
    VersionProbe,
    InitialAcceptance<Factory, Reflow>,
    UnclaimedShortProbe,
>;

/// A link of the tests: only its identity takes part in routing.
///
/// `Id` holds the identity; `TestLink<Rc<TestLinkId>>` is a link that stays
/// on one thread. It never reads ECN, and its sends never complete.
#[derive(Clone, Debug)]
pub(super) struct TestLink<Id = TestLinkId>(Id);

impl TestLink {
    /// The link with the identity `id`.
    pub(super) fn new(id: TestLinkId) -> Self {
        Self(id)
    }

    /// The same link, holding its identity through an `Rc`.
    pub(super) fn into_rc(self) -> TestLink<Rc<TestLinkId>> {
        TestLink(Rc::new(self.0))
    }
}

impl<Id: Borrow<TestLinkId> + Clone> Link for TestLink<Id> {
    type Local = Local;
    type Peer = Peer;
    type LentPayload<'a>
        = Box<[u8]>
    where
        Self: 'a;
    type Instant = Duration;
    type MaxDatagramSizeError = Infallible;
    type SendError = Infallible;
    type RecvError = Infallible;
    type Recv<'a>
        = Pending<Result<ReceivedDatagram<Box<[u8]>, Self>, Infallible>>
    where
        Self: 'a;
    type Ended = Pending<Infallible>;
    type Send<'a> = Pending<Result<SendAcceptance<Duration>, Infallible>>;
    type MaxDatagramSizeChanged = Pending<()>;

    fn id(&self) -> &TestLinkId {
        self.0.borrow()
    }

    fn may_mark_ecn(&self) -> bool {
        false
    }

    fn max_datagram_size(&self) -> Result<usize, Infallible> {
        Ok(MIN_DATAGRAM_SIZE)
    }

    fn recv(&self) -> Self::Recv<'_> {
        std::future::pending()
    }

    fn ended(&self) -> Self::Ended {
        std::future::pending()
    }

    fn send<'a>(&self, _batch: &'a [OutgoingDatagram<'a>]) -> Self::Send<'a> {
        std::future::pending()
    }

    fn max_datagram_size_changed(&self) -> Pending<()> {
        std::future::pending()
    }
}

static NEXT_END: AtomicU32 = AtomicU32::new(1);

/// A local end that no other call of this function returned.
pub(super) fn local_end() -> Local {
    NEXT_END.fetch_add(1, Ordering::Relaxed)
}

/// A new link whose local end is `local`, with a peer end no other link of
/// this function has.
pub(super) fn link(local: &Local) -> TestLink {
    TestLink::new(LinkId::new::<TestLink>(
        *local,
        NEXT_END.fetch_add(1, Ordering::Relaxed),
        &BindingId::new(),
    ))
}

/// An arrival on `link`, at a fixed instant, without an ECN codepoint.
pub(super) fn arrival<Id: Borrow<TestLinkId> + Clone>(
    link: &TestLink<Id>,
) -> ArrivalFacts<TestLink<Id>> {
    ArrivalFacts::new(link.clone(), Duration::ZERO, None)
}

pub(super) fn datagram(bytes: Vec<u8>, link: &TestLink) -> Datagram {
    ReceivedDatagram::new(bytes, arrival(link))
}

/// `datagram` lent, as a link lends it to routing.
pub(super) fn lent<L: Link>(datagram: &ReceivedDatagram<Vec<u8>, L>) -> ReceivedDatagram<&[u8], L> {
    ReceivedDatagram::new(datagram.payload().as_slice(), datagram.arrival().clone())
}

/// A recognizer for the given short header connection ID lengths.
pub(super) fn lengths(lengths: &[usize]) -> ConnectionIdLengths {
    ConnectionIdLengths::new(lengths.iter().map(|&length| dcid_len(length)))
}

pub(super) fn dcid_len(length: usize) -> ConnectionIdLength {
    ConnectionIdLength::new(length).unwrap()
}

pub(super) fn cid(label: u8) -> [u8; 8] {
    [label; 8]
}

pub(super) fn nonempty(bytes: &[u8]) -> sakuya_wire_v1::connection_id::NonEmptyCid {
    bytes.try_into().unwrap()
}

fn type_bits(packet_type: LongPacketType) -> u8 {
    match packet_type {
        LongPacketType::Initial => 0b00,
        LongPacketType::ZeroRtt => 0b01,
        LongPacketType::Handshake => 0b10,
        LongPacketType::Retry => 0b11,
    }
}

/// A version 1 long header packet of `packet_type`, with a two-byte packet
/// number and `payload` protected bytes after it, padded to `total` bytes.
pub(super) fn long(
    packet_type: LongPacketType,
    dcid: &[u8],
    scid: &[u8],
    payload: usize,
) -> Vec<u8> {
    let mut packet = vec![0x80 | FIXED_BIT | (type_bits(packet_type) << 4) | 0x01];
    packet.extend(v1::VERSION.to_be_bytes());
    packet.push(u8::try_from(dcid.len()).unwrap());
    packet.extend(dcid);
    packet.push(u8::try_from(scid.len()).unwrap());
    packet.extend(scid);
    match packet_type {
        LongPacketType::Retry => {
            packet.extend(b"retry token");
            packet.extend([0x5a; RETRY_INTEGRITY_TAG_LEN]);
        }
        _ => {
            if packet_type == LongPacketType::Initial {
                write_var_int(&mut packet, VarInt::from_u32(0));
            }
            let length = 2 + payload;
            write_var_int(
                &mut packet,
                VarInt::from_u32(u32::try_from(length).unwrap()),
            );
            packet.extend(std::iter::repeat_n(0xa5, length));
        }
    }
    if dcid.len() <= 20 && scid.len() <= 20 {
        let mut input = packet.as_slice();
        let header = read_long_header(&mut input).unwrap();
        let parsed = read_long_packet(&mut input, header).unwrap();
        assert_eq!(parsed.packet_type(), packet_type);
    }
    packet
}

/// A version 1 Initial padded to the 1200 bytes a server requires.
pub(super) fn initial(dcid: &[u8], scid: &[u8]) -> Vec<u8> {
    let header = 1 + 4 + 1 + dcid.len() + 1 + scid.len() + 1 + 2;
    long(LongPacketType::Initial, dcid, scid, 1200 - header - 2)
}

/// A short header packet with `dcid` and a packet number and payload.
pub(super) fn short(dcid: &[u8], rest: usize) -> Vec<u8> {
    let mut packet = vec![FIXED_BIT | 0x01];
    packet.extend(dcid);
    packet.extend(std::iter::repeat_n(0x3c, rest));
    let mut input = packet.as_slice();
    let header = read_short_header(&mut input, dcid.len() as u8).unwrap();
    assert_eq!(header.dcid().as_bytes(), dcid);
    packet
}

/// A Version Negotiation packet offering version 1.
pub(super) fn version_negotiation(dcid: &[u8], scid: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x80 | 0x3f];
    packet.extend(Version::NEGOTIATION.to_be_bytes());
    packet.push(u8::try_from(dcid.len()).unwrap());
    packet.extend(dcid);
    packet.push(u8::try_from(scid.len()).unwrap());
    packet.extend(scid);
    packet.extend(v1::VERSION.to_be_bytes());
    packet
}

/// A long header of another version.
pub(super) fn other_version(version: Version, dcid: &[u8]) -> Vec<u8> {
    let mut packet = vec![0xc0];
    packet.extend(version.to_be_bytes());
    packet.push(u8::try_from(dcid.len()).unwrap());
    packet.extend(dcid);
    packet.push(0);
    packet.extend([0; 32]);
    packet
}

/// How a [`Recorder`] judges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Judging {
    Reject,
    Accept,
}

/// The candidate of a routing domain of the tests.
pub(super) type Candidate = DatagramClaimCandidate<Datagram, Local, Handoff>;

/// What a [`Recorder`] keeps of one delivery: its own copy of the datagram,
/// as a receiver's storage would, and the candidate.
pub(super) struct Delivery {
    pub(super) datagram: Datagram,
    pub(super) candidate: Candidate,
}

impl Delivery {
    pub(super) fn route_match(&self) -> &DatagramRouteMatchInfo<Local> {
        self.candidate.route_match()
    }
}

/// A deliverer that keeps every delivery, together with the judgment its
/// receiver makes.
pub(super) struct Recorder {
    pub(super) label: u32,
    judging: Mutex<Judging>,
    claims: AtomicUsize,
    deliveries: Mutex<Vec<Delivery>>,
}

impl Recorder {
    pub(super) fn new(label: u32, judging: Judging) -> Arc<Self> {
        Arc::new(Self {
            label,
            judging: Mutex::new(judging),
            claims: AtomicUsize::new(0),
            deliveries: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn judge_with(&self, judging: Judging) {
        *self.judging.lock().unwrap() = judging;
    }

    pub(super) fn claim_calls(&self) -> usize {
        self.claims.load(Ordering::SeqCst)
    }

    pub(super) fn delivery_count(&self) -> usize {
        self.deliveries.lock().unwrap().len()
    }

    /// Whether the candidate of the latest delivery still has a say in the
    /// reflow; `None` when nothing was delivered.
    pub(super) fn last_undecided(&self) -> Option<bool> {
        self.deliveries
            .lock()
            .unwrap()
            .last()
            .map(|delivery| delivery.candidate.undecided())
    }

    pub(super) fn take(&self) -> Vec<Delivery> {
        std::mem::take(&mut self.deliveries.lock().unwrap())
    }

    /// The interpretations of the deliveries received so far.
    pub(super) fn interpretations(&self) -> Vec<FirstPacketInterpretation> {
        self.deliveries
            .lock()
            .unwrap()
            .iter()
            .map(|delivery| delivery.route_match().interpretation())
            .collect()
    }

    /// The judgment of this recorder's receiver: counts the call and decides
    /// by the current mode whether it wants the datagram.
    pub(super) fn judge(&self, _datagram: &Datagram) -> bool {
        self.claims.fetch_add(1, Ordering::SeqCst);
        *self.judging.lock().unwrap() == Judging::Accept
    }

    /// Judges every delivery with [`judge`](Self::judge): claims the ones it
    /// wants, returning their copies, and drops the others.
    pub(super) fn settle(&self) -> Vec<Datagram> {
        let mut owned = Vec::new();
        for Delivery {
            datagram,
            candidate,
        } in self.take()
        {
            if self.judge(&datagram) {
                candidate.claim();
                owned.push(datagram);
            }
        }
        owned
    }
}

impl DatagramDeliverer<Datagram, TestLink> for Recorder {
    type Handoff = Handoff;

    fn deliver(&self, datagram: &ReceivedDatagram<&[u8], TestLink>, candidate: Candidate) {
        self.deliveries.lock().unwrap().push(Delivery {
            datagram: owned(datagram),
            candidate,
        });
    }
}

/// A copy of a lent datagram that owns its bytes.
pub(super) fn owned<L: Link>(
    datagram: &ReceivedDatagram<&[u8], L>,
) -> ReceivedDatagram<Vec<u8>, L> {
    ReceivedDatagram::new(datagram.payload().to_vec(), datagram.arrival().clone())
}

/// Registers `recorder` under `association` for every form of version 1.
pub(super) fn register(
    index: &Index,
    association: MatchAssociation<Local>,
    recorder: &Arc<Recorder>,
) -> Registration {
    register_forms(index, association, PacketForms::ALL, recorder)
}

pub(super) fn register_forms(
    index: &Index,
    association: MatchAssociation<Local>,
    forms: PacketForms,
    recorder: &Arc<Recorder>,
) -> Registration {
    index.register(
        RouteMatcher::new(association, forms, VERSION),
        Arc::clone(recorder) as Arc<Target>,
    )
}

/// The receiver of a newly published Initial entry.
pub(super) struct Accepted {
    pub(super) registration: Registration,
    pub(super) datagram: Datagram,
    pub(super) initial: RecognizedInitial<Local>,
    pub(super) deliverer: Arc<Recorder>,
}

/// Records what the receiver received; a hook may run before it records.
pub(super) struct TestReceiver {
    deliverer: Arc<Recorder>,
    accepted: Arc<Mutex<Vec<Accepted>>>,
    #[allow(clippy::type_complexity)]
    before: Option<Box<dyn FnOnce(&Arc<Recorder>)>>,
}

impl InitialDatagramReceiver<Vec<u8>, TestLink, Index> for TestReceiver {
    fn receive_first(
        self,
        registration: Registration,
        datagram: Datagram,
        initial: RecognizedInitial<Local>,
    ) {
        if let Some(before) = self.before {
            before(&self.deliverer);
        }
        self.accepted.lock().unwrap().push(Accepted {
            registration,
            datagram,
            initial,
            deliverer: self.deliverer,
        });
    }
}

/// Prepares a [`Recorder`] per accepted Initial.
#[derive(Clone)]
pub(super) struct Factory {
    shared: Arc<FactoryShared>,
}

pub(super) struct FactoryShared {
    pub(super) accepted: Arc<Mutex<Vec<Accepted>>>,
    pub(super) prepared: AtomicUsize,
    pub(super) can_prepare: Mutex<bool>,
    pub(super) judging: Mutex<Judging>,
    #[allow(clippy::type_complexity)]
    pub(super) during_prepare: Mutex<Option<Box<dyn FnOnce()>>>,
    #[allow(clippy::type_complexity)]
    pub(super) before_receive: Mutex<Option<Box<dyn FnOnce(&Arc<Recorder>)>>>,
}

impl Factory {
    pub(super) fn new() -> Self {
        Self {
            shared: Arc::new(FactoryShared {
                accepted: Arc::default(),
                prepared: AtomicUsize::new(0),
                can_prepare: Mutex::new(true),
                judging: Mutex::new(Judging::Reject),
                during_prepare: Mutex::new(None),
                before_receive: Mutex::new(None),
            }),
        }
    }

    pub(super) fn shared(&self) -> &FactoryShared {
        &self.shared
    }

    pub(super) fn take_accepted(&self) -> Vec<Accepted> {
        std::mem::take(&mut self.shared.accepted.lock().unwrap())
    }

    pub(super) fn accepted_count(&self) -> usize {
        self.shared.accepted.lock().unwrap().len()
    }
}

impl InitialReceiverFactory<Vec<u8>, TestLink, Index> for Factory {
    type Receiver = TestReceiver;

    fn admits(
        &self,
        _initial: &RecognizedInitial<Local>,
        datagram: &ReceivedDatagram<&[u8], TestLink>,
    ) -> bool {
        datagram.payload().len() >= 1200
    }

    fn prepare(
        &self,
        _initial: &RecognizedInitial<Local>,
    ) -> Option<PreparedReceiver<Target, TestReceiver>> {
        // Taken out first: the hook may prepare again.
        let during = self.shared.during_prepare.lock().unwrap().take();
        if let Some(during) = during {
            during();
        }
        if !*self.shared.can_prepare.lock().unwrap() {
            return None;
        }
        let label =
            1000 + u32::try_from(self.shared.prepared.fetch_add(1, Ordering::SeqCst)).unwrap();
        let deliverer = Recorder::new(label, *self.shared.judging.lock().unwrap());
        let receiver = TestReceiver {
            deliverer: Arc::clone(&deliverer),
            accepted: Arc::clone(&self.shared.accepted),
            before: self.shared.before_receive.lock().unwrap().take(),
        };
        Some(PreparedReceiver::new(deliverer as Arc<Target>, receiver))
    }
}

/// Records datagrams of unsupported versions.
#[derive(Clone, Default)]
pub(super) struct VersionProbe(pub(super) Arc<Mutex<Vec<Version>>>);

impl VersionService<Vec<u8>, TestLink> for VersionProbe {
    fn unsupported_version(&self, version: Version, _datagram: Datagram) {
        self.0.lock().unwrap().push(version);
    }
}

/// Records the payloads of unclaimed short header datagrams.
#[derive(Clone, Default)]
pub(super) struct UnclaimedShortProbe(pub(super) Arc<Mutex<Vec<Vec<u8>>>>);

impl StatelessResetService<Vec<u8>, TestLink> for UnclaimedShortProbe {
    fn unclaimed_short_header(&self, datagram: Datagram) {
        self.0.lock().unwrap().push(datagram.payload().clone());
    }
}

/// Counts the stateless resets it receives.
#[derive(Clone, Default)]
pub(super) struct ResetProbe(pub(super) Arc<AtomicUsize>);

impl StatelessResetTarget for ResetProbe {
    fn stateless_reset_received(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// A complete routing domain for tests.
pub(super) struct Domain {
    pub(super) router: Arc<Router>,
    pub(super) reflow: RefCellItemQueue<Work>,
    pub(super) factory: Factory,
    pub(super) resets: Resets,
    pub(super) versions: VersionProbe,
    pub(super) unclaimed: UnclaimedShortProbe,
}

impl Domain {
    pub(super) fn new(short_lengths: &[usize]) -> Self {
        let reflow = RefCellItemQueue::new(NonZeroUsize::new(16).unwrap()).unwrap();
        let factory = Factory::new();
        let resets = Resets::new();
        let versions = VersionProbe::default();
        let unclaimed = UnclaimedShortProbe::default();
        let router = Arc::new(
            DatagramRouter::new(Index::new(), lengths(short_lengths))
                .with_stateless_reset(resets.clone())
                .with_version_service(versions.clone())
                .with_initial_acceptance(InitialAcceptance::new(
                    factory.clone(),
                    Arc::new(reflow.poster()),
                ))
                .with_stateless_reset_service(unclaimed.clone()),
        );
        Self {
            router,
            reflow,
            factory,
            resets,
            versions,
            unclaimed,
        }
    }

    pub(super) fn index(&self) -> &Index {
        self.router.index()
    }

    pub(super) fn route(&self, bytes: Vec<u8>, link: &TestLink) {
        self.router.route(lent(&datagram(bytes, link)));
    }

    /// Takes the next reflow work, if any.
    pub(super) fn next_work(&mut self) -> Option<Work> {
        self.reflow.try_recv()
    }

    /// Resumes reflow work until none is queued; returns how many rounds ran.
    /// Each round runs on this stack only after the previous one returned.
    pub(super) fn drain(&mut self) -> usize {
        let mut rounds = 0;
        while let Some(work) = self.reflow.try_recv() {
            self.router.resume(work);
            rounds += 1;
        }
        rounds
    }
}
