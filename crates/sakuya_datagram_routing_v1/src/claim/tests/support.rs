//! Shared fixtures: a test link, a deliverer that keeps its candidates, a
//! handoff that collects reflow copies, and routing one datagram

use std::future::Pending;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use sakuya_link::{
    ArrivalFacts, BindingId, Link, LinkId, MIN_DATAGRAM_SIZE, OutgoingDatagram, ReceivedDatagram,
    SendAcceptance,
};
use sakuya_wire_v1::connection_id::ConnectionIdLength;

use crate::claim::candidate::DatagramClaimCandidate;
use crate::claim::deliverer::DatagramDeliverer;
use crate::claim::erased::SendDatagramDeliverer;
use crate::claim::finish::UnclaimedHandoff;
use crate::claim::group::{PreparedClaim, dispatch_claim, prepare_claim};
use crate::claim::route_match::DatagramRouteMatchInfo;
use crate::claim::shared::{ClaimCore, DatagramFinishPolicy};
use crate::route::association::MatchAssociation;
use crate::route::interpretation::FirstPacketInterpretation;

/// This side's end of the test link.
pub(super) type Local = u32;

/// A link of the tests: only its identity is read, and its uses counted. It
/// never reads ECN, and its sends never complete.
#[derive(Clone, Debug)]
pub(super) struct TestLink<Uses = Arc<()>> {
    id: LinkId<Local, u32>,
    uses: Uses,
}

impl TestLink {
    /// Counts the uses left of the link, without being one.
    pub(super) fn uses(&self) -> Weak<()> {
        Arc::downgrade(&self.uses)
    }
}

impl<Uses: Clone> Link for TestLink<Uses> {
    type Local = Local;
    type Peer = u32;
    type LentPayload<'a>
        = Box<[u8]>
    where
        Self: 'a;
    type Instant = Duration;
    type MaxDatagramSizeError = !;
    type SendError = !;
    type RecvError = !;
    type Recv<'a>
        = Pending<Result<ReceivedDatagram<Box<[u8]>, Self>, !>>
    where
        Self: 'a;
    type Ended = Pending<!>;
    type Send<'a> = Pending<Result<SendAcceptance<Duration>, !>>;
    type MaxDatagramSizeChanged = Pending<()>;

    fn id(&self) -> &LinkId<Local, u32> {
        &self.id
    }

    fn may_mark_ecn(&self) -> bool {
        false
    }

    fn max_datagram_size(&self) -> Result<usize, !> {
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

/// The link datagrams of the tests arrive on.
pub(super) fn link() -> TestLink {
    link_with_uses(Arc::new(()))
}

/// A link whose handle can observe cloning and dropping.
pub(super) fn link_with_uses<Uses: Clone + 'static>(uses: Uses) -> TestLink<Uses> {
    TestLink {
        id: LinkId::new::<TestLink<Uses>>(7, 9, &BindingId::new()),
        uses,
    }
}

/// `bytes` as they arrived on [`link`].
pub(super) fn arrived(bytes: &[u8]) -> ReceivedDatagram<&[u8], TestLink> {
    ReceivedDatagram::new(bytes, ArrivalFacts::new(link(), Duration::ZERO, None))
}

/// The owned copy a handoff takes over: the bytes, counting how often such
/// a copy is dropped.
#[derive(Debug)]
pub(super) struct Reflowed {
    pub(super) bytes: Vec<u8>,
    drops: Arc<AtomicUsize>,
}

impl Drop for Reflowed {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

/// Collects the reflow copies handed off under the on-unclaimed policy,
/// and counts how many copies were made and dropped.
#[derive(Clone, Default)]
pub(super) struct UnclaimedSink {
    handed: Arc<Mutex<Vec<Reflowed>>>,
    made: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
    /// Whether the handoff declines the copies it is asked about.
    declining: Arc<AtomicBool>,
    /// The lengths of the copies it was asked about.
    asked: Arc<Mutex<Vec<usize>>>,
    /// How often it was told that a copy it declined was not claimed.
    refused: Arc<AtomicUsize>,
}

impl UnclaimedHandoff<Reflowed> for UnclaimedSink {
    fn admit_copy(&mut self, len: usize) -> bool {
        self.asked.lock().unwrap().push(len);
        !self.declining.load(Ordering::SeqCst)
    }

    fn hand_off(self, datagram: Reflowed) {
        self.handed.lock().unwrap().push(datagram);
    }

    fn copy_refused(self) {
        self.refused.fetch_add(1, Ordering::SeqCst);
    }
}

impl UnclaimedSink {
    pub(super) fn policy(&self) -> DatagramFinishPolicy<Self> {
        DatagramFinishPolicy::OnUnclaimed(self.clone())
    }

    /// How many reflow copies were handed off.
    pub(super) fn handed(&self) -> usize {
        self.handed.lock().unwrap().len()
    }

    /// The reflow copies handed off so far.
    pub(super) fn take(&self) -> Vec<Reflowed> {
        std::mem::take(&mut self.handed.lock().unwrap())
    }

    /// Makes the handoff decline, or admit again, the copies it is asked
    /// about from now on.
    pub(super) fn decline_copies(&self, declining: bool) {
        self.declining.store(declining, Ordering::SeqCst);
    }

    /// The lengths of the copies the handoff was asked to admit.
    pub(super) fn asked(&self) -> Vec<usize> {
        self.asked.lock().unwrap().clone()
    }

    /// How often the handoff was told that a datagram whose copy it declined
    /// was not claimed.
    pub(super) fn refused(&self) -> usize {
        self.refused.load(Ordering::SeqCst)
    }

    /// How many reflow copies were made.
    pub(super) fn made(&self) -> usize {
        self.made.load(Ordering::SeqCst)
    }

    /// How many reflow copies were dropped, handed off or not.
    pub(super) fn dropped(&self) -> usize {
        self.drops.load(Ordering::SeqCst)
    }

    /// Makes the reflow copy of `datagram`, counting it.
    pub(super) fn reflow(&self, datagram: &ReceivedDatagram<&[u8], TestLink>) -> Reflowed {
        self.made.fetch_add(1, Ordering::SeqCst);
        Reflowed {
            bytes: datagram.payload().to_vec(),
            drops: Arc::clone(&self.drops),
        }
    }
}

/// What every probe's candidate is.
pub(super) type Candidate = DatagramClaimCandidate<Reflowed, Local, UnclaimedSink>;

/// The size of a block of the receive areas.
pub(super) const BLOCK: usize = 16 * 1024;

/// What a record of a receive area counts besides its bytes: its arrival
/// facts, candidate, original quota charge and length.
pub(super) const RECORD: usize = size_of::<(ArrivalFacts<TestLink>, Candidate, usize, usize)>();

/// What an undecided candidate of an on-unclaimed group adds to its record:
/// the shared core.
pub(super) const CORE: usize = ClaimCore::<Reflowed, UnclaimedSink>::ALLOCATED_BYTES;

/// A block with a single record in it.
pub(super) const ONE: usize = BLOCK + RECORD;

/// A deliverer that keeps its own copy of every datagram with its
/// candidate, as a receiver's storage would.
#[derive(Default)]
pub(super) struct Probe {
    kept: Mutex<Vec<(Vec<u8>, Candidate)>>,
}

impl Probe {
    pub(super) fn new() -> Arc<Self> {
        Arc::default()
    }

    /// Takes the single copy and candidate this probe received.
    pub(super) fn take(&self) -> (Vec<u8>, Candidate) {
        let mut kept = self.kept.lock().unwrap();
        assert_eq!(kept.len(), 1, "expected exactly one delivery");
        kept.pop().unwrap()
    }

    /// Takes the single candidate this probe received.
    pub(super) fn candidate(&self) -> Candidate {
        self.take().1
    }

    pub(super) fn delivered(&self) -> usize {
        self.kept.lock().unwrap().len()
    }
}

impl DatagramDeliverer<Reflowed, TestLink> for Probe {
    type Handoff = UnclaimedSink;

    fn deliver(&self, datagram: &ReceivedDatagram<&[u8], TestLink>, candidate: Candidate) {
        self.kept
            .lock()
            .unwrap()
            .push((datagram.payload().to_vec(), candidate));
    }
}

/// Match information for a candidate; the claim mechanism does not read it.
pub(super) fn route_info() -> DatagramRouteMatchInfo<Local> {
    DatagramRouteMatchInfo::new(
        MatchAssociation::ZeroCid(7),
        FirstPacketInterpretation::Short {
            fixed_bit: true,
            dcid_len: ConnectionIdLength::ZERO,
        },
    )
}

pub(super) type Target = dyn SendDatagramDeliverer<Reflowed, TestLink, UnclaimedSink>;

/// Prepares the candidate set of `datagram` for `probes`, in order, with a
/// reflow copy counted by `sink`.
pub(super) fn prepare(
    datagram: &ReceivedDatagram<&[u8], TestLink>,
    sink: &UnclaimedSink,
    probes: &[&Arc<Probe>],
) -> PreparedClaim<Reflowed, TestLink, UnclaimedSink, Target> {
    prepare_claim(
        sink.clone(),
        datagram.payload().len(),
        || sink.reflow(datagram),
        entries(probes),
    )
}

fn entries(probes: &[&Arc<Probe>]) -> Vec<(Arc<Target>, DatagramRouteMatchInfo<Local>)> {
    probes
        .iter()
        .map(|probe| {
            let erased: Arc<Target> = Arc::clone(probe) as _;
            (erased, route_info())
        })
        .collect()
}

/// Dispatches `bytes` to `probes`, in order.
pub(super) fn route(
    bytes: &[u8],
    finish: DatagramFinishPolicy<UnclaimedSink>,
    sink: &UnclaimedSink,
    probes: &[&Arc<Probe>],
) {
    let datagram = arrived(bytes);
    dispatch_claim(
        &datagram,
        finish,
        || sink.reflow(&datagram),
        entries(probes),
    );
}
