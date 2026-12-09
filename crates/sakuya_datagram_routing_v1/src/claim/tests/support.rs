//! Shared fixtures: a test link, a deliverer that keeps its candidates, a
//! handoff that collects reflow copies, and routing one datagram

use std::convert::Infallible;
use std::future::Pending;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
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
use crate::claim::group::{PreparedClaim, prepare_claim};
use crate::claim::route_match::DatagramRouteMatchInfo;
use crate::claim::shared::DatagramFinishPolicy;
use crate::route::association::MatchAssociation;
use crate::route::interpretation::FirstPacketInterpretation;

/// This side's end of the test link.
pub(super) type Local = u32;

/// A link of the tests: only its identity is read. It never reads ECN, and
/// its sends never complete.
#[derive(Clone, Debug)]
pub(super) struct TestLink(LinkId<Local, u32>);

impl Link for TestLink {
    type Local = Local;
    type Peer = u32;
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

    fn id(&self) -> &LinkId<Local, u32> {
        &self.0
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

/// The link datagrams of the tests arrive on.
pub(super) fn link() -> TestLink {
    TestLink(LinkId::new::<TestLink>(7, 9, &BindingId::new()))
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
}

impl UnclaimedHandoff<Reflowed> for UnclaimedSink {
    fn hand_off(self, datagram: Reflowed) {
        self.handed.lock().unwrap().push(datagram);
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
            dcid_len: ConnectionIdLength::ZERO,
        },
    )
}

pub(super) type Target = dyn SendDatagramDeliverer<Reflowed, TestLink, UnclaimedSink>;

/// Prepares the candidate set of `datagram` for `probes`, in order, with a
/// reflow copy counted by `sink`.
pub(super) fn prepare(
    datagram: &ReceivedDatagram<&[u8], TestLink>,
    finish: DatagramFinishPolicy<UnclaimedSink>,
    sink: &UnclaimedSink,
    probes: &[&Arc<Probe>],
) -> PreparedClaim<Reflowed, TestLink, UnclaimedSink, Target> {
    let entries = probes
        .iter()
        .map(|probe| {
            let erased: Arc<Target> = Arc::clone(probe) as _;
            (erased, route_info())
        })
        .collect::<Vec<_>>();
    prepare_claim(finish, || sink.reflow(datagram), entries)
}

/// Prepares and dispatches `bytes` to `probes`, in order.
pub(super) fn route(
    bytes: &[u8],
    finish: DatagramFinishPolicy<UnclaimedSink>,
    sink: &UnclaimedSink,
    probes: &[&Arc<Probe>],
) {
    let datagram = arrived(bytes);
    prepare(&datagram, finish, sink, probes).dispatch(&datagram);
}
