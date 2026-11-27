//! Record only the prefix of a sealed batch accepted by the link.

use std::num::NonZeroUsize;

use bytes::Bytes;
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind},
    capability::{Contribute, DispatchRun, PartContribution},
    need::{Pos, Ref, View},
    structure::Share,
};
use sakuya_connection::{
    feedback::{FeedbackSummaryOf, FrameFeedback, InjectSummary, SummaryFeedback},
    frame_source::FrameSourceKinds,
    part::{ConnectionPart, DriverPart},
    send_strategy::SendIntentPart,
    start::PartStart,
    v1::{
        amplification::{AntiAmplification, AntiAmplificationFactor},
        datagram_batch::UnchargedCongestion,
        feedback::ProbePingSummary,
        keys::InitialKeys,
        recovery::LinkPathCongestionState,
        sending::{
            DatagramAcceptance, DatagramBatchOf,
            accepted_driver::{AcceptDatagrams, accept_datagrams},
            handover_driver::{HandoverBatchExt, SendLoopNeeds},
        },
        spaces::{PathSendJournals, SendJournalsOf},
    },
};
use sakuya_link::SendAcceptance;
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind::{self, Initial},
    send_journals::{SendJournals, SentPacketState},
};
use sakuya_wire_v1::{
    frame::{ping::PingFrame, write::InFlightClass},
    packet_number::PacketNumber,
    role::Role,
};

use super::*;
use crate::watch;

type ProtocolParts = HList![v1::Part, watch::Part];
type Root = Connection<RecordingChoices, ProtocolParts>;
type Path = LogicalPath<RecordingChoices, ProtocolParts>;
type LinkNode = LinkPath<RecordingChoices, ProtocolParts>;
type Batch = DatagramBatchOf<RecordingChoices, ProtocolParts, ()>;
type Summary = FeedbackSummaryOf<RecordingChoices, ProtocolParts>;
type Journals = PathSendJournals<SendJournalsOf<RecordingChoices, ProtocolParts>>;
const MTU: usize = 1200;

type V1Summary =
    <<v1::Part as SendIntentPart>::FrameSources as FrameSourceKinds>::Summaries<Duration>;
type V1Part = DriverPart<v1::Part, RecordingChoices, ProtocolParts>;
pub(super) struct SendChoices;
type Parts = DriverPartsOf<RecordingChoices, ProtocolParts, SendChoices>;
type Contributions = HList![PartContribution<V1Part, FrameFeedback, ObserveLoss>];
nitori_driver::composition!(impl for SendChoices: Root, Parts, TestClock, ConnectionPriority, Contributions);

impl PartStart<RecordingChoices, ProtocolParts> for watch::Part {}

impl<L> ConnectionPart<RecordingChoices, ProtocolParts, L> for watch::Part {
    type Args = ();
    type Shares = HList![Share<LinkNode, HNil, HList![SendTestBatch]>];
}

thread_local! {
    static BATCH: RefCell<Option<Batch>> = const { RefCell::new(None) };
    static REMAINING: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    static LOSSES: RefCell<Vec<(Duration, PacketNumberSpaceKind)>> = const { RefCell::new(Vec::new()) };
}

#[call]
pub async fn send_test_batch<W>(host: &mut impl LentAccess<Family = W>)
where
    W: CallFamily<Q = SendChoices, K = LinkNode, C = SendTestBatch>,
{
    let mut batch = BATCH.with_borrow_mut(|batch| batch.take().expect("a sealed batch is ready"));
    while !batch.is_empty() {
        let before = batch.len();
        host.handover_batch::<(), (), HNil>(&mut batch, None).await;
        assert!(
            batch.len() < before,
            "each test handover settles a datagram"
        );
        REMAINING.with_borrow_mut(|remaining| remaining.push(batch.len()));
    }
}

impl CallKind<SendChoices, LinkNode> for SendTestBatch {
    type Needs = SendLoopNeeds<RecordingChoices, ProtocolParts, SendChoices, HNil>;
    type Op = Self;

    fn start(_: &mut LinkPathStart<TestLink, Duration>) -> Self {
        Self::new()
    }
}

pub(super) struct ObserveLoss;

impl Contribute<FrameFeedback> for ObserveLoss {
    type Needs = HNil;
    type Piece<'t> = Self;

    fn assemble<'t, I: Pos>(_: View<'t, Self::Needs, I>) -> Self::Piece<'t> {
        Self
    }
}

impl
    DispatchRun<
        FrameFeedback,
        SummaryFeedback<'_, V1Summary>,
        (Duration, PacketNumberSpaceKind),
        (),
    > for ObserveLoss
{
    fn dispatch_run(
        &mut self,
        feedback: SummaryFeedback<'_, V1Summary>,
        facts: (Duration, PacketNumberSpaceKind),
    ) {
        use frunk_core::coproduct::Coproduct::{Inl, Inr};
        if matches!(
            feedback,
            SummaryFeedback::Lost(Inr(Inr(Inl(ProbePingSummary))))
        ) {
            LOSSES.with_borrow_mut(|lost| lost.push(facts));
        }
    }
}

fn sealed_batch(
    count: NonZeroUsize,
) -> (
    Driver<SendChoices>,
    KeyAddress<Root, LinkNode>,
    TestLinkId,
    Batch,
) {
    common::reset_links();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let (start, args) = args::<RecordingChoices, ProtocolParts>(
        HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::Validated,
        server_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&SERVER_CID, 0x5e),
    )
    .into_driver_inputs();
    let mut driver = Driver::<SendChoices>::new(
        TestClock,
        hlist![start, ()],
        hlist![args, (), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let link = link();
    let link_path = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
    );
    driver
        .operate::<Root, HList![Requests<NodeRequest<Root, Root>>], _, _, _>(
            &root,
            |hlist_pat![requests]| {
                requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddLogicalPath(SoleLogicalPath),
                ));
                requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddLinkPath {
                        path: SoleLogicalPath,
                        link: link.clone(),
                        start: LinkPathStart {
                            link: Some(TestLink(link.clone())),
                            role: LinkPathRole::Candidate,
                            peer_switched_local_id: false,
                        },
                    },
                ));
            },
        )
        .unwrap()
        .unwrap();

    let mut batch = Batch::new(count);
    driver
        .operate::<Path, HList![Mut<Journals>, Ref<InitialKeys<RingBackend>>], _, _, _>(
            &path,
            |hlist_pat![journals, keys]| {
                let mut controller = UnchargedCongestion::new();
                let mut congestion = LinkPathCongestionState::new();
                let mut amplification = AntiAmplification::new(AntiAmplificationFactor::MAX);
                amplification.received(MTU);
                let journals = journals.journals_mut().get_mut(Initial).unwrap();
                let scid = cid(&SERVER_CID);
                for _ in 0..count.get() {
                    let mut datagram = batch.start_uncharged_datagram(
                        ms(0),
                        cid(&CLIENT_DCID),
                        Role::Server,
                        scid.length(),
                        MTU,
                        &mut congestion,
                        &mut controller,
                        &mut amplification,
                        (),
                    );
                    {
                        let mut packet = datagram
                            .start_initial_packet(
                                journals.start_attempt(link.clone()),
                                keys.send().unwrap(),
                                None,
                                scid,
                                Bytes::new(),
                            )
                            .unwrap()
                            .open::<InFlightClass>();
                        packet
                            .write_frame(PingFrame, Summary::inject_summary(ProbePingSummary))
                            .unwrap();
                        // Dropping the packet writer seals the last packet.
                    }
                    assert!(datagram.finish().is_some());
                }
            },
        )
        .unwrap()
        .unwrap();

    (driver, link_path, link, batch)
}

#[test]
fn a_partial_send_receipt_records_only_the_accepted_initial_datagram() {
    let (mut driver, link_path, link, mut batch) = sealed_batch(NonZeroUsize::new(2).unwrap());
    let root = KeyAddress::<Root, Root>::here();
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let accepted = |driver: &mut Driver<SendChoices>| {
        driver
            .operate::<Root, Ref<DatagramAcceptance>, _, _, _>(&root, |accepted| *accepted)
            .unwrap()
            .unwrap()
    };
    let take_sent = |driver: &mut Driver<SendChoices>| {
        driver
            .operate::<Path, Mut<Journals>, _, _, _>(&path, |journals| {
                let journals = journals.journals_mut().get_mut(Initial).unwrap();
                journals
                    .take_acknowledged(&(PacketNumber::ZERO..=PacketNumber::new(1).unwrap()))
                    .map(|record| {
                        let SentPacketState::Sent(at) = record.state else {
                            panic!("the accepted packet has a send time");
                        };
                        assert_eq!(record.link_path, link);
                        (record.number, at)
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap()
            .unwrap()
    };
    let accept = |driver: &mut Driver<SendChoices>, batch: &mut Batch, at| {
        advance_to(at);
        driver
            .operate::<LinkNode, AcceptDatagrams<RecordingChoices, ProtocolParts>, _, _, _>(
                &link_path,
                |needs| {
                    accept_datagrams::<RecordingChoices, ProtocolParts, (), (), _>(
                        needs,
                        batch,
                        SendAcceptance {
                            count: NonZeroUsize::MIN,
                            at,
                        },
                        at,
                        Some(MTU),
                    )
                },
            )
            .unwrap()
            .unwrap();
    };

    assert_eq!(batch.len(), 2);
    assert_eq!(accepted(&mut driver), DatagramAcceptance::NoneAccepted);
    assert!(take_sent(&mut driver).is_empty());
    accept(&mut driver, &mut batch, ms(10));
    assert_eq!(batch.len(), 1);
    assert_eq!(accepted(&mut driver), DatagramAcceptance::Accepted);
    assert_eq!(take_sent(&mut driver), [(PacketNumber::ZERO, ms(10))]);

    accept(&mut driver, &mut batch, ms(11));
    assert!(batch.is_empty());
    assert_eq!(
        take_sent(&mut driver),
        [(PacketNumber::new(1).unwrap(), ms(11))]
    );
}

#[test]
fn the_native_sender_waits_for_the_link_and_settles_each_batch_prefix() {
    let (mut driver, _, link, batch) = sealed_batch(NonZeroUsize::new(3).unwrap());
    let payloads: Vec<_> = batch
        .outgoing()
        .iter()
        .map(|datagram| datagram.payload.clone())
        .collect();
    BATCH.with_borrow_mut(|slot| assert!(slot.replace(batch).is_none()));
    REMAINING.with_borrow_mut(Vec::clear);
    LOSSES.with_borrow_mut(Vec::clear);
    common::plan_sends([
        common::SendOutcome::Hold(1),
        common::SendOutcome::GiveUp,
        common::SendOutcome::Accept(1),
    ]);

    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let records = |driver: &mut Driver<SendChoices>| {
        driver
            .operate::<Path, Mut<Journals>, _, _, _>(&path, |journals| {
                let initial = journals.journals_mut().get_mut(Initial).unwrap();
                initial
                    .take_acknowledged(&(PacketNumber::ZERO..=PacketNumber::new(2).unwrap()))
                    .map(|record| {
                        assert_eq!(record.link_path, link);
                        (record.number.get(), record.state)
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap()
            .unwrap()
    };

    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    assert!(records(&mut driver).is_empty());
    assert!(common::take_sent().is_empty());
    REMAINING.with_borrow(|remaining| assert!(remaining.is_empty()));

    let at = ms(10);
    advance_to(at);
    common::release_held_send();
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(
        common::take_sent(),
        [(at, payloads[0].clone()), (at, payloads[2].clone())]
    );
    assert_eq!(common::take_given_up(), [payloads[1].clone()]);
    REMAINING.with_borrow(|remaining| assert_eq!(remaining, &[2, 1, 0]));
    LOSSES.with_borrow(|losses| assert_eq!(losses, &[(at, Initial)]));
    let observed = records(&mut driver);
    assert!(matches!(observed.as_slice(), [
        (0, SentPacketState::Sent(first)),
        (1, SentPacketState::Lost { sent_at: None, .. }),
        (2, SentPacketState::Sent(last)),
    ] if *first == at && *last == at));
}
