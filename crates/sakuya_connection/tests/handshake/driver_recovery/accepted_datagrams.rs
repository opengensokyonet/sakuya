//! Record only the prefix of a sealed batch accepted by the link.

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use std::num::NonZeroUsize;

use bytes::Bytes;
use kasen_handshake::crypto_stream::CryptoLevel;
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, CallView, Declared},
    need::Cap,
};
use sakuya_connection::{
    frame_source::FrameSource,
    start::PartStart,
    v1::{
        amplification::{AntiAmplification, AntiAmplificationFactor},
        datagram_batch::UnchargedCongestion,
        recovery::LinkPathCongestionState,
        sending::{
            DatagramAcceptance, DatagramBatchOf,
            handover_driver::{HandoverBatchExt, WakePendingHandover},
        },
    },
};
use sakuya_link::SendAcceptance;
use sakuya_recovery_v1::{
    packet_number_space::PacketNumberSpaceKind::Initial,
    send_journals::{SendJournals, SentPacketState},
};
use sakuya_wire_v1::{frame::write::InFlightClass, packet_number::PacketNumber, role::Role};

use super::*;
use crate::watch;

type ProtocolParts = sakuya_wire::parts::List![v1::Part, watch::Part];
type Root = Connection<RecordingChoices, ProtocolParts>;
type Path = LogicalPath<RecordingChoices, ProtocolParts>;
type LinkNode = LinkPath<RecordingChoices, ProtocolParts>;
type Batch = DatagramBatchOf<RecordingChoices, ProtocolParts, ()>;
const MTU: usize = 1200;

pub struct SendChoices;
crate::native_composition::native_composition! {
    mod send_views for SendChoices, RecordingChoices, ProtocolParts;
    watch [watch::Part];
    watch_calls [SendTestBatch];

    operations {
        [SealTestInitial] on [kind::LogicalPath<Choices, Protocol>] needs [List![
            Mut<PathSendJournalsOf<Choices, Protocol>>,
            Ref<InitialKeySlot<InitialKeysOf<<Choices as StateMakerChoices>::Crypto, Protocol>>>,
            Under<DatagramAcceptance, Mut<CryptoSender<CryptoSendBufferOf<Choices>>>>,
        ]];
    }
}
use send_views::{LogicalPathView, RootView, RunLinkPathSend};

impl PartStart<RecordingChoices, ProtocolParts> for watch::Part {}
impl sakuya_connection::connection_driver::PartKeeps<RecordingChoices, ProtocolParts>
    for watch::Part
{
    type Remains = ();
}
impl<Q: nitori_driver::call::Composition>
    sakuya_connection::connection_driver::RetainPart<RecordingChoices, ProtocolParts, Q>
    for watch::Part
{
    fn retain(
        _: &mut nitori_driver::driver::Driver<Q>,
    ) -> sakuya_connection::connection_driver::Retained<()> {
        sakuya_connection::connection_driver::Retained::new()
    }
}

thread_local! {
    static BATCH: RefCell<Option<Batch>> = const { RefCell::new(None) };
    static REMAINING: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

#[call]
pub async fn send_test_batch<W>(host: &mut impl LentAccess<Family = W>)
where
    W: CallFamily<Q = SendChoices, K = LinkNode, C = SendTestBatch>,
    for<'a> CallView<'a, SendChoices, LinkNode, SendTestBatch, <W as CallFamily>::KP>:
        v1::sending::send_path::SendPathPhases<RecordingChoices, ProtocolParts, ()>
            + WakePendingHandover,
{
    let mut batch = BATCH.with_borrow_mut(|batch| batch.take().expect("a sealed batch is ready"));
    while !batch.is_empty() {
        let before = batch.len();
        // A server never accepts a Retry.
        host.handover_batch::<()>(&mut batch, false).await;
        assert!(
            batch.len() < before,
            "each test handover settles a datagram"
        );
        REMAINING.with_borrow_mut(|remaining| remaining.push(batch.len()));
    }
}

use send_views::SendPathCapability;

#[nitori_driver::export_needs]
impl CallKind<SendChoices, LinkNode> for SendTestBatch {
    type Needs = Cap<SendPathCapability>;
    type Plan = Declared<RunLinkPathSend>;
    type Op = Self;

    fn start(
        _: &mut sakuya_connection::kind::LinkPathBuildStartOf<RecordingChoices, ProtocolParts>,
    ) -> Self {
        Self::new()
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
        ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::Validated,
        server_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&SERVER_CID, 0x5e),
    )
    .into_driver_inputs();
    let sakuya_connection::kind::BeforeInitialPath {
        mut driver,
        initial,
    } = sakuya_connection::kind::driver_before_initial_path::<SendChoices, _, _>(
        TestClock,
        list![start, ()],
        list![args, (), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let path = Path::at(SoleLogicalPath);
    let link = link();
    let link_path = Path::below(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
    );
    driver
        .operate(&root, |RootView { requests, .. }| {
            requests.push(NodeRequest::new(
                root.clone(),
                initial.path.request(SoleLogicalPath),
            ));
            requests.push(NodeRequest::new(
                root.clone(),
                initial.link.request(
                    SoleLogicalPath,
                    link.clone(),
                    LinkPathStart {
                        link: TestLink(link.clone()),
                        role: sakuya_connection::role::LinkPathInitialRole::Candidate {
                            activate_on_validation: false,
                        },
                        peer_switched_local_id: false,
                        amplification_prepayment: 0,
                        validation: None,
                        peer_address_may_change: false,
                    },
                ),
            ));
        })
        .unwrap()
        .unwrap();

    let mut batch = Batch::new(count);
    driver
        .run_scoped::<Path, send_views::SealTestInitial, _>(
            &path,
            |nitori_hetero::list_pat![journals, keys, senders]| {
                let sender = senders.expect("the connection is open while sealing Initial packets");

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
                        let packet = datagram
                            .start_initial_packet(
                                journals.start_attempt(link.clone()),
                                keys.keys().send().unwrap(),
                                None,
                                scid,
                                Bytes::new(),
                            )
                            .unwrap()
                            .open::<InFlightClass>();
                        let _ = sender.write(Bytes::from_static(b"x")).unwrap();
                        drop(sender.supply::<_, _, _>(CryptoLevel::Initial, packet));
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
    let path = Path::at(SoleLogicalPath);
    let accepted = |driver: &mut Driver<SendChoices>| {
        driver
            .operate(&root, |view: RootView<'_>| {
                let accepted = ViewField::<decl::DatagramAcceptance>::into_field(view);
                *accepted
            })
            .unwrap()
            .unwrap()
    };
    let take_sent = |driver: &mut Driver<SendChoices>| {
        driver
            .operate(&path, |view: LogicalPathView<'_>| {
                let journals = ViewField::<
                    decl::PathSendJournalsOf<RecordingChoices, ProtocolParts>,
                >::into_field(view);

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
            .run_scoped::<LinkNode, RunLinkPathSend, _>(&link_path, |mut work| {
                work.accept_datagrams(
                    batch,
                    SendAcceptance {
                        count: NonZeroUsize::MIN,
                        at,
                    },
                    at,
                    Some(MTU),
                );
            })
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
    let (mut driver, _, link, mut batch) = sealed_batch(NonZeroUsize::new(3).unwrap());
    let payloads: Vec<_> = batch
        .outgoing()
        .iter()
        .map(|datagram| Bytes::copy_from_slice(datagram.payload))
        .collect();
    BATCH.with_borrow_mut(|slot| assert!(slot.replace(batch).is_none()));
    REMAINING.with_borrow_mut(Vec::clear);
    common::plan_sends([
        common::SendOutcome::Hold(1),
        common::SendOutcome::GiveUp,
        common::SendOutcome::Accept(1),
    ]);

    let path = Path::at(SoleLogicalPath);
    let records = |driver: &mut Driver<SendChoices>| {
        driver
            .operate(&path, |view: LogicalPathView<'_>| {
                let journals = ViewField::<
                    decl::PathSendJournalsOf<RecordingChoices, ProtocolParts>,
                >::into_field(view);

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

    let unsent_crypto = |driver: &mut Driver<SendChoices>| {
        driver
            .operate(
                &sakuya_connection::kind::Open::<RecordingChoices, ProtocolParts>::at(),
                |view: send_views::OpenView<'_>| {
                    let sender = ViewField::<
                        decl::CryptoSender<decl::CryptoSendBufferOf<RecordingChoices>>,
                    >::into_field(view);
                    sender.first_unsent(CryptoLevel::Initial)
                },
            )
            .unwrap()
            .unwrap()
    };
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    assert!(records(&mut driver).is_empty());
    assert!(common::take_sent().is_empty());
    REMAINING.with_borrow(|remaining| assert!(remaining.is_empty()));

    assert_eq!(unsent_crypto(&mut driver), None);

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
    assert_eq!(
        unsent_crypto(&mut driver),
        Some(sakuya_var_int::VarInt::from_u32(1))
    );
    let observed = records(&mut driver);
    assert!(matches!(observed.as_slice(), [
        (0, SentPacketState::Sent(first)),
        (1, SentPacketState::Lost { sent_at: None, .. }),
        (2, SentPacketState::Sent(last)),
    ] if *first == at && *last == at));
}

#[test]
fn a_pending_send_settles_after_the_open_node_ends_without_rearming_idle() {
    let (mut driver, _, link, mut batch) = sealed_batch(NonZeroUsize::MIN);
    let payload = Bytes::copy_from_slice(batch.outgoing()[0].payload);
    BATCH.with_borrow_mut(|slot| assert!(slot.replace(batch).is_none()));
    REMAINING.with_borrow_mut(Vec::clear);
    common::plan_sends([common::SendOutcome::Hold(1)]);
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(common::take_batch_sizes(), [1]);
    assert!(common::take_sent().is_empty());
    REMAINING.with_borrow(|remaining| assert!(remaining.is_empty()));

    let open = sakuya_connection::kind::Open::<RecordingChoices, ProtocolParts>::at();
    let idle = driver
        .operate(&open, |view: send_views::OpenView<'_>| {
            ViewField::<decl::IdleTimeout<Duration>>::waker(&view)
        })
        .unwrap()
        .unwrap();
    let root = KeyAddress::<Root, Root>::here();
    driver
        .operate(&root, |view: RootView<'_>| {
            assert_eq!(
                *ViewField::<decl::DatagramAcceptance>::field(&view),
                DatagramAcceptance::NoneAccepted
            );
            view.requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::test_end_open(),
            ));
        })
        .unwrap()
        .unwrap();
    assert_eq!(driver.operate(&open, |_| ()), Ok(None));

    let at = ms(10);
    advance_to(at);
    common::release_held_send();
    assert!(outer.poll(&mut driver).is_pending());
    assert!(common::take_batch_sizes().is_empty());
    assert_eq!(common::take_sent(), [(at, payload)]);
    REMAINING.with_borrow(|remaining| assert_eq!(remaining, &[0]));
    driver
        .operate(&root, |view: RootView<'_>| {
            assert_eq!(
                *ViewField::<decl::DatagramAcceptance>::field(&view),
                DatagramAcceptance::Accepted
            );
            let timers = ViewField::<decl::TimerTable<TestClock, ConnectionPriority>>::field(&view);
            assert_eq!(timers.get(&idle), None);
        })
        .unwrap()
        .unwrap();
    driver
        .operate(&Path::at(SoleLogicalPath), |view: LogicalPathView<'_>| {
            let journals =
                ViewField::<decl::PathSendJournalsOf<RecordingChoices, ProtocolParts>>::into_field(
                    view,
                );
            let mut records = journals
                .journals_mut()
                .get_mut(Initial)
                .unwrap()
                .take_acknowledged(&(PacketNumber::ZERO..=PacketNumber::ZERO));
            let record = records.next().expect("the receipt was recorded");
            assert_eq!(record.link_path, link);
            assert!(matches!(record.state, SentPacketState::Sent(sent) if sent == at));
            assert!(records.next().is_none());
        })
        .unwrap()
        .unwrap();
}

#[test]
fn a_batch_given_up_after_open_ends_still_records_the_unsent_packet() {
    let (mut driver, _, link, mut batch) = sealed_batch(NonZeroUsize::new(2).unwrap());
    let payloads: Vec<_> = batch
        .outgoing()
        .iter()
        .map(|datagram| Bytes::copy_from_slice(datagram.payload))
        .collect();
    BATCH.with_borrow_mut(|slot| assert!(slot.replace(batch).is_none()));
    REMAINING.with_borrow_mut(Vec::clear);
    common::plan_sends([common::SendOutcome::Hold(1), common::SendOutcome::GiveUp]);
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(common::take_batch_sizes(), [2]);
    assert!(common::take_sent().is_empty());

    driver
        .operate(&KeyAddress::here(), |view: RootView<'_>| {
            view.requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::test_end_open(),
            ));
        })
        .unwrap()
        .unwrap();
    let open = sakuya_connection::kind::Open::<RecordingChoices, ProtocolParts>::at();
    assert_eq!(driver.operate(&open, |_| ()), Ok(None));

    let at = ms(10);
    advance_to(at);
    common::release_held_send();
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(common::take_sent(), [(at, payloads[0].clone())]);
    assert_eq!(common::take_given_up(), [payloads[1].clone()]);
    REMAINING.with_borrow(|remaining| assert_eq!(remaining, &[1, 0]));
    driver
        .operate(&Path::at(SoleLogicalPath), |view: LogicalPathView<'_>| {
            let journals =
                ViewField::<decl::PathSendJournalsOf<RecordingChoices, ProtocolParts>>::into_field(
                    view,
                );
            let mut records = journals
                .journals_mut()
                .get_mut(Initial)
                .unwrap()
                .take_acknowledged(&(PacketNumber::ZERO..=PacketNumber::new(1).unwrap()));
            let accepted = records.next().expect("the accepted datagram");
            assert_eq!(accepted.link_path, link);
            assert!(matches!(accepted.state, SentPacketState::Sent(sent) if sent == at));
            let unsent = records.next().expect("the unaccepted datagram");
            assert_eq!(unsent.link_path, link);
            assert!(matches!(
                unsent.state,
                SentPacketState::Lost { sent_at: None, .. }
            ));
            assert!(records.next().is_none());
        })
        .unwrap()
        .unwrap();
}
