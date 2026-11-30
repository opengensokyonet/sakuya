use frunk_core::{hlist, hlist_pat};
use nitori_driver::{driver::Driver, need::Requests, request::NodeRequest, structure::KeyAddress};
use sakuya_connection::{
    kind::{
        Connection, ConnectionPriority, ConnectionRequest, LinkPath, LinkPathRequest,
        LinkPathStart, LogicalPath, Recovery, RecoveryStart,
    },
    share::SoleLogicalPath,
};

use common::TestLinkId;

use super::*;
use nitori_driver::{
    component::{ArgsOf, Build, Component, ComponentView, Part, PartList},
    id::Numbered,
    need::{Clock, Mut, Pos, Ref, View, WakerOf, Wakes},
    structure::Share,
};
use nitori_driver_timer::TimerTable;
use sakuya_connection::{
    part::{ConnectionPart, DriverPart},
    start::PartStart,
    v1::{
        handshake_done::ClientOnlyStart, pto::ProbeTimeout, recovery::LinkPathCongestionState,
        send::PendingProbePings,
    },
};

choices!(
    ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    common::events::RecordingEvents,
    common::ending::IntentEndingSendStrategy<I>
);

type ProtocolParts = HList![v1::Part, watch::Part];
type Root = Connection<ClientChoices, ProtocolParts>;
type Path = LogicalPath<ClientChoices, ProtocolParts>;
type LinkNode = LinkPath<ClientChoices, ProtocolParts>;
type RecoveryNode = Recovery<ClientChoices, ProtocolParts>;
type Timers = TimerTable<TestClock, ConnectionPriority>;
type Pto = ProbeTimeout<Duration>;
type InFlight = LinkPathCongestionState<Duration>;
type Probes = HList![Ref<InFlight>, Ref<PendingProbePings>];

#[derive(Numbered)]
struct Receive;
#[derive(Numbered)]
struct ReceivePart;

impl<L> Part<L> for ReceivePart {
    type Args = ();
    type Shares = HList![Share<RecoveryNode, HList![Receive]>];
}

impl<L: PartList<L>> Build<ReceivePart, L, RecoveryNode> for Receive {
    fn build<P: Pos>(_: &mut RecoveryStart, _: &(), _: &ArgsOf<L>, _: View<'_, HNil, P>) -> Self {
        Self
    }
}

impl<L: PartList<L>> Component<ReceivePart, L, RecoveryNode> for Receive {
    type Needs = HList![Mut<Pto>, Clock<TestClock>];

    fn wake<P: Pos>(hlist_pat![_, pto, clock]: ComponentView<'_, Self, Self::Needs, P>) {
        // A receive operation has moved the start of the current PTO.
        pto.set_anti_deadlock_since(Some(clock.now()));
    }
}

// The test observes the timer before the send path picks up the probes.
impl PartStart<ClientChoices, ProtocolParts> for watch::Part {}
impl<L> ConnectionPart<ClientChoices, ProtocolParts, L> for watch::Part {
    type Args = ();
}

type Parts = HList![
    DriverPart<v1::Part, ClientChoices, ProtocolParts>,
    DriverPart<watch::Part, ClientChoices, ProtocolParts>,
    ReceivePart,
    nitori_driver_timer::Part<DriverChoices>,
];
struct DriverChoices;
nitori_driver::composition!(impl for DriverChoices: Root, Parts, TestClock, ConnectionPriority);

#[cfg(feature = "test-util")]
#[path = "probe_timeout/zero_rtt_rejection.rs"]
mod zero_rtt_rejection;

type RecoveryAddress = KeyAddress<Root, RecoveryNode>;

fn client_with_recovery() -> (Driver<DriverChoices>, TestLinkId, RecoveryAddress) {
    common::reset_links();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&CLIENT_CID)]);
    let (start, args) = args::<ClientChoices, ProtocolParts>(
        HandshakeStart::new(client_engine(&tls_clock(), 1), MessageLimits::default()),
        ClientOnlyStart::new(
            bytes::Bytes::new(),
            common::TestTokenSink,
            ContinueOnRetry,
            (),
        ),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    let mut driver = Driver::<DriverChoices>::new(
        TestClock,
        hlist![start, ()],
        hlist![args, (), (), ()],
        ConnectionPriority::Normal,
    );
    let link = link();
    let path = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
    );
    let recovery = KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::below::<LinkNode, _, _>(
            link.clone(),
            KeyAddress::<LinkNode, LinkNode>::child::<RecoveryNode, _>(()),
        ),
    );
    type Add = HList![
        Requests<NodeRequest<Root, Root>>,
        Requests<NodeRequest<Root, LinkNode>>
    ];
    driver
        .operate::<Root, Add, _, _, _>(&KeyAddress::here(), |hlist_pat![root, link_path]| {
            root.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::AddLogicalPath(SoleLogicalPath),
            ));
            root.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::AddLinkPath {
                    path: SoleLogicalPath,
                    link: link.clone(),
                    start: LinkPathStart {
                        link: Some(TestLink(link.clone())),
                        role: LinkPathRole::Active,
                        peer_switched_local_id: false,
                    },
                },
            ));
            link_path.push(NodeRequest::new(
                path,
                LinkPathRequest::AddRecovery(RecoveryStart {
                    initial_rtt: Some(ms(10)),
                }),
            ));
        })
        .unwrap()
        .unwrap();

    (driver, link, recovery)
}

#[test]
fn a_queued_probe_timeout_rechecks_the_deadline_after_receive() {
    let (mut driver, _, recovery) = client_with_recovery();
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    type Read = HList![Ref<Pto>, Ref<Timers>, WakerOf<Pto>];
    let read = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate::<RecoveryNode, Read, _, _, _>(&recovery, |hlist_pat![pto, timers, waker]| {
                (pto.backoff(), timers.get(&waker))
            })
            .unwrap()
            .unwrap()
    };
    let probes = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate::<RecoveryNode, Probes, _, _, _>(&recovery, |hlist_pat![state, pings]| {
                (
                    state.probe_permits(),
                    pings.is_pending(
                        sakuya_recovery_v1::packet_number_space::PacketNumberSpaceKind::Initial,
                    ),
                )
            })
            .unwrap()
            .unwrap()
    };
    let (backoff, first) = read(&mut driver);
    assert_eq!(backoff, 0);
    let first = first.expect("the client's anti-deadlock PTO was armed");

    advance_to(first);
    type Wake = HList![
        Mut<Timers>,
        WakerOf<Pto>,
        WakerOf<Receive>,
        Wakes<ConnectionPriority>
    ];
    driver
        .operate::<RecoveryNode, Wake, _, _, _>(
            &recovery,
            |hlist_pat![timers, pto, receive, wakes]| {
                // The table has dispatched the first expiry.
                timers.clear(&pto);
                wakes.wake(&pto, ConnectionPriority::Timer);
                wakes.wake(&receive, ConnectionPriority::Receive);
            },
        )
        .unwrap()
        .unwrap();
    assert!(outer.poll(&mut driver).is_pending());
    let (backoff, reset) = read(&mut driver);
    assert_eq!(backoff, 0);
    let reset = reset.expect("the new deadline was armed");
    assert_eq!(reset, first + first);
    assert_eq!(probes(&mut driver), (0, false));

    advance_to(reset);
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(read(&mut driver), (1, Some(reset + first * 2)));
    assert_eq!(probes(&mut driver), (2, true));
}
