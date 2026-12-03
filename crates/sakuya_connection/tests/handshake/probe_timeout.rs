use nitori_driver::{driver::Driver, request::NodeRequest, structure::KeyAddress};
use nitori_hetero::{List, list, list::List0, list_pat};
use sakuya_connection::{
    clock::InstantOf,
    kind::{
        Connection, ConnectionPriority, ConnectionRequest, LinkPath, LinkPathRequest,
        LinkPathStart, LogicalPath, Recovery, RecoveryStart,
    },
    share::SoleLogicalPath,
};

use common::TestLinkId;

use super::*;
use nitori_driver::{
    component::{ArgsOf, Build, Component, Part, PartList},
    id::Numbered,
    need::{Clock, Mut, Pos, View},
    structure::Share,
};
use sakuya_connection::{
    part::{ConnectionPart, DriverPart},
    start::PartStart,
    v1::{handshake_done::ClientOnlyStart, pto::ProbeTimeout},
};

choices!(
    ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    common::events::RecordingEvents,
    common::ending::IntentEndingSendStrategy<I>
);

type ProtocolParts = sakuya_wire::parts::List![v1::Part, watch::Part];
type Root = Connection<ClientChoices, ProtocolParts>;
type Path = LogicalPath<ClientChoices, ProtocolParts>;
type LinkNode = LinkPath<ClientChoices, ProtocolParts>;
type RecoveryNode = Recovery<ClientChoices, ProtocolParts>;

#[derive(Numbered)]
struct Receive;
#[derive(Numbered)]
struct ReceivePart;
struct ReceiveOperation;

impl<L> Part<L> for ReceivePart {
    type Args = ();
    type Shares = List![Share<RecoveryNode, List![Receive], List0, List0>];
}

impl<L: PartList<L>> Build<ReceivePart, L, RecoveryNode> for Receive {
    type BuildNeeds = List0;

    fn build<P: Pos>(
        _: &mut <RecoveryNode as nitori_driver::structure::NodeKind>::Start,
        _: &(),
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        Self
    }
}

impl<L: PartList<L>> Component<ReceivePart, L, RecoveryNode> for Receive {
    type Needs = List![
        Mut<ProbeTimeout<InstantOf<ClientChoices>>>,
        Clock<TestClock>
    ];

    fn wake<P: Pos>(list_pat![pto, clock]: View<'_, Self::Needs, P>) {
        // A receive operation has moved the start of the current PTO.
        pto.set_anti_deadlock_since(Some(clock.now()));
    }
}

// The test observes the timer before the send path picks up the probes.
impl PartStart<ClientChoices, ProtocolParts> for watch::Part {}
impl<L> ConnectionPart<ClientChoices, ProtocolParts, L> for watch::Part {
    type Args = ();
}

type Parts = List![
    DriverPart<v1::Part, ClientChoices, ProtocolParts>,
    DriverPart<watch::Part, ClientChoices, ProtocolParts>,
    ReceivePart,
    nitori_driver_timer::Part<DriverChoices>,
];
struct DriverChoices;
struct RecoveryWithReceive;

impl RecoveryWithReceive {
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn from_fields<Rtt, Congestion, Pmtu, Flight, Ecn, Loss, Probe, CongestionTimer, LossTimer>(
        rtt: Rtt,
        congestion: Congestion,
        pmtu: Pmtu,
        flight: Flight,
        ecn: Ecn,
        loss: Loss,
        probe: Probe,
        congestion_timer: CongestionTimer,
        loss_timer: LossTimer,
    ) -> views::RecoveryStorage<
        Rtt,
        Congestion,
        Pmtu,
        Flight,
        Ecn,
        Loss,
        Probe,
        CongestionTimer,
        LossTimer,
        Receive,
    > {
        views::RecoveryStorage::from_fields(
            rtt,
            congestion,
            pmtu,
            flight,
            ecn,
            loss,
            probe,
            congestion_timer,
            loss_timer,
            Receive,
        )
    }
}
macro_rules! receive_share {
    (operations [$($callback:tt)+] ($($state:tt)*) ()) => {
        $($callback)+! {
            $($state)* => [
                call [ReceiveOperation] [ObserveReceiveLoan]
                    needs [<Receive as Component<
                        ReceivePart, nitori_driver::call::PartsOf<DriverChoices>, RecoveryNode,
                    >>::Needs]
                    on [RecoveryNode] from [RecoveryView<'a>] output [list] {
                        lend ReceiveFields {
                            mut probe_timeout: ProbeTimeout<InstantOf<ClientChoices>>,
                            ref clock: nitori_driver::need::LentClock<TestClock>,
                        }
                    }
                scoped reject_early_data [RejectTestEarlyData] [RejectTestEarlyDataLoan<'a>]
                    on [Root] {
                        phases { reject => [FireZeroRttRejected] }
                    }
            ]
        }
    };
    ([$($callback:tt)+] ($($state:tt)*) (recovery)) => {
        $($callback)+! { $($state)* => [receive: Receive] }
    };
    ([$($callback:tt)+] ($($state:tt)*) ($kind:ident)) => {
        $($callback)+! { $($state)* => [] }
    };
}

crate::native_composition::native_composition! {
    mod views for DriverChoices, ClientChoices, ProtocolParts, Parts;
    side client;
    protocol_empty [watch::Part];
    shares [[crate::native_composition::empty_share], [receive_share]]
    content_empty [sakuya_connection::part::DriverPart<watch::Part, ClientChoices, ProtocolParts>, ReceivePart];
    recovery [RecoveryWithReceive, ReceiveOperation]
    operations {
        [crate::native_composition::path_requests](DriverChoices),
        [receive_share](),
    }
}
#[cfg(feature = "test-util")]
use views::LogicalPathView;
use views::RecoveryView;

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
        list![start, ()],
        list![args, (), (), ()],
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
    driver
        .operate_named()
        .path_requests(
            &KeyAddress::here(),
            |crate::native_composition::PathRequestsLoan {
                 root_requests: root,
                 link_requests: link_path,
                 ..
             }| {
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
                            link: TestLink(link.clone()),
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
            },
        )
        .unwrap()
        .unwrap();

    (driver, link, recovery)
}

#[test]
fn a_queued_probe_timeout_rechecks_the_deadline_after_receive() {
    let (mut driver, _, recovery) = client_with_recovery();
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    let read = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate(&recovery, |view: RecoveryView<'_>| {
                let table = view.parent.parent.parent.timers;
                (
                    view.probe_timeout.backoff(),
                    table.get(&view.wakers.probe_timeout),
                )
            })
            .unwrap()
            .unwrap()
    };
    let probes = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate(&recovery, |view: RecoveryView<'_>| {
                let state = view.link_path_congestion;
                let pings = view.parent.pending_probe_pings;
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
    driver
        .operate(&recovery, |view: RecoveryView<'_>| {
            let timers = view.parent.parent.parent.timers;
            let pto = view.wakers.probe_timeout;
            let receive = view.wakers.receive;
            let wakes = view.wakes;
            // The table has dispatched the first expiry.
            timers.clear(&pto);
            wakes.wake(&pto, ConnectionPriority::Timer);
            wakes.wake(&receive, ConnectionPriority::Receive);
        })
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
