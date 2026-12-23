use nitori_driver::{
    driver::{Driver, ViewField},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_hetero::{List, list, list_pat};
use sakuya_connection::{
    clock::InstantOf,
    kind::{
        Connection, ConnectionPriority, LinkPath, LinkPathRequest, LinkPathStart, LogicalPath,
        Recovery, RecoveryStart,
    },
    share::SoleLogicalPath,
    v1::driver_declarations as decl,
};

use common::TestLinkId;

use super::*;
use nitori_driver::{
    component::{ArgsOf, Build, Component, PartList},
    id::Numbered,
    need::{Clock, Mut, Pos, View},
};
use sakuya_connection::{
    start::PartStart,
    v1::{handshake_done::ClientOnlyStart, pto::ProbeTimeout},
};

choices!(
    pub ClientChoices,
    v1::Client<ClientConfiguration, common::TestTokenSink, ContinueOnRetry>,
    common::events::RecordingEvents,
    common::ending::IntentEndingSendStrategy<I>
);

type ProtocolParts = sakuya_wire::parts::List![v1::Part, watch::Part];
type Root = Connection<ClientChoices, ProtocolParts>;
type Path = LogicalPath<ClientChoices, ProtocolParts>;
type LinkNode = LinkPath<ClientChoices, ProtocolParts>;
type RecoveryNode = Recovery<ClientChoices, ProtocolParts>;

#[derive(Numbered)]
pub struct Receive;
#[derive(Numbered)]
pub struct ReceivePart;
use sakuya_connection::kind;
type Choices = ClientChoices;
type Protocol = ProtocolParts;

nitori_driver::part! {
    impl<L> nitori_driver::component::Part<L> for ReceivePart {
        type Args = ();
        constructors [
            kind::Recovery<Choices, Protocol>: [One<Receive>],
        ];
    }
}

#[nitori_driver::export_needs]
impl<L: PartList<L>> Build<ReceivePart, L, RecoveryNode> for Receive {
    type BuildNeeds = List![];

    fn build<P: Pos>(
        _: &mut <RecoveryNode as nitori_driver::structure::NodeKind>::Start,
        _: &(),
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        Self
    }
}

#[nitori_driver::export_needs]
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
impl sakuya_connection::connection_driver::PartKeeps<ClientChoices, ProtocolParts> for watch::Part {
    type Remains = ();
}
impl<Q: nitori_driver::call::Composition>
    sakuya_connection::connection_driver::RetainPart<ClientChoices, ProtocolParts, Q>
    for watch::Part
{
    fn retain(
        _: &mut nitori_driver::driver::Driver<Q>,
    ) -> sakuya_connection::connection_driver::Retained<()> {
        sakuya_connection::connection_driver::Retained::new()
    }
}
pub struct DriverChoices;
crate::native_composition::native_composition! {
    mod views for DriverChoices, ClientChoices, ProtocolParts;
    side client;
    watch [watch::Part];
    extra_parts [ReceivePart];

    operations {
        path_requests [PathRequests] on [kind::Connection<Choices, Protocol>] needs [List![
            Requests<NodeRequest<kind::Connection<Choices, Protocol>, kind::Connection<Choices, Protocol>>>,
            Requests<NodeRequest<kind::Connection<Choices, Protocol>, kind::LinkPath<Choices, Protocol>>>,
        ]];
        reject_early_data [RejectTestEarlyData] on [kind::Connection<Choices, Protocol>] needs [Fire<ZeroRttRejected>];
    }
}
#[cfg(feature = "test-util")]
use views::LogicalPathView;
use views::RecoveryView;

#[cfg(feature = "test-util")]
#[path = "probe_timeout/zero_rtt_in_flight.rs"]
mod zero_rtt_in_flight;
#[cfg(feature = "test-util")]
#[path = "probe_timeout/zero_rtt_rejection.rs"]
mod zero_rtt_rejection;

type RecoveryAddress = KeyAddress<Root, RecoveryNode>;

fn client_with_recovery() -> (Driver<DriverChoices>, TestLinkId, RecoveryAddress) {
    common::reset_links();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&CLIENT_CID)]);
    let (start, args) = args::<ClientChoices, ProtocolParts>(
        ClientOnlyStart::new(bytes::Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    let sakuya_connection::kind::BeforeInitialPath {
        mut driver,
        initial,
    } = sakuya_connection::kind::driver_before_initial_path::<DriverChoices, _, _>(
        TestClock,
        list![start, ()],
        list![args, (), (), ()],
        ConnectionPriority::Normal,
    );
    let link = link();
    let path = Path::below(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
    );
    let recovery = Path::below(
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
            |nitori_hetero::list_pat![root, link_path]| {
                root.push(NodeRequest::new(
                    KeyAddress::here(),
                    initial.path.request(SoleLogicalPath),
                ));
                root.push(NodeRequest::new(
                    KeyAddress::here(),
                    initial.link.request(
                        SoleLogicalPath,
                        link.clone(),
                        LinkPathStart {
                            link: TestLink(link.clone()),
                            role: sakuya_connection::role::LinkPathInitialRole::Active,
                            peer_switched_local_id: false,
                            amplification_prepayment: 0,
                            validation: None,
                            peer_address_may_change: false,
                        },
                    ),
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
                let waker = ViewField::<ProbeTimeout<Duration>>::waker(&view);
                let list_pat![probe, table] = view.into_fields::<List![
                    ProbeTimeout<Duration>,
                    decl::TimerTable<TestClock, ConnectionPriority>,
                ]>();
                (probe.backoff(), table.get(&waker))
            })
            .unwrap()
            .unwrap()
    };
    let probes = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate(&recovery, |view: RecoveryView<'_>| {
                let list_pat![state, pings] = view.into_fields::<List![
                    decl::LinkPathCongestionState<Duration>,
                    decl::PendingProbePings,
                ]>();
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
            let pto = ViewField::<ProbeTimeout<Duration>>::waker(&view);
            let receive = ViewField::<Receive>::waker(&view);
            let wakes = view.wakes;
            let timers =
                ViewField::<decl::TimerTable<TestClock, ConnectionPriority>>::into_field(view);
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
