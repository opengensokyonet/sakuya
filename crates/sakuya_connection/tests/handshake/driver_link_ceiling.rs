//! The link watcher runs as a call on the real connection tree.

use frunk_core::{HList, hlist, hlist::HNil, hlist_pat};
use nitori_driver::{
    component::{ArgsOf, Build, Component, Part, PartList},
    driver::Driver,
    id::Numbered,
    need::{Mut, Pos, Ref, Requests, View},
    react::{Reaction, ReactsTo},
    request::NodeRequest,
    structure::{KeyAddress, Share},
};
use sakuya_connection::{
    kind::{Connection, ConnectionPriority, ConnectionRequest, LinkEntry, LinkPathStart},
    part::DriverPart,
    role::LinkPathRole,
    share::SoleLogicalPath,
    v1::{
        component_events::LinkCeilingChanged,
        events::{CloseTrigger, EventInitiator},
        link::LinkClone,
    },
};
use sakuya_link::Link;

use super::*;

type ProtocolParts = HList![v1::Part];
type Root = Connection<ServerChoices, ProtocolParts>;
type Entry = LinkEntry<ServerChoices, ProtocolParts>;
type DriverParts = HList![
    DriverPart<v1::Part, ServerChoices, ProtocolParts>,
    ObserveCeilings,
    nitori_driver_timer::Part<DriverChoices>,
];
struct DriverChoices;
nitori_driver::composition!(impl for DriverChoices: Root, DriverParts, TestClock, ConnectionPriority);

#[derive(Numbered)]
struct ObserveCeilings;

#[derive(Numbered)]
struct SeenCeilings(Vec<usize>);

impl<L> Part<L> for ObserveCeilings {
    type Args = ();
    type Shares = HList![Share<Entry, HList![SeenCeilings], HNil, HList![ReactsTo<LinkCeilingChanged, Self>]>];
}

impl<L: PartList<L>> Build<ObserveCeilings, L, Entry> for SeenCeilings {
    fn build<I: Pos>(
        _: &mut Option<TestLink>,
        _: &(),
        _: &ArgsOf<L>,
        _: View<'_, HNil, I>,
    ) -> Self {
        Self(Vec::new())
    }
}

impl<L: PartList<L>> Component<ObserveCeilings, L, Entry> for SeenCeilings {}

impl Reaction<LinkCeilingChanged> for ObserveCeilings {
    type Needs = HList![Ref<LinkClone<TestLink>>, Mut<SeenCeilings>];

    fn run<I: Pos>(hlist_pat![link, seen]: View<'_, Self::Needs, I>, _: ()) {
        seen.0.push(link.0.max_datagram_size().unwrap());
    }
}

fn ceilings(driver: &mut Driver<DriverChoices>, link: &common::TestLinkId) -> Option<Vec<usize>> {
    let entry = KeyAddress::<Root, Root>::child::<Entry, _>(link.clone());
    driver
        .operate::<Entry, HList![Ref<SeenCeilings>], _, _, _>(&entry, |hlist_pat![seen]| {
            seen.0.clone()
        })
        .unwrap()
}

fn server_with_links(
    first: &common::TestLinkId,
    second: &common::TestLinkId,
) -> Driver<DriverChoices> {
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let (start, args) = args::<ServerChoices, ProtocolParts>(
        HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
        v1::new_token::ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&SERVER_CID, 0x5e),
    )
    .into_driver_inputs();
    let mut driver = Driver::<DriverChoices>::new(
        TestClock,
        hlist![start],
        hlist![args, (), ()],
        ConnectionPriority::Normal,
    );
    type Request = Requests<NodeRequest<Root, Root>>;
    driver
        .operate::<Root, HList![Request], _, _, _>(&KeyAddress::here(), |hlist_pat![requests]| {
            requests.push(NodeRequest::new(
                KeyAddress::here(),
                ConnectionRequest::AddLogicalPath(SoleLogicalPath),
            ));
            for link in [first, second] {
                requests.push(NodeRequest::new(
                    KeyAddress::here(),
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
            }
        })
        .unwrap()
        .unwrap();
    driver
}

#[test]
fn a_link_ceiling_notification_wakes_only_its_own_call() {
    common::reset_links();
    advance_to(ms(0));
    let first = link();
    let second = link();
    common::set_link_ceiling(&first, 1210);
    common::set_link_ceiling(&second, 1220);
    let mut driver = server_with_links(&first, &second);

    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(ceilings(&mut driver, &first), Some(vec![1210]));
    assert_eq!(ceilings(&mut driver, &second), Some(vec![1220]));

    common::set_link_ceiling(&first, 1350);
    let initial_wakes = outer.wakes();
    common::report_link_ceiling_changed(&first);
    assert_eq!(outer.wakes(), initial_wakes + 1);
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(ceilings(&mut driver, &first), Some(vec![1210, 1350]));
    assert_eq!(ceilings(&mut driver, &second), Some(vec![1220]));

    common::end_link(&first);
    assert!(outer.poll(&mut driver).is_pending());
    common::report_link_ceiling_changed(&first);
    assert!(outer.poll(&mut driver).is_pending());
    assert!(ceilings(&mut driver, &first).is_none());
    assert_eq!(ceilings(&mut driver, &second), Some(vec![1220]));
    let closures = || {
        common::events::recorded(Role::Server)
            .into_iter()
            .filter(|event| matches!(event, common::events::Recorded::Closed { .. }))
            .collect::<Vec<_>>()
    };
    assert!(closures().is_empty());

    common::end_link(&second);
    assert!(outer.poll(&mut driver).is_ready());
    assert_eq!(
        closures(),
        vec![common::events::Recorded::Closed {
            initiator: EventInitiator::Local,
            trigger: CloseTrigger::LinkEnded,
        }]
    );
}

#[cfg(feature = "test-util")]
#[test]
fn a_received_datagram_adds_credit_only_on_its_own_link() {
    use nitori_driver::need::{At, Cap, KeyedBy, OneView, OwnKey, Plus};
    use sakuya_connection::{
        kind::LogicalPath,
        v1::{
            amplification::{
                AntiAmplification,
                driver::{CountReceivedDatagram, count_received_datagram},
            },
            component_events::AmplificationCreditChanged,
            link::LinkFacts,
        },
    };

    type LinkId = common::TestLinkId;
    type EntryNeeds = HList![OwnKey<LinkId>, Mut<AntiAmplification>, Mut<LinkFacts>];
    type Member = At<LinkFacts, Plus<HList![EntryNeeds, Cap<AmplificationCreditChanged>]>>;

    // The one-at-a-time view carries the inner position and key type.
    // Rebuild just the outer position, which cannot be inferred from View.
    struct Entries<K, P>(std::marker::PhantomData<fn() -> (K, P)>);
    impl<K: Clone + PartialEq + 'static, P: Pos> Pos for Entries<K, P> {
        type Inner = P;
        type Shape = KeyedBy<K>;
    }
    fn count_entries<K: Clone + PartialEq + 'static, P: Pos>(
        entries: OneView<'_, Member, K, P>,
        link: &LinkId,
    ) -> bool {
        count_received_datagram::<ServerChoices, HList![Entries<K, P>]>(hlist![entries], link, 1200)
    }

    common::reset_links();
    advance_to(ms(0));
    let first = link();
    let second = link();
    let absent = link();
    let mut driver = server_with_links(&first, &second);
    type Path = LogicalPath<ServerChoices, ProtocolParts>;
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let count = |driver: &mut Driver<DriverChoices>, link: &common::TestLinkId| {
        driver
            .operate::<Path, CountReceivedDatagram<ServerChoices>, _, _, _>(
                &path,
                |hlist_pat![entries]| count_entries(entries, link),
            )
            .unwrap()
            .unwrap()
    };
    let credit = |driver: &mut Driver<DriverChoices>, link: &common::TestLinkId| {
        let entry = KeyAddress::<Root, Root>::child::<Entry, _>(link.clone());
        driver
            .operate::<Entry, HList![Ref<AntiAmplification>], _, _, _>(
                &entry,
                |hlist_pat![credit]| credit.credit(AddressValidation::NotValidated),
            )
            .unwrap()
            .unwrap()
    };

    assert_eq!(credit(&mut driver, &first), Some(0));
    assert_eq!(credit(&mut driver, &second), Some(0));
    assert!(!count(&mut driver, &absent));
    assert!(count(&mut driver, &first));
    assert_eq!(credit(&mut driver, &first), Some(3600));
    assert_eq!(credit(&mut driver, &second), Some(0));
}
