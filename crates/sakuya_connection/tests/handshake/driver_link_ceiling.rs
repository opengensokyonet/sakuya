//! The link watcher runs as a call on the real connection tree.

use nitori_driver::{driver::Driver, request::NodeRequest, structure::KeyAddress};
use sakuya_connection::{
    kind::{Connection, ConnectionPriority, ConnectionRequest, LinkEntry, LinkPathStart},
    role::LinkPathRole,
    share::SoleLogicalPath,
    v1::events::{CloseTrigger, EventInitiator},
};
use sakuya_test_support::connection_driver::{
    ServerChoices, ServerDriver as DriverChoices, ServerLinkEntryView, ServerRootView,
};

use super::*;

type ProtocolParts = sakuya_wire::parts::List![v1::Part];
type Root = Connection<ServerChoices, ProtocolParts>;
type Entry = LinkEntry<ServerChoices, ProtocolParts>;

fn ceilings(driver: &mut Driver<DriverChoices>, link: &common::TestLinkId) -> Option<Vec<usize>> {
    let entry = KeyAddress::<Root, Root>::child::<Entry, _>(link.clone());
    driver
        .operate(
            &entry,
            |ServerLinkEntryView {
                 seen_ceilings: seen,
                 ..
             }| { seen.recorded().map(<[usize]>::to_vec) },
        )
        .unwrap()
        .flatten()
}

fn server_with_links(
    first: &common::TestLinkId,
    second: &common::TestLinkId,
    observe_ceilings: bool,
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
        nitori_hetero::list![start],
        nitori_hetero::list![args, observe_ceilings, ()],
        ConnectionPriority::Normal,
    );
    driver
        .operate(
            &KeyAddress::here(),
            |ServerRootView { requests, .. }| {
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
                                link: TestLink(link.clone()),
                                role: LinkPathRole::Candidate,
                                peer_switched_local_id: false,
                            },
                        },
                    ));
                }
            },
        )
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
    let mut driver = server_with_links(&first, &second, true);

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
    use sakuya_connection::{kind::LogicalPath, v1::input::driver::ReceivePathPhases};
    use sakuya_test_support::connection_driver::ServerReceiveBatch;

    common::reset_links();
    advance_to(ms(0));
    let first = link();
    let second = link();
    let absent = link();
    let mut driver = server_with_links(&first, &second, false);
    type Path = LogicalPath<ServerChoices, ProtocolParts>;
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let count = |driver: &mut Driver<DriverChoices>, link: &common::TestLinkId| {
        driver
            .run_scoped::<Path, ServerReceiveBatch, _>(&path, |mut phases| {
                phases.count_arrival(link, 1200)
            })
            .unwrap()
            .unwrap()
    };
    let credit = |driver: &mut Driver<DriverChoices>, link: &common::TestLinkId| {
        let entry = KeyAddress::<Root, Root>::child::<Entry, _>(link.clone());
        driver
            .operate(
                &entry,
                |ServerLinkEntryView {
                     anti_amplification: credit,
                     ..
                 }| credit.credit(AddressValidation::NotValidated),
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
