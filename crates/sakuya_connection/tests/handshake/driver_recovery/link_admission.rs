//! Admit a link through the native migration policy and node requests.

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use sakuya_connection::{kind::LinkEntry, v1::migration::SwitchTiming};

use super::*;

#[test]
fn the_native_migration_policy_adds_a_candidate_without_switching_the_active_path() {
    common::reset_links();
    common::reset_migration();
    advance_to(ms(0));
    let scid = cid(&SERVER_CID);
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), scid]);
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
    let mut driver = Driver::<DriverChoices>::new(
        TestClock,
        list![start],
        list![args, ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    let active = link();
    let candidate = link();
    driver
        .operate(&root, |RootView { requests, .. }| {
            requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLogicalPath(SoleLogicalPath),
            ));
            requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLinkPath {
                    path: SoleLogicalPath,
                    link: active.clone(),
                    start: LinkPathStart {
                        link: TestLink(active.clone()),
                        role: LinkPathRole::Active,
                        peer_switched_local_id: false,
                    },
                },
            ));
        })
        .unwrap()
        .unwrap();

    type Entry = LinkEntry<RecordingChoices, ProtocolParts>;
    let entry = KeyAddress::<Root, Root>::child::<Entry, _>(candidate.clone());
    let role = |driver: &mut Driver<DriverChoices>, link: &TestLinkId| {
        let at = KeyAddress::<Root, Root>::below::<Path, _, _>(
            SoleLogicalPath,
            KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
        );
        driver
            .operate(&at, |view: LinkPathView<'_>| {
                let role = ViewField::<decl::LinkPathRole<Duration>>::into_field(view);
                *role
            })
            .unwrap()
    };
    let candidate_entry = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate(&entry, |view: LinkEntryView<'_>| {
                let nitori_hetero::list_pat![link, facts] =
                    view.into_fields::<nitori_hetero::List![
                        decl::LinkClone<TestLink>,
                        decl::LinkFacts,
                    ]>();
                (link.0.id().clone(), facts.validation)
            })
            .unwrap()
    };
    let request = |driver: &mut Driver<DriverChoices>| {
        driver
            .run_scoped::<Path, views::ReceiveBatch, _>(&path, |mut phases| {
                use sakuya_connection::v1::input::driver::ReceivePathPhases;
                phases.request_link_path(TestLink(candidate.clone()), scid, ms(0))
            })
            .unwrap()
            .unwrap()
    };

    common::set_migration(common::TestAdmission::Drop, SwitchTiming::Now);
    assert!(!request(&mut driver));
    assert_eq!(role(&mut driver, &candidate), None);
    assert_eq!(candidate_entry(&mut driver), None);

    common::reset_migration();
    assert!(request(&mut driver));
    assert_eq!(role(&mut driver, &candidate), Some(LinkPathRole::Candidate));
    assert_eq!(
        candidate_entry(&mut driver),
        Some((candidate, AddressValidation::NotValidated))
    );
    assert_eq!(role(&mut driver, &active), Some(LinkPathRole::Active));
}
