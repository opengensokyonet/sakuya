//! Admit a link through the native migration policy and node requests.

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use sakuya_connection::{
    kind::{LinkEntry, SendSide},
    v1::migration::SwitchTiming,
};

use super::*;

type Side = SendSide<RecordingChoices, ProtocolParts>;

#[test]
fn the_native_migration_policy_adds_a_candidate_without_switching_the_active_path() {
    common::reset_links();
    common::reset_migration();
    advance_to(ms(0));
    let scid = cid(&SERVER_CID);
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), scid]);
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
    } = sakuya_connection::kind::driver_before_initial_path::<DriverChoices, _, _>(
        TestClock,
        list![start],
        list![args, ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let path = Path::at(SoleLogicalPath);
    let active = link();
    let candidate = link();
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
                    active.clone(),
                    LinkPathStart {
                        link: TestLink(active.clone()),
                        role: LinkPathInitialRole::Active,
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

    type Entry = LinkEntry<RecordingChoices, ProtocolParts>;
    let entry = KeyAddress::<Root, Root>::child::<Entry, _>(candidate.clone());
    let role = |driver: &mut Driver<DriverChoices>, link: &TestLinkId| {
        let send_side = Side::at(SoleLogicalPath);
        let active = driver
            .operate(&send_side, |view: views::SendSideView<'_>| {
                ViewField::<ActiveLinkPath<TestLinkId>>::field(&view)
                    .link()
                    .cloned()
            })
            .unwrap();
        let at = Path::below(
            SoleLogicalPath,
            KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
        );
        let exists = driver.operate(&at, |_| ()).unwrap().is_some();
        exists.then(|| {
            if active.flatten().as_ref() == Some(link) {
                sakuya_connection::send_strategy::LinkPathRoleKind::Active
            } else {
                sakuya_connection::send_strategy::LinkPathRoleKind::Candidate
            }
        })
    };
    let candidate_entry = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate(&entry, |view: LinkEntryView<'_>| {
                let nitori_hetero::list_pat![link, facts] =
                    view.into_fields::<nitori_hetero::List![
                        decl::LinkClone<TestLink>,
                        decl::LinkFacts,
                    ]>();
                (link.id().clone(), facts.validation)
            })
            .unwrap()
    };
    let arrival = sakuya_link::ArrivalFacts::new(TestLink(candidate.clone()), ms(0), None);
    let request = |driver: &mut Driver<DriverChoices>| {
        driver
            .run_scoped::<Path, views::ReceiveBatch, _>(&path, |mut phases| {
                use sakuya_connection::v1::input::driver::{
                    CandidateRequestOutcome, ReceivePathPhases,
                };
                phases.request_link_path(&arrival, scid, arrival.at())
                    == CandidateRequestOutcome::Requested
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
    assert_eq!(
        role(&mut driver, &candidate),
        Some(sakuya_connection::send_strategy::LinkPathRoleKind::Candidate)
    );
    assert_eq!(
        candidate_entry(&mut driver),
        Some((candidate, AddressValidation::NotValidated))
    );
    assert_eq!(
        role(&mut driver, &active),
        Some(sakuya_connection::send_strategy::LinkPathRoleKind::Active)
    );
}
