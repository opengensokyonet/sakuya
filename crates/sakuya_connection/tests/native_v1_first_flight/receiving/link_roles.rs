use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::HashAlgorithm;
use nitori_driver::request::NodeRequest;
use sakuya_connection::{
    kind::{ConnectionPriority, ConnectionRequest, LinkPathRequest, LinkPathStart, RecoveryStart},
    v1::{handshake_done::ClientOnlyStart, keys::OneRttKeys, retry::ContinueOnRetry},
};
use sakuya_packet_protection_v1::initial::INITIAL_AEAD;
use sakuya_test_support::connection_driver::{ClientChoices, ClientDriver};

use super::{application_packets::client_one_rtt, initial_packets::assert_drop, *};
use crate::fixtures::client_capacities;

#[path = "link_roles/recovery_updates.rs"]
mod recovery_updates;

type Tree = Driver<ServerDriver>;
type LinkNode = LinkPath<ServerChoices, Parts>;
type Entry = LinkEntry<ServerChoices, Parts>;
const PING: &[u8] = &[0x01];
const PEER_CLOSE: &[u8] = &[0x01, 0x1c, 0, 0, 0];

type FirstLink = sakuya_connection::kind::InitialLink<ServerChoices, Parts>;

fn new_server(validation: AddressValidation) -> (Tree, Routing, FirstLink) {
    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut args = server_args(FirstFlight::Datagrams(Vec::new()), receiver, &routing);
    args.common.first_link.validation = validation;
    let (start, args) = args.into_driver_inputs();
    let sakuya_connection::kind::BeforeInitialPath {
        mut driver,
        initial,
    } = sakuya_connection::kind::driver_before_initial_path::<ServerDriver, _, _>(
        TestClock,
        list![start],
        list![args, false, ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::here();
    let open = sakuya_connection::kind::Open::<ServerChoices, Parts>::at();
    driver
        .operate(&open, |view| {
            ViewField::<HandshakeCancellation>::field(&view).cancel();
        })
        .unwrap()
        .unwrap();
    driver
        .operate(&root, |view| {
            view.requests.push(NodeRequest::new(
                root.clone(),
                initial.path.request(SoleLogicalPath),
            ));
        })
        .unwrap()
        .unwrap();
    (driver, routing, initial.link)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObservedLinkPathRole {
    Active,
    Candidate,
    Settling(Duration),
    Closing(Duration),
    Draining(Duration),
}

fn start(
    link: &TestLinkId,
    role: sakuya_connection::role::LinkPathInitialRole,
) -> LinkPathStart<TestLink> {
    LinkPathStart {
        link: TestLink(link.clone()),
        role,
        peer_switched_local_id: false,
        amplification_prepayment: 0,
        validation: None,
        peer_address_may_change: false,
    }
}

fn add_link(
    driver: &mut Tree,
    link: &TestLinkId,
    role: sakuya_connection::role::LinkPathInitialRole,
    initial: Option<FirstLink>,
) {
    let root = KeyAddress::here();
    driver
        .operate(&root, |view| {
            view.requests.push(NodeRequest::new(
                root.clone(),
                match initial {
                    Some(first) => first.request(SoleLogicalPath, link.clone(), start(link, role)),
                    None => ConnectionRequest::AddLinkPath {
                        path: SoleLogicalPath,
                        link: link.clone(),
                        start: start(link, role),
                    },
                },
            ));
        })
        .unwrap()
        .unwrap();
}

fn set_closing(driver: &mut Tree, link: &TestLinkId, deadline: Duration) {
    let at = path(link);
    driver
        .operate_named()
        .set_link_expiry(&at, |steps| {
            let (happened, next) = steps.next(|expiry| expiry.enter_close(deadline));
            next.next(|mut fire| {
                if happened.is_some() {
                    fire.fire(());
                }
            });
        })
        .unwrap()
        .expect("the link path exists");
}

fn end_open(driver: &mut Tree) {
    let root = KeyAddress::here();
    driver
        .operate(&root, |view| {
            view.requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::test_end_open(),
            ));
        })
        .unwrap()
        .unwrap();
}

fn path(link: &TestLinkId) -> KeyAddress<Root, LinkNode> {
    Path::below(
        SoleLogicalPath,
        KeyAddress::child::<LinkNode, _>(link.clone()),
    )
}

fn role(driver: &mut Tree, link: &TestLinkId) -> Option<ObservedLinkPathRole> {
    use sakuya_connection::{
        kind::{BeforeDraining, Open, PathEntry, SendSide},
        role::driver::LinkPathExpiry,
        send_strategy::LinkPathRoleKind,
    };
    let (end_time, is_settling) = driver
        .operate(&path(link), |view| {
            let expiry = ViewField::<LinkPathExpiry<Duration>>::field(&view);
            (expiry.end_time(), expiry.is_settling())
        })
        .unwrap()?;
    let has_recovery = recovery(driver, link);
    let send_side = KeyAddress::<Root, Root>::below::<PathEntry<ServerChoices, Parts>, _, _>(
        SoleLogicalPath,
        KeyAddress::child::<SendSide<ServerChoices, Parts>, _>(()),
    );
    let active_link = driver
        .operate(&send_side, |view| {
            ViewField::<ActiveLinkPath<TestLinkId>>::into_field(view)
                .link()
                .cloned()
        })
        .unwrap();
    let has_send_side = active_link.is_some();
    let active_link = active_link.flatten();
    let open_alive = driver
        .operate(&Open::<ServerChoices, Parts>::at(), |_| ())
        .unwrap()
        .is_some();
    let before_draining =
        KeyAddress::<Root, Root>::child::<BeforeDraining<ServerChoices, Parts>, _>(());
    let before_draining_alive = driver.operate(&before_draining, |_| ()).unwrap().is_some();
    let kind = derive_link_path_role(
        link,
        active_link.as_ref(),
        has_send_side,
        has_recovery,
        is_settling,
        open_alive,
        before_draining_alive,
    );
    Some(match kind {
        LinkPathRoleKind::Active => ObservedLinkPathRole::Active,
        LinkPathRoleKind::Candidate => ObservedLinkPathRole::Candidate,
        LinkPathRoleKind::Settling => {
            ObservedLinkPathRole::Settling(end_time.expect("settling has a deadline"))
        }
        LinkPathRoleKind::Closing => {
            ObservedLinkPathRole::Closing(end_time.expect("closing has a deadline"))
        }
        LinkPathRoleKind::Draining => {
            ObservedLinkPathRole::Draining(end_time.expect("draining has a deadline"))
        }
    })
}

fn recovery(driver: &mut Tree, link: &TestLinkId) -> bool {
    let key = Path::below(
        SoleLogicalPath,
        KeyAddress::below::<LinkNode, _, _>(
            link.clone(),
            KeyAddress::child::<Recovery<ServerChoices, Parts>, _>(()),
        ),
    );
    driver.operate(&key, |_| ()).unwrap().is_some()
}

fn entry(driver: &mut Tree, link: &TestLinkId) -> Option<(AddressValidation, Option<u64>)> {
    let key = KeyAddress::<Root, Root>::child::<Entry, _>(link.clone());
    driver
        .operate(&key, |view| {
            let validation = ViewField::<LinkFacts>::field(&view).validation;
            (
                validation,
                ViewField::<AntiAmplification>::field(&view).credit(validation),
            )
        })
        .unwrap()
}

fn add_recovery(driver: &mut Tree, over: &TestLinkId) {
    let key = path(over);
    driver
        .operate(&key, |view| {
            view.requests.push(NodeRequest::new(
                key.clone(),
                LinkPathRequest::AddRecovery(RecoveryStart::default()),
            ));
        })
        .unwrap()
        .unwrap();
}

#[test]
fn a_later_link_path_is_a_candidate_over_an_entry_the_side_starts() {
    let (mut server, _routing, initial) = new_server(AddressValidation::Validated);
    let first = link();
    let later = link();
    use sakuya_connection::role::LinkPathInitialRole;
    add_link(
        &mut server,
        &first,
        LinkPathInitialRole::Active,
        Some(initial),
    );
    add_recovery(&mut server, &first);
    assert_eq!(
        role(&mut server, &first),
        Some(ObservedLinkPathRole::Active)
    );
    assert_eq!(
        entry(&mut server, &first),
        Some((AddressValidation::Validated, None))
    );
    assert!(recovery(&mut server, &first));
    advance_to(ms(10));
    add_link(
        &mut server,
        &later,
        LinkPathInitialRole::Candidate {
            activate_on_validation: false,
        },
        None,
    );
    assert_eq!(
        role(&mut server, &later),
        Some(ObservedLinkPathRole::Candidate)
    );
    assert_eq!(
        entry(&mut server, &later),
        Some((AddressValidation::NotValidated, Some(0)))
    );
    assert!(!recovery(&mut server, &later));

    type ClientRoot = Connection<ClientChoices, Parts>;
    type ClientEntry = LinkEntry<ClientChoices, Parts>;
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let (params, args) = args::<ClientChoices, Parts>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    let sakuya_connection::v1::handshake::Started {
        connection,
        handshake: _handshake,
    } = sakuya_connection::connection_driver::Connection::<ClientDriver>::start(
        TestClock,
        list![params],
        list![args, (), ()],
        SoleLogicalPath,
        TestLink(link()),
    );
    let mut client =
        sakuya_connection::connection_driver::ConnectionDriver::exclusive(connection).unwrap();
    let root = KeyAddress::<ClientRoot, ClientRoot>::here();
    client
        .operate(&root, |view| {
            view.requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLinkPath {
                    path: SoleLogicalPath,
                    link: later.clone(),
                    start: start(
                        &later,
                        LinkPathInitialRole::Candidate {
                            activate_on_validation: false,
                        },
                    ),
                },
            ));
        })
        .unwrap()
        .unwrap();
    let send_side = KeyAddress::<ClientRoot, ClientRoot>::below::<
        sakuya_connection::kind::PathEntry<ClientChoices, Parts>,
        _,
        _,
    >(
        SoleLogicalPath,
        KeyAddress::child::<sakuya_connection::kind::SendSide<ClientChoices, Parts>, _>(()),
    );
    assert_eq!(
        client.operate(&send_side, |view| {
            ViewField::<ActiveLinkPath<TestLinkId>>::field(&view).is_active(&later)
        }),
        Ok(Some(false))
    );
    let entry = KeyAddress::<ClientRoot, ClientRoot>::child::<ClientEntry, _>(later);
    assert_eq!(
        client.operate(&entry, |view| {
            let validation = ViewField::<LinkFacts>::field(&view).validation;
            (
                validation,
                ViewField::<AntiAmplification>::field(&view).credit(validation),
            )
        }),
        Ok(Some((AddressValidation::Validated, None)))
    );
}

#[test]
fn a_link_path_ends_at_the_end_time_of_its_role() {
    let (mut server, _routing, initial) = new_server(AddressValidation::NotValidated);
    let links = [link(), link()];
    let end = ms(50);
    advance_to(ms(20));
    for (link, first) in links.iter().zip([Some(initial), None]) {
        add_link(
            &mut server,
            link,
            sakuya_connection::role::LinkPathInitialRole::Candidate {
                activate_on_validation: false,
            },
            first,
        );
        set_closing(&mut server, link, end);
    }
    end_open(&mut server);
    for link in &links {
        assert_eq!(
            role(&mut server, link),
            Some(ObservedLinkPathRole::Closing(end))
        );
        assert_eq!(
            entry(&mut server, link),
            Some((AddressValidation::NotValidated, Some(0)))
        );
        assert!(!recovery(&mut server, link));
    }
    let outer = Outer::new();
    advance_to(end - ms(1));
    assert!(outer.poll(&mut server).is_pending());
    for link in &links {
        assert_eq!(
            role(&mut server, link),
            Some(ObservedLinkPathRole::Closing(end))
        );
    }
    advance_to(end);
    assert!(outer.poll(&mut server).is_pending());
    for link in &links {
        assert_eq!(role(&mut server, link), None);
        assert_eq!(entry(&mut server, link), None);
    }
    assert_eq!(
        server.operate(&KeyAddress::here(), |view| {
            ViewField::<CloseReasonRecord<CloseCauseOf<ServerChoices, Parts>>>::field(&view)
                .is_written()
        }),
        Ok(Some(false))
    );
}

#[test]
fn the_keys_go_once_every_link_path_drains() {
    let (mut server, routing, initial) = new_server(AddressValidation::NotValidated);
    let first = link();
    let later = link();
    add_link(
        &mut server,
        &first,
        sakuya_connection::role::LinkPathInitialRole::Active,
        Some(initial),
    );
    add_recovery(&mut server, &first);
    add_link(
        &mut server,
        &later,
        sakuya_connection::role::LinkPathInitialRole::Candidate {
            activate_on_validation: false,
        },
        None,
    );
    let initial_live = |server: &mut Tree| {
        server
            .operate(&KeyAddress::here(), |view| {
                let keys =
                    ViewField::<v1::keys::InitialKeySlot<InitialKeys<AwsLcBackend>>>::field(&view)
                        .keys();
                (keys.send().is_some(), keys.receive().is_some())
            })
            .unwrap()
            .unwrap()
    };
    assert_eq!(initial_live(&mut server), (true, true));
    let keys = PacketKeys::new();
    advance_to(ms(20));
    routing.deliver(padded_initial(0, PEER_CLOSE, &keys.client_initial), &first);
    assert!(Outer::new().poll(&mut server).is_pending());
    for link in [first, later] {
        assert!(
            matches!(role(&mut server, &link), Some(ObservedLinkPathRole::Draining(at)) if at > ms(20))
        );
        assert!(!recovery(&mut server, &link));
    }
    assert_eq!(initial_live(&mut server), (false, false));
    assert!(common::take_sent().is_empty());
}

#[test]
fn a_closing_link_path_reads_only_for_a_close() {
    let (mut server, routing, initial) = new_server(AddressValidation::NotValidated);
    let over = link();
    let deadline = ms(34);
    advance_to(ms(4));
    add_link(
        &mut server,
        &over,
        sakuya_connection::role::LinkPathInitialRole::Active,
        Some(initial),
    );
    set_closing(&mut server, &over, deadline);
    end_open(&mut server);
    let outer = Outer::new();
    let keys = PacketKeys::new();
    let mut deliver = |at, wire| {
        advance_to(ms(at));
        routing.deliver(wire, &over);
        assert!(outer.poll(&mut server).is_pending());
    };
    deliver(
        5,
        padded_initial(0, &crypto(0, b"ignored"), &keys.client_initial),
    );
    deliver(7, handshake(0, PING, &keys.client_handshake));
    deliver(8, client_one_rtt(0, PING));
    assert_drop(EncryptionLevel::Handshake, "NoReceiveKeys");
    assert_drop(EncryptionLevel::OneRtt, "NoReceiveKeys");
    let observed = |server: &mut Tree| {
        let reason = server
            .operate(&KeyAddress::here(), |view| {
                ViewField::<CloseReasonRecord<CloseCauseOf<ServerChoices, Parts>>>::field(&view)
                    .is_written()
            })
            .unwrap()
            .unwrap();
        let open = server
            .operate(
                &sakuya_connection::kind::Open::<ServerChoices, Parts>::at(),
                |mut view| {
                    let mut bytes = Vec::new();
                    ViewField::<CryptoReceiver<CryptoReceiveBufferOf<ServerChoices>>>::field_mut(
                        &mut view,
                    )
                    .read_into(&mut bytes);
                    let deadline = ViewField::<IdleTimeout<Duration>>::field(&view)
                        .deadline(Duration::checked_add);
                    (deadline, bytes)
                },
            )
            .unwrap();
        (reason, open)
    };
    assert_eq!(observed(&mut server), (false, None));
    let path = Path::at(SoleLogicalPath);
    assert_eq!(
        server.operate(&path, |view| ViewField::<PathInput<ServerChoices>>::field(
            &view
        )
        .held_len()),
        Ok(Some(0))
    );
    advance_to(ms(9));
    server
        .operate(&KeyAddress::here(), |mut view| {
            let secret = TrafficSecret::new(HashAlgorithm::Sha256, &[0x5e; 32]).unwrap();
            let _ = ViewField::<OneRttKeys<AwsLcBackend, Duration>>::field_mut(&mut view)
                .install_send(AwsLcBackend, INITIAL_AEAD, secret);
        })
        .unwrap()
        .unwrap();
    let mut deliver = |at, wire| {
        advance_to(ms(at));
        routing.deliver(wire, &over);
        assert!(outer.poll(&mut server).is_pending());
    };
    deliver(10, client_one_rtt(1, PING));
    deliver(11, padded_initial(1, PEER_CLOSE, &keys.client_initial));
    assert_eq!(
        role(&mut server, &over),
        Some(ObservedLinkPathRole::Draining(deadline))
    );
    assert_eq!(observed(&mut server), (true, None));
    assert!(common::take_sent().is_empty());
}
