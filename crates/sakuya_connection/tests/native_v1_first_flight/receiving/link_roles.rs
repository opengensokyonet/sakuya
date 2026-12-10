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
use crate::fixtures::{client_capacities, client_engine};

#[path = "link_roles/recovery_updates.rs"]
mod recovery_updates;

type Tree = Driver<ServerDriver>;
type LinkNode = LinkPath<ServerChoices, Parts>;
type Entry = LinkEntry<ServerChoices, Parts>;
const PING: &[u8] = &[0x01];
const PEER_CLOSE: &[u8] = &[0x01, 0x1c, 0, 0, 0];

fn new_server(validation: AddressValidation) -> (Tree, Routing) {
    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut args = server_args(FirstFlight::Datagrams(Vec::new()), receiver, &routing);
    args.common.first_link.validation = validation;
    let (start, args) = args.into_driver_inputs();
    let mut driver: Tree = Driver::new(
        TestClock,
        list![start],
        list![args, false, ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::here();
    driver
        .operate(&root, |view| {
            ViewField::<HandshakeCancellation>::field(&view).cancel();
            view.requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLogicalPath(SoleLogicalPath),
            ));
        })
        .unwrap()
        .unwrap();
    (driver, routing)
}

fn start(link: &TestLinkId, role: LinkPathRole<Duration>) -> LinkPathStart<TestLink, Duration> {
    LinkPathStart {
        link: TestLink(link.clone()),
        role,
        peer_switched_local_id: false,
    }
}

fn add_link(driver: &mut Tree, link: &TestLinkId, role: LinkPathRole<Duration>) {
    let root = KeyAddress::here();
    driver
        .operate(&root, |view| {
            view.requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLinkPath {
                    path: SoleLogicalPath,
                    link: link.clone(),
                    start: start(link, role),
                },
            ));
        })
        .unwrap()
        .unwrap();
}

fn path(link: &TestLinkId) -> KeyAddress<Root, LinkNode> {
    KeyAddress::<Root, Root>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::child::<LinkNode, _>(link.clone()),
    )
}

fn role(driver: &mut Tree, link: &TestLinkId) -> Option<LinkPathRole<Duration>> {
    driver
        .operate(&path(link), |view| {
            *ViewField::<LinkPathRole<Duration>>::field(&view)
        })
        .unwrap()
}

fn recovery(driver: &mut Tree, link: &TestLinkId) -> bool {
    let key = KeyAddress::<Root, Root>::below::<Path, _, _>(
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
    let (mut server, _routing) = new_server(AddressValidation::Validated);
    let first = link();
    let later = link();
    add_link(&mut server, &first, LinkPathRole::Active);
    add_recovery(&mut server, &first);
    assert_eq!(role(&mut server, &first), Some(LinkPathRole::Active));
    assert_eq!(
        entry(&mut server, &first),
        Some((AddressValidation::Validated, None))
    );
    assert!(recovery(&mut server, &first));
    advance_to(ms(10));
    add_link(&mut server, &later, LinkPathRole::Candidate);
    assert_eq!(role(&mut server, &later), Some(LinkPathRole::Candidate));
    assert_eq!(
        entry(&mut server, &later),
        Some((AddressValidation::NotValidated, Some(0)))
    );
    assert!(!recovery(&mut server, &later));

    type ClientRoot = Connection<ClientChoices, Parts>;
    type ClientPath = LogicalPath<ClientChoices, Parts>;
    type ClientLink = LinkPath<ClientChoices, Parts>;
    type ClientEntry = LinkEntry<ClientChoices, Parts>;
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let (params, args) = args::<ClientChoices, Parts>(
        HandshakeStart::new(client_engine(&tls_clock(), 1), MessageLimits::default()),
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    let mut client = ConnectionDriver::<ClientDriver>::new(
        TestClock,
        list![params],
        list![args, (), ()],
        SoleLogicalPath,
        TestLink(link()),
    );
    let root = KeyAddress::<ClientRoot, ClientRoot>::here();
    client
        .operate(&root, |view| {
            view.requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLinkPath {
                    path: SoleLogicalPath,
                    link: later.clone(),
                    start: start(&later, LinkPathRole::Candidate),
                },
            ));
        })
        .unwrap()
        .unwrap();
    let path = KeyAddress::<ClientRoot, ClientRoot>::below::<ClientPath, _, _>(
        SoleLogicalPath,
        KeyAddress::child::<ClientLink, _>(later.clone()),
    );
    assert_eq!(
        client.operate(&path, |view| *ViewField::<LinkPathRole<Duration>>::field(
            &view
        )),
        Ok(Some(LinkPathRole::Candidate))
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
    let (mut server, _routing) = new_server(AddressValidation::NotValidated);
    let links = [link(), link()];
    let end = ms(50);
    advance_to(ms(20));
    for link in &links {
        add_link(&mut server, link, LinkPathRole::Closing(end));
        assert_eq!(role(&mut server, link), Some(LinkPathRole::Closing(end)));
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
        assert_eq!(role(&mut server, link), Some(LinkPathRole::Closing(end)));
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
    let (mut server, routing) = new_server(AddressValidation::NotValidated);
    let first = link();
    let later = link();
    add_link(&mut server, &first, LinkPathRole::Active);
    add_recovery(&mut server, &first);
    add_link(&mut server, &later, LinkPathRole::Candidate);
    let initial_live = |server: &mut Tree| {
        server
            .operate(&KeyAddress::here(), |view| {
                let keys = ViewField::<InitialKeys<AwsLcBackend>>::field(&view);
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
            matches!(role(&mut server, &link), Some(LinkPathRole::Draining(at)) if at > ms(20))
        );
        assert!(!recovery(&mut server, &link));
    }
    assert_eq!(initial_live(&mut server), (false, false));
    assert!(common::take_sent().is_empty());
}

#[test]
fn a_closing_link_path_reads_only_for_a_close() {
    let (mut server, routing) = new_server(AddressValidation::NotValidated);
    let over = link();
    let deadline = ms(34);
    advance_to(ms(4));
    add_link(&mut server, &over, LinkPathRole::Closing(deadline));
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
        server
            .operate(&KeyAddress::here(), |mut view| {
                let idle = ViewField::<IdleTimeout<Duration>>::field(&view)
                    .deadline(Duration::checked_add);
                let reason =
                    ViewField::<CloseReasonRecord<CloseCauseOf<ServerChoices, Parts>>>::field(
                        &view,
                    )
                    .is_written();
                let mut bytes = Vec::new();
                ViewField::<CryptoReceiver<CryptoReceiveBufferOf<ServerChoices>>>::field_mut(
                    &mut view,
                )
                .read_into(&mut bytes);
                (idle, reason, bytes)
            })
            .unwrap()
            .unwrap()
    };
    assert_eq!(observed(&mut server), (None, false, Vec::new()));
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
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
        Some(LinkPathRole::Draining(deadline))
    );
    assert_eq!(observed(&mut server), (None, true, Vec::new()));
    assert!(common::take_sent().is_empty());
}
