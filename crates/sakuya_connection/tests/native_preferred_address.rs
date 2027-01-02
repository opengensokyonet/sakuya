//! Preferred-address migration through independent client operations.

#![recursion_limit = "1024"]
#![allow(
    clippy::arc_with_non_send_sync,
    reason = "the test uses an in-memory routing domain on one thread"
)]

mod common;
#[allow(
    clippy::too_many_arguments,
    clippy::type_complexity,
    reason = "composition! generates the constructors and concrete loan types"
)]
#[path = "native_preferred_address/composition.rs"]
mod composition;
#[macro_use]
#[allow(
    unused_macros,
    reason = "only the driver construction fixtures are needed"
)]
#[path = "common/handshake.rs"]
mod fixtures;

use std::{
    net::{SocketAddrV4, SocketAddrV6},
    num::NonZeroUsize,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use common::{Outer, TestClock, TestLink, TestLinkId, TestReceiver, advance_to, events, ms};
use fixtures::*;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::Driver, request::NodeRequest, structure::KeyAddress};
use nitori_hetero::{list, list_pat};
use sakuya_connection::{
    clock::ConnectionChoices,
    connection_id::DestinationConnectionIdStrategy,
    kind::{
        Connection, ConnectionPriority, ConnectionRequest, LinkPath, LinkPathStart, LogicalPath,
        SendSide,
    },
    role::{LinkPathInitialRole, derive_link_path_role},
    send_strategy::LinkPathRoleKind,
    share::SoleLogicalPath,
    v1::{
        self, Side,
        amplification::{AddressValidation, AntiAmplificationFactor},
        close::LocalCloseCause,
        connection_ids::{FirstLocalConnectionId, ResetTokenRegistrarOf},
        crypto::CryptoReceiveCapacities,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        input::InitialPathReceiver,
        link::LinkFacts,
        preferred_address::{ClientMigration, probe::PreferredAddressOutcome},
        retry::ContinueOnRetry,
    },
};
use sakuya_recovery_v1::{loss::LossThresholds, receive_journals::MaxAckRanges};
use sakuya_stream_v1::connection::CloseReason;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{
    connection_id::{NonEmptyCid, StatelessResetToken},
    role::Role,
    stream_count::StreamCount,
    transport_parameters::{
        TransportParameters,
        integer::{
            ActiveConnectionIdLimit, InitialMaxData, InitialMaxStreamDataBidiLocal,
            InitialMaxStreamDataBidiRemote, InitialMaxStreamsBidi, MaxIdleTimeout,
        },
        preferred_address::{PreferredAddress, PreferredAddressFamilies},
        stateless_reset_token::StatelessResetToken as ResetTokenParameter,
    },
};

handshake_args!();

const PREFERRED_ID: &[u8; 8] = b"prefer01";
const PREFERRED_TOKEN: [u8; 16] = [0x2b; 16];

choices!(
    pub MigrationClient,
    v1::Client<ClientConfiguration, common::TestTokenSink, ContinueOnRetry>,
    events::RecordingEvents
);

type Parts = sakuya_wire::parts::List![v1::Part];
type Root = Connection<MigrationClient, Parts>;
type Path = LogicalPath<MigrationClient, Parts>;
type LinkNode = LinkPath<MigrationClient, Parts>;

/// Keeps the ordinary client's observation policy and fails if either
/// hook runs during migration.
pub struct UnobservedMigration;
impl sakuya_v1_test_client::ClientFixture for UnobservedMigration {
    type Client = MigrationClient;
    type Observe = <MigrationClient as sakuya_v1_test_client::ClientFixture>::Observe;

    fn confirmed(_: &v1::confirmation::HandshakeConfirmation) {
        panic!("the migration client must not observe confirmation");
    }

    fn closed(_: &v1::close::CloseReasonRecord<v1::CloseCauseOf<MigrationClient, Parts>>) {
        panic!("the migration client must not observe closure");
    }
}
/// The client composition used for preferred address migration.
pub type MigrationChoices = sakuya_v1_test_client::Composition<UnobservedMigration>;

// The address of the server the client connects to, before it migrates.
const SERVER_ADDRESS: &str = "192.0.2.100:4433";

// A successful request keeps the original binding and its local end.
// TestLink has a single local end per binding.
fn link_for_last_request() -> TestLinkId {
    let (active, peer) = common::beside::attempts()
        .pop()
        .expect("a link beside the active link was requested");
    TestLinkId::new::<()>(0, peer, &active.binding)
}

// A client whose active link goes to the server's address, which gives a link
// beside it as the test answers.
fn client(
    addresses: PreferredAddressFamilies,
    handshake_token: Option<StatelessResetToken>,
) -> (Driver<MigrationChoices>, TestLinkId) {
    client_over(
        link_to(SERVER_ADDRESS.parse().unwrap()),
        addresses,
        handshake_token,
    )
}

fn client_over(
    original: TestLinkId,
    addresses: PreferredAddressFamilies,
    handshake_token: Option<StatelessResetToken>,
) -> (Driver<MigrationChoices>, TestLinkId) {
    common::reset_links();
    events::reset();
    advance_to(ms(0));
    common::beside::enable();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&CLIENT_CID)]);
    let args = args::<MigrationClient, Parts>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    );
    let (start, args) = args.into_driver_inputs();
    let sakuya_connection::kind::BeforeInitialPath {
        mut driver,
        initial,
    } = sakuya_connection::kind::driver_before_initial_path::<MigrationChoices, _, _>(
        TestClock,
        list![start],
        list![args, (), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    driver
        .run_scoped::<Root, composition::QueuePaths, _>(&root, |requests| {
            requests.push(NodeRequest::new(
                root.clone(),
                initial.path.request(SoleLogicalPath),
            ));
            requests.push(NodeRequest::new(
                root.clone(),
                initial.link.request(
                    SoleLogicalPath,
                    original.clone(),
                    LinkPathStart {
                        link: TestLink(original.clone()),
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
    let open = sakuya_connection::kind::Open::<MigrationClient, Parts>::at();
    driver
        .run_scoped::<_, composition::LearnPeerParameters, _>(&open, |phases| {
            let mut params = TransportParameters::<Vec<u8>>::new();
            params.set(PreferredAddress {
                addresses,
                connection_id: NonEmptyCid::new(cid(PREFERRED_ID)).unwrap(),
                stateless_reset_token: StatelessResetToken::new(PREFERRED_TOKEN),
            });
            if let Some(token) = handshake_token {
                params.set(ResetTokenParameter::new(token));
            }
            let ((), notify) = phases.next(|peer| {
                assert!(peer.receive(params.known).is_some());
            });
            let ((), _) = notify.next(|mut firing| firing.fire(()));
        })
        .unwrap()
        .unwrap();
    (driver, original)
}

fn confirm(driver: &mut Driver<MigrationChoices>) {
    driver
        .run_scoped::<Root, composition::ConfirmHandshake, _>(&KeyAddress::here(), |phases| {
            let (state, steps) = phases.next(|state| state);
            assert_eq!(
                state,
                sakuya_connection::v1::confirmation::HandshakeConfirmation::NotConfirmed
            );
            let (_, steps) = steps.next(|mut fire| fire.fire(()));
            steps.next(|requests| {
                requests.push(nitori_driver::request::NodeRequest::new(
                    KeyAddress::here(),
                    sakuya_connection::kind::ConnectionRequest::test_end_handshake(),
                ))
            });
        })
        .unwrap()
        .unwrap();
}

fn close(driver: &mut Driver<MigrationChoices>) {
    driver
        .run_scoped::<Root, composition::RecordClose, _>(&KeyAddress::here(), |phases| {
            let reason =
                CloseReason::Local(Arc::new(LocalCloseCause::Application(common::AppClose(7))));
            let ((), notify) = phases.next(|record| assert!(record.record(reason).is_some()));
            let ((), _) = notify.next(|mut firing| firing.fire(()));
        })
        .unwrap()
        .unwrap();
}

fn link_path(
    driver: &mut Driver<MigrationChoices>,
    id: &TestLinkId,
) -> Option<(LinkPathRoleKind, bool, bool)> {
    let path = Path::below(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(id.clone()),
    );
    driver
        .run_scoped::<LinkNode, composition::InspectLinkPath, _>(
            &path,
            |list_pat![
                link, sides, expiry, recovery, open, sending, validation, migration
            ]| {
                let role = derive_link_path_role(
                    &link,
                    sides.and_then(|active| active.link()),
                    sides.is_some(),
                    recovery.is_some(),
                    expiry.is_settling(),
                    open.is_some(),
                    sending.is_some(),
                );
                (
                    role,
                    validation.is_some_and(|v| v.is_due()),
                    migration.awaits_validation(),
                )
            },
        )
        .unwrap()
}

fn preferred_id_is_offered(driver: &mut Driver<MigrationChoices>, link: &TestLinkId) -> bool {
    let side = SendSide::<MigrationClient, Parts>::at(SoleLogicalPath);
    driver
        .run_scoped::<SendSide<MigrationClient, Parts>, composition::InspectConnectionIds, _>(
            &side,
            |ids| {
                DestinationConnectionIdStrategy::<
                    TestLinkId,
                    Duration,
                    ResetTokenRegistrarOf<MigrationClient>,
                >::offer(ids.destination(), link)
                .any(|offered| offered.sequence == 1 && offered.id == cid(PREFERRED_ID))
            },
        )
        .unwrap()
        .unwrap()
}

#[test]
fn a_component_can_get_a_link_beside_the_clone_it_borrows() {
    use nitori_driver::need::Ref;
    use sakuya_connection::{kind::LinkEntry, v1::link::LinkClone};

    let v4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(PreferredAddressFamilies::Ipv4(v4), None);
    let entry =
        KeyAddress::<Root, Root>::child::<LinkEntry<MigrationClient, Parts>, _>(original.clone());
    let address = "192.0.2.99:4433".parse().unwrap();
    let mut connect = driver
        .lend::<_, Ref<LinkClone<TestLink>>, _>(&entry, |beside| {
            beside.connect_beside(common::address(address))
        })
        .unwrap()
        .unwrap()
        .expect("the link offers an attempt");

    // The connection is no longer borrowed while the component waits.
    assert_eq!(
        common::beside::attempts(),
        [(original, common::address(address))]
    );
    let candidate = link_for_last_request();
    common::beside::push_result(Ok(TestLink(candidate.clone())));
    assert!(matches!(
        Outer::new().poll(&mut connect),
        std::task::Poll::Ready(Ok(TestLink(id))) if id == candidate
    ));
    assert!(link_path(&mut driver, &candidate).is_none());
}

#[test]
fn confirmation_wakes_each_reader_without_initiating_a_connect() {
    let v4: SocketAddrV4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(PreferredAddressFamilies::Ipv4(v4), None);
    let first = Outer::new();
    let second = Outer::new();
    let cancelled = Outer::new();
    assert!(first.poll(&mut driver).is_pending());
    assert!(driver.peer_preferred_address().unwrap().is_none());
    let mut a = driver.migration_changed().unwrap();
    let mut b = driver.migration_changed().unwrap();
    let mut c = driver.migration_changed().unwrap();
    assert!(first.poll(&mut a).is_pending());
    assert!(second.poll(&mut b).is_pending());
    assert!(cancelled.poll(&mut c).is_pending());
    drop(c);
    let wakes = first.wakes();
    confirm(&mut driver);
    assert!(first.wakes() > wakes);
    assert!(second.wakes() > 0);
    assert_eq!(cancelled.wakes(), 0);
    assert!(first.poll(&mut a).is_ready());
    assert!(second.poll(&mut b).is_ready());
    assert!(first.poll(&mut driver).is_pending());
    assert!(common::beside::attempts().is_empty());
    assert_eq!(
        driver.peer_preferred_address().unwrap(),
        Some(PreferredAddressFamilies::Ipv4(v4))
    );
    assert_eq!(
        driver.with_initial_link(|link| link.id().clone()).unwrap(),
        Some(original.clone())
    );
    assert!(preferred_id_is_offered(&mut driver, &original));
}

fn beside(original: &TestLinkId, peer: std::net::SocketAddr) -> TestLink {
    TestLink(TestLinkId::new::<()>(
        0,
        common::address(peer),
        &original.binding,
    ))
}

#[test]
fn a_client_with_a_link_can_submit_directly_only_once_and_only_after_confirmation() {
    let v4: SocketAddrV4 = "192.0.2.1:4433".parse().unwrap();
    let v6: SocketAddrV6 = "[2001:db8::1]:4433".parse().unwrap();
    let (mut driver, original) = client(PreferredAddressFamilies::Both(v4, v6), None);
    let candidate = beside(&original, v4.into());
    assert!(
        driver
            .probe_preferred_address(candidate.clone())
            .unwrap()
            .is_none()
    );
    assert!(link_path(&mut driver, &candidate.0).is_none());
    confirm(&mut driver);
    let wrong = beside(&original, "192.0.2.1:4444".parse().unwrap());
    assert!(
        driver
            .probe_preferred_address(wrong.clone())
            .unwrap()
            .is_none()
    );
    assert!(
        driver
            .probe_preferred_address(TestLink(link_to(v4.into())))
            .unwrap()
            .is_none()
    );
    assert!(
        driver
            .probe_preferred_address_if_current(Some(&wrong.0), candidate.clone())
            .unwrap()
            .is_none()
    );
    assert!(link_path(&mut driver, &wrong.0).is_none());
    assert!(driver.can_probe_preferred_address(&original).unwrap());
    let mut changed = driver.migration_changed().unwrap();
    let probe = driver
        .probe_preferred_address(candidate.clone())
        .unwrap()
        .unwrap();
    assert_eq!(probe.link(), &candidate.0);
    let other = driver.pending_preferred_address_probe().unwrap().unwrap();
    assert!(probe.same_attempt(&other));
    let mut first = std::pin::pin!(probe.finished());
    let mut second = std::pin::pin!(other.finished());
    assert!(Outer::new().poll(&mut first).is_pending());
    assert!(Outer::new().poll(&mut second).is_pending());
    assert!(Outer::new().poll(&mut changed).is_ready());
    assert!(!driver.can_probe_preferred_address(&original).unwrap());
    assert!(
        driver
            .probe_preferred_address(candidate.clone())
            .unwrap()
            .is_none()
    );
    assert!(
        driver
            .probe_preferred_address(beside(&original, v6.into()))
            .unwrap()
            .is_none()
    );
    assert!(common::beside::attempts().is_empty());
    assert_eq!(
        link_path(&mut driver, &candidate.0),
        Some((LinkPathRoleKind::Candidate, true, true))
    );
    assert_eq!(
        link_path(&mut driver, &original),
        Some((LinkPathRoleKind::Active, false, false))
    );
    advance_to(ms(7));
    close(&mut driver);
    assert!(driver.pending_preferred_address_probe().unwrap().is_none());
    let std::task::Poll::Ready(a) = Outer::new().poll(&mut first) else {
        panic!("closed")
    };
    let std::task::Poll::Ready(b) = Outer::new().poll(&mut second) else {
        panic!("closed")
    };
    assert!(Arc::ptr_eq(&a, &b));
    assert!(
        matches!(&*a, PreferredAddressOutcome::Closed { at, reason: CloseReason::Local(_) } if *at == ms(7))
    );
    assert!(Arc::ptr_eq(&a, &probe.outcome().unwrap()));
}

#[test]
fn a_preferred_address_id_with_the_handshake_reset_token_is_ignored() {
    let v4: SocketAddrV4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(
        PreferredAddressFamilies::Ipv4(v4),
        Some(StatelessResetToken::new(PREFERRED_TOKEN)),
    );

    assert!(!preferred_id_is_offered(&mut driver, &original));
}

#[test]
fn closing_invalidates_pending_attempts_and_new_subscriptions() {
    let v4: SocketAddrV4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(PreferredAddressFamilies::Ipv4(v4), None);
    confirm(&mut driver);
    let mut changed = driver.migration_changed().unwrap();
    let outer = Outer::new();
    assert!(outer.poll(&mut changed).is_pending());
    let mut connect = driver
        .with_initial_link(|link| link.connect_beside(common::address(v4.into())))
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(outer.poll(&mut connect).is_pending());
    let candidate = link_for_last_request();
    close(&mut driver);
    assert!(outer.wakes() > 0);
    assert!(outer.poll(&mut changed).is_ready());
    assert!(
        outer
            .poll(&mut driver.migration_changed().unwrap())
            .is_ready()
    );
    assert!(driver.handshake_confirmation().unwrap().is_none());
    assert!(!driver.can_probe_preferred_address(&original).unwrap());
    assert!(
        driver
            .probe_preferred_address(TestLink(candidate.clone()))
            .unwrap()
            .is_none()
    );
    assert!(link_path(&mut driver, &candidate).is_none());
}

fn connect_failures() -> Vec<events::Recorded> {
    events::recorded(Role::Client)
        .into_iter()
        .filter(|event| {
            matches!(
                event,
                events::Recorded::PreferredAddressConnectFailed { .. }
            )
        })
        .collect()
}

#[test]
fn reports_only_an_actual_connection_error_for_an_advertised_target() {
    let v4: SocketAddrV4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(PreferredAddressFamilies::Ipv4(v4), None);
    confirm(&mut driver);
    let mut attempt = driver
        .with_initial_link(|link| link.connect_beside(common::address(v4.into())))
        .unwrap()
        .unwrap()
        .unwrap();
    common::beside::push_result(Err("binding unavailable"));
    let std::task::Poll::Ready(Err(reason)) = Outer::new().poll(&mut attempt) else {
        panic!("the binding failed");
    };
    driver
        .preferred_address_connect_failed(&original, "192.0.2.2:4433".parse().unwrap(), &reason)
        .unwrap();
    assert!(connect_failures().is_empty());
    driver
        .preferred_address_connect_failed(&original, v4.into(), &reason)
        .unwrap();
    assert_eq!(
        connect_failures(),
        [events::Recorded::PreferredAddressConnectFailed {
            address: v4.into(),
            reason: "binding unavailable".into(),
        }]
    );
    assert!(driver.can_probe_preferred_address(&original).unwrap());
}

#[test]
fn a_different_transport_alternative_is_not_a_preferred_address() {
    let v4: SocketAddrV4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client_over(link(), PreferredAddressFamilies::Ipv4(v4), None);
    confirm(&mut driver);
    assert!(
        driver
            .probe_preferred_address(beside(&original, v4.into()))
            .unwrap()
            .is_none()
    );
}

// Abandon the sole path as a peer's PATH_ABANDON does: its send side ends,
// its logical path is retained until `retained` (`None`: past what the
// clock represents), and its active link path over `link` settles until
// `until`.
fn abandon(
    driver: &mut Driver<MigrationChoices>,
    link: &TestLinkId,
    until: Duration,
    retained: Option<Duration>,
) {
    let root = KeyAddress::<Root, Root>::here();
    driver
        .run_scoped::<Root, composition::QueuePaths, _>(&root, |requests| {
            requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::EndSendSide(SoleLogicalPath),
            ));
            requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddRetention {
                    path: SoleLogicalPath,
                    until: retained,
                    error: sakuya_wire_v1::transport_error::TransportErrorCode::NO_ERROR,
                },
            ));
        })
        .unwrap()
        .unwrap();
    let path = Path::below(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
    );
    driver
        .run_scoped::<LinkNode, composition::ChangeRole, _>(&path, |phases| {
            let (happened, notify) = phases.next(|list_pat![link, sides, expiry]| {
                if let Some(active) = sides {
                    active.clear_if(&link);
                }
                expiry.set_settling(until)
            });
            let ((), notify) = notify.next(|mut fire| fire.fire(()));
            notify.next(|mut fire| {
                if happened.is_some() {
                    fire.fire(());
                }
            });
        })
        .unwrap()
        .unwrap();
}

// Whether the sole logical path is still there.
fn has_path(driver: &mut Driver<MigrationChoices>) -> bool {
    matches!(
        driver.operate(&Path::at(SoleLogicalPath), |_| ()),
        Ok(Some(()))
    )
}

// The path is abandoned while the connect to the preferred address is
// pending. Once the connect completes, the abandoned path builds no
// candidate over the new link (RFC 10069 §3.4), so nothing keeps it past
// its retention and its settling link path.
#[test]
fn a_connect_completing_after_the_abandonment_builds_no_candidate() {
    let v4: SocketAddrV4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(PreferredAddressFamilies::Ipv4(v4), None);
    let outer = Outer::new();

    assert!(outer.poll(&mut driver).is_pending());
    confirm(&mut driver);
    assert!(outer.poll(&mut driver).is_pending());
    let mut connect = driver
        .with_initial_link(|link| link.connect_beside(common::address(v4.into())))
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(outer.poll(&mut connect).is_pending());
    let mut changed = driver.migration_changed().unwrap();
    assert!(outer.poll(&mut changed).is_pending());
    let until = common::now() + ms(50);
    abandon(&mut driver, &original, until, Some(until));
    assert!(outer.poll(&mut changed).is_ready());
    assert!(!driver.can_probe_preferred_address(&original).unwrap());
    let candidate = link_for_last_request();
    common::beside::push_result(Ok(TestLink(candidate.clone())));
    let std::task::Poll::Ready(Ok(late)) = outer.poll(&mut connect) else {
        panic!("the late link is ready");
    };
    assert!(driver.probe_preferred_address(late).unwrap().is_none());
    assert!(link_path(&mut driver, &candidate).is_none());
    assert!(has_path(&mut driver));

    advance_to(until + ms(1));
    let _ = outer.poll(&mut driver);
    assert!(link_path(&mut driver, &original).is_none());
    assert!(!has_path(&mut driver), "the retained path ended");
}

// A retention whose end the clock cannot represent passes at once, as a
// link path settling past what the clock represents settles until now:
// the logical path ends with its last link path.
#[test]
fn a_retention_past_what_the_clock_represents_passes_at_once() {
    let v4: SocketAddrV4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(PreferredAddressFamilies::Ipv4(v4), None);
    let outer = Outer::new();

    assert!(outer.poll(&mut driver).is_pending());
    let until = common::now() + ms(50);
    abandon(&mut driver, &original, until, None);
    let _ = outer.poll(&mut driver);
    assert!(has_path(&mut driver));

    advance_to(until + ms(1));
    let _ = outer.poll(&mut driver);
    assert!(link_path(&mut driver, &original).is_none());
    assert!(!has_path(&mut driver), "the retained path ended");
}

#[test]
fn ended_link_releases_the_slot_and_old_observers_stay_with_the_first_probe() {
    let v4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(PreferredAddressFamilies::Ipv4(v4), None);
    confirm(&mut driver);
    let first = beside(&original, v4.into());
    let probe = driver
        .probe_preferred_address(first.clone())
        .unwrap()
        .unwrap();
    let cancelled = Outer::new();
    let live = Outer::new();
    let mut waiting = std::pin::pin!(probe.finished());
    assert!(live.poll(&mut waiting).is_pending());
    {
        let mut discard = std::pin::pin!(probe.finished());
        assert!(cancelled.poll(&mut discard).is_pending());
    }
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    common::end_link(&first.0);
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(cancelled.wakes(), 0);
    assert!(live.wakes() > 0);
    let std::task::Poll::Ready(result) = live.poll(&mut waiting) else {
        panic!("the candidate ended")
    };
    assert!(matches!(
        &*result,
        PreferredAddressOutcome::LinkEnded { reason: (), .. }
    ));
    assert!(driver.probe_preferred_address(first).unwrap().is_none());
    assert!(driver.can_probe_preferred_address(&original).unwrap());
    let replacement = beside(&original, v4.into());
    let next = driver
        .probe_preferred_address(replacement)
        .unwrap()
        .unwrap();
    assert!(!probe.same_attempt(&next));
    assert!(next.outcome().is_none());
    assert!(Arc::ptr_eq(&result, &probe.outcome().unwrap()));
    drop(driver);
    assert!(next.outcome().is_some());
}

#[test]
fn no_nonempty_fresh_destination_id_means_no_submission() {
    let v4 = "192.0.2.1:4433".parse().unwrap();
    let (mut driver, original) = client(
        PreferredAddressFamilies::Ipv4(v4),
        Some(StatelessResetToken::new(PREFERRED_TOKEN)),
    );
    confirm(&mut driver);
    assert!(!preferred_id_is_offered(&mut driver, &original));
    assert!(
        driver
            .probe_preferred_address(beside(&original, v4.into()))
            .unwrap()
            .is_none()
    );
    assert!(driver.pending_preferred_address_probe().unwrap().is_none());
}
