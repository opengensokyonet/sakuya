//! Settle the recovery changes between two path validations in one packet.

use sakuya_connection::{
    connection_id::DestinationConnectionIdStrategy,
    kind::{BeforeDraining, Open, PathEntry, PathValidation, Recovery, SendSide},
    role::{ActiveLinkPath, derive_link_path_role, driver::LinkPathExpiry},
    send_strategy::LinkPathRoleKind,
    share::SoleLogicalPath,
    v1::{
        connection_ids::PathDestinationConnectionIdsOf, keys::OneRttProtection,
        migration::SwitchTiming,
    },
};
use sakuya_var_int::codec::read_var_int;
use sakuya_wire_v1::frame::{
    Frame, FrameTypeValue, PATH_DATA_LEN,
    codec::read_fields,
    path_response::{PathResponseFrame, codec::write_path_response_frame},
    ping::{PingFrame, codec::write_ping_frame},
};

use super::*;

type Path = LogicalPath<ServerChoices, Parts>;
type LinkNode = LinkPath<ServerChoices, Parts>;

#[path = "../common/protected_one_rtt.rs"]
mod protected_one_rtt;

pub(super) fn seal(
    driver: &mut ConnectionDriver<ServerDriver>,
    number: u32,
    payload: &[u8],
) -> Bytes {
    driver
        .operate(&KeyAddress::here(), |view| {
            let keys =
                ViewField::<v1::keys::OneRttKeys<AwsLcBackend, std::time::Duration>>::field(&view);
            protected_one_rtt::seal(keys, &SERVER_CID, number, payload)
        })
        .unwrap()
        .unwrap()
}

fn read_challenge(
    driver: &mut ConnectionDriver<ServerDriver>,
    datagram: &Bytes,
) -> Option<[u8; PATH_DATA_LEN]> {
    if datagram[0] & 0x80 != 0 {
        return None;
    }
    driver
        .operate(&KeyAddress::here(), |view| {
            let keys =
                ViewField::<v1::keys::OneRttKeys<AwsLcBackend, std::time::Duration>>::field(&view);
            let keys = keys.send().expect("the server has 1-RTT send keys");
            let mut wire = datagram.to_vec();
            let pn_offset = 1 + CLIENT_CID.len();
            let truncated = keys.header().remove(&mut wire, pn_offset).unwrap();
            let mut payload: &[u8] = keys
                .packet()
                .open(
                    &SoleLogicalPath,
                    truncated.decode(None),
                    &mut wire,
                    pn_offset + truncated.encoded_len().get(),
                )
                .unwrap();
            while !payload.is_empty() {
                let kind = FrameTypeValue::of(read_var_int(&mut payload).unwrap()).unwrap();
                if let Frame::PathChallenge(frame) = read_fields(&mut payload, kind).unwrap() {
                    return Some(frame.data());
                }
            }
            None
        })
        .unwrap()
        .unwrap()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObservedLinkPathRole {
    Active,
    Candidate,
    Settling(std::time::Duration),
    Closing(std::time::Duration),
    Draining(std::time::Duration),
}

fn path_state(
    driver: &mut ConnectionDriver<ServerDriver>,
    link: &TestLinkId,
) -> (ObservedLinkPathRole, bool) {
    let at = Path::below(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
    );
    let (end_time, is_settling, awaits_validation) = driver
        .operate(&at, |view| {
            let nitori_hetero::list_pat![expiry, migration] = view
                .into_fields::<nitori_hetero::List![
                    LinkPathExpiry<std::time::Duration>,
                    v1::migration::rules::LinkPathMigrationOf<ServerChoices>
                ]>();
            (
                expiry.end_time(),
                expiry.is_settling(),
                migration.awaits_validation(),
            )
        })
        .unwrap()
        .expect("the link path exists");
    let recovery_at = Path::below(
        SoleLogicalPath,
        KeyAddress::below::<LinkNode, _, _>(
            link.clone(),
            KeyAddress::child::<Recovery<ServerChoices, Parts>, _>(()),
        ),
    );
    let has_recovery = driver.operate(&recovery_at, |_| ()).unwrap().is_some();
    let send_side =
        KeyAddress::<ServerRoot, ServerRoot>::below::<PathEntry<ServerChoices, Parts>, _, _>(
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
        KeyAddress::<ServerRoot, ServerRoot>::child::<BeforeDraining<ServerChoices, Parts>, _>(());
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
    let role = match kind {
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
    };
    (role, awaits_validation)
}

fn with_migration_handshake<const N: usize>(
    body: impl FnOnce(
        &mut ConnectionDriver<ServerDriver>,
        &Routing,
        &TestLinkId,
        &Outer,
        [TestLinkId; N],
    ),
) {
    with_migration_handshake_with_idle_timeouts(None, body);
}

/// [`with_migration_handshake`] with `idle_timeouts` as the client's and the
/// server's `max_idle_timeout` in milliseconds, when given.
pub(super) fn with_migration_handshake_with_idle_timeouts<const N: usize>(
    idle_timeouts: Option<[u32; 2]>,
    body: impl FnOnce(
        &mut ConnectionDriver<ServerDriver>,
        &Routing,
        &TestLinkId,
        &Outer,
        [TestLinkId; N],
    ),
) {
    with_native_drivers_with_idle_timeouts(
        ServerFirstFlight::Read,
        1,
        idle_timeouts,
        |client, client_outer, client_routing, client_link, server, routing, original, outer| {
            run_native_handshake(
                client,
                client_outer,
                client_routing,
                client_link,
                server,
                routing,
                original,
                outer,
            );
            let candidates = std::array::from_fn(|_| link());
            let path =
                sakuya_connection::kind::SendSide::<ServerChoices, Parts>::at(SoleLogicalPath);
            let deadline = common::now() + ms(100);
            loop {
                let spare = server
                    .operate(&path, |view| {
                        let ids = ViewField::<PathDestinationConnectionIdsOf<ServerChoices>>::field(
                            &view,
                        );
                        <common::TestDestinationConnectionIds as DestinationConnectionIdStrategy<
                            TestLinkId,
                            std::time::Duration,
                            common::TestResetTokenRegistrar,
                        >>::offer(ids.destination(), &candidates[0])
                        .filter(|id| id.sequence != 0)
                        .count()
                    })
                    .unwrap()
                    .expect("the handshake has an active logical path");
                if spare >= N {
                    break;
                }
                assert!(
                    common::now() < deadline,
                    "the server received {spare} spare connection IDs by {deadline:?}, expected {N}"
                );
                advance_to(common::now() + ms(1));
                poll_and_deliver(client_outer, client, routing, original);
                poll_and_deliver(outer, server, client_routing, client_link);
            }
            common::take_sent_markings();
            body(server, routing, original, outer, candidates);
        },
    );
}

#[test]
fn the_second_validation_sees_the_first_migrations_recovery_layer() {
    with_migration_handshake(|server, routing, original, outer, candidates: [_; 2]| {
        common::set_migration(common::TestAdmission::Accept, SwitchTiming::AfterValidation);

        let mut payload = Vec::new();
        write_ping_frame(&mut payload, PingFrame);
        payload.resize(MIN_DATAGRAM_SIZE, 0);

        for (number, candidate) in [100, 101].into_iter().zip(&candidates) {
            routing.deliver(seal(server, number, &payload), candidate);
            assert!(outer.poll(server).is_pending());
            assert_eq!(
                path_state(server, candidate),
                (ObservedLinkPathRole::Candidate, true)
            );
        }

        let sent = common::take_sent();
        let markings = common::take_sent_markings();
        assert_eq!(sent.len(), markings.len());
        let mut responses = Vec::new();
        for candidate in &candidates {
            let challenge = sent
                .iter()
                .zip(&markings)
                .filter(|(_, (link, _))| link == candidate)
                .find_map(|((_, datagram), _)| read_challenge(server, datagram))
                .expect("the candidate sent a PATH_CHALLENGE");
            write_path_response_frame(&mut responses, PathResponseFrame::new(challenge));
        }

        routing.deliver(seal(server, 102, &responses), original);
        assert!(outer.poll(server).is_pending());

        let [first, second] = candidates.map(|link| path_state(server, &link));
        assert!(
            matches!(
                (first, second),
                (
                    (ObservedLinkPathRole::Settling(_), false),
                    (ObservedLinkPathRole::Active, false)
                ) | (
                    (ObservedLinkPathRole::Active, false),
                    (ObservedLinkPathRole::Settling(_), false)
                )
            ),
            "the first validated path has a recovery layer when the second switch settles it: {first:?}, {second:?}"
        );
    });
}

#[test]
fn a_failed_active_validation_holds_then_restores_its_fallback() {
    use std::{sync::Arc, task::Waker, time::Duration};

    use kasen_handshake::crypto_stream::CryptoLevel;

    with_migration_handshake(|server, routing, original, outer, [candidate]| {
        common::set_migration(common::TestAdmission::Accept, SwitchTiming::Now);
        let path = Path::at(SoleLogicalPath);
        let link_at = |id: &TestLinkId| {
            Path::below(
                SoleLogicalPath,
                KeyAddress::<Path, Path>::child::<LinkNode, _>(id.clone()),
            )
        };
        let fallback = |server: &mut ConnectionDriver<ServerDriver>| {
            let role = path_state(server, original).0;
            let timer = server
                .operate(&link_at(original), |view| {
                    let expiry = ViewField::<
                        v1::driver_declarations::LinkPathExpiry<std::time::Duration>,
                    >::waker(&view);
                    let timers = ViewField::<
                        nitori_driver_timer::TimerTable<TestClock, ConnectionPriority>,
                    >::field(&view.parent.parent);
                    timers.get(&expiry)
                })
                .unwrap()
                .expect("the fallback still exists");
            (role, timer)
        };

        let mut ping = Vec::new();
        write_ping_frame(&mut ping, PingFrame);
        ping.resize(MIN_DATAGRAM_SIZE, 0);
        routing.deliver(seal(server, 100, &ping), &candidate);
        assert!(outer.poll(server).is_pending());
        assert_eq!(
            path_state(server, &candidate).0,
            ObservedLinkPathRole::Active
        );
        let validation_at = |id: &TestLinkId| {
            Path::below(
                SoleLogicalPath,
                KeyAddress::below::<LinkNode, _, _>(
                    id.clone(),
                    KeyAddress::child::<PathValidation<ServerChoices, Parts>, _>(()),
                ),
            )
        };
        let abandon = server
            .operate(&validation_at(&candidate), |view| {
                ViewField::<v1::path_validation::PathValidationOf<ServerChoices>>::field(&view)
                    .abandon_at()
                    .expect("timed validation")
            })
            .unwrap()
            .unwrap();
        let granularity = LossThresholds::recommended(ms(1)).unwrap().granularity();
        let hold = abandon + granularity;
        assert_eq!(
            fallback(server),
            (ObservedLinkPathRole::Settling(hold), Some(hold))
        );

        let sent = common::take_sent();
        let markings = common::take_sent_markings();
        let challenge = sent
            .iter()
            .zip(&markings)
            .filter(|(_, (link, _))| link == original)
            .find_map(|((_, datagram), _)| read_challenge(server, datagram))
            .expect("the original link sent a PATH_CHALLENGE");
        let mut response = Vec::new();
        write_path_response_frame(&mut response, PathResponseFrame::new(challenge));
        routing.deliver(seal(server, 101, &response), original);
        assert!(outer.poll(server).is_pending());

        // Park the receive call until the test has inspected the fallback held by
        // the failed validation. A new datagram will wake receive independently.
        struct Concluded(std::sync::atomic::AtomicBool);
        impl std::task::Wake for Concluded {
            fn wake(self: Arc<Self>) {
                self.0.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let concluded = Arc::new(Concluded(false.into()));
        let waker = Waker::from(concluded.clone());
        server
            .operate(&path, |mut view| {
                let input =
                    ViewField::<v1::input::LogicalPathInput<TestLink, TestReceiver>>::field_mut(
                        &mut view,
                    );
                let queued = v1::input::driver::check_queued_validation::<
                    ServerChoices,
                    sakuya_wire_v1::header::V1,
                >(input, &waker);
                assert!(!queued);
            })
            .unwrap()
            .unwrap();

        let late = abandon + Duration::from_micros(500);
        advance_to(late);
        assert!(outer.poll(server).is_pending());
        assert!(concluded.0.load(std::sync::atomic::Ordering::Relaxed));
        let extended = late + granularity;
        assert_eq!(
            fallback(server),
            (ObservedLinkPathRole::Settling(extended), Some(extended))
        );

        // Only an Active planner can send CRYPTO. Leave fresh 1-RTT data for
        // the fallback's planner to send when it sees its role change.
        let open = sakuya_connection::kind::Open::<ServerChoices, Parts>::at();
        server
            .operate(&open, |mut view| {
                let sender = ViewField::<
                    v1::crypto::send::CryptoSender<v1::CryptoSendBufferOf<ServerChoices>>,
                >::field_mut(&mut view);
                let _ = sender.write(Bytes::from_static(b"fallback")).unwrap();
                assert!(sender.has_unsent(CryptoLevel::OneRtt));
            })
            .unwrap()
            .unwrap();
        common::take_sent();
        common::take_sent_markings();
        routing.deliver(seal(server, 102, &[0; 32]), original);
        assert!(outer.poll(server).is_pending());
        assert_eq!(fallback(server), (ObservedLinkPathRole::Active, None));
        assert!(
            common::take_sent_markings()
                .iter()
                .any(|(link, _)| link == original)
        );
        server
            .operate(&open, |view| {
                let sender = ViewField::<
                    v1::crypto::send::CryptoSender<v1::CryptoSendBufferOf<ServerChoices>>,
                >::field(&view);
                assert!(!sender.has_unsent(CryptoLevel::OneRtt));
            })
            .unwrap()
            .unwrap();
    });
}

#[test]
fn a_validation_given_up_with_a_late_timer_still_finds_its_fallback() {
    use sakuya_connection::{
        kind::LinkEntry,
        v1::{
            amplification::AntiAmplification,
            keys::{DirectionKeys, InitialKeys, LevelKeys},
            link::LinkFacts,
            path_validation::PathValidationOf,
        },
    };
    use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};

    with_migration_handshake(|server, routing, original, outer, [candidate]| {
        // Model a server that has 1-RTT receive keys and can still receive
        // Initial packets. The candidate has not been address validated.
        let secrets = InitialSecrets::derive(&AwsLcBackend, &cid(&CLIENT_DCID)).unwrap();
        let keys = LevelKeys {
            send: DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.server),
            receive: DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client),
        };
        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        let retained = server
            .operate(&root, |mut view| {
                let initial =
                    ViewField::<v1::keys::InitialKeySlot<InitialKeys<AwsLcBackend>>>::field_mut(
                        &mut view,
                    )
                    .keys_mut();
                assert!(matches!(initial, InitialKeys::Discarded));
                *initial = InitialKeys::Live(Box::new(keys));
                ViewField::<ConnectionHandleStateOf<ServerChoices, Parts>>::field_mut(&mut view)
                    .retain_after_end()
            })
            .unwrap()
            .unwrap();
        common::set_migration(common::TestAdmission::Accept, SwitchTiming::Now);

        let mut ping = Vec::new();
        write_ping_frame(&mut ping, PingFrame);
        advance_to(common::now() + ms(10));
        routing.deliver(seal(server, 1001, &ping), &candidate);
        assert!(outer.poll(server).is_pending());
        assert_eq!(
            path_state(server, &candidate).0,
            ObservedLinkPathRole::Active
        );
        assert!(matches!(
            path_state(server, original).0,
            ObservedLinkPathRole::Settling(_)
        ));

        let sent = common::take_sent();
        let markings = common::take_sent_markings();
        let challenge = |server: &mut ConnectionDriver<ServerDriver>, id: &TestLinkId| {
            sent.iter()
                .zip(&markings)
                .filter(|(_, (link, _))| link == id)
                .find_map(|((_, datagram), _)| {
                    read_challenge(server, datagram).map(|data| (datagram.len(), data))
                })
                .expect("the link sent a PATH_CHALLENGE")
        };
        let (size, _) = challenge(server, &candidate);
        assert!(size < MIN_DATAGRAM_SIZE);
        let (size, challenge) = challenge(server, original);
        assert_eq!(size, MIN_DATAGRAM_SIZE);

        let mut response = Vec::new();
        write_path_response_frame(&mut response, PathResponseFrame::new(challenge));
        advance_to(common::now() + ms(3));
        routing.deliver(seal(server, 1002, &response), original);
        assert!(outer.poll(server).is_pending());

        let link_at = Path::below(
            SoleLogicalPath,
            KeyAddress::child::<LinkNode, _>(candidate.clone()),
        );
        let validation_at = Path::below(
            SoleLogicalPath,
            KeyAddress::below::<LinkNode, _, _>(
                candidate,
                KeyAddress::child::<PathValidation<ServerChoices, Parts>, _>(()),
            ),
        );
        let (retry, abandon) = server
            .operate(&validation_at, |view| {
                let state = ViewField::<PathValidationOf<ServerChoices>>::field(&view);
                (state.resend_at().unwrap(), state.abandon_at().unwrap())
            })
            .unwrap()
            .unwrap();
        advance_to(retry);
        assert!(outer.poll(server).is_pending());
        advance_to(abandon - ms(550));
        assert!(outer.poll(server).is_pending());
        let ObservedLinkPathRole::Settling(expires) = path_state(server, original).0 else {
            panic!("the original link provides the settling fallback");
        };

        // Both deadlines expire before the driver gets another turn.
        let late = abandon.max(expires) + ms(200);
        advance_to(late);
        assert!(
            outer.poll(server).is_pending(),
            "the connection ended at {late:?}: {:?}",
            retained.closed()
        );
        assert!(server.operate(&link_at, |_| ()).unwrap().is_none());
        assert_eq!(
            path_state(server, original),
            (ObservedLinkPathRole::Active, false)
        );

        let entry = KeyAddress::<ServerRoot, ServerRoot>::child::<LinkEntry<ServerChoices, Parts>, _>(
            original.clone(),
        );
        let validation = server
            .operate(&entry, |view| {
                let state = ViewField::<LinkFacts>::field(&view).validation;
                (
                    state,
                    ViewField::<AntiAmplification>::field(&view).credit(state),
                )
            })
            .unwrap();
        assert_eq!(validation, Some((AddressValidation::Validated, None)));
    });
}
