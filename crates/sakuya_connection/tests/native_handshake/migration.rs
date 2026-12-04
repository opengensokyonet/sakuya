//! Settle the recovery changes between two path validations in one packet.

use sakuya_connection::v1::migration::SwitchTiming;
use sakuya_var_int::{VarIntField, codec::read_var_int};
use sakuya_wire_v1::{
    connection_id::{NonEmptyCid, StatelessResetToken},
    frame::{
        Frame, FrameTypeValue, PATH_DATA_LEN,
        codec::read_fields,
        new_connection_id::{NewConnectionIdFrame, codec::write_new_connection_id_frame},
        path_response::{PathResponseFrame, codec::write_path_response_frame},
        ping::{PingFrame, codec::write_ping_frame},
    },
    packet_number::PacketNumber,
};

use super::*;

type Path = LogicalPath<ServerChoices, Parts>;
type LinkNode = LinkPath<ServerChoices, Parts>;

fn seal(driver: &mut ConnectionDriver<ServerDriver>, number: u32, payload: &[u8]) -> Bytes {
    driver
        .operate(&KeyAddress::here(), |view| {
            let keys =
                ViewField::<v1::keys::OneRttKeys<RingBackend, std::time::Duration>>::field(&view);
            let keys = keys.receive().expect("the server has 1-RTT receive keys");
            let mut wire = vec![0x43]; // short header and four packet-number bytes
            wire.extend_from_slice(&SERVER_CID);
            let pn_offset = wire.len();
            wire.extend_from_slice(&number.to_be_bytes());
            let payload_at = wire.len();
            wire.extend_from_slice(payload);
            wire.resize(wire.len() + 16, 0);
            keys.current()
                .packet()
                .seal(
                    PacketNumber::new(u64::from(number)).unwrap(),
                    &mut wire,
                    payload_at,
                )
                .unwrap();
            keys.header().apply(&mut wire, pn_offset).unwrap();
            Bytes::from(wire)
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
                ViewField::<v1::keys::OneRttKeys<RingBackend, std::time::Duration>>::field(&view);
            let keys = keys.send().expect("the server has 1-RTT send keys");
            let mut wire = datagram.to_vec();
            let pn_offset = 1 + CLIENT_CID.len();
            let truncated = keys.header().remove(&mut wire, pn_offset).unwrap();
            let mut payload: &[u8] = keys
                .packet()
                .open(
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

fn path_state(
    driver: &mut ConnectionDriver<ServerDriver>,
    link: &TestLinkId,
) -> (LinkPathRole<std::time::Duration>, bool) {
    let at = KeyAddress::<ServerRoot, ServerRoot>::below::<Path, _, _>(
        SoleLogicalPath,
        KeyAddress::<Path, Path>::child::<LinkNode, _>(link.clone()),
    );
    driver
        .operate(&at, |view| {
            let nitori_hetero::list_pat![role, migration] = view
                .into_fields::<nitori_hetero::List![
                    LinkPathRole<std::time::Duration>,
                    v1::migration::rules::LinkPathMigrationOf<ServerChoices>
                ]>();
            (*role, migration.awaits_validation())
        })
        .unwrap()
        .expect("the link path exists")
}

#[test]
fn the_second_validation_sees_the_first_migrations_recovery_layer() {
    with_native_handshake(|server, routing, original, outer| {
        common::set_migration(common::TestAdmission::Accept, SwitchTiming::AfterValidation);
        let candidates = [link(), link()];

        // Each candidate needs an unused destination CID to send its challenge.
        let mut ids = Vec::new();
        for sequence in 1..=2_u8 {
            let frame = NewConnectionIdFrame::new(
                VarIntField::shortest(VarInt::from(sequence)),
                VarIntField::shortest(VarInt::ZERO),
                NonEmptyCid::try_from(&[sequence; CLIENT_CID.len()][..]).unwrap(),
                StatelessResetToken::new([sequence; StatelessResetToken::LEN]),
            )
            .unwrap();
            write_new_connection_id_frame(&mut ids, frame);
        }
        routing.deliver(seal(server, 99, &ids), original);
        assert!(outer.poll(server).is_pending());
        common::take_sent();
        common::take_sent_markings();

        let mut payload = Vec::new();
        write_ping_frame(&mut payload, PingFrame);
        payload.resize(MIN_DATAGRAM_SIZE, 0);

        for (number, candidate) in [100, 101].into_iter().zip(&candidates) {
            routing.deliver(seal(server, number, &payload), candidate);
            assert!(outer.poll(server).is_pending());
            assert_eq!(
                path_state(server, candidate),
                (LinkPathRole::Candidate, true)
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
                    (LinkPathRole::Settling(_), false),
                    (LinkPathRole::Active, false)
                ) | (
                    (LinkPathRole::Active, false),
                    (LinkPathRole::Settling(_), false)
                )
            ),
            "the first validated path has a recovery layer when the second switch settles it: {first:?}, {second:?}"
        );
    });
}

#[test]
fn a_failed_active_validation_holds_then_restores_its_fallback() {
    use std::{sync::Arc, task::Waker, time::Duration};

    use kasen_handshake::engine::CryptoLevel;

    with_native_handshake(|server, routing, original, outer| {
        common::set_migration(common::TestAdmission::Accept, SwitchTiming::Now);
        let candidate = link();
        let path = KeyAddress::<ServerRoot, ServerRoot>::child::<Path, _>(SoleLogicalPath);
        let link_at = |id: &TestLinkId| {
            KeyAddress::<ServerRoot, ServerRoot>::below::<Path, _, _>(
                SoleLogicalPath,
                KeyAddress::<Path, Path>::child::<LinkNode, _>(id.clone()),
            )
        };
        let fallback = |server: &mut ConnectionDriver<ServerDriver>| {
            server
                .operate(&link_at(original), |view| {
                    let expiry = ViewField::<
                        v1::driver_declarations::LinkPathExpiry<std::time::Duration>,
                    >::waker(&view);
                    let role = *ViewField::<LinkPathRole<std::time::Duration>>::field(&view);
                    let timers = ViewField::<
                        nitori_driver_timer::TimerTable<TestClock, ConnectionPriority>,
                    >::field(&view.parent.parent);
                    (role, timers.get(&expiry))
                })
                .unwrap()
                .expect("the fallback still exists")
        };

        let mut ids = Vec::new();
        let frame = NewConnectionIdFrame::new(
            VarIntField::shortest(VarInt::from(1_u8)),
            VarIntField::shortest(VarInt::ZERO),
            NonEmptyCid::try_from(&[1; CLIENT_CID.len()][..]).unwrap(),
            StatelessResetToken::new([1; StatelessResetToken::LEN]),
        )
        .unwrap();
        write_new_connection_id_frame(&mut ids, frame);
        routing.deliver(seal(server, 99, &ids), original);
        assert!(outer.poll(server).is_pending());
        common::take_sent();
        common::take_sent_markings();

        let mut ping = Vec::new();
        write_ping_frame(&mut ping, PingFrame);
        ping.resize(MIN_DATAGRAM_SIZE, 0);
        routing.deliver(seal(server, 100, &ping), &candidate);
        assert!(outer.poll(server).is_pending());
        assert_eq!(path_state(server, &candidate).0, LinkPathRole::Active);
        let abandon = server
            .operate(&link_at(&candidate), |view| {
                ViewField::<v1::path_validation::PathValidationOf<ServerChoices>>::field(&view)
                    .abandon_at()
                    .expect("timed validation")
            })
            .unwrap()
            .unwrap();
        let granularity = LossThresholds::recommended(ms(1)).unwrap().granularity();
        let hold = abandon + granularity;
        assert_eq!(fallback(server), (LinkPathRole::Settling(hold), Some(hold)));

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
                let queued =
                    v1::input::driver::check_queued_validation::<ServerChoices>(input, &waker);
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
            (LinkPathRole::Settling(extended), Some(extended))
        );

        // Only an Active planner can send CRYPTO. Leave fresh 1-RTT data for
        // the fallback's planner to send when it sees its role change.
        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        server
            .operate(&root, |mut view| {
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
        assert_eq!(fallback(server), (LinkPathRole::Active, None));
        assert!(
            common::take_sent_markings()
                .iter()
                .any(|(link, _)| link == original)
        );
        server
            .operate(&root, |view| {
                let sender = ViewField::<
                    v1::crypto::send::CryptoSender<v1::CryptoSendBufferOf<ServerChoices>>,
                >::field(&view);
                assert!(!sender.has_unsent(CryptoLevel::OneRtt));
            })
            .unwrap()
            .unwrap();
    });
}
