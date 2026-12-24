use core::time::Duration;

use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::{AeadAlgorithm, HashAlgorithm};
use nitori_crypto_aws_lc::AwsLcBackend;
use sakuya_packet_protection_v1::{
    initial::{INITIAL_AEAD, InitialSecrets},
    secret::next_traffic_secret,
};
use sakuya_wire_v1::{connection_id::ConnectionId, header::V1};
use sakuya_wire_v1::{header::KeyPhase, packet_number::PacketNumber};

use super::{
    amplification::{AddressValidation, AntiAmplification, AntiAmplificationFactor},
    idle::IdleTimeout,
    keys::{
        DirectionKeys, HandshakeKeys, InitialKeys, KeyGeneration, LevelKeys, OneRttKeys,
        OneRttProtection, SingleSpaceOneRtt, ZeroRttReceiveKeys, ZeroRttReceiving, ZeroRttSending,
    },
    parameters::PeerTransportParameters,
};
use crate::{role::driver::LinkPathExpiry, share::SoleLogicalPath};

fn level_keys() -> LevelKeys<AwsLcBackend> {
    let cid = ConnectionId::new(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]).unwrap();
    let secrets = InitialSecrets::derive(&AwsLcBackend, &cid).unwrap();
    LevelKeys {
        send: DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.server),
        receive: DirectionKeys::derive(&AwsLcBackend, INITIAL_AEAD, &secrets.client),
    }
}

fn direction_keys() -> DirectionKeys<AwsLcBackend> {
    level_keys().send
}

/// A traffic secret of SHA-256 whose bytes are all `byte`.
fn secret(byte: u8) -> TrafficSecret {
    TrafficSecret::new(HashAlgorithm::Sha256, &[byte; 32]).unwrap()
}

const AEAD: AeadAlgorithm = AeadAlgorithm::Aes128Gcm;

/// The ciphertext of a fixed packet sealed with `key`: equal for equal keys.
fn sealed_with(key: &SingleSpaceOneRtt<AwsLcBackend, V1>) -> Vec<u8> {
    let mut packet = [&[0x40, 0x00][..], &[0x01; 20], &[0; 16]].concat();
    key.seal(
        &SoleLogicalPath,
        PacketNumber::new(0).unwrap(),
        &mut packet,
        2,
    )
    .unwrap();
    packet
}

/// Both directions of 1-RTT keys, as a client installs them.
fn one_rtt_keys() -> OneRttKeys<AwsLcBackend, Duration> {
    let mut one_rtt = OneRttKeys::NotYet;
    drop(one_rtt.install(AwsLcBackend, AEAD, secret(1), secret(2)));
    one_rtt
}

#[test]
fn initial_keys_lose_the_sending_half_then_go() {
    let mut initial = InitialKeys::Live(Box::new(level_keys()));
    assert!(initial.send().is_some() && initial.receive().is_some());
    drop(initial.keep_receive_only());
    assert!(initial.send().is_none() && initial.receive().is_some());
    drop(initial.keep_receive_only());
    assert!(matches!(initial, InitialKeys::ReceiveOnly(_)));
    drop(initial.discard());
    assert!(initial.receive().is_none());
    drop(initial.keep_receive_only());
    assert!(matches!(initial, InitialKeys::Discarded));
}

#[test]
fn handshake_keys_that_never_came_are_discarded_on_close() {
    let mut handshake = HandshakeKeys::<AwsLcBackend>::NotYet;
    drop(handshake.keep_receive_only());
    assert!(matches!(handshake, HandshakeKeys::Discarded));
    let mut handshake = HandshakeKeys::NotYet;
    drop(handshake.install(level_keys()));
    assert!(handshake.send().is_some() && handshake.receive().is_some());
    drop(handshake.keep_receive_only());
    assert!(handshake.send().is_none() && handshake.receive().is_some());
}

#[test]
fn a_server_gets_one_rtt_keys_in_two_halves() {
    let mut one_rtt = OneRttKeys::<_, Duration>::NotYet;
    drop(one_rtt.install_send(AwsLcBackend, AEAD, secret(1)));
    assert!(one_rtt.send().is_some() && one_rtt.receive().is_none());
    drop(one_rtt.install_receive(secret(2)));
    assert!(matches!(one_rtt, OneRttKeys::Live(_)));
    let receive = one_rtt.receive().unwrap();
    // the receiving half is for the AEAD the sending half was installed with
    assert_eq!(receive.current().aead(), AEAD);
    assert_eq!(
        (receive.current().generation(), receive.next().generation()),
        (0, 1)
    );
}

#[test]
fn one_rtt_keys_without_a_receiving_half_are_discarded_on_close() {
    let mut one_rtt = OneRttKeys::<_, Duration>::NotYet;
    drop(one_rtt.install_send(AwsLcBackend, AEAD, secret(1)));
    drop(one_rtt.keep_receive_only());
    assert!(matches!(one_rtt, OneRttKeys::Discarded));
    let mut one_rtt = one_rtt_keys();
    drop(one_rtt.keep_receive_only());
    assert!(matches!(one_rtt, OneRttKeys::ReceiveOnly(_)));
    // a level that only receives has no backend to promote with
    assert!(one_rtt.promote_next().is_none());
}

#[test]
fn a_generation_derives_the_next_as_its_secret_does() {
    let zero = KeyGeneration::first(&AwsLcBackend, AEAD, secret(1));
    let two = zero.next(&AwsLcBackend).next(&AwsLcBackend);
    let from_secret = KeyGeneration::first(
        &AwsLcBackend,
        AEAD,
        next_traffic_secret(
            &AwsLcBackend,
            &next_traffic_secret(&AwsLcBackend, &secret(1)).unwrap(),
        )
        .unwrap(),
    );
    assert_eq!(sealed_with(two.packet()), sealed_with(from_secret.packet()));
    assert_ne!(sealed_with(zero.packet()), sealed_with(two.packet()));
    assert_eq!(two.generation(), 2);
    assert_eq!(
        [
            zero.key_phase(),
            zero.next(&AwsLcBackend).key_phase(),
            two.key_phase()
        ],
        [KeyPhase::Zero, KeyPhase::One, KeyPhase::Zero]
    );
}

#[test]
fn a_promotion_after_the_peer_updated_moves_the_send_generation_too() {
    let mut one_rtt = one_rtt_keys();
    let next = sealed_with(one_rtt.receive().unwrap().next().packet());
    let promotion = one_rtt.promote_next().unwrap().0;
    assert_eq!((promotion.generation, promotion.send_updated), (1, true));
    let send = one_rtt.send().unwrap();
    assert_eq!(
        (send.generation().generation(), send.key_phase()),
        (1, KeyPhase::One)
    );
    assert_eq!(
        sealed_with(send.packet()),
        sealed_with(
            KeyGeneration::first(
                &AwsLcBackend,
                AEAD,
                next_traffic_secret(&AwsLcBackend, &secret(1)).unwrap()
            )
            .packet()
        )
    );
    let receive = one_rtt.receive().unwrap();
    assert_eq!(sealed_with(receive.current().packet()), next);
    // the next one is derived at once
    assert_eq!(receive.next().generation(), 2);
    assert!(receive.previous().is_some() && receive.previous_deadline().is_none());
    assert!(one_rtt.previous_awaits_deadline());
    one_rtt.set_previous_deadline(Duration::from_millis(30));
    one_rtt.set_previous_deadline(Duration::from_millis(40));
    assert_eq!(one_rtt.previous_deadline(), Some(Duration::from_millis(30)));
    assert!(!one_rtt.previous_awaits_deadline());
    one_rtt.discard_previous();
    assert!(one_rtt.receive().unwrap().previous().is_none());
    assert_eq!(one_rtt.previous_deadline(), None);
}

#[test]
fn a_promotion_after_this_side_initiated_keeps_the_send_generation() {
    let mut one_rtt = one_rtt_keys();
    drop(one_rtt.initiate_update());
    assert_eq!(one_rtt.send().unwrap().generation().generation(), 1);
    assert_eq!(one_rtt.receive().unwrap().current().generation(), 0);
    let promotion = one_rtt.promote_next().unwrap().0;
    assert_eq!((promotion.generation, promotion.send_updated), (1, false));
    assert_eq!(one_rtt.send().unwrap().generation().generation(), 1);
}

#[test]
fn zero_rtt_receive_keys_retire_once() {
    let mut zero_rtt = ZeroRttReceiving::<AwsLcBackend, u64>::NotYet;
    assert!(matches!(
        zero_rtt.receive_keys(),
        ZeroRttReceiveKeys::NotYet
    ));
    drop(zero_rtt.open(direction_keys()));
    assert!(matches!(
        zero_rtt.receive_keys(),
        ZeroRttReceiveKeys::Ready(_)
    ));
    assert!(!zero_rtt.awaits_deadline() && zero_rtt.deadline().is_none());
    // a deadline is set only once the keys retire
    zero_rtt.set_deadline(10);
    assert_eq!(zero_rtt.deadline(), None);
    drop(zero_rtt.retire());
    assert!(zero_rtt.awaits_deadline() && zero_rtt.deadline().is_none());
    assert!(matches!(
        zero_rtt.receive_keys(),
        ZeroRttReceiveKeys::Ready(_)
    ));
    zero_rtt.set_deadline(30);
    zero_rtt.set_deadline(50);
    drop(zero_rtt.retire());
    assert_eq!(zero_rtt.deadline(), Some(30));
    assert!(!zero_rtt.awaits_deadline());
    assert!(matches!(
        zero_rtt.receive_keys(),
        ZeroRttReceiveKeys::Ready(_)
    ));
    drop(zero_rtt.discard());
    assert!(matches!(zero_rtt.receive_keys(), ZeroRttReceiveKeys::Gone));
    assert!(zero_rtt.deadline().is_none());
}

#[test]
fn zero_rtt_receive_keys_refused_stay_refused() {
    let mut zero_rtt = ZeroRttReceiving::<AwsLcBackend, u64>::NotYet;
    drop(zero_rtt.refuse());
    assert!(matches!(zero_rtt, ZeroRttReceiving::None));
    assert!(matches!(zero_rtt.receive_keys(), ZeroRttReceiveKeys::Gone));
    // a connection that closed before it decided does not open later
    drop(zero_rtt.open(direction_keys()));
    assert!(matches!(zero_rtt, ZeroRttReceiving::None));
    drop(zero_rtt.retire());
    assert!(matches!(zero_rtt, ZeroRttReceiving::None));
    // refusing keys that are open leaves them open
    let mut zero_rtt = ZeroRttReceiving::<AwsLcBackend, u64>::NotYet;
    drop(zero_rtt.open(direction_keys()));
    drop(zero_rtt.refuse());
    assert!(matches!(zero_rtt, ZeroRttReceiving::Open(_)));
}

#[test]
fn zero_rtt_send_keys_close_only_when_offered() {
    let mut zero_rtt = ZeroRttSending::<AwsLcBackend>::None;
    drop(zero_rtt.close());
    assert!(matches!(zero_rtt, ZeroRttSending::None));
    drop(zero_rtt.open(direction_keys()));
    assert!(zero_rtt.send().is_some());
    drop(zero_rtt.close());
    assert!(matches!(zero_rtt, ZeroRttSending::Closed));
}

#[test]
fn anti_amplification_factor_is_one_to_three() {
    assert!(AntiAmplificationFactor::new(0).is_err());
    assert!(AntiAmplificationFactor::new(4).is_err());
    assert_eq!(AntiAmplificationFactor::new(2).unwrap().get(), 2);
    assert_eq!(AntiAmplificationFactor::default().get(), 3);
}

#[test]
fn credit_is_received_times_factor_less_sent() {
    let mut limit = AntiAmplification::new(AntiAmplificationFactor::default());
    let not_validated = AddressValidation::NotValidated;
    assert_eq!(limit.credit(not_validated), Some(0));
    limit.received(1200);
    assert_eq!(limit.credit(not_validated), Some(3600));
    limit.sent(3000);
    assert_eq!(limit.credit(not_validated), Some(600));
    limit.sent(1000);
    assert_eq!(limit.credit(not_validated), Some(0));
    assert_eq!(limit.credit(AddressValidation::Validated), None);
}

#[test]
fn credit_growth_wakes_the_waiters_once() {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Wake, Waker},
    };
    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let count = Arc::new(Count(AtomicUsize::new(0)));
    let waker = Waker::from(count.clone());
    let mut limit = AntiAmplification::new(AntiAmplificationFactor::default());
    limit.wait(&waker);
    limit.wait(&waker);
    limit.received(100);
    limit.received(100);
    assert_eq!(count.0.load(Ordering::SeqCst), 1);
}

#[test]
fn draining_keeps_a_closing_end_time() {
    let mut expiry = LinkPathExpiry::default();
    assert_eq!(expiry.end_time(), None);
    assert!(expiry.enter_close(30).is_some());
    assert!(expiry.enter_close(40).is_none());
    assert!(expiry.is_closing());
    assert_eq!(expiry.end_time(), Some(30));

    let mut settling = LinkPathExpiry::default();
    assert!(settling.set_settling(10).is_some());
    assert!(settling.is_settling());
    assert!(settling.enter_close(50).is_some());
    assert!(settling.is_closing());
    assert!(!settling.is_settling());
    assert_eq!(settling.end_time(), Some(50));
}

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

#[test]
fn idle_timeout_is_the_smaller_advertised_and_at_least_three_ptos() {
    let mut idle = IdleTimeout::<core::time::Duration>::new(Some(ms(30_000)));
    assert_eq!(idle.timeout(), Some(ms(30_000)));
    idle.set_peer(Some(ms(10_000)));
    assert_eq!(idle.timeout(), Some(ms(10_000)));
    idle.set_peer(Some(Duration::ZERO));
    assert_eq!(idle.timeout(), Some(ms(30_000)));
    idle.set_probe_timeout(ms(11_000));
    assert_eq!(idle.timeout(), Some(ms(33_000)));
    let mut none = IdleTimeout::<core::time::Duration>::new(None);
    none.set_peer(None);
    assert_eq!(none.deadline(Duration::checked_add), None);
}

#[test]
fn idle_timer_restarts_on_the_first_ack_eliciting_send_only() {
    let mut idle = IdleTimeout::new(Some(ms(1000)));
    assert_eq!(
        idle.deadline(Duration::checked_add),
        None,
        "the timer has not started"
    );
    assert!(idle.ack_eliciting_sent(ms(100)), "no timer is armed");
    assert_eq!(idle.deadline(Duration::checked_add), Some(ms(1100)));
    assert!(
        !idle.ack_eliciting_sent(ms(200)),
        "the restart did not move"
    );
    assert_eq!(idle.deadline(Duration::checked_add), Some(ms(1100)));
    assert!(idle.packet_processed(ms(300)), "no timer is armed");
    assert_eq!(idle.deadline(Duration::checked_add), Some(ms(1300)));
    assert!(idle.ack_eliciting_sent(ms(400)), "no timer is armed");
    assert_eq!(idle.deadline(Duration::checked_add), Some(ms(1400)));
}

#[test]
fn idle_timer_does_not_move_back_for_a_packet_that_arrived_earlier() {
    let mut idle = IdleTimeout::new(Some(ms(1000)));
    assert!(idle.packet_processed(ms(40)));
    assert!(idle.ack_eliciting_sent(ms(50)));
    assert!(!idle.packet_processed(ms(5)), "the restart stays at 50");
    assert_eq!(idle.deadline(Duration::checked_add), Some(ms(1050)));
    assert!(!idle.ack_eliciting_sent(ms(60)));
    assert_eq!(
        idle.deadline(Duration::checked_add),
        Some(ms(1050)),
        "a send since the restart at 50 is still recorded"
    );
    let mut idle = IdleTimeout::new(Some(ms(1000)));
    assert!(idle.packet_processed(ms(40)));
    assert!(!idle.packet_processed(ms(5)), "the restart stays at 40");
    assert_eq!(idle.deadline(Duration::checked_add), Some(ms(1040)));
}

#[test]
fn idle_timer_does_not_move_back_for_an_earlier_send() {
    let mut idle = IdleTimeout::new(Some(ms(1000)));
    assert!(idle.packet_processed(ms(40)));
    assert_eq!(idle.deadline(Duration::checked_add), Some(ms(1040)));
    assert!(
        !idle.ack_eliciting_sent(ms(30)),
        "an earlier send does not move the restart back"
    );
    assert_eq!(idle.deadline(Duration::checked_add), Some(ms(1040)));
    assert!(
        idle.ack_eliciting_sent(ms(50)),
        "the earlier send did not mark a send since the restart at 40"
    );
    assert_eq!(idle.deadline(Duration::checked_add), Some(ms(1050)));
    assert!(!idle.ack_eliciting_sent(ms(60)));
    assert_eq!(idle.deadline(Duration::checked_add), Some(ms(1050)));
}

#[test]
fn peer_parameters_are_remembered_then_known() {
    let mut peer = PeerTransportParameters::NotYet;
    assert_eq!(peer.slots(), None);
    drop(peer.remember(1));
    assert_eq!((peer.slots(), peer.known()), (Some(&1), None));
    // received in the handshake, the remembered ones still govern
    assert!(peer.receive(2).is_none());
    assert_eq!((peer.slots(), peer.known()), (Some(&1), None));
    assert_eq!(peer.remembered_and_received(), Some((&1, &2)));
    assert!(peer.settle_received().is_some());
    assert_eq!((peer.slots(), peer.known()), (Some(&2), Some(&2)));
    assert!(peer.settle_received().is_none());
}

#[test]
fn peer_parameters_without_remembered_ones_are_known_once_received() {
    let mut peer = PeerTransportParameters::NotYet;
    assert!(peer.receive(2).is_some());
    assert_eq!(peer.known(), Some(&2));
    assert!(peer.settle_received().is_none());
}

mod recovery {
    use super::super::recovery::{
        CongestionAllowance, LinkPathCongestionState, max_datagram_size_in_use,
    };
    use crate::send_strategy::DatagramLimits;
    use core::time::Duration;
    use sakuya_recovery_v1::{
        congestion::{
            CongestionContext, CongestionController, new_reno::NewReno, new_reno::NewRenoConfig,
        },
        loss_detection::InFlightCharge,
        pacing::{PacedCongestionController, TokenBucketPacer, TokenBucketPacerConfig},
        rtt::RttEstimate,
    };

    #[test]
    fn the_size_in_use_is_what_the_datagram_limits_give() {
        // the conclusion, the peer's limit and the link's limit
        assert_eq!(max_datagram_size_in_use(1500, None, Some(1452)), 1452);
        assert_eq!(max_datagram_size_in_use(1400, Some(1350), Some(1452)), 1350);
        assert_eq!(max_datagram_size_in_use(1400, None, Some(9000)), 1400);
        // a link below 1200 is raised to it
        assert_eq!(max_datagram_size_in_use(1400, None, Some(1000)), 1200);
        // a link that cannot tell leaves the conclusion and the peer's
        // limit, 65527 while the peer's is not known
        assert_eq!(max_datagram_size_in_use(1400, None, None), 1400);
        assert_eq!(max_datagram_size_in_use(70000, None, None), 65527);
        assert_eq!(max_datagram_size_in_use(1400, Some(1300), None), 1300);
        // a conclusion below 1200 is not raised
        assert_eq!(max_datagram_size_in_use(1100, None, Some(1452)), 1100);
        // the same as the limits of a datagram with the same raw quantities
        let limits = DatagramLimits {
            link_ceiling: Some(1452),
            peer_max_udp_payload: 1350,
            pmtu_conclusion: 1400,
            anti_amplification_credit: None,
            congestion_window_left: 0,
            path_challenge_window_left: 0,
            nothing_in_flight: false,
            pacing_allowance: 0,
            pacing_release_pending: false,
            probe_permits: 0,
            probe_timeout_backoff: 0,
        };
        assert_eq!(
            max_datagram_size_in_use(1400, Some(1350), Some(1452)),
            limits.max_udp_payload()
        );
    }

    /// The allowance tells nothing in flight exactly while no byte counts
    /// in flight: the window left is then the whole window.
    #[test]
    fn the_allowance_tells_nothing_in_flight_by_the_bytes_in_flight() {
        let controller: PacedCongestionController<NewReno<Duration>, TokenBucketPacer<Duration>> =
            PacedCongestionController::new(
                NewReno::new(NewRenoConfig::RECOMMENDED, 1200),
                TokenBucketPacer::new(TokenBucketPacerConfig::recommended(Duration::from_millis(
                    1,
                ))),
            );
        let mut state = LinkPathCongestionState::<Duration>::new();
        let allowance = CongestionAllowance::measured(&state, &controller, 0);
        assert!(allowance.nothing_in_flight);
        assert_eq!(allowance.window_left, controller.window());
        state.add_in_flight(1);
        let allowance = CongestionAllowance::measured(&state, &controller, 0);
        assert!(!allowance.nothing_in_flight);
        assert_eq!(allowance.window_left, controller.window() - 1);
        state.remove_in_flight(1);
        assert!(CongestionAllowance::measured(&state, &controller, 0).nothing_in_flight);
    }

    #[test]
    fn a_path_challenge_has_the_window_without_what_came_along_when_the_state_moved() {
        let controller: PacedCongestionController<NewReno<Duration>, TokenBucketPacer<Duration>> =
            PacedCongestionController::new(
                NewReno::new(NewRenoConfig::RECOMMENDED, 1200),
                TokenBucketPacer::new(TokenBucketPacerConfig::recommended(Duration::from_millis(
                    1,
                ))),
            );
        let window = controller.window();
        let mut state = LinkPathCongestionState::<Duration>::new();
        let left = |state: &LinkPathCongestionState<Duration>| {
            let allowance = CongestionAllowance::measured(state, &controller, 0);
            (allowance.window_left, allowance.path_challenge_window_left)
        };
        state.add_in_flight(window);
        assert_eq!(left(&state), (0, 0));
        state.on_link_path_changed();
        assert_eq!(left(&state), (0, 2400));
        state.add_in_flight(window - 1000);
        assert_eq!(left(&state), (0, 1000));
        // what leaves counts first as what came along
        state.remove_in_flight(window - 500);
        assert_eq!(left(&state), (500, 1000));
        state.remove_in_flight(500);
        assert_eq!(left(&state), (1000, 1000));
        // all of it came along again when it moves back
        state.on_link_path_changed();
        assert_eq!(left(&state), (1000, 2400));
    }

    #[test]
    fn path_challenges_past_the_window_have_a_room_of_their_own() {
        let controller = NewReno::<Duration>::new(NewRenoConfig::RECOMMENDED, 1200);
        let window = CongestionController::<Duration>::window(&controller);
        let mut state = LinkPathCongestionState::<Duration>::new();
        let left = |state: &LinkPathCongestionState<Duration>| {
            (
                state.window_left(&controller),
                state.path_challenge_window_left(&controller),
            )
        };
        let charge = |bytes, path_challenge_past_window| InFlightCharge {
            bytes,
            app_limited: false,
            path_challenge_past_window,
            sent_state: (),
        };
        state.add_in_flight(window);
        state.on_link_path_changed();
        for room in [1200, 0] {
            state.add_in_flight(1200);
            state.on_challenge_past_window(1200);
            assert_eq!(left(&state), (0, room));
            // they do not come along to the next link path
            state.on_link_path_changed();
            assert_eq!(left(&state), (0, room));
        }
        // one gives its room back while what came along stays
        state.remove_charge(&charge(1200, true));
        assert_eq!(left(&state), (0, 1200));
        state.remove_charge(&charge(window, false));
        assert_eq!(left(&state), (window - 1200, window - 1200));
        state.remove_charge(&charge(1200, true));
        assert_eq!(left(&state), (window, window));
    }

    #[test]
    fn the_window_left_is_none_once_probes_went_past_it() {
        let controller: PacedCongestionController<NewReno<Duration>, TokenBucketPacer<Duration>> =
            PacedCongestionController::new(
                NewReno::new(NewRenoConfig::RECOMMENDED, 1200),
                TokenBucketPacer::new(TokenBucketPacerConfig::recommended(Duration::from_millis(
                    1,
                ))),
            );
        let state = LinkPathCongestionState::<Duration>::new();
        assert_eq!(state.window_left(&controller), controller.window());
        assert_eq!(state.bytes_in_flight(), 0);
        let mut controller = controller;
        let rtt = RttEstimate::initial(Duration::from_millis(333));
        // the first refill fills the bucket
        let allowance = state.pacing_allowance(&mut controller, Duration::ZERO, &rtt, 1200);
        assert!(allowance >= 12000, "{allowance}");
    }

    /// The limits of a datagram of a link path with a recovery layer, the
    /// size quantities fixed, the three allowances given.
    fn limits_with(
        window_left: usize,
        pacing_allowance: usize,
        credit: Option<u64>,
    ) -> DatagramLimits {
        DatagramLimits {
            link_ceiling: Some(1452),
            peer_max_udp_payload: 65527,
            pmtu_conclusion: 1200,
            anti_amplification_credit: credit,
            congestion_window_left: window_left,
            path_challenge_window_left: window_left,
            nothing_in_flight: false,
            pacing_allowance,
            pacing_release_pending: false,
            probe_permits: 0,
            probe_timeout_backoff: 0,
        }
    }

    /// RFC 9002 §7.8 and the example of the specification: the window has
    /// 6000 left and pacing allows 2400, so sending is limited by the
    /// application; with pacing allowing 800, pacing holds it back.
    #[test]
    fn app_limited_is_entered_when_a_datagram_fits_everywhere() {
        let mut state = LinkPathCongestionState::<Duration>::new();
        state.enter_app_limited(&limits_with(6000, 800, None));
        assert!(!state.app_limited(), "pacing holds sending back");
        state.enter_app_limited(&limits_with(6000, 2400, None));
        assert!(state.app_limited());
    }

    #[test]
    fn app_limited_is_not_entered_when_the_window_or_the_credit_is_short() {
        let mut state = LinkPathCongestionState::<Duration>::new();
        state.enter_app_limited(&limits_with(1199, 2400, None));
        assert!(!state.app_limited(), "the window cannot take a datagram");
        state.enter_app_limited(&limits_with(6000, 2400, Some(1199)));
        assert!(!state.app_limited(), "the amplification limit blocks");
        state.enter_app_limited(&limits_with(6000, 2400, Some(0)));
        assert!(!state.app_limited());
        // exactly one datagram of each is enough
        state.enter_app_limited(&limits_with(1200, 1200, Some(1200)));
        assert!(state.app_limited());
    }

    /// The datagram size is the one the controller was last told of.
    #[test]
    fn app_limited_counts_a_datagram_of_the_size_told() {
        let mut controller: PacedCongestionController<
            NewReno<Duration>,
            TokenBucketPacer<Duration>,
        > = PacedCongestionController::new(
            NewReno::new(NewRenoConfig::RECOMMENDED, 1400),
            TokenBucketPacer::new(TokenBucketPacerConfig::recommended(Duration::from_millis(
                1,
            ))),
        );
        let mut state = LinkPathCongestionState::<Duration>::new();
        let context = CongestionContext {
            now: Duration::ZERO,
            bytes_in_flight: 0,
            rtt: RttEstimate::initial(Duration::from_millis(333)),
            rtt_sampled: false,
            max_datagram_size: 1400,
        };
        assert!(state.on_max_datagram_size(&mut controller, 1400, true, &context));
        let sized = |window_left| DatagramLimits {
            pmtu_conclusion: 1400,
            ..limits_with(window_left, 5000, None)
        };
        state.enter_app_limited(&sized(1399));
        assert!(!state.app_limited());
        state.enter_app_limited(&sized(1400));
        assert!(state.app_limited());
    }

    /// An entry whose conditions fall short does not clear the state: only
    /// the end of a datagram does.
    #[test]
    fn app_limited_is_not_cleared_by_an_entry_that_falls_short() {
        let mut state = LinkPathCongestionState::<Duration>::new();
        state.enter_app_limited(&limits_with(6000, 2400, None));
        state.enter_app_limited(&limits_with(0, 0, Some(0)));
        assert!(state.app_limited());
    }

    #[test]
    fn app_limited_is_left_when_the_window_cannot_take_another_datagram() {
        let controller: PacedCongestionController<NewReno<Duration>, TokenBucketPacer<Duration>> =
            PacedCongestionController::new(
                NewReno::new(NewRenoConfig::RECOMMENDED, 1200),
                TokenBucketPacer::new(TokenBucketPacerConfig::recommended(Duration::from_millis(
                    1,
                ))),
            );
        let window = controller.window();
        let mut state = LinkPathCongestionState::<Duration>::new();
        state.enter_app_limited(&limits_with(window, window, None));
        assert!(state.app_limited());
        // room for exactly one more datagram: still limited
        state.add_in_flight(window - 1200);
        state.leave_app_limited(&controller);
        assert!(state.app_limited());
        // less than a datagram left: not limited any more
        state.add_in_flight(1);
        state.leave_app_limited(&controller);
        assert!(!state.app_limited());
        // probes went past the window: nothing is left, and it stays so
        state.add_in_flight(window);
        state.leave_app_limited(&controller);
        assert!(!state.app_limited());
    }
}
