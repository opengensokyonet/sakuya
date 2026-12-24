//! Arm the client's probe timeout while only 0-RTT packets are in flight.

use nitori_driver::driver::ViewField;
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_recovery_v1::{
    congestion::{
        CongestionController, SealedPacket,
        cubic::{Cubic, CubicConfig},
    },
    loss_detection::InFlightCharge,
    packet_number_space::PacketNumberSpaceKind::{ApplicationData, Initial},
};
use sakuya_wire_v1::packet_number::PacketNumber;

use super::*;

#[test]
fn zero_rtt_in_flight_leaves_the_anti_deadlock_timeout_armed() {
    let (mut driver, _, recovery) = client_with_recovery();
    let bytes = 300;
    driver
        .operate(&recovery, |view: RecoveryView<'_>| {
            let list_pat![losses, congestion] = view.into_fields::<List![
                decl::RecoveryLossDetection<ClientChoices, ProtocolParts>,
                decl::LinkPathCongestionState<Duration>,
            ]>();
            congestion.add_in_flight(bytes);
            let sent_state = Cubic::new(CubicConfig::RECOMMENDED, MIN_DATAGRAM_SIZE)
                .on_packet_sealed(&SealedPacket {
                    bytes,
                    app_limited: false,
                    bytes_in_flight: congestion.bytes_in_flight(),
                    now: ms(0),
                });
            losses.0.get_mut(ApplicationData).unwrap().accept(
                PacketNumber::ZERO,
                ms(0),
                true,
                false,
                Some(InFlightCharge {
                    bytes,
                    app_limited: false,
                    path_challenge_past_window: false,
                    sent_state,
                }),
            );
        })
        .unwrap()
        .unwrap();
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    let read = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate(&recovery, |view: RecoveryView<'_>| {
                let waker = ViewField::<ProbeTimeout<Duration>>::waker(&view);
                let list_pat![probe, table] = view.into_fields::<List![
                    ProbeTimeout<Duration>,
                    decl::TimerTable<TestClock, ConnectionPriority>,
                ]>();
                (probe.backoff(), table.get(&waker))
            })
            .unwrap()
            .unwrap()
    };
    let (backoff, first) = read(&mut driver);
    assert_eq!(backoff, 0);
    let first = first.expect("the client's anti-deadlock PTO was armed");

    // The expiry looks at what is in flight again, and arms the next one.
    advance_to(first);
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(read(&mut driver), (1, Some(first + first * 2)));
    let initial_probed = driver
        .operate(&recovery, |view: RecoveryView<'_>| {
            let list_pat![pings] = view.into_fields::<List![decl::PendingProbePings]>();
            pings.is_pending(Initial)
        })
        .unwrap()
        .unwrap();
    assert!(initial_probed, "without Handshake keys, an Initial probe");
}
