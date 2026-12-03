use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::{AeadAlgorithm, HashAlgorithm};
use nitori_driver::call::BindLoan;
use sakuya_connection::v1::keys::{
    BeginZeroRttRetirement, DirectionKeys, ZeroRttReceiveKeys, ZeroRttReceiving,
    begin_zero_rtt_retirement,
};

use super::*;

#[test]
fn the_server_keeps_zero_rtt_receive_keys_for_three_ptos_once() {
    type Keys = ZeroRttReceiving<RingBackend, Duration>;

    common::reset_links();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let (start, args) = args::<RecordingChoices, ProtocolParts>(
        HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
        ServerOnlyStart::new(common::TestNewTokenIssuer),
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
        list![start],
        list![args, ()],
        ConnectionPriority::Normal,
    );
    let here = KeyAddress::here();

    driver
        .operate_named()
        .seed_early_data(&here, |mut phases| {
            let secret = TrafficSecret::new(HashAlgorithm::Sha256, &[0xc1; 32]).unwrap();
            let derived = DirectionKeys::derive(&RingBackend, AeadAlgorithm::Aes128Gcm, &secret);
            let (_, installed) = phases.reborrow().next(|nitori_hetero::list_pat![keys, _]| {
                assert!(keys.open(derived).is_some());
            });
            installed.next(|mut firing| firing.fire(()));
            // With no recoveries, this is the PTO used to choose the
            // retirement delay.
            phases.next(|nitori_hetero::list_pat![_, idle]| idle.set_probe_timeout(ms(40)));
        })
        .unwrap()
        .unwrap();

    let begin = |driver: &mut Driver<DriverChoices>| {
        type Needs = BeginZeroRttRetirement<RecordingChoices, ProtocolParts>;
        type Position =
            <views::RetireTestEarlyKeys as BindLoan<DriverChoices, Root, Needs>>::Position;
        driver
            .run_scoped::<Root, views::RetireTestEarlyKeys, _>(
                &here,
                begin_zero_rtt_retirement::<RecordingChoices, ProtocolParts, Position>,
            )
            .unwrap()
            .unwrap();
    };
    let observe = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate(&here, |view: RootView<'_>| {
                let own_zero_rtt_keys_waker =
                    ViewField::<v1::keys::ZeroRttReceiving<RingBackend, Duration>>::waker(&view);
                let nitori_hetero::list_pat![keys, table] = view
                    .into_fields::<nitori_hetero::List![
                        v1::keys::ZeroRttReceiving<RingBackend, Duration>,
                        decl::TimerTable<TestClock, ConnectionPriority>,
                    ]>();

                (
                    matches!(keys, Keys::Retiring(..)),
                    matches!(keys.receive_keys(), ZeroRttReceiveKeys::Ready(_)),
                    keys.deadline(),
                    table.get(&own_zero_rtt_keys_waker),
                )
            })
            .unwrap()
            .unwrap()
    };

    assert_eq!(observe(&mut driver), (false, true, None, None));
    begin(&mut driver);
    let deadline = Some(ms(120));
    assert_eq!(observe(&mut driver), (true, true, deadline, deadline));
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());

    advance_to(ms(50));
    begin(&mut driver);
    assert_eq!(observe(&mut driver), (true, true, deadline, deadline));
    advance_to(ms(119));
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(observe(&mut driver), (true, true, deadline, deadline));

    advance_to(ms(120));
    assert!(outer.poll(&mut driver).is_pending());
    assert_eq!(observe(&mut driver), (false, false, None, None));
    driver
        .operate(&here, |view: RootView<'_>| {
            let keys =
                ViewField::<v1::keys::ZeroRttReceiving<RingBackend, Duration>>::into_field(view);

            assert!(matches!(keys, Keys::None));
        })
        .unwrap()
        .unwrap();
}
