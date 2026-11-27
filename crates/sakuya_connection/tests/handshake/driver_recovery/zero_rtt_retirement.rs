use kasen_handshake::schedule::TrafficSecret;
use nitori_crypto::{AeadAlgorithm, HashAlgorithm};
use nitori_driver::need::{EmptyPos, KeyedBy, Pos, Ref, WakerOf};
use nitori_driver_timer::TimerTable;
use sakuya_connection::v1::{
    component_events::{KeysInstalled, level::ZeroRtt},
    idle::IdleTimeout,
    keys::{
        BeginZeroRttRetirement, DirectionKeys, ZeroRttReceiveKeys, ZeroRttReceiving,
        begin_zero_rtt_retirement,
    },
};

use super::*;

// The recovery nodes are keyed by logical path and link. The remaining
// needs are flat loans whose positions do not affect their view types.
struct Recoveries;
impl Pos for Recoveries {
    type Shape = KeyedBy<(SoleLogicalPath, TestLinkId)>;
}

type BeginPosition = HList![
    EmptyPos, EmptyPos, EmptyPos, EmptyPos, Recoveries, EmptyPos, EmptyPos, EmptyPos
];

#[test]
fn the_server_keeps_zero_rtt_receive_keys_for_three_ptos_once() {
    type Keys = ZeroRttReceiving<RingBackend, Duration>;
    type Timers = TimerTable<TestClock, ConnectionPriority>;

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
        hlist![start],
        hlist![args, ()],
        ConnectionPriority::Normal,
    );
    let here = KeyAddress::here();

    type Seed = HList![
        Mut<Keys>,
        Mut<IdleTimeout<Duration>>,
        Cap<KeysInstalled<ZeroRtt>>
    ];
    driver
        .operate::<Root, Seed, _, _, _>(&here, |hlist_pat![keys, idle, mut installed]| {
            let secret = TrafficSecret::new(HashAlgorithm::Sha256, &[0xc1; 32]).unwrap();
            let derived = DirectionKeys::derive(&RingBackend, AeadAlgorithm::Aes128Gcm, &secret);
            assert!(keys.open(derived).is_some());
            installed.fire(());
            // With no recoveries, this is the PTO used to choose the
            // retirement delay.
            idle.set_probe_timeout(ms(40));
        })
        .unwrap()
        .unwrap();

    let begin = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate::<Root, BeginZeroRttRetirement<RecordingChoices, ProtocolParts>, _, _, _>(
                &here,
                |needs| {
                    begin_zero_rtt_retirement::<RecordingChoices, ProtocolParts, BeginPosition>(
                        needs,
                    )
                },
            )
            .unwrap()
            .unwrap();
    };
    type Observe = HList![Ref<Keys>, Ref<Timers>, WakerOf<Keys>];
    let observe = |driver: &mut Driver<DriverChoices>| {
        driver
            .operate::<Root, Observe, _, _, _>(&here, |hlist_pat![keys, table, waker]| {
                (
                    matches!(keys, Keys::Retiring(..)),
                    matches!(keys.receive_keys(), ZeroRttReceiveKeys::Ready(_)),
                    keys.deadline(),
                    table.get(&waker),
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
        .operate::<Root, HList![Ref<Keys>], _, _, _>(&here, |hlist_pat![keys]| {
            assert!(matches!(keys, Keys::None));
        })
        .unwrap()
        .unwrap();
}
