//! Write the first ClientHello through the native driver.

use frunk_core::{
    hlist,
    hlist::Selector,
    hlist_pat,
    indices::{Here, There},
};
use kasen_handshake::engine::CryptoLevel;
use nitori_driver::{
    driver::Driver,
    id::Numbered,
    need::{Cap, Mut, Plus, Ref},
    structure::{KeyAddress, Share},
};
use sakuya_connection::{
    kind::{Connection, ConnectionPriority, Established},
    part::{ConnectionPart, DriverPartsOf},
    start::PartStart,
    v1::{
        CloseCauseOf,
        advancing::client_driver::RunClientHandshake,
        close::CloseReasonRecord,
        component_events::CloseReasonWritten,
        crypto::{CryptoLevelMoveError, CryptoReceiver, send::CryptoSender},
        keys::HandshakeKeys,
        parameters::{LocalTransportParameters, NoParameters},
        state_choices::{CryptoReceiveBufferOf, CryptoSendBufferOf},
    },
};
use sakuya_wire_v1::transport_parameters::connection_id::InitialSourceConnectionId;

use super::*;

type ProtocolParts = HList![v1::Part, watch::Part];
type Root = Connection<ClientChoices, ProtocolParts>;
type Layer = Established<ClientChoices, ProtocolParts>;
type DriverParts = DriverPartsOf<ClientChoices, ProtocolParts, ClientHelloChoices>;

#[derive(Numbered)]
pub struct ClientHelloWatchNumber;

impl Numbered for watch::Part {
    type Number = <ClientHelloWatchNumber as Numbered>::Number;
}
impl PartStart<ClientChoices, ProtocolParts> for watch::Part {}

type Next2<I> = There<There<I>>;
type Next4<I> = Next2<Next2<I>>;
type Next8<I> = Next4<Next4<I>>;
type MaxUdp = Next2<There<Here>>;
type MaxAck = Next8<Next2<There<Here>>>;
type Slot14 = Next8<Next4<Next2<Here>>>;
type InitialSource = There<Slot14>;
type RetrySource = There<InitialSource>;

// Only v1 supplies parameters in this test composition. The source
// connection IDs are slots 15 and 16; the original destination is slot 0.
// ZeroRttLimitSlots takes the active CID limit and the six flow limits.
type Check = HList![
    ((
        Slot14,
        Next4<Here>,
        Next4<There<Here>>,
        Next4<Next2<Here>>,
        Next4<Next2<There<Here>>>,
        Next8<Here>,
        Next8<There<Here>>,
    ),),
    NoParameters
];
type ClientHandshake = RunClientHandshake<
    ClientChoices,
    ProtocolParts,
    Here,
    InitialSource,
    Here,
    RetrySource,
    MaxUdp,
    MaxAck,
    Check,
>;

impl<L> ConnectionPart<ClientChoices, ProtocolParts, L> for watch::Part {
    type Args = ();
    type Shares = HList![Share<Root, HNil, HList![ClientHandshake]>];
}

struct ClientHelloChoices;
nitori_driver::composition!(
    impl for ClientHelloChoices: Root, DriverParts, TestClock, ConnectionPriority
);

fn client_driver() -> Driver<ClientHelloChoices> {
    common::reset_links();
    advance_to(ms(0));
    let first_id = cid(&CLIENT_CID);
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), first_id]);
    let (start, args) = args::<ClientChoices, ProtocolParts>(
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
    Driver::<ClientHelloChoices>::new(
        TestClock,
        hlist![start, ()],
        hlist![args, (), ()],
        ConnectionPriority::Normal,
    )
}

#[test]
fn the_native_client_writes_its_first_hello_and_sends_its_first_local_id() {
    let mut driver = client_driver();
    let first_id = cid(&CLIENT_CID);

    type Needs = HList![
        Ref<CryptoSender<CryptoSendBufferOf<ClientChoices>>>,
        Ref<LocalTransportParameters<v1::Part>>,
        Ref<HandshakeKeys<RingBackend>>,
        Ref<CloseReasonRecord<CloseCauseOf<ClientChoices, ProtocolParts>>>,
    ];
    let observe = |driver: &mut Driver<ClientHelloChoices>| {
        driver
            .operate::<Root, Needs, _, _, _>(
                &KeyAddress::here(),
                |hlist_pat![sender, parameters, handshake, closed]| {
                    assert!(matches!(handshake, HandshakeKeys::NotYet));
                    let source_id = parameters
                        .sent()
                        .and_then(|slots| {
                            *Selector::<Option<InitialSourceConnectionId>, _>::get(slots)
                        })
                        .map(InitialSourceConnectionId::get);
                    (
                        sender.has_unsent(CryptoLevel::Initial),
                        source_id,
                        closed.is_written(),
                    )
                },
            )
            .unwrap()
            .expect("the root exists")
    };

    assert_eq!(observe(&mut driver), (false, None, false));
    assert!(Outer::new().poll(&mut driver).is_pending());
    assert_eq!(observe(&mut driver), (true, Some(first_id), false));
    let layer = KeyAddress::<Root, Root>::child::<Layer, _>(());
    assert_eq!(
        driver.operate::<Layer, HNil, _, _, _>(&layer, |_| ()),
        Ok(None)
    );
}

#[test]
fn closing_wakes_the_waiting_handshake_and_stops_it_reading_crypto() {
    type Record = CloseReasonRecord<CloseCauseOf<ClientChoices, ProtocolParts>>;
    type Crypto = CryptoReceiver<CryptoReceiveBufferOf<ClientChoices>>;
    let mut driver = client_driver();
    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());

    let wakes = outer.wakes();
    driver
        .operate::<Root, Plus<HList![Mut<Record>, Cap<CloseReasonWritten>]>, _, _, _>(
            &KeyAddress::here(),
            |mut needs| {
                assert!(
                    needs
                        .take::<Mut<Record>, _>()
                        .record(CloseReason::IdleTimeout)
                        .is_some()
                );
                needs.take::<Cap<CloseReasonWritten>, _>().fire(());
            },
        )
        .unwrap()
        .expect("the root exists");
    assert!(outer.wakes() > wakes);
    assert!(outer.poll(&mut driver).is_pending());

    driver
        .operate::<Root, Mut<Crypto>, _, _, _>(&KeyAddress::here(), |receiver| {
            receiver
                .receive_frame(
                    CryptoLevel::Initial,
                    VarInt::ZERO,
                    Bytes::from_static(&[2, 0, 0, 1]),
                )
                .unwrap();
        })
        .unwrap()
        .expect("the root exists");
    assert!(outer.poll(&mut driver).is_pending());
    driver
        .operate::<Root, Mut<Crypto>, _, _, _>(&KeyAddress::here(), |receiver| {
            assert!(matches!(
                receiver.move_input_to(CryptoLevel::Handshake),
                Err(CryptoLevelMoveError::UnreadBytes { .. })
            ));
        })
        .unwrap()
        .expect("the root exists");
}
