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
    need::Ref,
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
        crypto::send::CryptoSender,
        keys::HandshakeKeys,
        parameters::{LocalTransportParameters, NoParameters},
        state_choices::CryptoSendBufferOf,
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
type ClientHandshake =
    RunClientHandshake<ClientChoices, ProtocolParts, Here, InitialSource, Here, RetrySource, Check>;

impl<L> ConnectionPart<ClientChoices, ProtocolParts, L> for watch::Part {
    type Args = ();
    type Shares = HList![Share<Root, HNil, HList![ClientHandshake]>];
}

struct ClientHelloChoices;
nitori_driver::composition!(
    impl for ClientHelloChoices: Root, DriverParts, TestClock, ConnectionPriority
);

#[test]
fn the_native_client_writes_its_first_hello_and_sends_its_first_local_id() {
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
    let mut driver = Driver::<ClientHelloChoices>::new(
        TestClock,
        hlist![start, ()],
        hlist![args, (), ()],
        ConnectionPriority::Normal,
    );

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
