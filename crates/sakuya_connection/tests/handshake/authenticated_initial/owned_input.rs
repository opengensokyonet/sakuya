//! Take a held packet through the native receiving coroutine.

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallKind, Declared},
    component::Part,
    driver::ScopedNeed,
    id::Numbered,
    structure::Share,
};
use nitori_hetero::{List, list::List0};
use sakuya_connection::{
    part::ConnectionPart,
    start::PartStart,
    v1::input::driver::{NextOwnedInput, receive_next_owned},
};

use super::*;

choices!(
    ClientChoices,
    v1::Client<ClientEngine, common::TestTokenSink, ContinueOnRetry, ()>,
    common::events::RecordingEvents,
    common::ending::IntentEndingSendStrategy<I>
);

type ProtocolParts = sakuya_wire::parts::List![v1::Part, watch::Part];
type Root = Connection<ClientChoices, ProtocolParts>;
type Path = LogicalPath<ClientChoices, ProtocolParts>;
type Parts = List![
    DriverPart<v1::Part, ClientChoices, ProtocolParts>,
    DriverPart<watch::Part, ClientChoices, ProtocolParts>,
    ObserveInput,
    nitori_driver_timer::Part<ReceiveChoices>,
];

struct ReceiveChoices;
crate::native_composition::native_composition! {
    mod views for ReceiveChoices, ClientChoices, ProtocolParts, Parts;
    side client;
    protocol_empty [watch::Part];
    shares [[crate::native_composition::empty_share], [crate::native_composition::empty_share]]
    content_empty [sakuya_connection::part::DriverPart<watch::Part, ClientChoices, ProtocolParts>, ObserveInput];
    operations {}
}

// This fixture takes the held input through its own observing call.
impl PartStart<ClientChoices, ProtocolParts> for watch::Part {}
impl<L> ConnectionPart<ClientChoices, ProtocolParts, L> for watch::Part {
    type Args = ();
}

#[derive(Numbered)]
struct ObserveInput;

impl<L> Part<L> for ObserveInput {
    type Args = ();
    type Shares = List![Share<Path, List0, List![ReceiveHeldPackets], List0>];
}

thread_local! {
    static PACKETS: RefCell<Vec<BytesMut>> = const { RefCell::new(Vec::new()) };
}

#[call]
async fn receive_held_packets<W>(host: &mut impl LentAccess<Family = W>)
where
    W: nitori_driver::call::CallFamily<Q = ReceiveChoices, K = Path, C = ReceiveHeldPackets>,
{
    loop {
        let NextOwnedInput::Packet(packet) =
            receive_next_owned::<W, ClientChoices, ProtocolParts, views::ReceiveBatch>(host).await
        else {
            panic!("the fixture only provides held Initial packets");
        };
        PACKETS.with_borrow_mut(|packets| packets.push(packet.into_parts().0.into_bytes()));
    }
}

impl CallKind<ReceiveChoices, Path> for ReceiveHeldPackets {
    type Needs = ScopedNeed<ReceiveChoices, Path, views::ReceiveBatch>;
    type Plan = Declared<views::ReceiveBatch>;
    type Op = Self;

    fn start(_: &mut ()) -> Self {
        Self::new()
    }
}

#[test]
fn the_native_receiver_takes_its_held_initial_once() {
    common::reset_links();
    advance_to(ms(0));
    PACKETS.with_borrow_mut(Vec::clear);
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&CLIENT_CID)]);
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
    let mut driver = Driver::<ReceiveChoices>::new(
        TestClock,
        nitori_hetero::list![start, ()],
        nitori_hetero::list![args, (), (), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let path = KeyAddress::<Root, Root>::child::<Path, _>(SoleLogicalPath);
    driver
        .operate(&root, |views::RootView { requests, .. }| {
            requests.push(NodeRequest::new(
                root.clone(),
                ConnectionRequest::AddLogicalPath(SoleLogicalPath),
            ));
        })
        .unwrap()
        .unwrap();

    let packet = initial_packet(&TestLink(link()), Role::Server, false);
    let expected = packet.packet().bytes().clone();
    driver
        .operate(&path, |views::LogicalPathView { path_input, .. }| {
            hold_packet(path_input, packet)
        })
        .unwrap()
        .unwrap();

    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    assert!(outer.poll(&mut driver).is_pending());
    PACKETS.with_borrow(|packets| assert_eq!(packets, &[expected]));
}
