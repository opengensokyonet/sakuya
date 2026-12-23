//! Take a held packet through the native receiving coroutine.

use nitori_driver::driver::ViewField;
use sakuya_connection::v1::driver_declarations as decl;

use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, CallView, Declared},
    id::Numbered,
    need::Cap,
};
use sakuya_connection::{
    start::PartStart,
    v1::input::driver::{NextOwnedInput, receive_next_owned},
};

use super::*;

choices!(
    pub ClientChoices,
    v1::Client<ClientConfiguration, common::TestTokenSink, ContinueOnRetry>,
    common::events::RecordingEvents,
    common::ending::IntentEndingSendStrategy<I>
);

type ProtocolParts = sakuya_wire::parts::List![v1::Part, watch::Part];
type Root = Connection<ClientChoices, ProtocolParts>;
type Path = LogicalPath<ClientChoices, ProtocolParts>;

pub struct ReceiveChoices;
crate::native_composition::native_composition! {
    mod views for ReceiveChoices, ClientChoices, ProtocolParts;
    side client;
    watch [watch::Part];
    extra_parts [ObserveInput];

    operations {}
}

// This fixture takes the held input through its own observing call.
impl PartStart<ClientChoices, ProtocolParts> for watch::Part {}
impl sakuya_connection::connection_driver::PartKeeps<ClientChoices, ProtocolParts> for watch::Part {
    type Remains = ();
}
impl<Q: nitori_driver::call::Composition>
    sakuya_connection::connection_driver::RetainPart<ClientChoices, ProtocolParts, Q>
    for watch::Part
{
    fn retain(
        _: &mut nitori_driver::driver::Driver<Q>,
    ) -> sakuya_connection::connection_driver::Retained<()> {
        sakuya_connection::connection_driver::Retained::new()
    }
}
#[derive(Numbered)]
pub struct ObserveInput;

use sakuya_connection::kind;
type Choices = ClientChoices;
type Protocol = ProtocolParts;

nitori_driver::part! {
    impl<L> nitori_driver::component::Part<L> for ObserveInput {
        type Args = ();
        components [];
        calls [
            kind::LogicalPath<Choices, Protocol>: [ReceiveHeldPackets],
        ];
    }
}

thread_local! {
    static PACKETS: RefCell<Vec<Box<[u8]>>> = const { RefCell::new(Vec::new()) };
}

#[call]
pub async fn receive_held_packets<W>(host: &mut impl LentAccess<Family = W>)
where
    W: CallFamily<Q = ReceiveChoices, K = Path, C = ReceiveHeldPackets>,
    for<'a> CallView<'a, ReceiveChoices, Path, ReceiveHeldPackets, <W as CallFamily>::KP>:
        v1::input::driver::ReceiveQueuePhases<ClientChoices, ProtocolParts>,
{
    loop {
        let NextOwnedInput::Packet(packet) =
            receive_next_owned::<W, ClientChoices, ProtocolParts>(host).await
        else {
            panic!("the fixture only provides held Initial packets");
        };
        PACKETS.with_borrow_mut(|packets| packets.push(packet.into_parts().0.into_bytes()));
    }
}

use self::views::ReceiveCapability;

#[nitori_driver::export_needs]
impl CallKind<ReceiveChoices, Path> for ReceiveHeldPackets {
    type Needs = Cap<ReceiveCapability>;
    type Plan = Declared<views::ReceiveBatch>;
    type Op = Self;

    fn start(_: &mut <Path as nitori_driver::structure::NodeKind>::Start) -> Self {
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
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    let sakuya_connection::kind::BeforeInitialPath {
        mut driver,
        initial,
    } = sakuya_connection::kind::driver_before_initial_path::<ReceiveChoices, _, _>(
        TestClock,
        nitori_hetero::list![start, ()],
        nitori_hetero::list![args, (), (), ()],
        ConnectionPriority::Normal,
    );
    let root = KeyAddress::<Root, Root>::here();
    let path = Path::at(SoleLogicalPath);
    driver
        .operate(&root, |views::RootView { requests, .. }| {
            requests.push(NodeRequest::new(
                root.clone(),
                initial.path.request(SoleLogicalPath),
            ));
        })
        .unwrap()
        .unwrap();

    let packet = initial_packet(&TestLink(link()), Role::Server, false);
    let expected: Box<[u8]> = Box::from(&packet.packet().bytes()[..]);
    driver
        .operate(&path, |view: views::LogicalPathView<'_>| {
            let path_input =
                ViewField::<decl::LogicalPathInput<TestLink, TestReceiver>>::into_field(view);

            hold_packet(path_input, packet.copied())
        })
        .unwrap()
        .unwrap();

    let outer = Outer::new();
    assert!(outer.poll(&mut driver).is_pending());
    assert!(outer.poll(&mut driver).is_pending());
    PACKETS.with_borrow(|packets| assert_eq!(packets, &[expected]));
}
