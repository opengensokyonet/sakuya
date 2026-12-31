//! External loans, layer changes and teardown through the connection driver.
#![recursion_limit = "1024"]

use sakuya_test_support::common;

#[path = "structure/contracts.rs"]
mod contracts;
#[path = "common/handshake_native.rs"]
mod fixtures;
#[path = "structure/loans.rs"]
mod loans;
#[path = "structure/teardown.rs"]
mod teardown;

use std::{cell::RefCell, rc::Rc, task::Poll};

use bytes::Bytes;
use common::{Outer, TestClock, TestLink, TestLinkId, TestReceiver, advance_to, events, ms};
use fixtures::*;
use nitori_driver::{
    driver::OperateError,
    need::{Ref, Requests},
    request::NodeRequest,
    structure::{KeyAddress, NodeKind},
};
use nitori_hetero::list;
use sakuya_connection::{
    connection_driver::{Connection, ConnectionComposition, ConnectionDriver},
    kind::{Connection as RootKind, ConnectionRequest, Established},
    prelude::*,
    share::SoleLogicalPath,
    v1::{
        self,
        amplification::AddressValidation,
        application_handles::connection::{
            ConnectionHandle, ConnectionHandleStateOf, LayerId, RetainedHandleStateOf,
        },
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_handshake::connection_io::{HandshakeIo, SharedHandshakeIo};
use sakuya_test_support::{
    connection_driver::{ClientChoices, ClientDriver, ServerChoices, ServerDriver, ended},
    driving::TestHandshake as _,
};

type Parts = sakuya_wire::parts::List![v1::Part];
type Root = RootKind<ServerChoices, Parts>;
type Layer = Established<ServerChoices, Parts>;
type State = ConnectionHandleStateOf<ServerChoices, Parts>;
type SharedServer = Rc<RefCell<Connection<ServerDriver>>>;
type Server = ConnectionDriver<SharedServer>;

struct Connected<C: ConnectionComposition> {
    server: Rc<RefCell<Connection<C>>>,
    driving: ConnectionDriver<Rc<RefCell<Connection<C>>>>,
    outer: Outer,
    link: TestLinkId,
}

fn root() -> KeyAddress<Root, Root> {
    KeyAddress::here()
}

fn layer() -> KeyAddress<Root, Layer> {
    Layer::at()
}

fn request(server: &mut Server, request: <Root as NodeKind>::Request) {
    assert_eq!(
        server.test_lend::<_, Requests<NodeRequest<Root, Root>>, _>(&root(), |requests| {
            requests.push(NodeRequest::new(root(), request));
        }),
        Ok(Some(())),
    );
}

fn latest_layer(server: &mut Server) -> Option<LayerId> {
    server
        .lend::<_, Ref<State>, _>(&root(), State::latest_layer)
        .expect("the driver is live")
        .expect("the root exists")
}

fn retained(server: &mut Server) -> RetainedHandleStateOf<ServerChoices, Parts> {
    server
        .operate(&root(), |view| {
            nitori_driver::driver::ViewField::<State>::into_field(view).retain_after_end()
        })
        .expect("the driver is live")
        .expect("the root exists")
}

fn server() -> sakuya_test_support::driving::Direct<ServerDriver> {
    sakuya_test_support::driving::Direct::new(
        unclaimed_server(link()),
        server_configuration(&tls_clock()),
    )
}

fn unclaimed_server(link: TestLinkId) -> v1::handshake::Started<ServerDriver> {
    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    make_server(FirstFlight::Datagrams(Vec::new()), receiver, &routing, link)
}

fn make_server(
    first_flight: FirstFlight<ServerChoices>,
    receiver: TestReceiver,
    routing: &Routing,
    link: TestLinkId,
) -> v1::handshake::Started<ServerDriver> {
    let (start, args) = args::<ServerChoices, Parts>(
        v1::new_token::ServerOnlyStart::new(common::TestNewTokenIssuer),
        AddressValidation::NotValidated,
        server_capacities(),
        first_flight,
        receiver,
        routing,
        first_local(&SERVER_CID, 0x5e),
    )
    .into_driver_inputs();
    Connection::<ServerDriver>::start(
        TestClock,
        list![start],
        list![args, false, ()],
        SoleLogicalPath,
        TestLink(link),
    )
}

/// Establish a connection so an application handle exists for its established layer.
fn connected_server() -> Connected<ServerDriver> {
    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let clock = tls_clock();
    let client_link = link();
    let server_link = link();
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);

    let (client_start, client_args) = args::<ClientChoices, Parts>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        client_receiver,
        &client_routing,
        first_local(&CLIENT_CID, 0xc1),
    )
    .into_driver_inputs();
    let mut client = sakuya_test_support::driving::Direct::new(
        Connection::<ClientDriver>::start(
            TestClock,
            list![client_start],
            list![client_args, (), ()],
            SoleLogicalPath,
            TestLink(client_link.clone()),
        ),
        client_configuration(&clock, 1),
    );
    let client_outer = Outer::new();
    assert!(client_outer.poll(&mut client).is_pending());
    let first_flight: Vec<_> = common::take_sent()
        .into_iter()
        .map(|(_, datagram)| arrived(datagram, &server_link))
        .collect();
    assert!(!first_flight.is_empty(), "the client sent its first flight");
    let server = make_server(
        FirstFlight::Datagrams(first_flight),
        server_receiver,
        &server_routing,
        server_link.clone(),
    );

    let server_outer = Outer::new();
    let deadline = ms(100);
    let handshake = HandshakeIo::new(server.handshake);
    let server = Rc::new(RefCell::new(server.connection));
    let mut driving = ConnectionDriver::new(Rc::clone(&server)).unwrap();
    let tls_handle = ConnectionHandle::new(Rc::clone(&server)).unwrap();
    let mut tls = Some(
        server_configuration(&clock).run_shared(SharedHandshakeIo::new(handshake, tls_handle)),
    );
    let handle = ConnectionHandle::new(Rc::clone(&server)).unwrap();
    let mut established = std::pin::pin!(handle.established());
    let mut at = ms(0);
    while at <= deadline {
        advance_to(at);
        assert!(client_outer.poll(&mut client).is_pending());
        for (_, datagram) in common::take_sent() {
            server_routing.deliver(datagram, &server_link);
        }
        assert!(server_outer.poll(&mut driving).is_pending());
        if let Some(function) = &mut tls {
            if server_outer.poll(function).is_ready() {
                tls = None;
            }
            assert!(server_outer.poll(&mut driving).is_pending());
        }
        for (_, datagram) in common::take_sent() {
            client_routing.deliver(datagram, &client_link);
        }
        if let Poll::Ready(result) = server_outer.poll(&mut established) {
            assert!(result.is_ok(), "the server handshake closed");
            return Connected {
                server,
                driving,
                outer: server_outer,
                link: server_link,
            };
        }
        at += ms(1);
    }
    panic!(
        "no established server by {deadline:?}: {:?}",
        events::recorded(sakuya_wire_v1::role::Role::Server)
    );
}

#[test]
fn an_external_loan_applies_its_request_and_wakes_the_driving_future() {
    use nitori_driver::need::Mut;
    use nitori_hetero::{List, list_pat};
    use sakuya_connection::v1::close::CloseReasonRecord;
    use sakuya_stream_v1::connection::CloseReason;

    type EndNeeds = List![
        Mut<CloseReasonRecord<v1::CloseCauseOf<ServerChoices, Parts>>>,
        Requests<NodeRequest<Root, Root>>,
    ];

    let mut server = server();
    let outer = Outer::new();
    assert!(outer.poll(&mut server).is_pending());
    assert_eq!(
        server.lend::<_, Ref<State>, ()>(&layer(), |_| panic!("the layer is absent")),
        Ok(None),
    );
    let before = outer.wakes();
    assert_eq!(
        server.test_lend::<_, EndNeeds, _>(&root(), |list_pat![record, requests]| {
            // Direct termination transfers the reason to the connection handle.
            assert!(record.record(CloseReason::IdleTimeout).is_some());
            requests.push(NodeRequest::new(
                root(),
                ConnectionRequest::test_end_connection(),
            ));
            7
        }),
        Ok(Some(7)),
    );
    assert!(
        outer.wakes() > before,
        "ending from outside wakes the driving future"
    );
    assert_eq!(
        server.lend::<_, Ref<State>, _>(&root(), State::latest_layer),
        Err(OperateError::Ended),
    );
    assert!(outer.poll(&mut server).is_ready());
    assert!(matches!(
        ended::closed(&mut server),
        Some(CloseReason::IdleTimeout)
    ));
}

#[test]
fn a_loan_can_see_the_layer_as_soon_as_the_add_request_returns() {
    let mut server = server();
    assert_eq!(latest_layer(&mut server), None);
    request(&mut server, ConnectionRequest::test_end_established());
    assert_eq!(server.operate(&layer(), |_| ()), Ok(None));
    request(&mut server, ConnectionRequest::test_add_established());
    let id = latest_layer(&mut server).expect("the layer was built");
    assert_eq!(
        server.lend::<_, Ref<State>, _>(&layer(), State::latest_layer),
        Ok(Some(Some(id))),
    );
}

#[test]
#[should_panic(expected = "a rebuild request needs the established layer it replaces")]
fn rebuilding_requires_an_established_layer_to_replace() {
    let mut server = server();
    assert_eq!(latest_layer(&mut server), None);
    assert_eq!(server.operate(&layer(), |_| ()), Ok(None));
    request(&mut server, ConnectionRequest::test_rebuild_established());
}
