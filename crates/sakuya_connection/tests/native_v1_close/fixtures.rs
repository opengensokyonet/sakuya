use std::{cell::RefCell, rc::Rc, task::Poll, time::Duration};

use bytes::Bytes;
use kasen_handshake::message::MessageLimits;
use nitori_driver::{driver::ViewField, request::NodeRequest, structure::KeyAddress};
use nitori_hetero::list;
use sakuya_connection::{
    connection_driver::ConnectionDriver,
    kind::{Connection, ConnectionRequest, LinkEntry, LinkPath, LogicalPath, Recovery},
    role::LinkPathRole,
    share::SoleLogicalPath,
    shared::SharedConnectionDriver,
    v1::{
        self,
        advancing::HandshakeStart,
        amplification::{AddressValidation, AntiAmplificationFactor},
        application_handles::connection::ConnectionHandle,
        close_request::CloseRequestCell,
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
    },
};
use sakuya_test_support::connection_driver::{
    ClientChoices, ClientDriver, ServerChoices, ServerDriver,
};
use sakuya_var_int::VarInt;
use sakuya_wire::parts::Lookup;
use sakuya_wire_v1::transport_parameters::integer::MaxIdleTimeout;

use crate::{
    common::{self, Outer, TestClock, TestLink, TestLinkId, advance_to, ms},
    handshake::*,
};

pub(super) type Parts = sakuya_wire::parts::List![v1::Part];
pub(super) type ServerRoot = Connection<ServerChoices, Parts>;
pub(super) type ServerPath = LogicalPath<ServerChoices, Parts>;
pub(super) type ServerLink = LinkPath<ServerChoices, Parts>;
pub(super) type ServerRecovery = Recovery<ServerChoices, Parts>;
pub(super) type ServerEntry = LinkEntry<ServerChoices, Parts>;
pub(super) type ServerConnection = ConnectionDriver<ServerDriver>;
pub(super) type ServerCause = v1::CloseCauseOf<ServerChoices, Parts>;
type SharedServer = Rc<RefCell<ServerConnection>>;
type SharedClient = Rc<RefCell<ConnectionDriver<ClientDriver>>>;

pub(super) struct Server {
    pub(super) connection: SharedServer,
    pub(super) handle: ConnectionHandle<ServerChoices, Parts, SharedServer>,
    pub(super) driver: SharedConnectionDriver<SharedServer>,
    pub(super) outer: Outer,
    pub(super) link: TestLinkId,
    pub(super) routing: Routing,
}

fn reset() {
    common::reset_links();
    common::reset_close_policy();
    common::reset_migration();
    common::events::reset();
    advance_to(ms(0));
}

impl Server {
    pub(super) fn new(validation: AddressValidation, first_flight: &[Bytes]) -> Self {
        reset();
        let link = link();
        let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        let first_flight = FirstFlight::Datagrams(
            first_flight
                .iter()
                .cloned()
                .map(|wire| arrived(wire, &link))
                .collect(),
        );
        let mut server_args = args::<ServerChoices, Parts>(
            HandshakeStart::new(server_engine(&tls_clock()), MessageLimits::default()),
            ServerOnlyStart::new(common::TestNewTokenIssuer),
            validation,
            server_capacities(),
            first_flight,
            receiver,
            &routing,
            first_local(&SERVER_CID, 0x5e),
        );
        server_args.common.anti_amplification = AntiAmplificationFactor::new(2).unwrap();
        let (start, args) = server_args.into_driver_inputs();
        let connection = Rc::new(RefCell::new(ConnectionDriver::<ServerDriver>::new(
            TestClock,
            list![start],
            list![args, false, ()],
            SoleLogicalPath,
            TestLink(link.clone()),
        )));
        Self {
            handle: ConnectionHandle::new(Rc::clone(&connection)),
            driver: SharedConnectionDriver::new(Rc::clone(&connection)),
            connection,
            outer: Outer::new(),
            link,
            routing,
        }
    }

    pub(super) fn poll(&mut self) -> Poll<()> {
        self.outer.poll(&mut self.driver)
    }

    pub(super) fn close_requests(&self) -> CloseRequestCell<common::AppClose> {
        self.connection
            .borrow_mut()
            .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
                ViewField::<CloseRequestCell<common::AppClose>>::into_field(view).clone()
            })
            .unwrap()
            .expect("the connection still has a root")
    }

    pub(super) fn add_link(&mut self, link: &TestLinkId, role: LinkPathRole<Duration>) {
        let root = KeyAddress::<ServerRoot, ServerRoot>::here();
        self.connection
            .borrow_mut()
            .operate(&root, |view| {
                view.requests.push(NodeRequest::new(
                    root.clone(),
                    ConnectionRequest::AddLinkPath {
                        path: SoleLogicalPath,
                        link: link.clone(),
                        start: sakuya_connection::kind::LinkPathStart {
                            link: TestLink(link.clone()),
                            role,
                            peer_switched_local_id: true,
                        },
                    },
                ));
            })
            .unwrap()
            .expect("the connection still has a root");
    }

    pub(super) fn role(&self, link: &TestLinkId) -> Option<LinkPathRole<Duration>> {
        self.connection
            .borrow_mut()
            .operate(&link_path(link), |view| {
                *ViewField::<LinkPathRole<Duration>>::into_field(view)
            })
            .unwrap()
    }

    pub(super) fn has_recovery(&self, link: &TestLinkId) -> bool {
        let recovery = KeyAddress::<ServerRoot, ServerRoot>::below::<ServerPath, _, _>(
            SoleLogicalPath,
            KeyAddress::below::<ServerLink, _, _>(
                link.clone(),
                KeyAddress::child::<ServerRecovery, _>(()),
            ),
        );
        self.connection
            .borrow_mut()
            .operate(&recovery, |_| ())
            .unwrap()
            .is_some()
    }

    pub(super) fn has_entry(&self, link: &TestLinkId) -> bool {
        let entry = KeyAddress::<ServerRoot, ServerRoot>::child::<ServerEntry, _>(link.clone());
        self.connection
            .borrow_mut()
            .operate(&entry, |_| ())
            .unwrap()
            .is_some()
    }
}

pub(super) fn link_path(link: &TestLinkId) -> KeyAddress<ServerRoot, ServerLink> {
    KeyAddress::<ServerRoot, ServerRoot>::below::<ServerPath, _, _>(
        SoleLogicalPath,
        KeyAddress::child::<ServerLink, _>(link.clone()),
    )
}

pub(super) struct Client {
    pub(super) handle: ConnectionHandle<ClientChoices, Parts, SharedClient>,
    pub(super) driver: SharedConnectionDriver<SharedClient>,
    pub(super) link: TestLinkId,
    pub(super) routing: Routing,
}

impl Client {
    pub(super) fn new() -> Self {
        reset();
        let link = link();
        let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
        let mut client_args = args::<ClientChoices, Parts>(
            HandshakeStart::new(client_engine(&tls_clock(), 1), MessageLimits::default()),
            ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
            AddressValidation::Validated,
            client_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            receiver,
            &routing,
            first_local(&CLIENT_CID, 0xc1),
        );
        *Lookup::<Option<MaxIdleTimeout>, _>::get_mut(
            &mut client_args.common.transport_parameters,
        ) = Some(MaxIdleTimeout::new(VarInt::from_u32(10_000)));
        let (start, args) = client_args.into_driver_inputs();
        let connection = Rc::new(RefCell::new(ConnectionDriver::<ClientDriver>::new(
            TestClock,
            list![start],
            list![args, (), ()],
            SoleLogicalPath,
            TestLink(link.clone()),
        )));
        Self {
            handle: ConnectionHandle::new(Rc::clone(&connection)),
            driver: SharedConnectionDriver::new(connection),
            link,
            routing,
        }
    }
}
