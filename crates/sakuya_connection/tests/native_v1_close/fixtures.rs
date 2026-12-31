use std::{cell::RefCell, rc::Rc, task::Poll, time::Duration};

use bytes::Bytes;
use nitori_driver::{driver::ViewField, request::NodeRequest, structure::KeyAddress};
use nitori_hetero::list;
use sakuya_connection::{
    kind::{
        BeforeDraining, Connection, ConnectionRequest, LinkEntry, LinkPath, LinkPathRequest,
        LogicalPath, Open, PathEntry, Recovery, RecoveryStart, SendSide,
    },
    role::{ActiveLinkPath, LinkPathInitialRole, derive_link_path_role, driver::LinkPathExpiry},
    send_strategy::LinkPathRoleKind,
    share::SoleLogicalPath,
    v1::{
        self,
        amplification::{AddressValidation, AntiAmplificationFactor},
        application_handles::connection::ConnectionHandle,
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
pub(super) type ServerConnection = sakuya_connection::connection_driver::Connection<ServerDriver>;
pub(super) type ServerCause = v1::CloseCauseOf<ServerChoices, Parts>;
type SharedServer = Rc<RefCell<ServerConnection>>;
type SharedClient = Rc<RefCell<sakuya_connection::connection_driver::Connection<ClientDriver>>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ObservedLinkPathRole {
    Active,
    Candidate,
    Settling(Duration),
    Closing(Duration),
    Draining(Duration),
}

pub(super) struct Server {
    pub(super) connection: SharedServer,
    pub(super) handle: ConnectionHandle<SharedServer>,
    pub(super) driver: sakuya_test_support::driving::Shared<SharedServer>,
    pub(super) outer: Outer,
    pub(super) link: TestLinkId,
    pub(super) routing: Routing,
}

pub(super) fn reset() {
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
        Self::with_routing(validation, first_flight, link, routing, receiver)
    }

    pub(super) fn with_routing(
        validation: AddressValidation,
        first_flight: &[Bytes],
        link: TestLinkId,
        routing: Routing,
        receiver: crate::common::TestReceiver,
    ) -> Self {
        let first_flight = FirstFlight::Datagrams(
            first_flight
                .iter()
                .cloned()
                .map(|wire| arrived(wire, &link))
                .collect(),
        );
        let mut server_args = args::<ServerChoices, Parts>(
            ServerOnlyStart::new(common::TestNewTokenIssuer),
            validation,
            server_capacities(),
            first_flight,
            receiver,
            &routing,
            first_local(&SERVER_CID, 0x5e),
        );
        server_args.common.anti_amplification = AntiAmplificationFactor::new(2).unwrap();
        server_args.initial_destination_registration = Some(());
        let (start, args) = server_args.into_driver_inputs();
        let started = sakuya_connection::connection_driver::Connection::<ServerDriver>::start(
            TestClock,
            list![start],
            list![args, false, ()],
            SoleLogicalPath,
            TestLink(link.clone()),
        );
        let sakuya_test_support::driving::SharedStart { connection, driver } =
            sakuya_test_support::driving::share(
                started,
                server_configuration(&tls_clock()),
                |driver| Rc::new(RefCell::new(driver)),
            );
        Self {
            handle: ConnectionHandle::new(Rc::clone(&connection)).unwrap(),
            driver,
            connection,
            outer: Outer::new(),
            link,
            routing,
        }
    }

    pub(super) fn poll(&mut self) -> Poll<sakuya_stream_v1::connection::CloseReason<ServerCause>> {
        self.outer.poll(&mut self.driver)
    }

    /// Whether the connection keeps its registration under the client's first
    /// destination connection ID.
    pub(super) fn keeps_initial_destination(&self) -> bool {
        self.connection
            .borrow_mut()
            .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
                ViewField::<v1::connection_ids::InitialDestinationRegistration<()>>::field(&view)
                    .is_registered()
            })
            .unwrap()
            .expect("the connection has a root")
    }

    pub(super) fn add_link(&mut self, link: &TestLinkId, role: LinkPathInitialRole) {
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
                            amplification_prepayment: 0,
                            validation: None,
                            peer_address_may_change: false,
                        },
                    },
                ));
            })
            .unwrap()
            .expect("the connection still has a root");
    }

    pub(super) fn add_settling_link(&mut self, link: &TestLinkId, until: Duration) {
        self.add_link(
            link,
            LinkPathInitialRole::Candidate {
                activate_on_validation: false,
            },
        );
        let at = link_path(link);
        let mut conn = self.connection.borrow_mut();
        conn.operate(&at, |view| {
            view.requests.push(NodeRequest::new(
                at.clone(),
                LinkPathRequest::AddRecovery(RecoveryStart::default()),
            ));
        })
        .unwrap()
        .expect("the link path exists");
        conn.operate_named(|mut ops| {
            ops.set_link_expiry(&at, |steps| {
                let (happened, next) = steps.next(|expiry| expiry.set_settling(until));
                next.next(|mut fire| {
                    if happened.is_some() {
                        fire.fire(());
                    }
                });
            })
        })
        .unwrap()
        .unwrap()
        .expect("the link path exists");
    }

    pub(super) fn role(&self, link: &TestLinkId) -> Option<ObservedLinkPathRole> {
        let (end_time, is_settling) = {
            let mut conn = self.connection.borrow_mut();
            conn.operate(&link_path(link), |view| {
                let expiry = ViewField::<LinkPathExpiry<Duration>>::field(&view);
                (expiry.end_time(), expiry.is_settling())
            })
            .unwrap()?
        };
        let has_recovery = self.has_recovery(link);
        let mut conn = self.connection.borrow_mut();
        let send_side =
            KeyAddress::<ServerRoot, ServerRoot>::below::<PathEntry<ServerChoices, Parts>, _, _>(
                SoleLogicalPath,
                KeyAddress::child::<SendSide<ServerChoices, Parts>, _>(()),
            );
        let active_link = conn
            .operate(&send_side, |view| {
                ViewField::<ActiveLinkPath<TestLinkId>>::into_field(view)
                    .link()
                    .cloned()
            })
            .unwrap();
        let has_send_side = active_link.is_some();
        let active_link = active_link.flatten();
        let open_alive = conn
            .operate(&Open::<ServerChoices, Parts>::at(), |_| ())
            .unwrap()
            .is_some();
        let before_draining = KeyAddress::<ServerRoot, ServerRoot>::child::<
            BeforeDraining<ServerChoices, Parts>,
            _,
        >(());
        let before_draining_alive = conn.operate(&before_draining, |_| ()).unwrap().is_some();
        let kind = derive_link_path_role(
            link,
            active_link.as_ref(),
            has_send_side,
            has_recovery,
            is_settling,
            open_alive,
            before_draining_alive,
        );
        Some(match kind {
            LinkPathRoleKind::Active => ObservedLinkPathRole::Active,
            LinkPathRoleKind::Candidate => ObservedLinkPathRole::Candidate,
            LinkPathRoleKind::Settling => {
                ObservedLinkPathRole::Settling(end_time.expect("settling has a deadline"))
            }
            LinkPathRoleKind::Closing => {
                ObservedLinkPathRole::Closing(end_time.expect("closing has a deadline"))
            }
            LinkPathRoleKind::Draining => {
                ObservedLinkPathRole::Draining(end_time.expect("draining has a deadline"))
            }
        })
    }

    pub(super) fn has_recovery(&self, link: &TestLinkId) -> bool {
        let recovery = ServerPath::below(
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
    ServerPath::below(
        SoleLogicalPath,
        KeyAddress::child::<ServerLink, _>(link.clone()),
    )
}

pub(super) struct Client {
    pub(super) handle: ConnectionHandle<SharedClient>,
    pub(super) driver: sakuya_test_support::driving::Shared<SharedClient>,
    pub(super) link: TestLinkId,
    pub(super) routing: Routing,
}

impl Client {
    pub(super) fn new() -> Self {
        reset();
        let link = link();
        let (routing, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
        let mut client_args = args::<ClientChoices, Parts>(
            ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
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
        let started = sakuya_connection::connection_driver::Connection::<ClientDriver>::start(
            TestClock,
            list![start],
            list![args, (), ()],
            SoleLogicalPath,
            TestLink(link.clone()),
        );
        let sakuya_test_support::driving::SharedStart { connection, driver } =
            sakuya_test_support::driving::share(
                started,
                client_configuration(&tls_clock(), 1),
                |driver| Rc::new(RefCell::new(driver)),
            );
        Self {
            handle: ConnectionHandle::new(Rc::clone(&connection)).unwrap(),
            driver,
            link,
            routing,
        }
    }
}
