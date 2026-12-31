//! A client and a server that drive each other over in-memory links.

use std::{cell::RefCell, collections::VecDeque, net::SocketAddr, rc::Rc, time::Duration};

use bytes::Bytes;
use sakuya_connection::{
    connection_driver::ConnectionComposition,
    share::SoleLogicalPath,
    v1::{
        amplification::AddressValidation, application_handles::connection::ConnectionHandle,
        first_flight::FirstFlight, handshake_done::ClientOnlyStart, new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
    },
};
use sakuya_test_support::driving::{self, SharedStart};
use sakuya_wire_v1::{connection_id::ConnectionId, role::Role};

use crate::{
    ClientHost, ExtensionArgs, ServerHost, TestClock,
    common::{self, Outer, TestLink, TestLinkId, advance_to, ms},
    fixtures::{
        CLIENT_CID, CLIENT_DCID, Routing, SERVER_CID, args, arrived, cid, client_capacities,
        client_configuration, first_local, link_to, server_capacities, server_configuration,
        tls_clock,
    },
};

pub(crate) type Client = Rc<RefCell<sakuya_connection::connection_driver::Connection<ClientHost>>>;
pub(crate) type Server = Rc<RefCell<sakuya_connection::connection_driver::Connection<ServerHost>>>;

/// Whether the network loses a datagram of a side, given how many that side
/// sent before, and the link it sent this one on.
pub(crate) type Loses = Box<dyn FnMut(Role, usize, &TestLinkId) -> bool>;

/// Where the server sees the client.
pub(crate) const CLIENT_AT: &str = "192.0.2.1:50001";
/// Where the client sees the server.
pub(crate) const SERVER_AT: &str = "198.51.100.1:443";

pub(crate) fn at(address: &str) -> SocketAddr {
    address.parse().expect("a socket address")
}

/// The connection IDs a side is reached by: `first`, and those the fixtures'
/// issuer makes for the peer to use on another link.
fn with_issued<const N: usize>(first: [ConnectionId; N]) -> Vec<ConnectionId> {
    let issued = (1..=8).map(|count| cid(&[0xc0 + count; 8]));
    first.into_iter().chain(issued).collect()
}

/// The two connections, their drivers and the links between them. The
/// client's first flight is with the server from the start.
pub(crate) struct Pair {
    pub(crate) client: ConnectionHandle<Client>,
    pub(crate) server: ConnectionHandle<Server>,
    #[allow(dead_code, reason = "not every target looks into the connection")]
    pub(crate) server_root: Server,
    pub(crate) client_ended: bool,
    pub(crate) server_ended: bool,
    pub(crate) loses: Loses,
    client_driver: driving::Shared<Client>,
    pub(crate) server_driver: driving::Shared<Server>,
    client_routing: Routing,
    pub(crate) server_routing: Routing,
    client_link: TestLinkId,
    /// The link on which the client's datagrams reach the server.
    pub(crate) server_link: TestLinkId,
    /// The links of the client's next datagrams, one each, before those on
    /// `server_link`.
    pub(crate) next_server_links: VecDeque<TestLinkId>,
    /// The last datagram that was lost, which a test may deliver late.
    #[allow(dead_code, reason = "not every target delivers one late")]
    pub(crate) last_lost: Option<Bytes>,
    client_sent: usize,
    server_sent: usize,
    outer: Outer,
}

impl Pair {
    pub(crate) fn new(client_extension: ExtensionArgs, server_extension: ExtensionArgs) -> Self {
        common::events::reset();
        common::reset_links();
        common::reset_migration();
        advance_to(ms(0));
        let clock = tls_clock();
        let outer = Outer::new();

        let client_link = link_to(at(SERVER_AT));
        let (client_routing, receiver) = Routing::new(&with_issued([cid(&CLIENT_CID)]));
        let started = <ClientHost as ConnectionComposition>::connection(
            TestClock,
            crate::connection_args(
                args(
                    ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
                    AddressValidation::Validated,
                    client_capacities(),
                    FirstFlight::Datagrams(Vec::new()),
                    receiver,
                    &client_routing,
                    first_local(&CLIENT_CID, 0xc1),
                ),
                client_extension,
            ),
            SoleLogicalPath,
            TestLink(client_link.clone()),
        );
        let SharedStart {
            connection: client,
            driver: mut client_driver,
        } = driving::share(started, client_configuration(&clock, 1), |driver| {
            Rc::new(RefCell::new(driver))
        });
        assert!(outer.poll(&mut client_driver).is_pending());

        let server_link = link_to(at(CLIENT_AT));
        common::take_sent_markings();
        let first_flight = common::take_sent()
            .into_iter()
            .map(|(_, datagram)| arrived(datagram, &server_link))
            .collect();
        let (server_routing, receiver) =
            Routing::new(&with_issued([cid(&CLIENT_DCID), cid(&SERVER_CID)]));
        let started = <ServerHost as ConnectionComposition>::connection(
            TestClock,
            crate::connection_args(
                args(
                    ServerOnlyStart::new(common::TestNewTokenIssuer),
                    AddressValidation::NotValidated,
                    server_capacities(),
                    FirstFlight::Datagrams(first_flight),
                    receiver,
                    &server_routing,
                    first_local(&SERVER_CID, 0x5e),
                ),
                server_extension,
            ),
            SoleLogicalPath,
            TestLink(server_link.clone()),
        );
        let SharedStart {
            connection: server,
            driver: server_driver,
        } = driving::share(started, server_configuration(&clock), |driver| {
            Rc::new(RefCell::new(driver))
        });

        Self {
            client: ConnectionHandle::new(client).unwrap(),
            server: ConnectionHandle::new(Rc::clone(&server)).unwrap(),
            server_root: server,
            client_ended: false,
            server_ended: false,
            loses: Box::new(|_, _, _| false),
            client_driver,
            server_driver,
            client_routing,
            server_routing,
            client_link,
            server_link,
            next_server_links: VecDeque::new(),
            last_lost: None,
            client_sent: 0,
            server_sent: 0,
            outer,
        }
    }

    /// Take what the side `from` sent to the other one, and tell whether it
    /// sent anything.
    fn carry(&mut self, from: Role) -> bool {
        let sent = common::take_sent();
        let links = common::take_sent_markings();
        assert_eq!(sent.len(), links.len(), "each datagram has its link");
        let any = !sent.is_empty();
        for ((_, datagram), (sent_on, _)) in sent.into_iter().zip(links) {
            let (count, routing, link) = match from {
                Role::Client => (
                    &mut self.client_sent,
                    &self.server_routing,
                    self.next_server_links
                        .pop_front()
                        .unwrap_or_else(|| self.server_link.clone()),
                ),
                Role::Server => (
                    &mut self.server_sent,
                    &self.client_routing,
                    self.client_link.clone(),
                ),
            };
            let before = *count;
            *count += 1;
            if (self.loses)(from, before, &sent_on) {
                self.last_lost = Some(datagram);
            } else {
                routing.deliver(datagram, &link);
            }
        }
        any
    }

    /// Let both sides act until neither has more to send at this time.
    pub(crate) fn exchange(&mut self) {
        loop {
            if !self.server_ended {
                self.server_ended = self.outer.poll(&mut self.server_driver).is_ready();
            }
            let from_server = self.carry(Role::Server);
            if !self.client_ended {
                self.client_ended = self.outer.poll(&mut self.client_driver).is_ready();
            }
            let from_client = self.carry(Role::Client);
            if !from_server && !from_client {
                return;
            }
        }
    }

    /// Run both sides until `done`, or up to the time `limit`, and tell
    /// which it was.
    pub(crate) fn run_until(
        &mut self,
        limit: Duration,
        mut done: impl FnMut(&mut Self) -> bool,
    ) -> bool {
        loop {
            self.exchange();
            if done(self) {
                return true;
            }
            if common::now() >= limit {
                return false;
            }
            advance_to(common::now() + ms(1));
        }
    }

    /// Run both sides for `time`.
    pub(crate) fn run_for(&mut self, time: Duration) {
        let limit = common::now() + time;
        self.run_until(limit, |_| false);
    }
}
