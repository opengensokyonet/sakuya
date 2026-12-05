//! Drive the two DATAGRAM connections on routed in-memory links.

use std::{
    cell::{Cell, RefCell},
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    rc::Rc,
    task::Poll,
};

use bytes::Bytes;
use kasen_handshake::message::MessageLimits;
use sakuya_connection::{
    connection_driver::ConnectionDriver,
    shared::SharedConnectionDriver,
    v1::{
        advancing::HandshakeStart, amplification::AddressValidation,
        application_handles::connection::ConnectionHandle, first_flight::FirstFlight,
        handshake_done::ClientOnlyStart, new_token::ServerOnlyStart, retry::ContinueOnRetry,
    },
};
use sakuya_wire_v1::role::Role;

use crate::{
    ClientChoices, ClientDriver, Parts, QueueConfig, ServerChoices, ServerDriver,
    common::{self, Outer, TestLink, advance_to, ms},
    fixtures::{
        self, CLIENT_CID, CLIENT_DCID, Routing, SERVER_CID, arrived, cid, client_capacities,
        client_engine, first_local, link, server_capacities, server_engine, tls_clock,
    },
    new_client, new_server,
};

type Client = Rc<RefCell<ConnectionDriver<ClientDriver>>>;
type Server = Rc<RefCell<ConnectionDriver<ServerDriver>>>;
type ClientHandle = ConnectionHandle<ClientChoices, Parts, Client>;
type ServerHandle = ConnectionHandle<ServerChoices, Parts, Server>;

pub(super) struct InjectedPanic;

pub(super) struct Run {
    pub(super) client_handle: ClientHandle,
    #[allow(
        dead_code,
        reason = "the locked-queue cases change the client link role"
    )]
    pub(super) client: Client,
    #[allow(
        dead_code,
        reason = "the locked-queue cases change the client link role"
    )]
    pub(super) client_link: common::TestLinkId,
    pub(super) server_handle: ServerHandle,
    #[allow(dead_code, reason = "the owned-queue cases inject a client panic")]
    pub(super) client_panicked: bool,
    pub(super) server_ended: bool,
    withhold_server_datagrams: Cell<bool>,
}

impl Run {
    /// Stop delivering server datagrams to the client over the test link.
    #[allow(
        dead_code,
        reason = "only the owned-queue cases need to keep a packet in flight"
    )]
    pub(super) fn withhold_server_datagrams(&self) {
        self.withhold_server_datagrams.set(true);
    }
}

pub(super) fn handshake(
    extension: impl Fn(Role) -> sakuya_connection_datagram::DatagramConnectionArgs<QueueConfig>,
    mut done: impl FnMut(&Run) -> bool,
) -> Run {
    common::events::reset();
    common::reset_links();
    advance_to(ms(0));

    let clock = tls_clock();
    let limits = MessageLimits::default();
    let (client_link, server_link) = (link(), link());
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client = Rc::new(RefCell::new(new_client(
        fixtures::args::<ClientChoices, Parts>(
            HandshakeStart::new(client_engine(&clock, 1), limits),
            ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry, ()),
            AddressValidation::Validated,
            client_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            client_receiver,
            &client_routing,
            first_local(&CLIENT_CID, 0xc1),
        ),
        extension(Role::Client),
        TestLink(client_link.clone()),
    )));
    let outer = Outer::new();
    let mut client_driver = Some(SharedConnectionDriver::new(client.clone()));
    assert!(outer.poll(client_driver.as_mut().unwrap()).is_pending());
    let first_flight = common::take_sent();
    assert!(
        !first_flight.is_empty(),
        "the client sends its first flight"
    );

    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let server = Rc::new(RefCell::new(new_server(
        fixtures::args::<ServerChoices, Parts>(
            HandshakeStart::new(server_engine(&clock), limits),
            ServerOnlyStart::new(common::TestNewTokenIssuer),
            AddressValidation::NotValidated,
            server_capacities(),
            FirstFlight::Datagrams(
                first_flight
                    .into_iter()
                    .map(|(_, payload)| arrived(payload, &server_link))
                    .collect(),
            ),
            server_receiver,
            &server_routing,
            first_local(&SERVER_CID, 0x5e),
        ),
        extension(Role::Server),
        TestLink(server_link.clone()),
    )));
    let mut server_driver = SharedConnectionDriver::new(server.clone());
    let mut run = Run {
        client_handle: ConnectionHandle::new(client.clone()),
        client,
        client_link,
        server_handle: ConnectionHandle::new(server),
        client_panicked: false,
        server_ended: false,
        withhold_server_datagrams: Cell::new(false),
    };
    let mut client_ended = false;
    for tick in 0..3000 {
        advance_to(ms(tick));
        loop {
            if !run.server_ended {
                run.server_ended = outer.poll(&mut server_driver).is_ready();
            }
            let sent = common::take_sent();
            let mut moved = !sent.is_empty();
            if !run.withhold_server_datagrams.get() {
                for (_, payload) in sent {
                    client_routing.deliver(payload, &run.client_link);
                }
            }
            if !client_ended && let Some(driver) = &mut client_driver {
                match catch_unwind(AssertUnwindSafe(|| outer.poll(driver))) {
                    Ok(Poll::Ready(())) => client_ended = true,
                    Ok(Poll::Pending) => {}
                    Err(payload) if payload.is::<InjectedPanic>() => {
                        run.client_panicked = true;
                        drop(client_driver.take());
                    }
                    Err(payload) => resume_unwind(payload),
                }
            }
            let sent = common::take_sent();
            moved |= !sent.is_empty();
            for (_, payload) in sent {
                server_routing.deliver(payload, &server_link);
            }
            if !moved {
                break;
            }
        }
        if done(&run) {
            return run;
        }
    }
    panic!(
        "scenario did not finish by {:?}: client {:?}; server {:?}",
        common::now(),
        common::events::recorded(Role::Client),
        common::events::recorded(Role::Server),
    );
}
