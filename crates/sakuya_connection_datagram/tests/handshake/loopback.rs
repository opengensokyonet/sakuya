//! Drive the two DATAGRAM connections on routed in-memory links.

use std::{
    cell::{Cell, RefCell},
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    rc::Rc,
    task::Poll,
};

use bytes::Bytes;
use nitori_driver::structure::KeyAddress;
use sakuya_connection::{
    clock::ConnectionChoices,

    kind::{Connection, LinkPath, LogicalPath, Recovery},
    share::SoleLogicalPath,
    start::PartStarts,
    v1::{
        amplification::AddressValidation,
        application_handles::connection::ConnectionHandle, first_flight::FirstFlight,
        handshake_done::ClientOnlyStart, new_token::ServerOnlyStart, retry::ContinueOnRetry,
    },
};
use sakuya_test_support::driving::{self, SharedStart};
use sakuya_wire_v1::role::Role;

use crate::{
    ClientChoices, ClientDriver, Parts, QueueConfig, ServerChoices, ServerDriver,
    common::{self, Outer, TestLink, advance_to, ms},
    fixtures::{
        self, CLIENT_CID, CLIENT_DCID, Routing, SERVER_CID, arrived, cid, client_capacities,
        client_configuration, first_local, link, server_capacities, server_configuration, tls_clock,
    },
    new_client, new_server,
};

pub(super) type Client = Rc<RefCell<sakuya_connection::connection_driver::Connection<ClientDriver>>>;
type Server = Rc<RefCell<sakuya_connection::connection_driver::Connection<ServerDriver>>>;
type ClientHandle = ConnectionHandle<Client>;
type ServerHandle = ConnectionHandle<Server>;

pub(super) struct InjectedPanic;

pub(super) struct Run {
    pub(super) client_handle: ClientHandle,
    client_driver: RefCell<Option<driving::Shared<Client>>>,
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
    #[allow(
        dead_code,
        reason = "only the owned queues test link ceilings and close"
    )]
    pub(super) fn poll_client(&self) {
        let mut driver = self.client_driver.borrow_mut();
        let client = driver.as_mut().expect("the client is running");
        assert!(Outer::new().poll(client).is_pending());
    }

    /// Stop delivering server datagrams to the client over the test link.
    #[allow(
        dead_code,
        reason = "only the owned-queue cases need to keep a packet in flight"
    )]
    pub(super) fn withhold_server_datagrams(&self) {
        self.withhold_server_datagrams.set(true);
    }
}

fn initial_recovery<T: ConnectionChoices<Link = TestLink>>(
    link: &common::TestLinkId,
) -> KeyAddress<Connection<T, Parts>, Recovery<T, Parts>>
where
    Parts: PartStarts<T, Parts>,
{
    LogicalPath::<T, Parts>::below(
        SoleLogicalPath,
        KeyAddress::below::<LinkPath<T, Parts>, _, _>(
            link.clone(),
            KeyAddress::child::<Recovery<T, Parts>, _>(()),
        ),
    )
}

#[test]
fn constructs_server_before_receiving_a_first_flight() {
    let server_link = link();
    let (routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let started = new_server(
        fixtures::args::<ServerChoices, Parts>(
            ServerOnlyStart::new(common::TestNewTokenIssuer),
            AddressValidation::NotValidated,
            server_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            receiver,
            &routing,
            first_local(&SERVER_CID, 0x5e),
        ),
        sakuya_connection_datagram::DatagramConnectionArgs::recommended(),
        TestLink(server_link.clone()),
    );
    let mut server = sakuya_test_support::driving::Direct::new(started, server_configuration(&tls_clock()));
    assert_eq!(
        server.operate(&initial_recovery::<ServerChoices>(&server_link), |_| ()),
        Ok(Some(()))
    );
}

pub(super) fn handshake(
    extension: impl Fn(Role) -> sakuya_connection_datagram::DatagramConnectionArgs<QueueConfig>,
    done: impl FnMut(&Run) -> bool,
) -> Run {
    let clock = tls_clock();
    handshake_with_configurations(
        client_configuration(&clock, 1),
        server_configuration(&clock),
        extension,
        done,
    )
}

pub(super) fn handshake_with_configurations(
    client_tls: fixtures::ClientConfiguration,
    server_tls: fixtures::ServerConfiguration,
    extension: impl Fn(Role) -> sakuya_connection_datagram::DatagramConnectionArgs<QueueConfig>,
    mut done: impl FnMut(&Run) -> bool,
) -> Run {
    common::events::reset();
    common::reset_links();
    advance_to(ms(0));

    let (client_link, server_link) = (link(), link());
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client_start = new_client(
        fixtures::args::<ClientChoices, Parts>(
            ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
            AddressValidation::Validated,
            client_capacities(),
            FirstFlight::Datagrams(Vec::new()),
            client_receiver,
            &client_routing,
            first_local(&CLIENT_CID, 0xc1),
        ),
        extension(Role::Client),
        TestLink(client_link.clone()),
    );
    let SharedStart {
        connection: client,
        driver: mut client_driver,
    } = driving::share(client_start, client_tls, |driver| Rc::new(RefCell::new(driver)));
    assert_eq!(
        client
            .borrow_mut()
            .operate(&initial_recovery::<ClientChoices>(&client_link), |_| ()),
        Ok(Some(()))
    );
    let outer = Outer::new();
    assert!(outer.poll(&mut client_driver).is_pending());
    let first_flight = common::take_sent();
    assert!(
        !first_flight.is_empty(),
        "the client sends its first flight"
    );

    let (server_routing, server_receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let server_start = new_server(
        fixtures::args::<ServerChoices, Parts>(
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
    );
    let SharedStart {
        connection: server,
        driver: mut server_driver,
    } = driving::share(server_start, server_tls, |driver| Rc::new(RefCell::new(driver)));
    assert_eq!(
        server
            .borrow_mut()
            .operate(&initial_recovery::<ServerChoices>(&server_link), |_| ()),
        Ok(Some(()))
    );
    let mut run = Run {
        client_handle: ConnectionHandle::new(client.clone()).unwrap(),
        client_driver: RefCell::new(Some(client_driver)),
        client,
        client_link,
        server_handle: ConnectionHandle::new(server).unwrap(),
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
            let client_driver = run.client_driver.get_mut();
            if !client_ended && let Some(driver) = client_driver.as_mut() {
                match catch_unwind(AssertUnwindSafe(|| outer.poll(driver))) {
                    Ok(Poll::Ready(_)) => client_ended = true,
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
            drop(run.client_driver.get_mut().take());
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
