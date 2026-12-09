//! Drive both connections against the same clock, delivering datagrams after each poll.

use std::{
    cell::RefCell,
    panic::{AssertUnwindSafe, catch_unwind, panic_any, resume_unwind},
    rc::Rc,
    task::Poll,
    time::Duration,
};

use bytes::Bytes;
use kasen_handshake::message::MessageLimits;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::{driver::ViewField, structure::KeyAddress};
use sakuya_connection::{
    connection_driver::ConnectionDriver,
    kind::Connection,
    shared::SharedConnectionDriver,
    v1::{
        advancing::HandshakeStart,
        amplification::AddressValidation,
        application_handles::{
            connection::{ConnectionHandle, LayerSelectionOf},
            established_layer::EstablishedLayerHandle,
        },
        confirmation::HandshakeConfirmation,
        first_flight::{FirstFlight, FirstFlightReadState, read_first_flight},
        handshake_done::ClientOnlyStart,
        new_token::ServerOnlyStart,
        retry::ContinueOnRetry,
    },
};
use sakuya_recovery_v1::receive_journals::MaxAckRanges;
use sakuya_wire_v1::role::Role;

use super::{
    ClientChoices, ClientDriver, Parts, ServerChoices, ServerDriver, common, fixtures, new_client,
    new_server,
};
use common::{Outer, TestLink, TestLinkId, advance_to, ms};
use fixtures::{
    CLIENT_CID, CLIENT_DCID, Routing, SERVER_CID, arrived, cid, client_capacities, client_engine,
    first_local, link, poll_now, server_capacities, server_engine, tls_clock,
};

pub(super) type ClientRoot = Connection<ClientChoices, Parts>;
pub(super) type ServerRoot = Connection<ServerChoices, Parts>;
pub(super) type ClientShared = Rc<RefCell<ConnectionDriver<ClientDriver>>>;
pub(super) type ServerShared = Rc<RefCell<ConnectionDriver<ServerDriver>>>;
type ClientHandle = ConnectionHandle<ClientChoices, Parts, ClientShared>;
type ServerHandle = ConnectionHandle<ServerChoices, Parts, ServerShared>;
pub(super) type ServerLayer =
    EstablishedLayerHandle<ServerChoices, Parts, ServerShared, LayerSelectionOf<ServerChoices>>;

pub(super) struct Options {
    pub(super) root_seed: u8,
    pub(super) initial_token: Bytes,
    pub(super) client_loss: &'static [usize],
    pub(super) server_loss: usize,
    pub(super) server_delay: Duration,
    pub(super) server_validation: AddressValidation,
    pub(super) preread: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            root_seed: 1,
            initial_token: Bytes::new(),
            client_loss: &[],
            server_loss: 0,
            server_delay: Duration::ZERO,
            server_validation: AddressValidation::NotValidated,
            preread: false,
        }
    }
}

#[derive(PartialEq, Eq)]
enum ClientStatus {
    Live,
    Ended,
    Panicked,
}

struct ServerEndpoint {
    shared: ServerShared,
    handle: ServerHandle,
}

pub(super) struct Run {
    pub(super) client_link: TestLinkId,
    pub(super) server_link: TestLinkId,
    pub(super) client_sent: Vec<Bytes>,
    pub(super) server_sent: Vec<(Duration, Bytes, bool)>,
    client_status: ClientStatus,
    pub(super) server_ended: bool,
    pub(super) client_handle: ClientHandle,
    pub(super) client: ClientShared,
    server: Option<ServerEndpoint>,
    pub(super) driver_wakes: usize,
}

impl Run {
    pub(super) fn client_ended(&self) -> bool {
        self.client_status == ClientStatus::Ended
    }

    pub(super) fn client_panicked(&self) -> bool {
        self.client_status == ClientStatus::Panicked
    }

    pub(super) fn server(&self) -> Option<&ServerShared> {
        self.server.as_ref().map(|server| &server.shared)
    }

    pub(super) fn server_handle(&self) -> Option<&ServerHandle> {
        self.server.as_ref().map(|server| &server.handle)
    }

    pub(super) fn server_established(&self) -> Poll<ServerLayer> {
        let Some(handle) = self.server_handle() else {
            return Poll::Pending;
        };
        poll_now(handle.established())
            .map(|result| result.expect("the server's handshake completed"))
    }

    pub(super) fn client_confirmed(&self) -> bool {
        self.client
            .borrow_mut()
            .operate(&KeyAddress::<ClientRoot, _>::here(), |view| {
                ViewField::<HandshakeConfirmation>::into_field(view)
                    == &HandshakeConfirmation::Confirmed
            })
            == Ok(Some(true))
    }

    pub(super) fn server_confirmed(&self) -> bool {
        self.server().is_some_and(|server| {
            server
                .borrow_mut()
                .operate(&KeyAddress::<ServerRoot, _>::here(), |view| {
                    ViewField::<HandshakeConfirmation>::into_field(view)
                        == &HandshakeConfirmation::Confirmed
                })
                == Ok(Some(true))
        })
    }

    pub(super) fn completed_both(&self) -> bool {
        [Role::Client, Role::Server].into_iter().all(|role| {
            common::events::recorded(role).contains(&common::events::Recorded::State(
                sakuya_connection::v1::events::ConnectionState::HandshakeConfirmed,
            ))
        })
    }

    pub(super) fn confirmed(&self) -> bool {
        self.client_confirmed() && self.server_confirmed()
    }
}

struct InjectedPanic;

/// Arrange for the client's next packet sent from a driver poll to panic.
pub(super) fn panic_on_client_send() {
    common::events::on_packet_sent(Role::Client, || panic_any(InjectedPanic));
}

pub(super) fn make_client(
    seed: u8,
    token: Bytes,
    routing: &Routing,
    receiver: common::TestReceiver,
    link: &TestLinkId,
) -> ConnectionDriver<ClientDriver> {
    let clock = tls_clock();
    let args = fixtures::args::<ClientChoices, Parts>(
        HandshakeStart::new(client_engine(&clock, seed), MessageLimits::default()),
        ClientOnlyStart::new(token, common::TestTokenSink, ContinueOnRetry, ()),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        routing,
        first_local(&CLIENT_CID, 0xc1),
    );
    new_client(args, TestLink(link.clone()))
}

pub(super) fn handshake(options: Options, mut done: impl FnMut(&Run) -> bool) -> Run {
    common::events::reset();
    common::reset_links();
    advance_to(ms(0));

    let (client_link, server_link) = (link(), link());
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let client = Rc::new(RefCell::new(make_client(
        options.root_seed,
        options.initial_token,
        &client_routing,
        client_receiver,
        &client_link,
    )));
    let (server_routing, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let mut server_receiver = Some(receiver);

    let outer = Outer::new();
    let mut driving_client = SharedConnectionDriver::new(client.clone());
    assert!(outer.poll(&mut driving_client).is_pending());
    let client_sent: Vec<_> = common::take_sent()
        .into_iter()
        .map(|(_, payload)| payload)
        .collect();
    assert!(!client_sent.is_empty(), "the client sends its first flight");
    let mut pending_first_flight: Vec<_> = client_sent
        .iter()
        .enumerate()
        .filter(|(index, _)| !options.client_loss.contains(index))
        .map(|(_, payload)| payload.clone())
        .collect();
    let mut client_driver = Some(driving_client);
    let mut server_driver = None;
    let mut run = Run {
        client_link,
        server_link,
        client_sent,
        server_sent: Vec::new(),
        client_status: ClientStatus::Live,
        server_ended: false,
        client_handle: ConnectionHandle::new(client.clone()),
        client,
        server: None,
        driver_wakes: 0,
    };
    let limits = MessageLimits::default();
    let clock = tls_clock();

    for tick in 0..3000 {
        advance_to(ms(tick));
        loop {
            if server_driver.is_none()
                && !pending_first_flight.is_empty()
                && common::now() >= options.server_delay
            {
                let mut receiver = server_receiver.take().expect("the server starts once");
                let datagrams = pending_first_flight
                    .drain(..)
                    .map(|payload| arrived(payload, &run.server_link));
                let flight = if options.preread {
                    let mut read = FirstFlightReadState::<ServerChoices>::new(
                        &AwsLcBackend,
                        &cid(&CLIENT_DCID),
                        &server_capacities(),
                        MaxAckRanges::DEFAULT,
                        16,
                        64 << 10,
                    );
                    assert!(matches!(
                        poll_now(read_first_flight::<ServerChoices, Parts, _, _, _, _>(
                            &mut read,
                            datagrams,
                            &mut receiver,
                            limits,
                        )),
                        Poll::Ready(Ok(()))
                    ));
                    FirstFlight::Read(read)
                } else {
                    FirstFlight::Datagrams(datagrams.collect())
                };
                let args = fixtures::args::<ServerChoices, Parts>(
                    HandshakeStart::new(server_engine(&clock), limits),
                    ServerOnlyStart::new(common::TestNewTokenIssuer),
                    options.server_validation,
                    server_capacities(),
                    flight,
                    receiver,
                    &server_routing,
                    first_local(&SERVER_CID, 0x5e),
                );
                let server = Rc::new(RefCell::new(new_server(
                    args,
                    TestLink(run.server_link.clone()),
                )));
                server_driver = Some(SharedConnectionDriver::new(server.clone()));
                run.server = Some(ServerEndpoint {
                    handle: ConnectionHandle::new(server.clone()),
                    shared: server,
                });
            }

            if !run.server_ended
                && let Some(server) = &mut server_driver
            {
                run.server_ended = outer.poll(server).is_ready();
            }
            let sent = common::take_sent();
            let mut moved = !sent.is_empty();
            for (time, payload) in sent {
                let lost = run.server_sent.len() < options.server_loss;
                run.server_sent.push((time, payload.clone(), lost));
                if !lost {
                    client_routing.deliver(payload, &run.client_link);
                }
            }
            if !run.client_ended()
                && let Some(client) = &mut client_driver
            {
                match catch_unwind(AssertUnwindSafe(|| outer.poll(client))) {
                    Ok(Poll::Ready(())) => run.client_status = ClientStatus::Ended,
                    Ok(Poll::Pending) => {}
                    Err(payload) if payload.is::<InjectedPanic>() => {
                        run.client_status = ClientStatus::Panicked;
                        drop(client_driver.take());
                    }
                    Err(payload) => resume_unwind(payload),
                }
            }
            let sent = common::take_sent();
            moved |= !sent.is_empty();
            for (_, payload) in sent {
                let index = run.client_sent.len();
                run.client_sent.push(payload.clone());
                if options.client_loss.contains(&index) {
                    continue;
                }
                if server_driver.is_some() {
                    server_routing.deliver(payload, &run.server_link);
                } else {
                    pending_first_flight.push(payload);
                }
            }

            if !moved {
                break;
            }
        }
        run.driver_wakes = outer.wakes();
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
