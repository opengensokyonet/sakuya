//! Drive both connections against the same clock, delivering datagrams after each poll.

use std::{
    cell::RefCell,
    panic::{AssertUnwindSafe, catch_unwind, panic_any, resume_unwind},
    rc::Rc,
    task::Poll,
    time::Duration,
};

use bytes::Bytes;
use kasen_handshake::{message::MessageLimits, server::handshake::FirstMessage};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_driver::structure::KeyAddress;
use nitori_hetero::{List, list_pat};
use sakuya_connection::{
    kind::{BeforeDraining, Connection, Handshake, Open},
    prelude::*,
    v1::{
        self,
        advancing::server_parameters,
        amplification::AddressValidation,
        application_handles::{
            connection::ConnectionHandle, established_layer::EstablishedLayerHandle,
        },
        confirmation::HandshakeConfirmation,
        connection_ids::{
            FirstLocalConnectionId, InitialDestinationConnectionIds, LocalConnectionIdIssuer,
        },
        first_flight::{FirstFlight, FirstFlightReadState},
        handshake_done::ClientOnlyStart,
        new_token::ServerOnlyStart,
        parameters::LocalTransportParameters,
        retry::ContinueOnRetry,
    },
};
use sakuya_connection_handshake::first_flight::read_first_flight;
use sakuya_recovery_v1::receive_journals::MaxAckRanges;
use sakuya_var_int::VarInt;
use sakuya_wire_v1::{
    role::Role,
    stream_count::StreamCount,
    transport_parameters::{
        integer::{InitialMaxData, InitialMaxStreamDataUni, InitialMaxStreamsUni},
        preferred_address::PreferredAddress,
    },
};

use super::{
    ClientChoices, ClientDriver, Parts, ServerChoices, ServerDriver, common, fixtures, new_client,
    new_server,
};
use common::{Outer, TestLink, TestLinkId, advance_to, ms};
use fixtures::{
    CLIENT_CID, CLIENT_DCID, Routing, SERVER_CID, arrived, cid, client_capacities,
    client_configuration, first_local, link, poll_now, server_capacities, server_configuration,
    tls_clock,
};

pub(super) type ClientRoot = Connection<ClientChoices, Parts>;
pub(super) type ServerRoot = Connection<ServerChoices, Parts>;
pub(super) type ClientShared =
    Rc<RefCell<sakuya_connection::connection_driver::Connection<ClientDriver>>>;
pub(super) type ServerShared =
    Rc<RefCell<sakuya_connection::connection_driver::Connection<ServerDriver>>>;
type ClientHandle = ConnectionHandle<ClientShared>;
type ServerHandle = ConnectionHandle<ServerShared>;
pub(super) type ServerLayer = EstablishedLayerHandle<ServerShared>;

#[derive(Clone, Copy)]
pub(super) enum Preread {
    None,
    Whole,
    ClearSuffix(
        fn(
            &Run,
            &mut FirstFlightReadState<ServerChoices>,
            &mut common::TestReceiver,
            &Routing,
        ) -> Bytes,
    ),
}

pub(super) struct Options {
    pub(super) root_seed: u8,
    pub(super) initial_token: Bytes,
    pub(super) client_loss: &'static [usize],
    pub(super) server_loss: usize,
    pub(super) server_delay: Duration,
    pub(super) server_validation: AddressValidation,
    pub(super) preread: Preread,
    /// How much the client first lets the server send on the connection;
    /// as the fixtures' parameters say when `None`.
    pub(super) client_max_data: Option<VarInt>,
    /// How many unidirectional streams the server first lets the client open.
    pub(super) server_max_streams_uni: Option<StreamCount>,
    /// A preferred address the server states although it chose a zero-length
    /// connection ID, which a server must not do (RFC 9000 §18.2).
    pub(super) server_preferred_address_without_id: Option<PreferredAddress>,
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
            preread: Preread::None,
            client_max_data: None,
            server_max_streams_uni: None,
            server_preferred_address_without_id: None,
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
    pub(super) client_driver: RefCell<Option<sakuya_test_support::driving::Shared<ClientShared>>>,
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
            .lend::<ClientRoot, sakuya_connection::v1::driver_declarations::Cap<
                sakuya_connection::v1::confirmation::HandshakeConfirmation,
            >, _>(&KeyAddress::here(), |state| state)
            == Ok(Some(HandshakeConfirmation::Confirmed))
    }

    pub(super) fn server_confirmed(&self) -> bool {
        self.server().is_some_and(|server| {
            server
                .borrow_mut()
                .lend::<ServerRoot, sakuya_connection::v1::driver_declarations::Cap<
                    sakuya_connection::v1::confirmation::HandshakeConfirmation,
                >, _>(&KeyAddress::here(), |state| state)
                == Ok(Some(HandshakeConfirmation::Confirmed))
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
    token: Bytes,
    routing: &Routing,
    receiver: common::TestReceiver,
    link: &TestLinkId,
    max_data: Option<VarInt>,
) -> sakuya_connection::v1::handshake::Started<ClientDriver> {
    let mut args = fixtures::args::<ClientChoices, Parts>(
        ClientOnlyStart::new(token, common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        routing,
        first_local(&CLIENT_CID, 0xc1),
    );
    if let Some(max_data) = max_data {
        *sakuya_wire::parts::Lookup::<Option<InitialMaxData>, _>::get_mut(
            &mut args.common.transport_parameters,
        ) = Some(InitialMaxData::new(max_data));
    }
    new_client(args, TestLink(link.clone()))
}

/// Settle the transport parameters of the server, whose connection ID is of
/// zero length, and have them state `preferred`, which settling leaves out.
fn state_preferred_address(server: &ServerShared, preferred: PreferredAddress) {
    let handshake = KeyAddress::below::<BeforeDraining<ServerChoices, Parts>, _, _>(
        (),
        KeyAddress::below::<Open<ServerChoices, Parts>, _, _>(
            (),
            KeyAddress::child::<Handshake<ServerChoices, Parts>, _>(()),
        ),
    );
    server
        .borrow_mut()
        .operate(&handshake, |view| {
            let list_pat![local, destination] = view.into_fields::<List![
                LocalTransportParameters<v1::Part>,
                InitialDestinationConnectionIds,
            ]>();
            let mut slots = server_parameters(
                local.configured().expect("the server has sent nothing yet"),
                FirstLocalConnectionId::ZeroLength,
                *destination,
            );
            *sakuya_wire::parts::Lookup::<Option<PreferredAddress>, _>::get_mut(&mut slots) =
                Some(preferred);
            *local = LocalTransportParameters::Sent(slots);
        })
        .unwrap()
        .unwrap();
}

pub(super) fn handshake(options: Options, mut done: impl FnMut(&Run) -> bool) -> Run {
    common::events::reset();
    common::reset_links();
    advance_to(ms(0));

    let client_link = link();
    let server_link = if matches!(options.preread, Preread::ClearSuffix(_)) {
        fixtures::compatible_link()
    } else {
        link()
    };
    let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let started = make_client(
        options.initial_token,
        &client_routing,
        client_receiver,
        &client_link,
        options.client_max_data,
    );
    let (server_routing, receiver) = Routing::with_reception(
        &[cid(&CLIENT_DCID), cid(&SERVER_CID)],
        &[8],
        sakuya_wire_v1::header::V1,
        [sakuya_wire_v1::header::VERSION],
        matches!(options.preread, Preread::ClearSuffix(_)),
    );
    let mut server_receiver = Some(receiver);

    let outer = Outer::new();
    let sakuya_test_support::driving::SharedStart {
        connection: client,
        driver: mut driving_client,
    } = sakuya_test_support::driving::share(
        started,
        client_configuration(&tls_clock(), options.root_seed),
        |driver| Rc::new(RefCell::new(driver)),
    );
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

    let mut server_driver = None;
    let mut run = Run {
        client_driver: RefCell::new(Some(driving_client)),
        client_link,
        server_link,
        client_sent,
        server_sent: Vec::new(),
        client_status: ClientStatus::Live,
        server_ended: false,
        client_handle: ConnectionHandle::new(client.clone()).unwrap(),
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
                let mut retransmission = None;
                let flight = if !matches!(options.preread, Preread::None) {
                    let mut read = FirstFlightReadState::<ServerChoices>::new(
                        &AwsLcBackend,
                        &cid(&CLIENT_DCID),
                        &server_capacities(),
                        MaxAckRanges::DEFAULT,
                        16,
                        64 << 10,
                    );
                    if let Preread::ClearSuffix(preread) = options.preread {
                        drop(datagrams);
                        retransmission =
                            Some(preread(&run, &mut read, &mut receiver, &server_routing));
                    } else {
                        assert!(matches!(
                            poll_now(read_first_flight::<ServerChoices, Parts, _, _>(
                                &mut read,
                                datagrams,
                                &mut receiver,
                                limits,
                            )),
                            Poll::Ready(Ok(()))
                        ));
                    }
                    FirstFlight::Read(read)
                } else {
                    FirstFlight::Datagrams(datagrams.collect())
                };
                let mut args = fixtures::args::<ServerChoices, Parts>(
                    ServerOnlyStart::new(common::TestNewTokenIssuer),
                    options.server_validation,
                    server_capacities(),
                    flight,
                    receiver,
                    &server_routing,
                    first_local(&SERVER_CID, 0x5e),
                );
                args.initial_destination_registration = Some(());
                if let Some(streams) = options.server_max_streams_uni {
                    let parameters = &mut args.common.transport_parameters;
                    *sakuya_wire::parts::Lookup::<Option<InitialMaxStreamsUni>, _>::get_mut(
                        &mut *parameters,
                    ) = Some(InitialMaxStreamsUni::new(streams));
                    *sakuya_wire::parts::Lookup::<Option<InitialMaxStreamDataUni>, _>::get_mut(
                        parameters,
                    ) = Some(InitialMaxStreamDataUni::new(VarInt::from_u32(16_384)));
                }
                if options.server_preferred_address_without_id.is_some() {
                    args.state.first_local_connection_id = FirstLocalConnectionId::ZeroLength;
                    args.state.local_connection_id_issuer = LocalConnectionIdIssuer::new(
                        common::TestConnectionIdIssuer::default(),
                        None,
                    );
                }
                let mut started = new_server(args, TestLink(run.server_link.clone()));
                if let Some(suffix) = retransmission {
                    assert!(matches!(
                        started.handshake.take_first_message(),
                        FirstMessage::NotRead
                    ));
                    server_routing.deliver(suffix, &run.server_link);
                }
                let sakuya_test_support::driving::SharedStart {
                    connection: server,
                    driver,
                } = sakuya_test_support::driving::share(
                    started,
                    server_configuration(&clock),
                    |driver| Rc::new(RefCell::new(driver)),
                );
                if let Some(preferred) = options.server_preferred_address_without_id {
                    state_preferred_address(&server, preferred);
                }
                server_driver = Some(driver);
                run.server = Some(ServerEndpoint {
                    handle: ConnectionHandle::new(server.clone()).unwrap(),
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
                && let Some(client) = run.client_driver.get_mut()
            {
                match catch_unwind(AssertUnwindSafe(|| outer.poll(client))) {
                    Ok(Poll::Ready(_)) => run.client_status = ClientStatus::Ended,
                    Ok(Poll::Pending) => {}
                    Err(payload) if payload.is::<InjectedPanic>() => {
                        run.client_status = ClientStatus::Panicked;
                        drop(run.client_driver.get_mut().take());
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
