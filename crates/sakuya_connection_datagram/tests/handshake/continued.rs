//! Resume with only streams selected for early writes, then add DATAGRAM.

use crate::poll_datagram;
use nitori_io::calls::SendError;
use nitori_io::prelude::*;
use std::{
    cell::RefCell,
    rc::Rc,
    task::{Context, Poll},
};

use bytes::Bytes;
use kasen_handshake::client::{ServerTarget, ticket::ClientTicketStore};
use sakuya_connection::{
    connection_driver::{Connection, ConnectionDriver, ConnectionState},
    prelude::*,
    send_strategy::AnyActiveLinkPath,
    v1::{
        CloseCauseOf,
        advancing::version_resumption_scope,
        amplification::AddressValidation,
        application_handles::connection::ConnectionHandle,
        continuation::{ContinueError, Running, Selection, SelectionError, UseStreams},
        events::{CloseTrigger, EventInitiator},
        first_flight::FirstFlight,
        handshake_done::ClientOnlyStart,
        new_token::ServerOnlyStart,
        send::SendTypes,
        streams::{owned::OwnedStreamSetFamily, owner::DeferredStreams},
    },
};
use sakuya_connection_handshake::connection_io::HandshakeIo;
use sakuya_stream_v1::send_options::urgency::Urgency;
use sakuya_test_support::driving::{self, DirectFunction, TestHandshake as _};
use sakuya_var_int::VarInt;
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_v1::role::Role;

use crate::{
    AwsLcBackend, ClientConfiguration, ConnectionChoices, ConnectionComposition, ContinueOnRetry,
    DatagramConnectionArgs, DatagramEventSink, Parts, QueueFamily, ServerChoices, SoleLogicalPath,
    TestClock, TestLink, TestReceiver,
    common::{self, Outer, advance_to, events, ms},
    datagram::{
        self, DatagramQueues,
        access::InDriver,
        application::Datagrams,
        driver::test_queue_constructions,
        owner::{DeferredDatagrams, RunningDatagrams, SelectedQueuesOf, UseDatagrams},
        send::{DatagramSettlement, DatagramState, WithdrawReport},
    },
    fixtures::{
        CLIENT_CID, CLIENT_DCID, Routing, SERVER_CID, args, arrived, cid, client_capacities,
        client_configuration_with_tickets, client_tickets, first_local, link, poll_now,
        server_capacities, server_configuration_with_tickets, server_tickets, tls_clock,
    },
    list, loopback, new_server, v1,
};

choices!(
    LateChoices,
    v1::Client<ClientConfiguration, common::TestTokenSink, ContinueOnRetry>,
    DatagramEventSink,
    sakuya_connection::send_strategy::ranked::RankedSendStrategy<I>,
    DeferredStreams
);
sakuya_connection_defaults::extension_choices!(impl for LateChoices {
    datagram {
        type DatagramQueues = DeferredDatagrams;
    }
});

struct LateClient;
sakuya_connection::composition!(impl for LateClient: client LateChoices, [v1::Part, datagram::Part]);

type Queues = SelectedQueuesOf<LateChoices, Parts, QueueFamily>;
type Cause = CloseCauseOf<LateChoices, Parts>;
type Strategy = SendTypes<LateChoices, Parts>;

fn extension<C: Default>(role: Role) -> DatagramConnectionArgs<C> {
    let limit = match role {
        Role::Client => 1200,
        Role::Server => 1300,
    };
    DatagramConnectionArgs {
        transport_parameters: list![Some(MaxDatagramFrameSize::new(VarInt::from_u32(limit)))],
        ..Default::default()
    }
}

fn deliver(to: &Routing, link: &common::TestLinkId) {
    for (_, payload) in common::take_sent() {
        to.deliver(payload, link);
    }
}

fn until<T>(what: &str, mut step: impl FnMut() -> Poll<T>) -> T {
    for _ in 0..3000 {
        if let Poll::Ready(value) = step() {
            return value;
        }
        advance_to(common::now() + ms(1));
    }
    panic!("did not reach {what}");
}

// Each selection changes the concrete running type. Never advance TLS past
// a pending choice, and never let the two sides share an undrained send log.
macro_rules! poll_client {
    ($client:ident, $tls:ident, $cx:ident) => {{
        match $client.poll_step(&mut $cx) {
            Poll::Pending => {
                $client.with_driver(|driver| {
                    assert!($tls(driver, &mut $cx).is_pending());
                });
                $client.poll_step(&mut $cx)
            }
            step => step,
        }
    }};
}

#[path = "continued/rejection.rs"]
mod rejection;

#[path = "continued/datagram_tickets.rs"]
mod datagram_tickets;

#[path = "continued/early_layer.rs"]
mod early_layer;

struct Resume {
    started: v1::handshake::Started<LateClient>,
    client_tls: crate::ClientConfiguration,
    server_tls: crate::ServerConfiguration,
    client_link: common::TestLinkId,
    server_link: common::TestLinkId,
    client_route: Routing,
    before: usize,
}

fn resume_pair() -> Resume {
    let clock = tls_clock();
    let client_store = client_tickets(&clock);
    let server_store = server_tickets(&clock);
    let target = ServerTarget::from_host_name("example.com").unwrap();
    let scope = version_resumption_scope(sakuya_wire_v1::header::VERSION);
    drop(loopback::handshake_with_configurations(
        client_configuration_with_tickets(&clock, 1, client_store.clone()),
        server_configuration_with_tickets(&clock, server_store.clone()),
        extension,
        |_| {
            let Some(ticket) = client_store.take(&target, &scope) else {
                return false;
            };
            assert!(ticket.early_data);
            client_store.store(&target, &scope, ticket);
            true
        },
    ));

    common::reset_links();
    events::reset();
    advance_to(ms(0));
    let before = test_queue_constructions();
    let (client_link, server_link) = (link(), link());
    let (client_route, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
    let input = args::<LateChoices, Parts>(
        ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
        AddressValidation::Validated,
        client_capacities(),
        FirstFlight::Datagrams(Vec::new()),
        receiver,
        &client_route,
        first_local(&CLIENT_CID, 0xc1),
    );
    let started = LateClient::connection(
        TestClock,
        list![input, extension::<()>(Role::Client)],
        SoleLogicalPath,
        TestLink(client_link.clone()),
    );
    Resume {
        started,
        client_tls: client_configuration_with_tickets(&clock, 1, client_store),
        server_tls: server_configuration_with_tickets(&clock, server_store),
        client_link,
        server_link,
        client_route,
        before,
    }
}

struct Peer {
    started: v1::handshake::Started<crate::ServerDriver>,
    server_route: Routing,
}

fn start_peer(
    first: Vec<(std::time::Duration, Bytes)>,
    server_link: &common::TestLinkId,
    parameters: DatagramConnectionArgs<crate::QueueConfig>,
) -> Peer {
    let (server_route, receiver) = Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
    let started = new_server(
        args::<ServerChoices, Parts>(
            ServerOnlyStart::new(common::TestNewTokenIssuer),
            AddressValidation::NotValidated,
            server_capacities(),
            FirstFlight::Datagrams(
                first
                    .into_iter()
                    .map(|(_, bytes)| arrived(bytes, server_link))
                    .collect(),
            ),
            receiver,
            &server_route,
            first_local(&SERVER_CID, 0x5e),
        ),
        parameters,
        TestLink(server_link.clone()),
    );
    Peer {
        started,
        server_route,
    }
}

#[path = "continued/remains.rs"]
mod remains;

type ServerState = Rc<RefCell<Connection<crate::ServerDriver>>>;
type ServerLayer = v1::application_handles::established_layer::EstablishedLayerHandle<ServerState>;

type LateConnection = Connection<LateClient>;
type SelectedClient<R> = Running<
    R,
    v1::streams::owner::SelectedStreams<LateChoices, Parts, OwnedStreamSetFamily>,
    datagram::owner::SelectedDatagrams<LateChoices, Parts, QueueFamily>,
>;

struct SelectedPair<
    R: ConnectionState<Composition = LateClient> = nitori_sync::Exclusive<LateConnection>,
> {
    client: SelectedClient<R>,
    tls: DirectFunction<LateClient>,
    server: driving::Shared<ServerState>,
    handle: ConnectionHandle<ServerState>,
    layer: ServerLayer,
    client_link: common::TestLinkId,
    server_link: common::TestLinkId,
    client_route: Routing,
    server_route: Routing,
    outer: Outer,
    server_outer: Outer,
    before: usize,
}

fn selected_pair(config: crate::QueueConfig) -> SelectedPair {
    selected_pair_with(config, |connection| {
        ConnectionDriver::exclusive(connection).unwrap()
    })
}

fn selected_pair_with<R: ConnectionState<Composition = LateClient>>(
    config: crate::QueueConfig,
    wrap: impl FnOnce(LateConnection) -> ConnectionDriver<R>,
) -> SelectedPair<R> {
    let Resume {
        started,
        client_tls,
        server_tls,
        client_link,
        server_link,
        client_route,
        before,
    } = resume_pair();
    let mut tls = client_tls.run_direct(HandshakeIo::new(started.handshake));
    let mut client = Running::new(wrap(started.connection));
    let outer = Outer::new();
    let mut cx = Context::from_waker(outer.waker());
    let early = until("early writes", || poll_client!(client, tls, cx));
    assert_eq!(early.unwrap(), Selection::EarlyWrite);
    let streams = || UseStreams::<OwnedStreamSetFamily>::new(Default::default());
    let mut client = client.select(streams(), InDriver).unwrap();
    let first = until("client first flight", || {
        assert!(poll_client!(client, tls, cx).is_pending());
        let packets = common::take_sent();
        if packets.is_empty() {
            Poll::Pending
        } else {
            Poll::Ready(packets)
        }
    });
    let Peer {
        started,
        server_route,
    } = start_peer(first, &server_link, extension(Role::Server));
    let mut server = driving::share(started, server_tls, |driver| Rc::new(RefCell::new(driver)));
    let handle = ConnectionHandle::new(server.connection).unwrap();
    let server_outer = Outer::new();
    let mut poll_server = || {
        assert!(server_outer.poll(&mut server.driver).is_pending());
        deliver(&client_route, &client_link);
    };
    let established = until("established selection", || {
        poll_server();
        let step = poll_client!(client, tls, cx);
        deliver(&server_route, &server_link);
        step
    });
    assert_eq!(established.unwrap(), Selection::Established);
    let Err(ContinueError {
        running,
        streams,
        datagrams: InDriver,
        source,
    }) = client.select(streams(), InDriver)
    else {
        panic!("the receiving layer requires DATAGRAM");
    };
    assert!(matches!(source, SelectionError::MissingExtension));
    assert_eq!(test_queue_constructions(), before);
    let mut client = running
        .select(streams, UseDatagrams::<QueueFamily>::new(config))
        .unwrap();
    let mut exchange = || {
        poll_server();
        assert!(poll_client!(client, tls, cx).is_pending());
        deliver(&server_route, &server_link);
    };
    let layer = until("server handshake", || {
        exchange();
        poll_now(handle.established())
    })
    .unwrap();
    assert_eq!(test_queue_constructions(), before);

    SelectedPair {
        client,
        tls,
        server: server.driver,
        handle,
        layer,
        client_link,
        server_link,
        client_route,
        server_route,
        outer,
        server_outer,
        before,
    }
}

#[test]
fn resumed_client_adds_datagrams_after_the_early_stream_selection() {
    let SelectedPair {
        mut client,
        mut tls,
        mut server,
        handle,
        layer,
        client_link,
        server_link,
        client_route,
        server_route,
        outer,
        server_outer,
        before,
    } = selected_pair(Default::default());
    let mut cx = Context::from_waker(outer.waker());
    let mut poll_server = || {
        assert!(server_outer.poll(&mut server).is_pending());
        deliver(&client_route, &client_link);
    };
    let mut exchange = || {
        poll_server();
        assert!(poll_client!(client, tls, cx).is_pending());
        deliver(&server_route, &server_link);
    };

    // Only the ordinary server's writer has accessed a queue. Wait for the
    // ACK before borrowing the selected queues for the first time.
    let mut writer = layer.datagram_writer();
    assert_eq!(writer.datagram_limits().unwrap().unwrap().peer, 1197);
    let mut ticket = writer
        .sync_send_unpin(Bytes::from_static(b"request"), ())
        .unwrap();
    assert_eq!(test_queue_constructions(), before + 1);
    let settlement = until("DATAGRAM acknowledgment", || {
        exchange();
        poll_now(ticket.settled())
    });
    assert_eq!(settlement, DatagramSettlement::Acknowledged);
    drop(ticket);
    assert_eq!(test_queue_constructions(), before + 2);

    let waiting = Outer::new();
    let mut registration = None;
    let task = sakuya_connection_datagram::application::prepare_datagram_waker(waiting.waker());
    client
        .with_datagrams(|queues, _| {
            let read = &task;
            assert_eq!(
                <Queues as DatagramQueues<Cause, Strategy>>::limits(queues)
                    .unwrap()
                    .unwrap()
                    .peer,
                1297
            );
            let Poll::Ready(Ok(data)) = <Queues as DatagramQueues<Cause, Strategy>>::poll_receive(
                queues,
                &mut registration,
                read,
            ) else {
                panic!("the acknowledged DATAGRAM must be queued");
            };
            assert_eq!(data.value, Bytes::from_static(b"request"));
            assert!(
                <Queues as DatagramQueues<Cause, Strategy>>::poll_receive(
                    queues,
                    &mut registration,
                    read
                )
                .is_pending()
            );
        })
        .unwrap();
    let acknowledged = Outer::new();
    let ack_task =
        sakuya_connection_datagram::application::prepare_datagram_waker(acknowledged.waker());
    let mut ack_cx = Context::from_waker(&ack_task);
    let reply_ticket = client
        .with_datagram_access(|mut access| {
            let ticket = access
                .send_with(
                    Bytes::from_static(b"reply"),
                    &Urgency::default(),
                    &AnyActiveLinkPath,
                )
                .unwrap();
            assert_eq!(access.state(&ticket), Some(DatagramState::Waiting));
            assert_eq!(
                access.poll_settled(&ticket, &mut ack_cx),
                Some(Poll::Pending)
            );
            ticket
        })
        .unwrap();
    let reply = until("client reply", || {
        poll_server();
        assert!(poll_client!(client, tls, cx).is_pending());
        deliver(&server_route, &server_link);
        poll_datagram(&mut layer.datagram_reader())
    })
    .unwrap();
    assert!(!reply.metadata.received_zero_rtt());
    assert_eq!(reply.value, Bytes::from_static(b"reply"));
    let outcome = until("selected queue's acknowledgment", || {
        poll_server();
        assert!(poll_client!(client, tls, cx).is_pending());
        deliver(&server_route, &server_link);
        client
            .with_datagram_access(|mut access| {
                access.poll_settled(&reply_ticket, &mut ack_cx).unwrap()
            })
            .unwrap()
    });
    assert!(acknowledged.wakes() > 0);
    assert_eq!(outcome, DatagramSettlement::Acknowledged);
    assert_eq!(
        client.with_datagram_access(|access| access.state(&reply_ticket)),
        Some(Some(DatagramState::Acknowledged))
    );
    assert_eq!(reply_ticket.finished_state(), None);
    assert_eq!(test_queue_constructions(), before + 2);
    assert_eq!(waiting.wakes(), 0);

    handle.close(common::AppClose(7));
    let mut server_ended = false;
    until("client receive waiter to wake", || {
        if !server_ended {
            server_ended = server_outer.poll(&mut server).is_ready();
            deliver(&client_route, &client_link);
        }
        let step = client.poll_step(&mut cx);
        deliver(&server_route, &server_link);
        if waiting.wakes() > 0 {
            Poll::Ready(())
        } else {
            assert!(step.is_pending());
            Poll::Pending
        }
    });
    assert!(
        events::recorded(Role::Client).contains(&events::Recorded::Closed {
            initiator: EventInitiator::Remote,
            trigger: CloseTrigger::PeerClose,
        })
    );
    assert!(client.with_datagrams(|_, _| ()).is_none());
    assert_eq!(
        reply_ticket.finished_state(),
        Some(DatagramState::Acknowledged)
    );
    assert_eq!(
        reply_ticket.finished_settlement(),
        Some(DatagramSettlement::Acknowledged)
    );
    assert_eq!(
        reply_ticket.withdraw_finished().unwrap(),
        WithdrawReport::Consumed
    );
}
