//! Exercise both formal drivers over the same routed link as the v1 handshake tests.

#[macro_use]
#[path = "../common/native_link.rs"]
mod native_link;

use std::task::{Context, Poll, Waker};

use nitori_driver::{
    driver::ViewField,
    nitori_hetero::{List, list_pat},
};
use sakuya_connection::{
    connection_driver::ConnectionDriver,
    kind::{Connection, Established, LinkPath, LogicalPath},
    v1::{
        advancing::ConnectionExporter,
        application_handles::connection::ExporterOf,
        close::CloseReasonRecord,
        confirmation::HandshakeConfirmation,
        driver_declarations::{DriverLinkPathPlannerOf, SendIntentsChanged},
        keys::OneRttKeys,
        operations::WakeLinkPlanners,
        parameters::PeerTransportParameters,
        send::SendTypes,
        send_planning::{PublisherOf, SendStrategyPublisher},
    },
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_stream_v1::send_options::destination::AnyActiveLinkPath;
use sakuya_wire::parts::Lookup;
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_reset_stream_at::ResetStreamAt;
use sakuya_wire_v1::{role::Role, transport_parameters::TransportParameterSlots};

use super::*;
use native_link::poll_and_deliver;

type ClientRoot = Connection<ClientChoices, Protocol>;
type ServerRoot = Connection<ServerChoices, Protocol>;
type Slots = TransportParameterSlots<Protocol>;

pub(super) const DEADLINE_MILLIS: u64 = 100;

pub(super) struct Pair {
    pub(super) client: ConnectionDriver<client::Q>,
    pub(super) server: ConnectionDriver<server::Q>,
    client_outer: common::Outer,
    server_outer: common::Outer,
    client_routing: Routing,
    server_routing: Routing,
    client_link: TestLinkId,
    server_link: TestLinkId,
}

macro_rules! endpoint {
    (
        $driver:ident, $link:ident, $choices:ty, $root:ty;
        send $send:ident; receive $receive:ident -> $received:ty;
    ) => {
        pub(super) fn $send(&mut self, payload: &'static [u8]) {
            type Publisher = SendStrategyPublisher<PublisherOf<$choices, Protocol>>;
            type Queues = datagram::driver::DriverDatagramQueues<
                datagram::DatagramQueuesOf<$choices, Protocol>,
            >;

            let layer = KeyAddress::<$root, $root>::child::<Established<$choices, Protocol>, _>(());
            self.$driver
                .operate(&layer, |view| {
                    let list_pat![queues, publisher] =
                        view.into_fields::<List![Queues, Publisher]>();
                    datagram::DatagramQueues::<
                        v1::CloseCauseOf<$choices, Protocol>,
                        SendTypes<$choices, Protocol>,
                    >::send_held::<_, _>(
                        &mut queues.0,
                        publisher.publisher_mut(),
                        Bytes::from_static(payload),
                        &Default::default(),
                        &AnyActiveLinkPath,
                    )
                    .expect("the peer accepts DATAGRAM");
                    assert!(publisher.take_changed().is_some(), "DATAGRAM changed the send plan");
                })
                .unwrap()
                .expect("the established layer exists");

            let link = KeyAddress::<$root, $root>::below::<LogicalPath<$choices, Protocol>, _, _>(
                SoleLogicalPath,
                KeyAddress::child::<LinkPath<$choices, Protocol>, _>(self.$link.clone()),
            );
            self.$driver
                .operate(&link, |view| {
                    let planner =
                        ViewField::<DriverLinkPathPlannerOf<$choices, Protocol>>::into_field(view);
                    WakeLinkPlanners::<$choices, Protocol, SendIntentsChanged, HandshakeConfirmation>::wake(
                        std::iter::once(planner),
                    );
                })
                .unwrap()
                .expect("the sending link path exists");
        }

        pub(super) fn $receive(&mut self) -> Option<$received> {
            type Queues = datagram::driver::DriverDatagramQueues<
                datagram::DatagramQueuesOf<$choices, Protocol>,
            >;
            let layer = KeyAddress::<$root, $root>::child::<Established<$choices, Protocol>, _>(());
            let received = self
                .$driver
                .operate(&layer, |view| {
                    let queues = ViewField::<Queues>::into_field(view);
                    let mut cx = Context::from_waker(Waker::noop());
                    datagram::DatagramQueues::<
                        v1::CloseCauseOf<$choices, Protocol>,
                        SendTypes<$choices, Protocol>,
                    >::poll_receive(&mut queues.0, &mut cx)
                })
                .unwrap()
                .expect("the established layer exists");
            match received {
                Poll::Ready(datagram) => Some(datagram.expect("DATAGRAM queues are open")),
                Poll::Pending => None,
            }
        }
    };
}

impl Pair {
    pub(super) fn start(client_tls: ClientEngine, server_tls: ServerEngine) -> Self {
        common::reset_links();
        common::events::reset();
        common::advance_to(ms(0));

        let client_link = link();
        let server_link = link();
        let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
        let (server_routing, server_receiver) =
            Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        let client_args = client_args(client_tls, client_receiver, &client_routing);
        let mut client = client::new_driver(client_args, &client_link);
        let client_outer = common::Outer::new();
        assert!(client_outer.poll(&mut client).is_pending());

        let first = common::take_sent();
        assert!(
            first
                .first()
                .is_some_and(|(_, payload)| payload.len() >= MIN_DATAGRAM_SIZE),
            "the client sent a padded first flight"
        );
        let first_flight = FirstFlight::Datagrams(
            first
                .into_iter()
                .map(|(_, payload)| arrived(payload, &server_link))
                .collect(),
        );
        let server_args = server_args(server_tls, first_flight, server_receiver, &server_routing);
        let server = server::new_driver(server_args, &server_link);
        Self {
            client,
            server,
            client_outer,
            server_outer: common::Outer::new(),
            client_routing,
            server_routing,
            client_link,
            server_link,
        }
    }

    pub(super) fn poll_client(&mut self) {
        poll_and_deliver(
            &self.client_outer,
            &mut self.client,
            &self.server_routing,
            &self.server_link,
        );
    }

    pub(super) fn step(&mut self) {
        common::advance_to(common::now() + ms(1));
        // Each poll drains the thread-local send log into the other side's routing domain.
        poll_and_deliver(
            &self.server_outer,
            &mut self.server,
            &self.client_routing,
            &self.client_link,
        );
        self.poll_client();
    }

    pub(super) fn complete(&mut self) {
        for _ in 0..DEADLINE_MILLIS {
            self.step();
            let client_done = handshake_complete!(
                self.client,
                ClientRoot,
                ClientChoices,
                Protocol,
                Role::Client
            );
            let server_done = handshake_complete!(
                self.server,
                ServerRoot,
                ServerChoices,
                Protocol,
                Role::Server
            );
            if client_done && server_done {
                return;
            }
        }
        panic!(
            "handshake did not complete after {DEADLINE_MILLIS} ms: client {:?}; server {:?}",
            common::events::recorded(Role::Client),
            common::events::recorded(Role::Server),
        );
    }

    endpoint!(
        client, client_link, ClientChoices, ClientRoot;
        send send_from_client; receive receive_at_client -> Bytes;
    );
    endpoint!(
        server, server_link, ServerChoices, ServerRoot;
        send send_from_server; receive receive_at_server -> datagram::ServerReceivedDatagram;
    );
}

fn check_peer_parameters(slots: &Slots) {
    let maximum =
        MaxDatagramFrameSize::new(VarInt::from(datagram::RECOMMENDED_MAX_DATAGRAM_FRAME_SIZE));
    assert_eq!(
        *Lookup::<Option<MaxDatagramFrameSize>, _>::get(slots),
        Some(maximum)
    );
    assert_eq!(
        *Lookup::<Option<ResetStreamAt>, _>::get(slots),
        Some(ResetStreamAt)
    );
}

#[test]
fn negotiates_both_extensions_and_exchanges_datagrams_after_handshake() {
    let clock = tls_clock();
    let mut pair = Pair::start(client_engine(&clock, 1), server_engine(&clock));
    pair.complete();

    pair.client
        .operate(&KeyAddress::<ClientRoot, ClientRoot>::here(), |view| {
            let parameters = ViewField::<PeerTransportParameters<Slots>>::into_field(view);
            check_peer_parameters(
                parameters
                    .known()
                    .expect("the server's parameters are known"),
            );
        })
        .unwrap()
        .expect("the client root exists");
    pair.server
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            let parameters = ViewField::<PeerTransportParameters<Slots>>::into_field(view);
            check_peer_parameters(
                parameters
                    .known()
                    .expect("the client's parameters are known"),
            );
        })
        .unwrap()
        .expect("the server root exists");

    let to_server = b"client to server";
    let to_client = b"server to client";
    pair.send_from_client(to_server);
    pair.send_from_server(to_client);
    let mut received_at_client = None;
    let mut received_at_server = None;
    for _ in 0..DEADLINE_MILLIS {
        pair.step();
        received_at_client = received_at_client.or_else(|| pair.receive_at_client());
        received_at_server = received_at_server.or_else(|| pair.receive_at_server());
        if received_at_client.is_some() && received_at_server.is_some() {
            break;
        }
    }
    assert_eq!(
        received_at_client.as_deref(),
        Some(to_client.as_slice()),
        "client did not receive its DATAGRAM within {DEADLINE_MILLIS} ms",
    );
    let received = received_at_server.expect("server did not receive its DATAGRAM");
    assert!(!received.received_zero_rtt());
    assert_eq!(received.into_bytes().as_ref(), to_server);
}
