//! Exercise the two drivers over the same routed link as the v1 handshake tests.

#[macro_use]
#[path = "../common/native_link.rs"]
mod native_link;

use std::{cell::RefCell, rc::Rc, task::Poll};

use nitori_io::prelude::*;

use nitori_driver::{
    driver::ViewField,
    nitori_hetero::{List, list_pat},
};
use sakuya_connection::{
    connection_driver::{ConnectionComposition, ConnectionDriver},
    kind::Connection,
    prelude::*,
    shared::SharedConnection,
    v1::{
        advancing::ConnectionExporter,
        application_handles::connection::{ConnectionAccess, ConnectionHandle, ExporterOf},
        close::CloseReasonRecord,
        confirmation::HandshakeConfirmation,
        keys::OneRttKeys,
        parameters::PeerTransportParameters,
    },
};
use sakuya_link::MIN_DATAGRAM_SIZE;
use sakuya_wire::parts::Lookup;
use sakuya_wire_datagram::MaxDatagramFrameSize;
use sakuya_wire_reset_stream_at::ResetStreamAt;
use sakuya_wire_v1::{role::Role, transport_parameters::TransportParameterSlots};

use super::*;
use native_link::poll_and_deliver;

struct SharedDriverRef<'a, C: ConnectionComposition>(Rc<RefCell<&'a mut ConnectionDriver<C>>>);

impl<C: ConnectionComposition> Clone for SharedDriverRef<'_, C> {
    fn clone(&self) -> Self {
        Self(Rc::clone(&self.0))
    }
}

impl<C: ConnectionComposition> SharedConnection for SharedDriverRef<'_, C> {
    type Composition = C;

    fn with<R>(&self, op: impl FnOnce(&mut ConnectionDriver<C>) -> R) -> R {
        op(&mut self.0.borrow_mut())
    }
}

fn layer_for<C>(
    driver: &mut ConnectionDriver<C>,
) -> sakuya_connection::v1::application_handles::established_layer::EstablishedLayerHandle<
    SharedDriverRef<'_, C>,
>
where
    C: ConnectionAccess,
{
    let handle = ConnectionHandle::new(SharedDriverRef(Rc::new(RefCell::new(driver))));
    match fixtures::poll_now(handle.established()) {
        Poll::Ready(Ok(layer)) => layer,
        Poll::Pending => match fixtures::poll_now(handle.early()) {
            Poll::Ready(Ok(Some(layer))) => layer,
            Poll::Ready(Ok(None)) => panic!("expected an early layer"),
            Poll::Ready(Err(_)) => panic!("expected an early layer, got closed"),
            Poll::Pending => panic!("expected an early layer, got pending"),
        },
        Poll::Ready(Err(_)) => panic!("expected an established layer, got closed"),
    }
}

type ClientRoot = Connection<ClientChoices, ClientParts>;
type ServerRoot = Connection<ServerChoices, ServerParts>;

pub(super) const DEADLINE_MILLIS: u64 = 100;

pub(super) struct Pair {
    pub(super) client: sakuya_test_support::driving::Direct<client::Q>,
    pub(super) server: sakuya_test_support::driving::Direct<server::Q>,
    client_outer: common::Outer,
    server_outer: common::Outer,
    client_routing: Routing,
    server_routing: Routing,
    pub(super) client_link: TestLinkId,
    server_link: TestLinkId,
}

macro_rules! endpoint {
    (
        $driver:ident, $link:ident, $choices:ty, $parts:ty;
        check $check:ident;
        send $send:ident; receive $receive:ident -> $received:ty;
    ) => {
        fn $check(&mut self) {
            type Slots = TransportParameterSlots<$parts>;
            self.$driver
                .operate(
                    &sakuya_connection::kind::Open::<$choices, $parts>::at(),
                    |view| {
                        let parameters =
                            ViewField::<PeerTransportParameters<Slots>>::into_field(view);
                        let slots = parameters.known().expect("the peer's parameters are known");
                        let maximum = MaxDatagramFrameSize::new(VarInt::from(
                            datagram::RECOMMENDED_MAX_DATAGRAM_FRAME_SIZE,
                        ));
                        assert_eq!(
                            *Lookup::<Option<MaxDatagramFrameSize>, _>::get(slots),
                            Some(maximum)
                        );
                        assert_eq!(
                            *Lookup::<Option<ResetStreamAt>, _>::get(slots),
                            Some(ResetStreamAt)
                        );
                    },
                )
                .unwrap()
                .expect("the connection is open");
        }

        pub(super) fn $send(&mut self, payload: &'static [u8]) {
            use datagram::application::Datagrams as _;

            let layer = layer_for(&mut *self.$driver);
            layer
                .datagram_writer()
                .sync_send_unpin(Bytes::from_static(payload), ())
                .expect("the peer accepts DATAGRAM");
        }

        pub(super) fn $receive(&mut self) -> Option<$received> {
            use datagram::application::Datagrams as _;

            let layer = layer_for(&mut *self.$driver);
            match fixtures::poll_now(layer.datagram_reader().receive_item_unpin()) {
                Poll::Ready(datagram) => Some(
                    datagram
                        .expect("DATAGRAM queues are open")
                        .expect("a datagram reader never ends"),
                ),
                Poll::Pending => None,
            }
        }
    };
}

impl Pair {
    pub(super) fn start(client_tls: ClientConfiguration, server_tls: ServerConfiguration) -> Self {
        common::reset_links();
        common::events::reset();
        common::advance_to(ms(0));

        let client_link = link();
        let server_link = link();
        let (client_routing, client_receiver) = Routing::new(&[cid(&CLIENT_CID)]);
        let (server_routing, server_receiver) =
            Routing::new(&[cid(&CLIENT_DCID), cid(&SERVER_CID)]);
        let client_args = client_args(client_receiver, &client_routing);
        let mut client = sakuya_test_support::driving::Direct::new(
            client::new_driver(client_args, &client_link),
            client_tls,
        );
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
        let server_args = server_args(first_flight, server_receiver, &server_routing);
        let server = sakuya_test_support::driving::Direct::new(
            server::new_driver(server_args, &server_link),
            server_tls,
        );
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
                ClientParts,
                Role::Client
            );
            let server_done = handshake_complete!(
                self.server,
                ServerRoot,
                ServerChoices,
                ServerParts,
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
        client, client_link, ClientChoices, ClientParts;
        check check_parameters_at_client;
        send send_from_client; receive receive_at_client -> nitori_io::Value<Bytes, ()>;
    );
    endpoint!(
        server, server_link, ServerChoices, ServerParts;
        check check_parameters_at_server;
        send send_from_server; receive receive_at_server -> nitori_io::Value<Bytes, datagram::ServerDatagramMetadata>;
    );
}

#[test]
fn negotiates_both_extensions_and_exchanges_datagrams_after_handshake() {
    let clock = tls_clock();
    let mut pair = Pair::start(
        client_configuration(&clock, 1),
        server_configuration(&clock),
    );
    pair.complete();

    pair.check_parameters_at_client();
    pair.check_parameters_at_server();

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
        received_at_client
            .as_ref()
            .map(|datagram| datagram.value.as_ref()),
        Some(to_client.as_slice()),
        "client did not receive its DATAGRAM within {DEADLINE_MILLIS} ms",
    );
    let received = received_at_server.expect("server did not receive its DATAGRAM");
    assert!(!received.metadata.received_zero_rtt());
    assert_eq!(received.value.as_ref(), to_server);
}
