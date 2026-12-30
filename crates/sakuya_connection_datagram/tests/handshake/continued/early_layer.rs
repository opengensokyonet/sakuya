//! The handle of the layer a client sends 0-RTT data on, with the queues in
//! the connection: the peer's limit is the one the client remembers until
//! the handshake gives the new one.

use std::cell::Cell;

use kasen_handshake::client::checks::encrypted_extensions::EarlyDataOutcome;
use sakuya_connection::v1::application_handles::established_layer::EstablishedLayerHandle;
use sakuya_stream_v1::connection::LayerEnd;
use sakuya_wire_v1::encryption_level::EncryptionLevel;

use super::*;
use crate::{
    ClientDriver,
    datagram::application::{
        DatagramPayloadSize, DatagramPayloadSizeWatcher, LocalDatagrams, SendDatagramError,
        WatchDatagramPayloadSize,
    },
    fixtures::Waiting,
    hooked::Hooked,
    new_client,
};

type ClientState = Hooked<
    'static,
    Rc<RefCell<sakuya_connection::connection_driver::ConnectionDriver<ClientDriver>>>,
>;

/// A client with a layer for 0-RTT data, and the server its first flight is
/// for, which has not run yet.
struct EarlyClient {
    connection: ClientState,
    client: driving::Shared<ClientState>,
    handle: ConnectionHandle<ClientState>,
    layer: EstablishedLayerHandle<ClientState>,
    server: driving::Shared<ServerState>,
    server_handle: ConnectionHandle<ServerState>,
    client_link: common::TestLinkId,
    server_link: common::TestLinkId,
    client_route: Routing,
    server_route: Routing,
    outer: Outer,
    server_outer: Outer,
}

/// The arguments of `role`, where the server announces `limit`.
fn announcing(role: Role, limit: u32) -> DatagramConnectionArgs<crate::QueueConfig> {
    let mut arguments = extension(role);
    if let Role::Server = role {
        arguments.transport_parameters =
            list![Some(MaxDatagramFrameSize::new(VarInt::from_u32(limit)))];
    }
    arguments
}

impl EarlyClient {
    /// The client remembers `remembered` as the server's
    /// `max_datagram_frame_size`; the server now announces `announced`.
    fn new(remembered: u32, announced: u32) -> Self {
        let clock = tls_clock();
        let client_store = client_tickets(&clock);
        let server_store = server_tickets(&clock);
        let target = ServerTarget::from_host_name("example.com").unwrap();
        let scope = version_resumption_scope(sakuya_wire_v1::header::VERSION);
        drop(loopback::handshake_with_configurations(
            client_configuration_with_tickets(&clock, 1, client_store.clone()),
            server_configuration_with_tickets(&clock, server_store.clone()),
            |role| announcing(role, remembered),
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
        let (client_link, server_link) = (link(), link());
        let (client_route, receiver) = Routing::new(&[cid(&CLIENT_CID)]);
        let started = new_client(
            args::<crate::ClientChoices, Parts>(
                ClientOnlyStart::new(Bytes::new(), common::TestTokenSink, ContinueOnRetry),
                AddressValidation::Validated,
                client_capacities(),
                FirstFlight::Datagrams(Vec::new()),
                receiver,
                &client_route,
                first_local(&CLIENT_CID, 0xc1),
            ),
            announcing(Role::Client, announced),
            TestLink(client_link.clone()),
        );
        let mut client = driving::share(
            started,
            client_configuration_with_tickets(&clock, 1, client_store),
            |driver| Hooked::new(Rc::new(RefCell::new(driver))),
        );
        let outer = Outer::new();
        assert!(outer.poll(&mut client.driver).is_pending());
        let first = common::take_sent();
        assert!(!first.is_empty(), "the client sends its first flight");
        let handle = ConnectionHandle::new(client.connection.clone());
        let Poll::Ready(Ok(Some(layer))) = poll_now(handle.early()) else {
            panic!("the client offered 0-RTT data")
        };

        let Peer {
            started,
            server_route,
        } = start_peer(first, &server_link, announcing(Role::Server, announced));
        let server = driving::share(
            started,
            server_configuration_with_tickets(&clock, server_store),
            |driver| Rc::new(RefCell::new(driver)),
        );
        Self {
            connection: client.connection,
            client: client.driver,
            handle,
            layer,
            server: server.driver,
            server_handle: ConnectionHandle::new(server.connection),
            client_link,
            server_link,
            client_route,
            server_route,
            outer,
            server_outer: Outer::new(),
        }
    }

    /// The client runs once, and what it sends reaches the server.
    fn run_client(&mut self) {
        assert!(self.outer.poll(&mut self.client).is_pending());
        deliver(&self.server_route, &self.server_link);
    }

    /// The server runs once, and what it sends reaches the client.
    fn run_server(&mut self) {
        assert!(self.server_outer.poll(&mut self.server).is_pending());
        deliver(&self.client_route, &self.client_link);
    }

    /// Run both until the handshake completed at both ends: the client's
    /// layer then, and what became of the 0-RTT data.
    fn complete(&mut self) -> (EstablishedLayerHandle<ClientState>, EarlyDataOutcome) {
        until("the end of the handshake", || {
            self.run_server();
            self.run_client();
            match (
                poll_now(self.handle.established()),
                poll_now(self.handle.handshake_completed()),
                poll_now(self.server_handle.handshake_completed()),
            ) {
                (Poll::Ready(layer), Poll::Ready(facts), Poll::Ready(_)) => {
                    Poll::Ready((layer.unwrap(), facts.unwrap().early_data))
                }
                _ => Poll::Pending,
            }
        })
    }
}

/// The server accepts the 0-RTT data and announces a higher limit than the
/// client remembers: the size grows on the same layer, and the wait that
/// began before ends. The watch is asked after every borrow of the
/// connection: whenever it has nothing to tell, the size is the one last
/// read.
///
/// This does not tell which report ends the wait. The client completes the
/// handshake in one borrow, in which the send strategy reports a change for
/// the 1-RTT keys and for the peer's transport parameters, and the layer
/// reports one for the limit: any one of them is enough here.
#[test]
fn a_higher_limit_of_the_peer_ends_the_wait_on_the_early_layer() {
    let mut pair = EarlyClient::new(100, 200);
    let destination = AnyActiveLinkPath;
    let mut watch = pair.layer.watch_datagram_payload_size(destination);
    assert_eq!(watch.read(), Some(97));
    let unread = watch.clone();
    let mut waiting = Waiting::new(unread.changed());
    assert!(waiting.poll().is_pending());

    let last = Rc::new(Cell::new(Some(97)));
    pair.connection.after_each_borrow({
        let (layer, last) = (pair.layer.clone(), Rc::clone(&last));
        move || match poll_now(watch.changed()) {
            Poll::Ready(Ok(())) => last.set(watch.read()),
            Poll::Ready(Err(end)) => panic!("the early layer goes on: {end:?}"),
            Poll::Pending => assert_eq!(
                layer.datagram_payload_size(&destination),
                last.get(),
                "the size changed and the watch did not tell"
            ),
        }
    });
    let (layer, early_data) = pair.complete();
    pair.connection.unhook();

    assert_eq!(early_data, EarlyDataOutcome::Accepted);
    assert_eq!(layer.reach().id(), pair.layer.reach().id());
    assert_eq!(last.get(), Some(197));
    assert!(waiting.wakes() > 0, "the wait that began before is woken");
    assert!(matches!(waiting.poll(), Poll::Ready(Ok(()))));
}

/// The server rejects the 0-RTT data, as it announces a lower limit than the
/// client remembers. The early layer ends for the watch and for the writer
/// taken from it, and what was sent on it with no ticket, written or still
/// in the queue, does not go on the layer that follows.
#[test]
fn a_rejection_ends_the_watch_and_drops_what_was_sent_for_no_ticket() {
    let mut pair = EarlyClient::new(1300, 1200);
    let local = Some(MaxDatagramFrameSize::new(VarInt::from_u32(1200)));
    assert_eq!(pair.layer.local_max_datagram_frame_size().unwrap(), local);
    let mut watch = pair.layer.watch_datagram_payload_size(AnyActiveLinkPath);
    let mut writer = pair.layer.datagram_writer();
    watch.read();
    writer
        .sync_send_unpin(Bytes::from_static(b"written"), ())
        .expect("the client remembers a limit");
    pair.run_client();
    assert!(
        events::recorded(Role::Client).iter().any(|event| matches!(
            event,
            events::Recorded::Sent {
                level: EncryptionLevel::ZeroRtt,
                whole: true,
                ..
            }
        )),
        "one is written in a 0-RTT packet"
    );
    // It is taken under the remembered limit, and fits no packet of the link
    // path: it is still in the queue as the layer ends.
    writer
        .sync_send_unpin(Bytes::from(vec![0; 1290]), ())
        .expect("within the remembered limit");
    let unread = watch.clone();
    let mut waiting = Waiting::new(unread.changed());
    let _ = waiting.poll();

    let (layer, early_data) = pair.complete();
    assert_eq!(early_data, EarlyDataOutcome::Rejected);
    assert!(
        matches!(writer.datagram_limits(), Err(error) if matches!(error.end(), LayerEnd::ZeroRttRejected))
    );
    assert_ne!(layer.reach().id(), pair.layer.reach().id());
    let ended = pair.layer.local_max_datagram_frame_size().unwrap_err();
    assert!(matches!(ended.end(), LayerEnd::ZeroRttRejected));
    assert_eq!(layer.local_max_datagram_frame_size().unwrap(), local);
    for ended in [waiting.poll(), poll_now(watch.changed())] {
        assert!(
            matches!(&ended, Poll::Ready(Err(error)) if matches!(error.end(), LayerEnd::ZeroRttRejected)),
            "{ended:?}"
        );
    }
    assert_eq!(watch.read(), None);
    let late = writer.sync_send_unpin(Bytes::from_static(b"late"), ());
    assert!(
        matches!(
            &late,
            Err(SendError::Receiver {
                source: SendDatagramError::LayerEnded { source }
            })
                if matches!(source.end(), LayerEnd::ZeroRttRejected)
        ),
        "{late:?}"
    );

    layer
        .datagram_writer()
        .sync_send_unpin(Bytes::from_static(b"fresh"), ())
        .expect("the server announced support");
    let server = poll_now(pair.server_handle.established());
    let Poll::Ready(Ok(server)) = server else {
        panic!("the server's layer is there")
    };
    let first = until("a datagram on the layer that follows", || {
        pair.run_client();
        pair.run_server();
        poll_datagram(&mut server.datagram_reader())
    })
    .unwrap();
    assert!(!first.metadata.received_zero_rtt());
    assert_eq!(first.value, Bytes::from_static(b"fresh"));
    for _ in 0..100 {
        pair.run_client();
        pair.run_server();
        advance_to(common::now() + ms(1));
    }
    assert!(poll_datagram(&mut server.datagram_reader()).is_pending());
}

/// Existing writers see the final transport parameter on the same layer.
#[test]
fn an_early_writer_distinguishes_absence_from_no_payload_room() {
    use datagram::application::DatagramFrameLimits;
    for (remembered, announced, before, after) in [
        (0, 0, None, None),
        (0, 1, None, Some(0)),
        (0, 2, None, Some(0)),
        (0, 100, None, Some(97)),
        (2, 100, Some(0), Some(97)),
    ] {
        let mut pair = EarlyClient::new(remembered, announced);
        let writer = pair.layer.datagram_writer();
        let limits = |peer| DatagramFrameLimits {
            guaranteed: peer,
            peer,
        };
        assert_eq!(writer.datagram_limits().unwrap(), before.map(limits));
        let (layer, outcome) = pair.complete();
        assert_eq!(outcome, EarlyDataOutcome::Accepted);
        assert_eq!(layer.reach().id(), pair.layer.reach().id());
        assert_eq!(writer.datagram_limits().unwrap(), after.map(limits));
    }
}
