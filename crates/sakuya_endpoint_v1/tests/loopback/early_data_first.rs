//! Deliver 0-RTT before the Initial carrying a Retry token or NEW_TOKEN.
use super::*;

use futures_util::future::{Either, select};
use sakuya_wire::header::codec::read_long_header;
use sakuya_wire_v1::header::{LongPacket, LongPacketType, TypeFields, codec::read_long_packet};
use tokio::net::UdpSocket;

#[path = "new_token_reordered.rs"]
mod new_token_reordered;

fn first_packet(mut bytes: &[u8]) -> LongPacket<&[u8]> {
    let header = read_long_header(&mut bytes).unwrap();
    read_long_packet(&mut bytes, header).unwrap()
}

async fn receive(socket: &UdpSocket) -> Vec<u8> {
    let mut datagram = vec![0; 65_535];
    let size = socket.recv(&mut datagram).await.unwrap();
    datagram.truncate(size);
    datagram
}

async fn forward(from: &UdpSocket, to: &UdpSocket) {
    loop {
        let datagram = receive(from).await;
        assert_eq!(to.send(&datagram).await.unwrap(), datagram.len());
    }
}

#[test]
fn an_outgoing_keeps_its_input_when_the_binding_driver_stops_before_start() {
    use futures_util::FutureExt as _;
    use sakuya_endpoint_v1::{
        client_token::AddressTokenStore, endpoint::BindingStoppedError,
        zero_length::ZeroLengthLocalCidInUseError,
    };
    use sakuya_wire_v1::header::VERSION;

    run(async {
        let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let address = peer.local_addr().unwrap();
        let target = || ServerTarget::from_host_name("example.com").unwrap();
        let labels = Arc::new(RecordedLabels::default());
        let mut config = endpoint_config();
        let initial = 0x5e5e_0000_0000_0000u64;
        let generated = Arc::new(AtomicU64::new(initial));
        config.connection_ids = counted_ids(Arc::clone(&generated));
        let client = client_endpoint(config);
        let (handle, mut driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let link = within("take the link", handle.connect_link(address))
            .await
            .unwrap();
        let settings = client_config(&labels);
        let outgoing = link.configure::<Client>(settings.clone(), target());
        let id = outgoing.link().id().clone();
        let mut zero = handle
            .dispatched_link(&id)
            .unwrap()
            .configure::<Client>(settings.config, target());
        zero.use_zero_length_local_cid().unwrap();
        assert!((&mut driver).now_or_never().is_none());
        drop(driver);
        assert!(matches!(
            handle.connect_link(address).now_or_never(),
            Some(Err(BindingHandleConnectError::BindingStopped))
        ));

        let saved = Bytes::from_static(b"saved NEW_TOKEN");
        let tokens = outgoing.config().address_tokens.clone();
        tokens.insert(target(), VERSION, saved.clone());
        let Err(StartOutgoingError::BindingStopped {
            mut input,
            source: BindingStoppedError,
        }) = outgoing.start()
        else {
            panic!("the stopped driver cannot start a connection");
        };
        assert_eq!(input.link().id(), &id);
        let Err(StartOutgoingError::BindingStopped {
            input: reserved, ..
        }) = zero.start()
        else {
            panic!("zero-length IDs also need a receiving driver");
        };
        assert!(matches!(
            input.use_zero_length_local_cid(),
            Err(ZeroLengthLocalCidInUseError)
        ));
        drop(reserved);
        input.use_zero_length_local_cid().unwrap();
        assert_eq!(generated.load(Ordering::Relaxed), initial);
        #[cfg(feature = "test-util")]
        assert_eq!(client.registration_count(), 0);
        client.close();
        let Err(StartOutgoingError::EndpointClosed { input, .. }) = input.start() else {
            panic!("endpoint closure takes precedence");
        };
        assert_eq!(input.link().id(), &id);
        assert_eq!(tokens.take(&target(), VERSION), Some(saved));
        drop(input);
    });
}

#[test]
fn waiting_for_the_retried_initial_preserves_the_retry_and_early_data() {
    retried_initial(false);
}

#[test]
fn prereading_retains_early_data_under_the_original_limits() {
    retried_initial(true);
}

fn retried_initial(preread: bool) {
    run(async {
        let server = server_on(resuming_server_config(
            ServerStarts::new(true),
            aead_tokens(),
            16 << 20,
        ));
        let mut incoming = server.attempts;
        let labels = Arc::new(RecordedLabels::default());
        let starts = ClientStarts::new(&labels);
        let mut stored = starts.tickets.stored.subscribe();
        let client = client_endpoint(endpoint_config());
        let settings = resuming_client_config(starts);
        let socket = bind();
        let client_addr = socket.local_address();
        let (handle, driver) = client
            .add_connect_only_binding(socket, BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(driver);
        first_connection!(Client, settings, handle, server, incoming, stored);

        // Both sockets are private to this test and connected only to its endpoints.
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let front = UdpSocket::bind(local).await.unwrap();
        let back = UdpSocket::bind(local).await.unwrap();
        front.connect(client_addr).await.unwrap();
        back.connect(server.address).await.unwrap();
        let (client_conn, client_task) =
            connect!(Client, settings, handle, front.local_addr().unwrap());
        let early = within("client offers early data", client_conn.early())
            .await
            .unwrap()
            .unwrap();

        let first = within("first client Initial", receive(&front)).await;
        let initial = first_packet(&first);
        assert_eq!(initial.packet_type(), LongPacketType::Initial);
        let original_dcid = *initial.dcid();
        let client_scid = *initial.scid();
        assert_eq!(back.send(&first).await.unwrap(), first.len());
        let input = ready(&mut incoming).await;
        assert!(!input.facts().born_from_zero_rtt);
        assert!(within("server sends Retry", input.retry()).await.is_ok());
        let retry = within("server Retry", receive(&back)).await;
        let (destination, retry_scid, token) = read_retry(&retry, &original_dcid);
        assert_eq!(destination, client_scid);
        assert_ne!(retry_scid, original_dcid);
        assert_eq!(front.send(&retry).await.unwrap(), retry.len());

        // Start writing only after the retried Initial has left the client.
        // That keeps the two packets in separate datagrams without splitting one.
        let held = within("retried Initial", receive(&front)).await;
        let retried = first_packet(&held);
        assert_eq!(retried.dcid(), &retry_scid);
        assert_eq!(retried.scid(), &client_scid);
        let TypeFields::Initial {
            token: returned, ..
        } = retried.fields()
        else {
            panic!("expected a retried Initial");
        };
        assert_eq!(*returned, token.as_ref());
        let (mut writer, _reader) = within("open early stream", early.open_bi()).await.unwrap();
        within(
            "write early request",
            writer.write_all_unpin(Bytes::from_static(EARLY_REQUEST), ()),
        )
        .await
        .unwrap();
        writer.close().unwrap();
        let data = within("client 0-RTT", receive(&front)).await;
        let packet = first_packet(&data);
        assert_eq!(packet.packet_type(), LongPacketType::ZeroRtt);
        assert_eq!(packet.dcid(), &retry_scid);
        assert_eq!(packet.scid(), &client_scid);
        assert_eq!(back.send(&data).await.unwrap(), data.len());
        let input = registered(&mut incoming).await;
        assert!(input.facts().born_from_zero_rtt);
        assert_eq!(input.facts().token, ReturnedToken::Absent);

        let mut waiting = pin!(input.initial_arrived());
        let first_poll =
            core::future::poll_fn(|cx| core::task::Poll::Ready(waiting.as_mut().poll(cx))).await;
        assert!(first_poll.is_pending());
        assert_eq!(back.send(&held).await.unwrap(), held.len());
        let checked = within("check retried Initial", waiting).await.unwrap();
        assert_eq!(
            checked.facts().token,
            ReturnedToken::Retry {
                original_dcid,
                retry_scid,
            }
        );
        let mut config = server.connection.clone();
        let started = if preread {
            let read = within("read the complete ClientHello", read_client_hello!(checked))
                .await
                .unwrap();
            // The server already held the client's 0-RTT under the limits
            // used for this first flight. Acceptance cannot discard it.
            let part = config.part_mut::<v1::Part, _>();
            part.max_held_inputs = 0;
            part.max_held_input_bytes = 0;
            read.start(config).unwrap()
        } else {
            checked.start::<Server>(config).unwrap()
        };
        let (server_conn, server_task) = spawn_connection!(started, server_tls!(server.connection));
        // No later client packet can account for the first stream. In
        // particular a retransmission must not hide a missing held input.
        let layer = within("server early layer", server_conn.early())
            .await
            .unwrap()
            .unwrap();
        let (_answer, mut request) = within("queued 0-RTT stream", layer.accept_bi())
            .await
            .unwrap();
        // Forward the remaining datagrams unchanged until the drivers finish.
        // These forwarding futures are scoped to the exchange.
        let to_server = pin!(forward(&front, &back));
        let to_client = pin!(forward(&back, &front));
        let relay = select(to_server, to_client);
        let exchange = async {
            let mut bytes = Vec::new();
            while let Some(segment) = request
                .read_chunk_unpin(NonZeroUsize::new(1024).unwrap())
                .await
                .unwrap()
            {
                bytes.extend_from_slice(&segment.chunk);
            }
            assert_eq!(bytes, EARLY_REQUEST);
            let facts = client_conn.handshake_completed().await.unwrap();
            assert_eq!(facts.early_data, EarlyDataOutcome::Accepted);
            assert!(server_conn.handshake_completed().await.unwrap().resumed);
            client_conn.close(AppClose(7));
            client_conn.closed().await;
            server_conn.closed().await;
            client_task.await.unwrap();
            server_task.await.unwrap();
        };
        assert!(matches!(
            within("exchange and shutdown", select(pin!(exchange), relay)).await,
            Either::Left(((), _))
        ));
        {
            let mut next = pin!(incoming.recv());
            let extra =
                core::future::poll_fn(|cx| core::task::Poll::Ready(next.as_mut().poll(cx))).await;
            assert!(
                extra.is_pending(),
                "the attempt produced another incoming connection"
            );
        }
        drop(incoming);
        client.close();
        server.endpoint.close();
        let (server_service, server_driver) = server.drivers;
        within("endpoint drivers stop", async {
            server_service.await.unwrap();
            server_driver.await.unwrap();
            client_driver.await.unwrap();
        })
        .await;
    });
}
