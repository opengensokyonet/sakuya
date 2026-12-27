//! The host handles both the first attempt and the reordered resumption.
use super::*;
#[cfg(feature = "test-util")]
const TAKEN: usize = sakuya_endpoint_v1::incoming::taken_datagram_overhead::<Udp>();
use crate::host_queue::{self, Inputs, Kind};
use futures_util::FutureExt as _;
use sakuya_endpoint_v1::unmatched::admission::{Admission, InitialDisposition, ServerLoad};

#[path = "host_admission/serving.rs"]
mod serving;

#[test]
fn host_queue_keeps_a_reordered_attempt_across_pause() {
    resume(Kind::Host);
}

#[test]
fn library_queues_keep_a_reordered_attempt_across_pause() {
    resume(Kind::Library);
}

fn resume(kind: Kind) {
    run(async {
        let checks = AddressChecks::default();
        let tokens = AeadAddressTokens::new(
            AwsLcBackend,
            AddressTokenKey::generate(&AwsLcBackend).unwrap(),
            AddressTokenLifetimes::default(),
            checks.clone(),
        )
        .unwrap();
        let config = resuming_server_config(ServerStarts::new(true), tokens, 16 << 20);
        let limit_before_registration = config.routing.receive_queue_byte_capacity;
        let routing = config.routing;
        let host_queue::Fixture {
            receiver,
            mut inputs,
            mut observed,
        } = host_queue::fixture(kind);
        let server = Endpoint::<Udp>::new(endpoint_config(), routing, receiver).unwrap();
        let admission =
            Admission::<Udp, _>::new(config.tokens, config.limits.used_new_tokens_capacity);
        let policy = config.policy;
        let load = ServerLoad {
            waiting: 0,
            capacity: config.limits.incoming_queue_capacity,
        };
        let socket = bind();
        let server_addr = socket.local_address();
        let (_binding, driver) = server
            .add_accepting_binding(socket, BindingDeclarations::default())
            .unwrap();
        let server_driver = tokio::task::spawn_local(driver);

        let starts = ClientStarts::new(&Arc::new(RecordedLabels::default()));
        let mut tickets = starts.tickets.stored.subscribe();
        let (inserted, mut issued) = watch::channel(None);
        let client_config = observed_config(starts, inserted);
        let client = client_endpoint(endpoint_config());
        let socket = bind();
        let client_addr = socket.local_address();
        let (handle, driver) = client
            .add_connect_only_binding(socket, BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(driver);

        // Keep the first connection open until both stores have been updated.
        let (first_client, client_task) =
            connect!(ObservedClient, client_config, handle, server_addr);
        let first_id = within("first client Initial", observed.recv())
            .await
            .unwrap();
        let input = inputs.next().now_or_never().unwrap().unwrap().take();
        assert_eq!(input.initial().dcid(), &first_id);
        let first_link = input.datagram().link().id().clone();
        let InitialDisposition::Continue(checked) = admission.check(input, &policy, load).unwrap()
        else {
            panic!("the first connection needs a receiver");
        };
        assert_eq!(server.registration_count(), 0);
        assert_eq!(checked.facts().token, ReturnedToken::Absent);
        let first = checked.register().unwrap().expect("no earlier receiver");
        assert_eq!(server.registration_count(), 1);
        assert_eq!(first.first_link_id(), &first_link);
        assert!(!first.facts().born_from_zero_rtt);
        assert_eq!(first.facts().token, ReturnedToken::Absent);
        let ready = first
            .initial_arrived()
            .now_or_never()
            .expect("already admitted")
            .unwrap();
        assert_eq!(ready.first_link_id(), &first_link);
        assert_eq!(ready.offered_versions(), &[VERSION]);
        assert_eq!(ready.fully_deployed_versions(), &[VERSION]);
        let input = ready;
        let (first_server, server_task) = start_server!(input, config.connection, ObservedServer);
        within("first handshake, ticket and NEW_TOKEN", async {
            first_client.handshake_completed().await.unwrap();
            first_server.handshake_completed().await.unwrap();
            tickets.wait_for(|count| *count > 0).await.unwrap();
            issued.wait_for(Option::is_some).await.unwrap();
        })
        .await;
        let token = issued.borrow().clone().unwrap();
        assert!(!token.is_empty());
        first_client.close(AppClose(1));
        within("first connection closes", async {
            first_client.closed().await;
            first_server.closed().await;
            client_task.await.unwrap();
            server_task.await.unwrap();
        })
        .await;

        assert!(observed.is_empty());
        assert!(inputs.next().now_or_never().is_none());
        assert_eq!(server.registration_count(), 0);
        assert_eq!(server.quota_used_bytes().unclaimed, 0);
        assert_eq!(server.quota_used_bytes().incoming, 0);
        if let Inputs::Library { versions, .. } = &mut inputs {
            // Taking the reply does not involve the Initial consumer.
            let peer = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                .await
                .unwrap();
            peer.connect(server_addr).await.unwrap();
            let mut packet = long_packet(true, &[0xd1; 8], &[0x5c; 4], 1200).to_vec();
            packet[1..5].copy_from_slice(&0x1a2a3a4au32.to_be_bytes());
            assert_eq!(peer.send(&packet).await.unwrap(), packet.len());
            let response = within("independent version reply", versions.next())
                .await
                .unwrap();
            assert_eq!(response.offered_versions(), &[VERSION]);
            assert_eq!(server.quota_used_bytes().unclaimed, 0);
            within(
                "send version reply",
                response.encode(&AwsLcBackend).unwrap().send(),
            )
            .await
            .unwrap();
            let answer = within("receive version reply", receive(&peer)).await;
            assert_eq!(&answer[1..5], &[0; 4]);
            assert_eq!(&answer[6..10], &[0x5c; 4]);
            assert_eq!(&answer[11..19], &[0xd1; 8]);
            assert_eq!(versions.dropped(), 0);
        }
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let front = UdpSocket::bind(local).await.unwrap();
        let back = UdpSocket::bind(local).await.unwrap();
        front.connect(client_addr).await.unwrap();
        back.connect(server_addr).await.unwrap();
        let (client_conn, client_task) = connect!(
            ObservedClient,
            client_config,
            handle,
            front.local_addr().unwrap()
        );
        let early = within("client offers early data", client_conn.early())
            .await
            .unwrap()
            .unwrap();
        let held = within("resuming Initial", receive(&front)).await;
        let initial = first_packet(&held);
        let TypeFields::Initial {
            token: returned, ..
        } = initial.fields()
        else {
            panic!("expected the client's Initial");
        };
        assert!(*returned == token.as_ref(), "expected the stored NEW_TOKEN");

        // Start writing after the Initial has left the client. Forward
        // only the separate 0-RTT datagram of this same attempt first.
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
        assert_eq!(packet.dcid(), initial.dcid());
        assert_eq!(packet.scid(), initial.scid());
        let send = async |packet: &[u8]| {
            let sent = within("send a datagram to the server", back.send(packet))
                .await
                .unwrap();
            assert_eq!(sent, packet.len());
        };
        // Both callbacks have returned before the first registration.
        // No other task consumes this queue.
        send(&data).await;
        let early_id = within("queued 0-RTT", observed.recv()).await.unwrap();
        assert_eq!(early_id.as_bytes(), initial.dcid().as_bytes());
        assert_eq!(server.quota_used_bytes().unclaimed, data.len());
        send(&held).await;
        assert_eq!(
            within("queued Initial", observed.recv()).await,
            Some(early_id)
        );
        let total = data.len() + held.len();
        assert_eq!(server.quota_used_bytes().unclaimed, total);
        assert_eq!(server.quota_used_bytes().incoming, 0);
        assert_eq!(server.registration_count(), 0);
        assert!(checks.0.lock().unwrap().is_empty());

        // Cancel the processing task while it has an exclusive loan. The
        // retry must see the same allocation, bytes and charge.
        let mut address = None;
        let unfinished = async {
            let loan = inputs.next().await.unwrap();
            assert_eq!(loan.datagram().as_ref(), data.as_slice());
            address = Some(loan.datagram().payload().as_ptr());
            core::future::pending::<()>().await;
            drop(loan.take());
        };
        assert!(unfinished.now_or_never().is_none());
        let original = address.expect("the first poll borrowed the 0-RTT datagram");
        assert_eq!(server.quota_used_bytes().unclaimed, total);
        let input = inputs.next().now_or_never().unwrap().unwrap().take();
        assert_eq!(input.datagram().payload().as_ptr(), original);
        assert_eq!(input.datagram().as_ref(), data.as_slice());
        let link = input.datagram().link().id().clone();
        let InitialDisposition::Continue(checked) = admission.check(input, &policy, load).unwrap()
        else {
            panic!("expected a continuation before publishing");
        };
        assert!(checked.facts().born_from_zero_rtt);
        let input = checked.into_input();
        assert_eq!(input.datagram().payload().as_ptr(), original);
        assert_eq!(server.quota_used_bytes().unclaimed, total);
        assert_eq!(server.registration_count(), 0);
        let InitialDisposition::Continue(registered) =
            admission.process(input, &policy, load).unwrap()
        else {
            panic!("0-RTT must create the receiver");
        };
        assert_eq!(registered.first_link_id(), &link);
        assert!(registered.facts().born_from_zero_rtt);
        assert_eq!(registered.facts().token, ReturnedToken::Absent);
        assert_eq!(server.registration_count(), 1);
        assert_eq!(server.quota_used_bytes().incoming, data.len() + TAKEN);
        assert_eq!(server.quota_used_bytes().unclaimed, held.len());
        assert!(checks.0.lock().unwrap().is_empty());

        // This attempt was queued before the pause. A later one still
        // reaches the callback, but cannot consume bytes or a registration.
        inputs.pause();
        let mut other = initial.dcid().as_bytes().to_vec();
        other[0] ^= 1;
        send(&long_packet(true, &other, &[0x46; 4], 1200)).await;
        let declined = within("new input during pause", observed.recv())
            .await
            .unwrap();
        assert_eq!(declined.as_bytes(), other.as_slice());
        assert_eq!(server.registration_count(), 1);
        assert_eq!(server.quota_used_bytes().unclaimed, held.len());
        assert_eq!(server.quota_used_bytes().incoming, data.len() + TAKEN);
        let input = inputs.next().now_or_never().unwrap().unwrap().take();
        assert_eq!(input.datagram().as_ref(), held.as_slice());
        assert!(matches!(
            admission.process(input, &policy, load).unwrap(),
            InitialDisposition::Offered
        ));
        assert!(inputs.next().now_or_never().is_none());
        assert_eq!(server.registration_count(), 1);
        assert!(checks.0.lock().unwrap().is_empty());
        drop(inputs);
        drop(admission);
        let mut checked = registered
            .initial_arrived()
            .now_or_never()
            .expect("the retained Initial was delivered to the original receiver")
            .unwrap();
        assert_eq!(checked.first_link_id(), &link);
        assert!(checked.facts().born_from_zero_rtt);
        assert_eq!(checked.facts().version, VERSION);
        assert_eq!(checks.0.lock().unwrap().as_slice(), &[TokenKind::NewToken]);
        assert_eq!(
            checked.facts().token,
            ReturnedToken::NewToken(NewTokenAddress::Validated)
        );
        let limit = limit_before_registration;
        assert!(
            checked
                .ensure_receive_queue_byte_capacity(limit * 2)
                .unwrap()
        );
        assert!(!checked.ensure_receive_queue_byte_capacity(limit).unwrap());
        assert_eq!(server.registration_count(), 1);
        let bytes = server.quota_used_bytes();
        assert_eq!(bytes.unclaimed, 0);
        assert_eq!(bytes.incoming, total + 2 * TAKEN);
        let read = within(
            "read the whole ClientHello",
            read_client_hello!(checked, ObservedServer),
        )
        .await
        .unwrap();
        let hello = read.first_client_hello().unwrap();
        assert_eq!(
            hello
                .client_hello()
                .server_name()
                .map(|name| name.host_name().as_ref()),
            Some(&b"example.com"[..])
        );
        assert_eq!(server.registration_count(), 1);
        assert_eq!(server.quota_used_bytes().incoming, 0);
        assert_eq!(checks.0.lock().unwrap().as_slice(), &[TokenKind::NewToken]);
        let tls = server_tls!(config.connection);
        let started = read.start(config.connection.config).unwrap();
        finish_resumption(started, tls, client_conn, client_task, front, back, true).await;
        assert_eq!(checks.0.lock().unwrap().as_slice(), &[TokenKind::NewToken]);
        assert!(
            observed.is_empty(),
            "unexpected unclaimed input during recovery"
        );
        assert_eq!(server.quota_used_bytes().incoming, 0);
        assert_eq!(server.quota_used_bytes().unclaimed, 0);
        assert_eq!(server.registration_count(), 0);
        assert_eq!(server.dropped_input_counts(), Default::default());
        assert_eq!(client.registration_count(), 0);
        assert_eq!(client.quota_used_bytes().incoming, 0);
        assert_eq!(client.quota_used_bytes().unclaimed, 0);
        client.close();
        server.close();
        within("endpoint drivers stop", async {
            let _ = server_driver.await.unwrap();
            client_driver.await.unwrap();
        })
        .await;
    });
}
