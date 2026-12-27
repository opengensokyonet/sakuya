//! Which datagrams belong to the attempt of an incoming connection, on the
//! loopback interface.

use super::*;
#[cfg(feature = "test-util")]
const TAKEN: usize = sakuya_endpoint_v1::incoming::taken_datagram_overhead::<Udp>();
use sakuya_endpoint_v1::incoming::StartIncomingError;

#[test]
fn closing_the_endpoint_keeps_only_the_started_attempt_in_the_handshake() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let labels = Arc::new(RecordedLabels::default());
        let client = client_endpoint(endpoint_config());
        let settings = client_config(&labels);
        let (handle, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(driver);

        let (first_client, first_task) = connect!(Client, settings, handle, server.address);
        let first = ready(&mut incoming).await;
        let (second_client, second_task) = connect!(Client, settings, handle, server.address);
        let second = ready(&mut incoming).await;
        assert!(!first.facts().born_from_zero_rtt);
        assert!(!second.facts().born_from_zero_rtt);

        // No server connection has been polled when the endpoint closes.
        let started = first.start::<Server>(server.connection.clone()).unwrap();
        server.endpoint.close();
        let Err(StartIncomingError::EndpointClosed { input, .. }) =
            second.start::<Server>(server.connection.clone())
        else {
            panic!("taking the second attempt must not start it");
        };
        let (first_server, server_task) =
            spawn_connection!(started, server_tls!(server.connection));
        assert_refusable(input).await;
        within("the two clients see different outcomes", async {
            assert!(matches!(
                second_client.closed().await,
                CloseReason::Peer(ImmediateClose::Transport(close))
                    if close.code == TransportErrorCode::CONNECTION_REFUSED
            ));
            first_client.handshake_completed().await.unwrap();
            first_server.handshake_completed().await.unwrap();
            first_client.close(AppClose(7));
            first_client.closed().await;
            first_server.closed().await;
            first_task.await.unwrap();
            second_task.await.unwrap();
            server_task.await.unwrap();
        })
        .await;

        drop(incoming);
        client.close();
        let (server_service, server_driver) = server.drivers;
        within("both endpoints stop", async {
            server_service.await.unwrap();
            server_driver.await.unwrap();
            client_driver.await.unwrap();
        })
        .await;
    });
}

/// Check the wake before polling again, with no intervening executor turn.
#[track_caller]
pub(super) fn close_and_check_waker_release<F: Future>(
    future: F,
    close: impl FnOnce(),
) -> F::Output {
    use core::{
        sync::atomic::AtomicUsize,
        task::{Context, Poll, Waker},
    };
    use std::task::Wake;

    #[derive(Default)]
    struct Signal(AtomicUsize);

    impl Wake for Signal {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let signal = Arc::<Signal>::default();
    let task = Arc::downgrade(&signal);
    let result = {
        let waker = Waker::from(Arc::clone(&signal));
        let mut cx = Context::from_waker(&waker);
        let mut future = pin!(future);
        assert!(future.as_mut().poll(&mut cx).is_pending());
        let before = signal.0.load(Ordering::Relaxed);
        close();
        assert!(
            signal.0.load(Ordering::Relaxed) > before,
            "close did not wake the wait"
        );
        let Poll::Ready(result) = future.poll(&mut cx) else {
            panic!("the wait did not end on close");
        };
        result
    };
    // The caller's waker and the completed future are gone. Keep the
    // returned input alive: its receive area must not retain the task.
    drop(signal);
    assert!(
        task.upgrade().is_none(),
        "the returned input retained the waiting task"
    );
    result
}

#[test]
fn closing_returns_incoming_connections_waiting_for_their_initial() {
    use futures_util::FutureExt as _;
    use sakuya_endpoint_v1::incoming::InitialInputError;

    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let peer = bind();
        let link = within("a link to the server", peer.connect(server.address))
            .await
            .unwrap();
        send_on(&link, long_packet(false, &[0x17; 8], &[0x51; 4], 120)).await;
        let waiting = registered(&mut incoming).await;
        let other = bind();
        let other_link = within("a second link", other.connect(server.address))
            .await
            .unwrap();
        send_on(&other_link, long_packet(false, &[0x18; 8], &[0x52; 4], 180)).await;
        let unpolled = registered(&mut incoming).await;
        let first = waiting.facts().clone();
        let second = unpolled.facts().clone();
        assert!(first.born_from_zero_rtt && second.born_from_zero_rtt);
        assert_ne!(first.peer, second.peer);
        #[cfg(feature = "passthrough_experiment")]
        assert_eq!(server.endpoint.registration_count(), 2);

        let error =
            close_and_check_waker_release(waiting.initial_arrived(), || server.endpoint.close())
                .unwrap_err();
        assert!(matches!(
            error.source,
            InitialInputError::EndpointClosed { .. }
        ));
        assert_eq!(error.input.facts(), &first);
        let after = unpolled
            .initial_arrived()
            .now_or_never()
            .expect("a wait started after close must not suspend")
            .unwrap_err();
        assert!(matches!(
            after.source,
            InitialInputError::EndpointClosed { .. }
        ));
        assert_eq!(after.input.facts(), &second);
        #[cfg(feature = "test-util")]
        assert_eq!(
            server.endpoint.quota_used_bytes().incoming,
            120 + 180 + 2 * TAKEN
        );
        // Only a ready input can be configured for prereading.
        let again = after
            .input
            .initial_arrived()
            .now_or_never()
            .unwrap()
            .unwrap_err();
        assert!(matches!(
            again.source,
            InitialInputError::EndpointClosed { .. }
        ));
        assert_eq!(again.input.facts(), &second);
        drop(again);
        #[cfg(feature = "test-util")]
        assert_eq!(server.endpoint.quota_used_bytes().incoming, 120 + TAKEN);
        drop(error.input);
        #[cfg(feature = "passthrough_experiment")]
        assert_eq!(server.endpoint.registration_count(), 0);
        #[cfg(feature = "test-util")]
        assert_eq!(server.endpoint.quota_used_bytes().incoming, 0);
        drop(incoming);
        let (service, driver) = server.drivers;
        within("the server stops", async {
            service.await.unwrap();
            driver.await.unwrap();
        })
        .await;
    });
}

/// How long a datagram that is not taken is given to show that it is not.
const QUIET: Duration = Duration::from_millis(300);

/// Polls `future` for [`QUIET`], and panics if it completes.
async fn quiet<T>(what: &str, future: impl Future<Output = T>) {
    if tokio::time::timeout(QUIET, future).await.is_ok() {
        panic!("{what} within {QUIET:?}");
    }
}

#[test]
fn without_a_receiver_an_initial_from_another_link_does_not_complete_the_wait() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let victim = bind();
        let victim = within("a link to the server", victim.connect(server.address))
            .await
            .unwrap();
        let dcid = [0x0d; 8];
        let scid = [0x5c; 4];
        send_on(&victim, long_packet(false, &dcid, &scid, 100)).await;
        let input = registered(&mut incoming).await;
        assert!(input.facts().born_from_zero_rtt);
        // This host is no longer taking new registrations.
        drop(incoming);
        let mut arrived = pin!(input.initial_arrived());

        // The same destination and source connection IDs from another link
        // are not this attempt's: they do not join its first flight.
        let other = bind();
        let other = within("another link to the server", other.connect(server.address))
            .await
            .unwrap();
        send_on(&other, long_packet(false, &dcid, &scid, 100)).await;
        send_on(&other, long_packet(true, &dcid, &scid, 1200)).await;
        quiet(
            "the Initial from another link completes the wait",
            arrived.as_mut(),
        )
        .await;

        send_on(&victim, long_packet(true, &dcid, &scid, 1200)).await;
        let input = within("the client's Initial arrives", arrived)
            .await
            .unwrap();
        assert_eq!(input.facts().token, ReturnedToken::Absent);
    });
}

#[test]
fn more_zero_rtt_of_the_attempt_makes_no_other_incoming_connection() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let peer = bind();
        let link = within("a link to the server", peer.connect(server.address))
            .await
            .unwrap();
        let dcid = [0x0d; 8];
        let scid = [0x5c; 4];
        send_on(&link, long_packet(false, &dcid, &scid, 100)).await;
        let input = registered(&mut incoming).await;
        let mut arrived = pin!(input.initial_arrived());

        // More 0-RTT of the same attempt than the first flight takes: each
        // is claimed by this incoming connection, and none makes another.
        for _ in 0..20 {
            send_on(&link, long_packet(false, &dcid, &scid, 100)).await;
        }
        quiet(
            "more 0-RTT makes another incoming connection",
            futures_util::future::select(arrived.as_mut(), pin!(incoming.recv())),
        )
        .await;

        send_on(&link, long_packet(true, &dcid, &scid, 1200)).await;
        let input = within("the client's Initial arrives", arrived)
            .await
            .unwrap();
        assert!(input.facts().born_from_zero_rtt);
        assert!(incoming.is_empty());
        assert_eq!(server.endpoint.dropped_input_counts(), Default::default());
    });
}

#[test]
fn an_initial_behind_zero_rtt_in_its_datagram_completes_the_wait() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let peer = bind();
        let link = within("a link to the server", peer.connect(server.address))
            .await
            .unwrap();
        let dcid = [0x0d; 8];
        let scid = [0x5c; 4];
        let coalesced = |initial_len| {
            let mut datagram = long_packet(false, &dcid, &scid, 100).to_vec();
            datagram.extend(long_packet(true, &dcid, &scid, initial_len));
            Bytes::from(datagram)
        };
        // A datagram too short for its Initial still brings its 0-RTT.
        send_on(&link, coalesced(200)).await;
        let input = registered(&mut incoming).await;
        assert!(input.facts().born_from_zero_rtt);
        let mut arrived = pin!(input.initial_arrived());
        send_on(&link, coalesced(200)).await;
        quiet(
            "an Initial in a short datagram completes the wait",
            arrived.as_mut(),
        )
        .await;

        send_on(&link, coalesced(1100)).await;
        let input = within("the client's Initial arrives", arrived)
            .await
            .unwrap();
        assert_eq!(input.facts().token, ReturnedToken::Absent);

        // Another attempt that brings both at once has its Initial from the
        // start.
        let mut datagram = long_packet(false, &[0x0e; 8], &scid, 100).to_vec();
        datagram.extend(long_packet(true, &[0x0e; 8], &scid, 1100));
        send_on(&link, datagram.into()).await;
        let input = registered(&mut incoming).await;
        assert!(!input.facts().born_from_zero_rtt);
    });
}

#[test]
fn stopping_new_admissions_leaves_incoming_connections_waiting_for_their_own_initials() {
    use core::{future::poll_fn, task::Poll};

    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let peer = bind();
        let link = within("a link to the server", peer.connect(server.address))
            .await
            .unwrap();
        let scid = [0x5c; 4];
        let before = [0x0a; 8];
        let after = [0x0b; 8];
        send_on(&link, long_packet(false, &before, &scid, 100)).await;
        let mut first = pin!(registered(&mut incoming).await.initial_arrived());
        send_on(&link, long_packet(false, &after, &scid, 100)).await;
        let second = registered(&mut incoming).await;
        assert!(
            poll_fn(|cx| Poll::Ready(first.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        let (service, driver) = server.drivers;
        service.abort();
        assert!(
            within("admissions stop", service)
                .await
                .unwrap_err()
                .is_cancelled()
        );
        assert!(within("no new admissions", incoming.recv()).await.is_none());
        let mut second = pin!(second.initial_arrived());
        assert!(
            poll_fn(|cx| Poll::Ready(second.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        // Complete the later wait first, then the earlier one.
        send_on(&link, long_packet(true, &after, &scid, 1200)).await;
        let checked = within("Initial after shutdown", second).await.unwrap();
        assert!(checked.facts().born_from_zero_rtt);
        assert!(
            poll_fn(|cx| Poll::Ready(first.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        drop(checked.start::<Server>(server.connection.clone()).unwrap());
        send_on(&link, long_packet(true, &before, &scid, 1200)).await;
        let checked = within("Initial for a previous waiter", first)
            .await
            .unwrap();
        assert!(checked.facts().born_from_zero_rtt);
        server.endpoint.close();
        assert!(matches!(
            checked.start::<Server>(server.connection.clone()),
            Err(StartIncomingError::EndpointClosed { .. })
        ));
        within("binding ends", driver).await.unwrap();
    });
}

#[test]
fn the_rest_of_a_first_flight_goes_to_its_incoming_connection_without_a_retry() {
    run(async {
        // Any waiting incoming connection makes the policy answer a further
        // new attempt without a token with a Retry.
        let mut config = server_config();
        config.policy = LoadStatelessRetryPolicy::new(
            CapacityFraction::new(0, std::num::NonZeroU32::MIN).unwrap(),
        );
        use sakuya_endpoint_v1::unmatched::admission::{Admission, InitialDisposition, ServerLoad};
        let (endpoint, mut inputs) = new_tokens::manual_input();
        let admission =
            Admission::<Udp, _>::new(config.tokens, config.limits.used_new_tokens_capacity);
        let socket = bind();
        let address = socket.local_address();
        let (_handle, driver) = endpoint
            .add_accepting_binding(socket, BindingDeclarations::default())
            .unwrap();
        let driver = tokio::task::spawn_local(driver);
        let peer = bind();
        let link = within("a link to the server", peer.connect(address))
            .await
            .unwrap();
        let dcid = [0x0d; 8];
        let scid = [0x5c; 4];
        // Receive both inputs before creating either registration.
        send_on(&link, long_packet(true, &dcid, &scid, 1200)).await;
        send_on(&link, long_packet(true, &dcid, &scid, 1200)).await;
        let first = within("first unclaimed input", inputs.next())
            .await
            .unwrap()
            .take();
        let second = within("second unclaimed input", inputs.next())
            .await
            .unwrap()
            .take();
        let mut load = ServerLoad {
            waiting: 0,
            capacity: NonZeroUsize::MIN,
        };
        let InitialDisposition::Continue(input) =
            admission.process(first, &config.policy, load).unwrap()
        else {
            panic!("the first Initial needs a receiver");
        };
        assert!(!input.facts().born_from_zero_rtt);
        load.waiting = 1;
        assert!(matches!(
            admission.process(second, &config.policy, load).unwrap(),
            InitialDisposition::Offered
        ));
        quiet("an answer to the second datagram", link.recv()).await;
        quiet("another incoming connection", inputs.next()).await;
        endpoint.close();
        drop(input);
        within("binding ends", driver).await.unwrap();
    });
}

#[test]
fn releasing_the_host_backlog_frees_registrations_before_the_next_attempt() {
    run(async {
        let server = server();
        let mut incoming = server.attempts;

        let peer = bind();
        let link = within("a link to the server", peer.connect(server.address))
            .await
            .unwrap();
        let scid = [0x5c; 4];
        send_on(&link, long_packet(true, &[0x11; 8], &scid, 1200)).await;
        send_on(&link, long_packet(false, &[0x22; 8], &scid, 100)).await;

        within("both registrations are queued", async {
            while incoming.len() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(!incoming.try_recv().unwrap().facts().born_from_zero_rtt);
        assert!(incoming.try_recv().unwrap().facts().born_from_zero_rtt);
        #[cfg(feature = "test-util")]
        assert_eq!(server.endpoint.quota_used_bytes().incoming, 0);
        #[cfg(feature = "passthrough_experiment")]
        assert_eq!(server.endpoint.registration_count(), 0);
        quiet("no stale queued attempt is delivered", incoming.recv()).await;
        send_on(&link, long_packet(false, &[0x33; 8], &scid, 100)).await;
        let input = registered(&mut incoming).await;
        assert!(input.facts().born_from_zero_rtt);
        assert_eq!(server.endpoint.dropped_input_counts(), Default::default());
        drop(input);
    });
}

#[test]
fn attempts_with_an_empty_destination_connection_id_are_told_apart() {
    use nitori_hetero::sum::inject;
    use sakuya_wire_v1::header::VERSION;

    run(async {
        let tokens = aead_tokens();
        let server = server_on(server_config_with(tokens.clone()));
        let mut incoming = server.attempts;
        let original_dcid = ConnectionId::new(&[0x41; 8]).unwrap();
        // A valid Retry token admits an Initial whatever its destination.
        // Without a connection ID the attempts share the entry of the
        // server's local end, and here the source connection ID as well.
        let scid = [0x5c; 4];
        let mut attempts = Vec::new();
        for _ in 0..2 {
            let socket = bind();
            let peer: PeerOf<Udp> = inject(socket.local_address());
            let link = within("a link to the server", socket.connect(server.address))
                .await
                .unwrap();
            let token = tokens
                .issue_retry(&peer, &original_dcid, VERSION, UtcDateTime::now())
                .unwrap();
            send_on(&link, initial_with_token(&[], &scid, &token, 1200)).await;
            let input = registered(&mut incoming).await;
            assert_eq!(input.facts().peer, peer);
            attempts.push((link, input));
        }
        #[cfg(feature = "test-util")]
        let record = super::byte_quotas::record_overhead().await;
        // More of either attempt is its own and makes no other.
        for (link, _) in &attempts {
            send_on(link, long_packet(true, &[], &scid, 1200)).await;
            send_on(link, long_packet(false, &[], &scid, 100)).await;
        }
        #[cfg(feature = "test-util")]
        {
            // Each attempt holds one retained Initial and two queued records.
            let expected = 2 * (1200 + TAKEN + 1200 + 100 + 2 * record);
            super::byte_quotas::wait_for_incoming_bytes(&server.endpoint, expected).await;
            assert!(incoming.is_empty(), "another incoming connection");
        }
        #[cfg(not(feature = "test-util"))]
        quiet("another incoming connection", incoming.recv()).await;
        for (_, input) in attempts {
            let input = within("the Initial is there", input.initial_arrived())
                .await
                .unwrap();
            assert!(matches!(input.facts().token, ReturnedToken::Retry { .. }));
        }
    });
}
