//! Pick a connection configuration only after taking the outgoing link.

use super::target;
use crate::*;
use futures_util::FutureExt as _;
use sakuya_endpoint_v1::{
    client_token::AddressTokenStore as _,
    endpoint::{BindingStoppedError, LinkNotDispatchedError},
    unmatched::RoutingConfig,
};
use sakuya_wire_v1::header::VERSION;

// This endpoint only initiates connections. It has no provision for
// unclaimed input and no configured client or server role.
struct Initiator;

impl EndpointChoices for Initiator {
    type Unmatched = ();
    type Links = Links;
    type Clock = TokioClock;
    type Crypto = AwsLcBackend;
    type Random = AwsLcBackend;
    type WallClock = SystemClock;
    type ConnectionIds = <Udp as EndpointChoices>::ConnectionIds;
    type Recognizer = ConnectionIdLengths;
    type Synchronization = UdpSynchronization;
}

fn initiator(generated: Arc<AtomicU64>) -> Endpoint<Initiator> {
    Endpoint::<Initiator>::new(
        EndpointConfig {
            clock: TokioClock,
            crypto: AwsLcBackend,
            random: AwsLcBackend,
            wall_clock: SystemClock,
            connection_ids: counted_ids(generated),
            recognizer: ConnectionIdLengths::new([ConnectionIdLength::new(8).unwrap()]),
        },
        RoutingConfig::default(),
        (),
    )
    .unwrap()
}

type SelectedChoices = ClientConnectionChoices<Initiator, Mine, ClientTokens, ContinueOnRetry>;
struct SelectedComposition;
sakuya_connection::composition!(impl Send for SelectedComposition: SelectedChoices => sakuya_v1_test_client);
type SelectedClient = ConnectingClient<SelectedComposition, Parts, ClientTokens, ContinueOnRetry>;

fn selected_config(
    loss: LossThresholds,
) -> Configured<ClientConfig<SelectedChoices, Parts, ClientTokens, ContinueOnRetry>, ClientStarts> {
    Configured::new(
        ClientStarts::new(&Arc::new(RecordedLabels::default())),
        ClientConfig::new(
            ClientCryptoReceiveCapacities {
                initial: 16 * 1024 + 4,
                handshake: 64 * 1024 + 4,
                one_rtt: 16 * 1024 + 4,
            },
            loss,
            list![v1_config_flowing!(SelectedChoices, 16 << 20)],
            ClientTokens::new(),
            ContinueOnRetry,
        )
        .unwrap(),
    )
}

#[cfg(feature = "test-util")]
#[test]
fn short_initial_destination_ids_report_their_length_and_allow_retry() {
    use sakuya_wire_v1::connection_id::ConnectionId;

    run(async {
        let client = initiator(Arc::new(AtomicU64::new(0)));
        let (handle, _driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let peer = bind();
        let link = within("take the link", handle.connect_link(peer.local_address()))
            .await
            .unwrap();
        let mut outgoing =
            link.configure::<SelectedClient>(selected_config(thresholds()).config, target());
        for length in 0..8 {
            let id = ConnectionId::new(&[0; 8][..length]).unwrap();
            assert_eq!(outgoing.set_initial_dcid(id).unwrap_err().length(), length);
        }
        outgoing
            .set_initial_dcid(ConnectionId::new(&[0; 8]).unwrap())
            .unwrap();
    });
}

#[test]
fn a_link_configured_after_its_driver_stops_keeps_the_input_and_token() {
    run(async {
        let generated = Arc::new(AtomicU64::new(0));
        let client = initiator(Arc::clone(&generated));
        let (handle, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let peer = bind();
        let active = within("take the link", handle.connect_link(peer.local_address()))
            .await
            .unwrap();
        let id = active.link().id().clone();
        let second = handle.dispatched_link(&id).unwrap();
        assert_eq!(second.link().id(), &id);
        drop(driver);
        assert!(matches!(
            handle.dispatched_link(&id),
            Err(LinkNotDispatchedError)
        ));
        assert!(matches!(
            handle.connect_link(peer.local_address()).now_or_never(),
            Some(Err(BindingHandleConnectError::BindingStopped))
        ));

        let config = selected_config(thresholds()).config;
        let saved = Bytes::from_static(b"saved NEW_TOKEN");
        config
            .address_tokens
            .insert(target(), VERSION, saved.clone());
        let outgoing = active.configure::<SelectedClient>(config, target());
        let Err(StartOutgoingError::BindingStopped {
            input,
            source: BindingStoppedError,
        }) = outgoing.start()
        else {
            panic!("a stopped binding cannot receive on the original link");
        };
        assert_eq!(input.link().id(), &id);
        assert_eq!(
            input.config().address_tokens.take(&target(), VERSION),
            Some(saved)
        );
        assert_eq!(generated.load(Ordering::Relaxed), 0);
        #[cfg(feature = "test-util")]
        assert_eq!(client.registration_count(), 0);

        client.close();
        let outgoing =
            second.configure::<SelectedClient>(selected_config(thresholds()).config, target());
        let Err(StartOutgoingError::EndpointClosed { input, .. }) = outgoing.start() else {
            panic!("the closed endpoint takes precedence");
        };
        assert_eq!(input.link().id(), &id);
        assert_eq!(generated.load(Ordering::Relaxed), 0);
    });
}

#[test]
fn a_late_configuration_is_checked_against_the_clock_before_the_first_exchange() {
    run(async {
        let server = server_on(resuming_server_config(
            ServerStarts::new(false),
            aead_tokens(),
            16 << 20,
        ));
        let mut incoming = server.attempts;
        let generated = Arc::new(AtomicU64::new(0));
        let client = initiator(Arc::clone(&generated));
        let (handle, driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let driver = tokio::task::spawn_local(driver);
        let first = within("take the link", handle.connect_link(server.address))
            .await
            .unwrap();
        let id = first.link().id().clone();
        let reuse = handle.dispatched_link(&id).unwrap();
        drop(first);
        let fine = Duration::from_micros(100);
        let loss = LossThresholds::new(
            PacketThreshold::RECOMMENDED,
            RECOMMENDED_TIME_THRESHOLD,
            fine,
            fine,
        )
        .unwrap();
        let outgoing = reuse.configure::<SelectedClient>(selected_config(loss).config, target());
        let Err(StartOutgoingError::TimerGranularity { mut input, source }) = outgoing.start()
        else {
            panic!("the selected clock is finer than the endpoint clock");
        };
        assert_eq!(source.clock_granularity(), Duration::from_millis(1));
        assert_eq!(input.link().id(), &id);
        assert_eq!(generated.load(Ordering::Relaxed), 0);
        #[cfg(feature = "test-util")]
        assert_eq!(client.registration_count(), 0);
        let selected = selected_config(thresholds());
        let tls = client_tls!(selected);
        *input.config_mut() = selected.config;

        let (client_conn, client_task) = spawn_connection!(input.start().unwrap(), tls);
        let server_input = ready(&mut incoming).await;
        let (server_conn, server_task) = start_server!(server_input, server.connection);
        let client_layer = within("client handshake", client_conn.established())
            .await
            .unwrap();
        let server_layer = within("server handshake", server_conn.established())
            .await
            .unwrap();
        let exchange =
            futures_util::future::join(async { request_and_read_answer!(client_layer) }, async {
                read_request_and_answer!(server_layer)
            });
        let (answer, request) = within("exchange over the selected link", exchange).await;
        assert_eq!(request, EARLY_REQUEST);
        assert_eq!(answer, EARLY_ANSWER);

        client_conn.close(AppClose(7));
        within("connections and bindings stop", async {
            client_conn.closed().await;
            server_conn.closed().await;
            client_task.await.unwrap();
            server_task.await.unwrap();
            drop(incoming);
            client.close();
            server.endpoint.close();
            let _ = driver.await.unwrap();
            server.drivers.0.await.unwrap();
            server.drivers.1.await.unwrap();
        })
        .await;
    });
}
