//! What a client's events hear of a Retry packet, whether its policy goes on
//! after it or gives the attempt up.

use sakuya_connection::connection_id::local::ConnectionIdGenerationError;
use sakuya_connection::v1::{
    common_choices::CommonHostChoices,
    events::{
        ConnectionClosed, ConnectionEvents, ConnectionState, EventInitiator, EventsStart,
        KeyChange, LostPacket, PacketEvents, PlainPacket, RecoveryMetrics,
    },
    receive::DropReason,
    retry::{ClientRetryPolicy, ReceivedRetry, RetryDecision},
    state_choices::{StateHostChoices, StateMakerChoices},
};
use sakuya_wire::version::Version;
use sakuya_wire_v1::{
    encryption_level::EncryptionLevel, parameters::ParametersOf,
    transport_parameters::TransportParameterSlots, transport_parameters::TransportParameterSpace,
};

use super::{preferred_address::NoSharedEvents, *};

thread_local! {
    /// The Destination Connection ID of the first Initial packet of the
    /// client of this thread, and the Retry packets its events heard of.
    static HEARD: RefCell<(Option<ConnectionId>, Vec<Vec<u8>>)> =
        const { RefCell::new((None, Vec::new())) };
}

struct RetryEvents;

impl<I> ConnectionEvents<I> for RetryEvents {
    const ENABLED: bool = true;
    type Config = ();
    type Shared = NoSharedEvents;

    fn new((): &(), start: &EventsStart) -> Self {
        HEARD.set((Some(start.original_destination_connection_id), Vec::new()));
        Self
    }
    fn enabled(&self) -> bool {
        true
    }
    fn shared(&self) -> NoSharedEvents {
        NoSharedEvents
    }
    fn connection_started(&mut self, _: I) {}
    fn packet_dropped(&mut self, _: I, _: Option<EncryptionLevel>, _: &DropReason) {}
    fn retry_received(&mut self, _: I, packet: &[u8]) {
        HEARD.with_borrow_mut(|(_, retries)| retries.push(packet.to_vec()));
    }
    fn packet_lost(&mut self, _: I, _: &LostPacket) {}
    fn recovery_metrics(&mut self, _: I, _: &RecoveryMetrics) {}
    fn connection_closed(&mut self, _: I, _: &ConnectionClosed) {}
    fn connection_state(&mut self, _: I, _: ConnectionState) {}
    fn key_updated(&mut self, _: I, _: KeyChange) {}
    fn key_discarded(&mut self, _: I, _: KeyChange) {}
    fn version_information(&mut self, _: I, _: &[Version], _: Version) {}
    fn alpn_information(&mut self, _: I, _: Option<&[u8]>) {}
    fn preferred_address_connect_failed(&mut self, _: I, _: SocketAddr, _: &dyn fmt::Display) {}
    fn preferred_address_issue_failed(&mut self, _: I, _: ConnectionIdGenerationError) {}
}

impl<I> PacketEvents<I, Parts> for RetryEvents {
    fn packet_sent(&mut self, _: I, _: &PlainPacket<'_>) {}
    fn packet_received(&mut self, _: I, _: &PlainPacket<'_>) {}
    fn parameters_set(&mut self, _: I, _: EventInitiator, _: &TransportParameterSlots<Parts>)
    where
        Parts: ParametersOf<TransportParameterSpace>,
    {
    }
}

/// Decides the same for every Retry.
#[derive(Clone, Copy)]
struct Always(RetryDecision);

impl ClientRetryPolicy for Always {
    fn decide(&mut self, _: &ReceivedRetry) -> RetryDecision {
        self.0
    }
}

/// What the client's connections choose: as [`Mine`], with [`RetryEvents`].
struct Hearing;
sakuya_test_support::handshake_types!(Hearing, client ClientConfiguration);

impl<T: StateMakerChoices> CommonHostChoices<T> for Hearing {
    type ApplicationError = AppClose;
    type Events<L> = RetryEvents;
}
impl<T: StateMakerChoices> StateHostChoices<T> for Hearing {}

type HearingChoices = ClientConnectionChoices<Udp, Hearing, ClientTokens, Always>;
sakuya_connection::composition!(impl Send for Hearing: HearingChoices => sakuya_v1_test_client);
type HearingClient = ConnectingClient<Hearing, Parts, ClientTokens, Always>;

fn a_client_after_a_retry(decision: RetryDecision) {
    run(async {
        let server = server();
        let mut incoming = server.attempts;
        let labels = Arc::new(RecordedLabels::default());
        let settings = Configured::new(
            ClientStarts::new(&labels),
            ClientConfig::new(
                ClientCryptoReceiveCapacities {
                    initial: 16 * 1024 + 4,
                    handshake: 64 * 1024 + 4,
                    one_rtt: 16 * 1024 + 4,
                },
                thresholds(),
                list![v1_config!(HearingChoices)],
                ClientTokens::new(),
                Always(decision),
            )
            .unwrap(),
        );
        let client = client_endpoint(endpoint_config());
        let (handle, client_driver) = client
            .add_connect_only_binding(bind(), BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);
        let (client_conn, client_task) = connect!(HearingClient, settings, handle, server.address);
        let input = ready(&mut incoming).await;
        assert!(within("the Retry is sent", input.retry()).await.is_ok());

        match decision {
            RetryDecision::Continue => {
                let input = ready(&mut incoming).await;
                let ReturnedToken::Retry {
                    original_dcid,
                    retry_scid,
                } = input.facts().token
                else {
                    panic!("the client returns the Retry's token");
                };
                let (first, retries) = HEARD.take();
                assert_eq!(first, Some(original_dcid));
                assert_eq!(retries.len(), 1);
                // the whole packet, whose integrity tag verifies
                let (_, source, _) = read_retry(&retries[0], &original_dcid);
                assert_eq!(source, retry_scid);
                let (server_conn, server_task) = start_server!(input, server.connection);
                within("the handshake", client_conn.handshake_completed())
                    .await
                    .unwrap();
                client_conn.close(AppClose(7));
                within("the client's close", client_conn.closed()).await;
                within("the server's close", server_conn.closed()).await;
                within("the server's connection ends", server_task)
                    .await
                    .unwrap();
            }
            RetryDecision::Abandon => {
                let reason = within("the client gives up", client_conn.closed()).await;
                assert!(matches!(reason, CloseReason::RetryAbandoned), "{reason:?}");
                let (first, retries) = HEARD.take();
                assert!(first.is_some(), "the events of the connection");
                assert!(retries.is_empty());
            }
        }
        within("the client's connection ends", client_task)
            .await
            .unwrap();

        drop(incoming);
        server.endpoint.close();
        client.close();
        let (server_service, server_driver) = server.drivers;
        within("the endpoints stop", async {
            server_service.await.unwrap();
            server_driver.await.unwrap();
            client_driver.await.unwrap();
        })
        .await;
    });
}

#[test]
fn the_events_hear_of_a_retry_the_client_goes_on_after() {
    a_client_after_a_retry(RetryDecision::Continue);
}

#[test]
fn the_events_do_not_hear_of_a_retry_the_client_gives_up_after() {
    a_client_after_a_retry(RetryDecision::Abandon);
}
