//! Version negotiation must start with the tag admitted by the endpoint.

use super::*;
use sakuya_wire_v1::header::VersionRecognizer;
use vn::VersionSuite;

thread_local! {
    static ACCEPT_V1: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
}

#[derive(Clone, Copy)]
pub struct Recognizer(bool);

impl Default for Recognizer {
    fn default() -> Self {
        Self(ACCEPT_V1.get())
    }
}

impl VersionRecognizer for Recognizer {
    type Version = V1;

    fn recognize(&self, version: Version) -> Option<V1> {
        if self.0 { V1.recognize(version) } else { None }
    }
}

// Keep OnlyV1's negotiation rules and vary just the recognizer.
pub(super) struct Suite;

impl VersionSuite for Suite {
    type Version = V1;
    type Recognizer = Recognizer;
    type ServerArgs = OnlyV1ServerArgs;
    type ClientArgs = OnlyV1ClientArgs;
    type Error = <OnlyV1 as VersionSuite>::Error;

    fn original_version(args: &Self::ClientArgs) -> V1 {
        OnlyV1::original_version(args)
    }

    fn compatible_targets(original: V1, args: &Self::ClientArgs) -> smallvec::SmallVec<[V1; 4]> {
        OnlyV1::compatible_targets(original, args)
    }

    fn reacted_to_vn(args: &Self::ClientArgs) -> bool {
        OnlyV1::reacted_to_vn(args)
    }

    fn local_client(args: &Self::ClientArgs) -> Option<VersionInformation> {
        OnlyV1::local_client(args)
    }

    fn negotiate_server(
        args: &Self::ServerArgs,
        original: V1,
        peer_info: Option<&VersionInformation>,
        fully_deployed: &vn::FullyDeployedVersions,
    ) -> Result<vn::ServerNegotiation<V1>, Self::Error> {
        OnlyV1::negotiate_server(args, original, peer_info, fully_deployed)
    }

    fn validate_client(
        args: &Self::ClientArgs,
        original: V1,
        negotiated: V1,
        peer_info: Option<&VersionInformation>,
    ) -> Result<(), Self::Error> {
        OnlyV1::validate_client(args, original, negotiated, peer_info)
    }
}

define_udp_endpoint!(Udp, Recognizer);
pub(super) type ServerChoices =
    ServerConnectionChoices<Udp, ObservedHost, AeadNewTokenIssuer<AwsLcBackend>>;
pub(super) struct ServerComposition;
sakuya_connection::composition!(
    impl Send for ServerComposition: server ServerChoices,
    [vn::Part<Suite>]
);
pub(super) type ServerRole = AcceptingServer<
    ServerComposition,
    List![VersionNegotiationPart<Suite>],
    AeadAddressTokens<AwsLcBackend>,
>;

#[test]
fn server_starts_with_admitted_version_when_new_recognizers_reject_it() {
    run(async {
        let s_cfg = server_plan!(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![VersionNegotiationServerConfig::new(
                base_v1_config!(None),
                OnlyV1ServerArgs,
            )],
            aead_tokens(),
            TestRetryPolicy::Never,
        );
        let server = spawn_server::<Udp, ServerRole>(s_cfg, BindingDeclarations::default());
        let mut incoming = server.attempts;

        let c_cfg = Configured::new(
            ClientStarts::new(),
            ClientConfig::new(
                client_conn_capacities(),
                thresholds(),
                list![base_v1_config!(None)],
                WatchedAddressTokens::new(),
                ContinueOnRetry,
            )
            .unwrap(),
        );
        let (client, client_handle, client_config, client_driver) =
            spawn_client::<UdpV1, ClientPureV1>(c_cfg);

        let outgoing = within(
            "connect pure v1 client",
            client_handle.connect_link(server.address),
        )
        .await
        .unwrap()
        .configure::<ClientPureV1>(
            client_config.clone(),
            ServerTarget::from_host_name("example.com").unwrap(),
        );
        let (c_conn, c_task) =
            drive_connection!(outgoing.start().unwrap(), client_tls!(client_config));

        let input = within("incoming", incoming.recv())
            .await
            .expect("server ended before incoming arrived");
        let input = within("the first Initial", input.initial_arrived())
            .await
            .unwrap();
        assert_eq!(input.facts().version, V1_VERSION);
        // Only change defaults for synchronous startup. The packet driver
        // still needs to recognize newly received packets afterwards.
        ACCEPT_V1.set(false);
        assert_eq!(Recognizer::default().recognize(input.facts().version), None);
        let started = input.start::<ServerRole>(server.connection.clone());
        ACCEPT_V1.set(true);
        let (s_conn, s_task) = drive_connection!(started.unwrap(), server_tls!(server.connection));

        exchange_bidi_streams!(&c_conn, &s_conn);

        c_conn.close(AppClose(2));
        within("c closed", c_conn.closed()).await;
        within("s closed", s_conn.closed()).await;
        within("c task", c_task).await.unwrap();
        within("s task", s_task).await.unwrap();
        drop(incoming);
        server.endpoint.close();
        client.close();
        within("s service", server.service).await.unwrap();
        within("s driver", server.driver).await.unwrap();
        within("c driver", client_driver).await.unwrap();
    });
}
