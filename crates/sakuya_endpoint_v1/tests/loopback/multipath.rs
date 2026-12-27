//! A real endpoint supplies an independent receiver and registration
//! target for every prepared logical path.
use super::*;
use core::num::NonZeroU64;
use sakuya_connection::{
    composition::__private::nitori_driver::driver::ViewField,
    kind::{Connection, LogicalPath},
    v1::{
        close_request::DatagramAcceptance, confirmation::HandshakeConfirmation,
        connection_ids::PathLocalConnectionIdsOf, driver_declarations::KeyAddress,
    },
};
use sakuya_connection_multipath::{
    self as mp, MultipathChoices, MultipathConnectionArgs,
    paths::{
        State,
        budget::{OnePathAtATime, PathBudget},
    },
    preparation::PathTableOf,
};
use sakuya_endpoint_v1::part::PassThroughPart;
use sakuya_wire::parts::Sum1;
use sakuya_wire_multipath::path_id::PathId;

macro_rules! derive_path_link_role {
    ($driver:expr, $choices:ty, $path:expr, $link:expr, $is_settling:expr) => {{
        use sakuya_connection::{
            clock::LinkIdOf,
            kind::{BeforeDraining, LinkPath, Open, Recovery, SendSide},
            role::{ActiveLinkPath, derive_link_path_role},
        };
        let path_id = $path;
        let link_id = $link;
        let recovery_at = LogicalPath::<$choices, Parts>::below(
            path_id,
            KeyAddress::below::<LinkPath<$choices, Parts>, _, _>(
                link_id.clone(),
                KeyAddress::<LinkPath<$choices, Parts>, LinkPath<$choices, Parts>>::child::<
                    Recovery<$choices, Parts>,
                    _,
                >(()),
            ),
        );
        let has_recovery = $driver.operate(&recovery_at, |_| ()).unwrap().is_some();
        let active_link = $driver
            .operate(&SendSide::<$choices, Parts>::at(path_id), |view| {
                ViewField::<ActiveLinkPath<LinkIdOf<$choices>>>::field(&view)
                    .link()
                    .cloned()
            })
            .unwrap();
        let has_send_side = active_link.is_some();
        let active_link = active_link.flatten();
        let open_alive = $driver
            .operate(&Open::<$choices, Parts>::at(), |_| ())
            .unwrap()
            .is_some();
        let before_draining_alive = $driver
            .operate(
                &KeyAddress::<Connection<$choices, Parts>, _>::child::<
                    BeforeDraining<$choices, Parts>,
                    _,
                >(()),
                |_| (),
            )
            .unwrap()
            .is_some();
        derive_link_path_role(
            link_id,
            active_link.as_ref(),
            has_send_side,
            has_recovery,
            $is_settling,
            open_alive,
            before_draining_alive,
        )
    }};
}

/// What both ends choose: streams under locks of their own, beside more than
/// one path.
struct Host;
sakuya_test_support::handshake_types!(Host, server ServerConfiguration, client ClientConfiguration);

impl<T: v1::state_choices::StateMakerChoices> v1::common_choices::CommonHostChoices<T> for Host {
    type ApplicationError = AppClose;
    type Streams = v1::streams::locked::LockedStreamSetFamily;
}
impl<T: v1::state_choices::StateMakerChoices> v1::state_choices::StateHostChoices<T> for Host {}
impl MultipathChoices for Host {}

type ServerChoices = ServerConnectionChoices<Udp, Host, AeadNewTokenIssuer<AwsLcBackend>>;
type ClientChoices = ClientConnectionChoices<Udp, Host, ClientTokens, ContinueOnRetry>;
type Parts = List![v1::Part, mp::Part];
type EndpointParts = List![v1::Part, PassThroughPart<mp::Part>];
struct ServerComposition;
struct ClientComposition;
type Server = AcceptingServer<ServerComposition, EndpointParts, AeadAddressTokens<AwsLcBackend>>;
type Client = ConnectingClient<ClientComposition, EndpointParts, ClientTokens, ContinueOnRetry>;

sakuya_connection::composition!(impl Send for ServerComposition: server ServerChoices, [v1::Part, mp::Part]);
sakuya_connection::composition!(impl Send for ClientComposition: client ClientChoices, [v1::Part, mp::Part]);

fn paths() -> MultipathConnectionArgs {
    MultipathConnectionArgs {
        budget: Some(PathBudget::new(NonZeroU64::new(3).unwrap(), None).unwrap()),
        policy: OnePathAtATime,
    }
}

macro_rules! assert_registered {
    ($driver:ident, $choices:ty) => {{
        type Root = Connection<$choices, Parts>;
        type Path = LogicalPath<$choices, Parts>;
        let mut driver = $driver.borrow_mut();
        let extra = PathId::new(1);
        assert_eq!(
            driver.lend::<Root, sakuya_connection::v1::driver_declarations::Cap<
                sakuya_connection::v1::confirmation::HandshakeConfirmation,
            >, _>(&KeyAddress::here(), |state| state),
            Ok(Some(HandshakeConfirmation::Confirmed))
        );
        driver
            .operate(
                &sakuya_connection::kind::Open::<$choices, Parts>::at(),
                |view| {
                    let paths = ViewField::<PathTableOf<$choices>>::field(&view)
                        .paths()
                        .expect("both endpoints offered multipath");
                    assert_eq!(paths.state(PathId::ZERO), Some(State::Open));
                    assert_eq!(
                        [paths.state(extra), paths.state(probe::CARRIER)],
                        [Some(State::Prepared); 2],
                        "prepared paths one and two on {}",
                        stringify!($driver),
                    );
                },
            )
            .unwrap()
            .unwrap();

        let mut issued = Vec::new();
        for path in [PathId::ZERO, extra, probe::CARRIER] {
            driver
                .operate(&Path::at(path), |view| {
                    let local = ViewField::<PathLocalConnectionIdsOf<$choices>>::field(&view)
                        .local_strategy();
                    assert_eq!(local.issuance_error(), None);
                    assert_eq!(local.next_sequence_number(), Some(VarInt::from_u32(2)));
                    for (sequence, id) in local.active() {
                        assert!(local.is_registered(sequence));
                        assert!(
                            !issued.contains(&id),
                            "the connection reused an ID on path {path}"
                        );
                        issued.push(id);
                    }
                    assert!(local.is_registered(0) && local.is_registered(1));
                })
                .unwrap()
                .expect("each advertised path has its own node");
        }
        assert_eq!(issued.len(), 6);
        assert!(
            driver
                .operate(&Path::at(PathId::new(3)), |_| ())
                .unwrap()
                .is_none()
        );
    }};
}

// Neither side has a link path on paths one and two, so path zero carries
// their PATH_NEW_CONNECTION_ID frames (RFC 10069 §2.3), with nothing
// written by the test. The receiver learns each path's IDs from sequence
// number 0 on, and path zero's IDs stay as they were.
macro_rules! assert_disclosed_on_path_zero {
    ($from:ident, $from_choices:ty, $to:ident, $to_choices:ty) => {{
        use sakuya_connection::{
            clock::{InstantOf, LinkIdOf},
            composition::__private::nitori_driver::need::{Ref, Under},
            connection_id::DestinationConnectionIdStrategy,
            kind::SendSide,
            role::driver::LinkPathExpiry,
            v1::{
                connection_ids::{PathDestinationConnectionIdsOf, ResetTokenRegistrarOf},
                driver_declarations::PathSendJournalsOf,
                spaces::PacketNumbers,
            },
        };
        use sakuya_recovery_v1::send_journals::SendJournals as _;
        type FromPath = LogicalPath<$from_choices, Parts>;
        type ToPath = LogicalPath<$to_choices, Parts>;
        type ToSide = SendSide<$to_choices, Parts>;
        type ToLinks = Under<PacketNumbers, List![Ref<LinkPathExpiry<InstantOf<$to_choices>>>]>;
        // The IDs the sender issued for `path`, whether still waiting to
        // be disclosed, and the next packet number of the path's space.
        let issued = |path: PathId| {
            $from
                .borrow_mut()
                .operate(&FromPath::at(path), |view| {
                    let local = ViewField::<PathLocalConnectionIdsOf<$from_choices>>::field(&view)
                        .local_strategy();
                    let ids: Vec<_> = local
                        .active()
                        .map(|(sequence, id)| (sequence, id.get()))
                        .collect();
                    let waiting = ids
                        .iter()
                        .any(|&(sequence, _)| local.peek_pending(sequence).is_some());
                    let next =
                        ViewField::<PathSendJournalsOf<$from_choices, Parts>>::into_field(view)
                            .journals_mut()
                            .get(PacketNumberSpaceKind::ApplicationData)
                            .unwrap()
                            .next_packet_number();
                    (ids, waiting, u64::from(next))
                })
                .unwrap()
                .unwrap()
        };
        let link = $to
            .borrow_mut()
            .lend::<ToPath, ToLinks, _>(&ToPath::at(PathId::ZERO), |links| {
                links.iter().map(|(link, _)| link.clone()).next()
            })
            .unwrap()
            .flatten()
            .unwrap();
        // The receiver's destination IDs for `path`, by sequence number.
        let known = |path: PathId| {
            let mut known: Vec<_> = $to
                .borrow_mut()
                .operate(&ToSide::at(path), |view| {
                    let ids =
                        ViewField::<PathDestinationConnectionIdsOf<$to_choices>>::field(&view);
                    DestinationConnectionIdStrategy::<
                        LinkIdOf<$to_choices>,
                        InstantOf<$to_choices>,
                        ResetTokenRegistrarOf<$to_choices>,
                    >::offer(ids.destination(), &link)
                    .map(|offer| (offer.sequence, offer.id))
                    .collect()
                })
                .unwrap()
                .unwrap();
            known.sort_unstable_by_key(|&(sequence, _)| sequence);
            known
        };
        let extra = [PathId::new(1), probe::CARRIER];
        within("the IDs of the other paths arrive on path zero", async {
            while extra.iter().any(|&path| {
                let (ids, waiting, _) = issued(path);
                waiting || known(path) != ids
            }) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        let (zero, _, sent_on_zero) = issued(PathId::ZERO);
        assert!(sent_on_zero > 0);
        assert_eq!(known(PathId::ZERO), zero);
        let mut all = zero.clone();
        for path in extra {
            let (ids, waiting, next) = issued(path);
            assert!(!waiting);
            // Nothing was sent in the path's own packet number space.
            assert_eq!(next, 0, "the sender numbered a packet on path {path}");
            assert_eq!(
                ids.iter()
                    .map(|&(sequence, _)| sequence)
                    .collect::<Vec<_>>(),
                [0, 1]
            );
            assert_eq!(known(path), ids);
            all.extend(ids);
        }
        for (index, (_, id)) in all.iter().enumerate() {
            assert!(
                all[index + 1..].iter().all(|(_, other)| other != id),
                "{all:?}"
            );
        }
    }};
}

// After the macros it uses.
#[path = "multipath/probe.rs"]
mod probe;

#[test]
fn the_part_after_v1_can_read_the_incoming_versions() {
    check_start(false);
}

#[test]
fn the_part_after_v1_can_distinguish_the_original_dcid_after_retry() {
    check_start(true);
}

fn check_start(retry: bool) {
    use sakuya_connection::{clock::LinkIdOf, v1::amplification::AddressValidation};
    use sakuya_endpoint_v1::choices::LinkOf;
    use sakuya_endpoint_v1::part::{ConnectionFacts, EndpointMarker, EndpointPart};
    use sakuya_wire::version::Version;
    use sakuya_wire_v1::{header::VERSION, role::Role};
    use sakuya_wire_v2::VERSION as V2_VERSION;
    use std::sync::OnceLock;

    const DEPLOYED: &[Version] = &[V2_VERSION, VERSION];

    #[derive(Debug)]
    struct Seen {
        link: LinkIdOf<ClientChoices>,
        local_id: ConnectionId,
        dcid: ConnectionId,
        scid: Option<ConnectionId>,
        original: Option<ConnectionId>,
        validation: AddressValidation,
    }

    impl Seen {
        fn read<T: v1::Choices<Link = LinkOf<Udp>>>(facts: &ConnectionFacts<T>) -> Self {
            Self {
                link: facts.first_link_id().clone(),
                local_id: *facts.first_local_connection_id(),
                dcid: *facts.client_dcid(),
                scid: facts.client_scid().copied(),
                original: facts.original_destination_connection_id().copied(),
                validation: facts.address_validation(),
            }
        }
    }

    struct CheckStart;

    impl EndpointMarker for CheckStart {
        type Connection = mp::Part;
    }

    impl EndpointPart<ClientChoices, Parts> for CheckStart {
        type Config = Arc<OnceLock<Seen>>;
    }
    impl sakuya_endpoint_v1::part::EndpointExtensionPart<ClientChoices, Parts> for CheckStart {
        fn connection_args(
            config: Self::Config,
            facts: &ConnectionFacts<ClientChoices>,
        ) -> MultipathConnectionArgs {
            assert_eq!(facts.role(), Role::Client);
            assert_eq!(facts.client_initial_version(), VERSION);
            assert_eq!(facts.original_version(), None);
            assert_eq!(facts.fully_deployed_versions(), None);
            assert!(config.set(Seen::read(facts)).is_ok());
            paths()
        }
    }

    impl EndpointPart<ServerChoices, Parts> for CheckStart {
        type Config = Arc<OnceLock<Seen>>;
    }
    impl sakuya_endpoint_v1::part::EndpointExtensionPart<ServerChoices, Parts> for CheckStart {
        fn connection_args(
            config: Self::Config,
            facts: &ConnectionFacts<ServerChoices>,
        ) -> MultipathConnectionArgs {
            assert_eq!(facts.role(), Role::Server);
            assert_eq!(facts.client_initial_version(), VERSION);
            assert_eq!(
                (facts.original_version(), facts.fully_deployed_versions()),
                (Some(VERSION), Some(DEPLOYED))
            );
            assert!(config.set(Seen::read(facts)).is_ok());
            paths()
        }
    }

    type CheckedParts = List![v1::Part, CheckStart];
    type CheckedServer =
        AcceptingServer<ServerComposition, CheckedParts, AeadAddressTokens<AwsLcBackend>>;
    type CheckedClient =
        ConnectingClient<ClientComposition, CheckedParts, ClientTokens, ContinueOnRetry>;

    run(async {
        let client_seen = Arc::new(OnceLock::<Seen>::new());
        let server_seen = Arc::new(OnceLock::<Seen>::new());
        let config = Configured::new(
            ServerStarts::new(false),
            ServerConnectionConfig::<ServerChoices, CheckedParts>::new(
                ServerCryptoReceiveCapacities {
                    initial: 16 * 1024 + 4,
                    handshake: 4096,
                },
                thresholds(),
                list![
                    v1_config_flowing!(ServerChoices, 16 << 20),
                    Arc::clone(&server_seen)
                ],
            )
            .unwrap(),
        );
        let plan = HostPlan::new(config, aead_tokens(), LoadStatelessRetryPolicy::default());
        let Listening {
            endpoint: server,
            connection,
            attempts: mut incoming,
            service,
        } = listen(endpoint_config(), plan);
        let server_service = tokio::task::spawn_local(service);
        let socket = bind();
        let address = socket.local_address();
        let declarations = BindingDeclarations {
            fully_deployed_versions: Some(DEPLOYED.to_vec()),
            ..Default::default()
        };
        let (_binding, server_driver) = server.add_accepting_binding(socket, declarations).unwrap();
        let server_driver = tokio::task::spawn_local(server_driver);

        let config = Configured::new(
            ClientStarts::new(&Arc::new(RecordedLabels::default())),
            ClientConfig::<ClientChoices, CheckedParts, _, _>::new(
                ClientCryptoReceiveCapacities {
                    initial: 16 * 1024 + 4,
                    handshake: 64 * 1024 + 4,
                    one_rtt: 16 * 1024 + 4,
                },
                thresholds(),
                list![
                    v1_config_flowing!(ClientChoices, 16 << 20),
                    Arc::clone(&client_seen)
                ],
                ClientTokens::new(),
                ContinueOnRetry,
            )
            .unwrap(),
        );
        let client = client_endpoint(endpoint_config());
        let socket = bind();
        let client_address = socket.local_address();
        let (handle, client_driver) = client
            .add_connect_only_binding(socket, BindingDeclarations::default())
            .unwrap();
        let client_driver = tokio::task::spawn_local(client_driver);

        let (client_conn, client_task) = connect!(CheckedClient, config, handle, address);
        let client_facts = client_seen.get().unwrap();
        assert_eq!(client_facts.link.local, Sum1::V0(client_address));
        assert_eq!(client_facts.link.peer, Sum1::V0(address));
        assert!(!client_facts.local_id.is_empty());
        assert_eq!(client_facts.scid, None);
        assert_eq!(client_facts.original, None);
        assert_eq!(client_facts.validation, AddressValidation::Validated);

        let input = registered(&mut incoming)
            .await
            .initial_arrived()
            .await
            .unwrap();
        let (input, dcid, validation) = if retry {
            assert!(within("the Retry is sent", input.retry()).await.is_ok());
            let next = registered(&mut incoming)
                .await
                .initial_arrived()
                .await
                .unwrap();
            let ReturnedToken::Retry {
                original_dcid,
                retry_scid,
            } = next.facts().token
            else {
                panic!("expected a retried Initial");
            };
            assert_eq!(original_dcid, client_facts.dcid);
            (next, retry_scid, AddressValidation::Validated)
        } else {
            (input, client_facts.dcid, AddressValidation::NotValidated)
        };
        assert_eq!(input.facts().version, VERSION);
        assert_eq!(input.fully_deployed_versions(), DEPLOYED);
        let (server_conn, server_task) = start_server!(input, connection, CheckedServer);
        let server_facts = server_seen.get().unwrap();
        assert_eq!(server_facts.link.local, client_facts.link.peer);
        assert_eq!(server_facts.link.peer, client_facts.link.local);
        assert!(!server_facts.local_id.is_empty());
        assert_eq!(server_facts.scid, Some(client_facts.local_id));
        assert_eq!(server_facts.dcid, dcid);
        assert_eq!(server_facts.original, retry.then_some(client_facts.dcid));
        assert_eq!(server_facts.validation, validation);
        within("both connections complete the handshake", async {
            client_conn.handshake_completed().await.unwrap();
            server_conn.handshake_completed().await.unwrap();
        })
        .await;
        client_conn.close(AppClose(7));
        within("both connections end", async {
            client_task.await.unwrap();
            server_task.await.unwrap();
        })
        .await;
        drop(incoming);
        server.close();
        client.close();
        within("both endpoints stop", async {
            server_service.await.unwrap();
            server_driver.await.unwrap();
            client_driver.await.unwrap();
        })
        .await;
    });
}
