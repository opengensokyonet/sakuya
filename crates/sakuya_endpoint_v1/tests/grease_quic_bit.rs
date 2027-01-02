//! Directional negotiation and protected packet round trips over compatible versions.
#![cfg(target_os = "linux")]
#![feature(impl_trait_in_assoc_type)]
#![recursion_limit = "1024"]
mod common;
use common::vn::*;
use sakuya_connection_grease_quic_bit as grease;
use sakuya_endpoint_v1::part::PassThroughPart;

/// Selects a cleared QUIC bit when greasing is permitted.
#[derive(Default)]
pub struct Clear;
impl grease::QuicBitPolicy for Clear {
    fn select_quic_bit<K: sakuya_connection::layer::LogicalPathKey>(
        &mut self,
        _: &grease::QuicBitContext<'_, K>,
        _: &impl nitori_crypto::Random,
    ) -> Result<bool, nitori_crypto::RandomError> {
        Ok(false)
    }
}
impl grease::GreaseQuicBitChoices for ObservedHost {
    type QuicBitPolicy = Clear;
}
struct ServerComp;
struct ClientComp;
sakuya_connection::composition!(impl Send for ServerComp:server ServerChoicesCompat,[CompatibleV1V2Part,grease::Part<ServerChoicesCompat>]);
sakuya_connection::composition!(impl Send for ClientComp:client ClientChoicesCompat,[CompatibleV1V2Part,grease::Part<ClientChoicesCompat>]);
type Parts<T> = List![
    VersionNegotiationPart<CompatibleV1V2>,
    PassThroughPart<grease::Part<T>>
];
type ServerBit =
    AcceptingServer<ServerComp, Parts<ServerChoicesCompat>, AeadAddressTokens<AwsLcBackend>>;
type ClientBit =
    ConnectingClient<ClientComp, Parts<ClientChoicesCompat>, WatchedAddressTokens, ContinueOnRetry>;
impl<T> ExtractVersionInfo for List![CompatibleV1V2Part, grease::Part<T>] {
    fn extract_vi(_: &TransportParameterSlots<Self>) -> Option<VersionInformation> {
        None
    }
}
fn args(advertise: bool) -> grease::GreaseQuicBitConnectionArgs {
    let mut args = grease::GreaseQuicBitConnectionArgs::default();
    args.advertise = advertise;
    args
}
#[test]
fn directions_and_versions() {
    for (original, chosen) in [(V1OrV2::V1, V1OrV2::V2), (V1OrV2::V2, V1OrV2::V1)] {
        for client_advertise in [false, true] {
            for server_advertise in [false, true] {
                run(async {
                    let s_log = ObservedEventsLog::new_handle();
                    let c_log = ObservedEventsLog::new_handle();

                    let mut s_cfg = server_plan!(
                        ServerStarts::new(false),
                        server_conn_capacities(),
                        thresholds(),
                        list![
                            VersionNegotiationServerConfig::new(
                                base_v1_config!(Some(Arc::clone(&s_log))),
                                CompatibleV1V2ServerArgs::new(vec![chosen]).unwrap(),
                            )
                            .with_route_versions([V2_VERSION, V1_VERSION]),
                            args(server_advertise)
                        ],
                        aead_tokens(),
                        TestRetryPolicy::Never,
                    );
                    s_cfg.routing.offered_versions = vec![V2_VERSION, V1_VERSION];

                    s_cfg.routing.fully_deployed_versions = Some(vec![V2_VERSION, V1_VERSION]);
                    let server = spawn_server::<UdpV1V2, ServerBit>(
                        s_cfg,
                        BindingDeclarations {
                            accepts_clear_quic_bit: server_advertise,
                            ..Default::default()
                        },
                    );
                    let mut incoming = server.attempts;

                    let c_cfg = Configured::new(
                        ClientStarts::new(),
                        ClientConfig::new(
                            client_conn_capacities(),
                            thresholds(),
                            list![
                                VersionNegotiationClientConfig::new(
                                    base_v1_config!(Some(Arc::clone(&c_log))),
                                    CompatibleV1V2ClientArgs::new(original, vec![original, chosen])
                                        .unwrap(),
                                ),
                                args(client_advertise)
                            ],
                            WatchedAddressTokens::new(),
                            ContinueOnRetry,
                        )
                        .unwrap(),
                    );
                    let client = host::client(endpoint_config::<UdpV1V2>());
                    let (client_handle, driver) = client
                        .add_connect_only_binding(
                            bind(),
                            BindingDeclarations {
                                accepts_clear_quic_bit: client_advertise,
                                ..Default::default()
                            },
                        )
                        .unwrap();
                    let client_driver = tokio::task::spawn_local(async move {
                        let _ = driver.await;
                    });
                    let client_config: Configured<
                        ClientConfigOf<ClientBit, UdpV1V2>,
                        ClientStarts,
                    > = c_cfg;

                    let mut outgoing = within(
                        "client takes link",
                        client_handle.connect_link(server.address),
                    )
                    .await
                    .unwrap()
                    .configure::<ClientBit>(
                        client_config.clone(),
                        ServerTarget::from_host_name("example.com").unwrap(),
                    );
                    if !client_advertise {
                        outgoing.config_mut().parts.1.advertise = true;
                        let Err(
                            sakuya_endpoint_v1::outgoing::StartOutgoingError::IncompatibleQuicBit {
                                input,
                                ..
                            },
                        ) = outgoing.start()
                        else {
                            panic!("must return the outgoing connection before issuing IDs")
                        };
                        outgoing = input;
                        outgoing.config_mut().parts.1.advertise = false;
                    }
                    let (client_conn, client_task) =
                        drive_connection!(outgoing.start().unwrap(), client_tls!(client_config));

                    let input = within("incoming", incoming.recv())
                        .await
                        .expect("server ended before incoming arrived");
                    let input = within("the first Initial", input.initial_arrived())
                        .await
                        .unwrap();

                    let mut config = server.connection.clone();
                    let input = if !server_advertise {
                        config.parts.1.advertise = true;
                        let Err(
                            sakuya_endpoint_v1::incoming::StartIncomingError::IncompatibleQuicBit {
                                input,
                                config: returned,
                                ..
                            },
                        ) = input.start::<ServerBit>(config)
                        else {
                            panic!("must return the incoming connection with its registration")
                        };
                        config = returned;
                        config.parts.1.advertise = false;
                        input
                    } else {
                        input
                    };
                    let (server_conn, server_task) = drive_connection!(
                        input.start::<ServerBit>(config).unwrap(),
                        server_tls!(server.connection)
                    );

                    within("client handshake", client_conn.handshake_completed())
                        .await
                        .expect("client handshake");
                    within("server handshake", server_conn.handshake_completed())
                        .await
                        .expect("server handshake");

                    exchange_bidi_streams!(&client_conn, &server_conn);

                    client_conn.close(AppClose(1));
                    within("client closed", client_conn.closed()).await;
                    within("server closed", server_conn.closed()).await;
                    within("client task", client_task).await.unwrap();
                    within("server task", server_task).await.unwrap();

                    for (log, permitted) in [(&c_log, server_advertise), (&s_log, client_advertise)]
                    {
                        let log = log.lock().unwrap();
                        assert!(!log.sent_bits.is_empty());
                        for &(_, bit, received) in &log.sent_bits {
                            assert_eq!(bit, !(permitted && received), "{:?}", log.sent_bits);
                        }
                        assert!(
                            log.sent_bits
                                .iter()
                                .any(|(level, _, received)| *level == EncryptionLevel::OneRtt
                                    && *received)
                        );
                    }
                    assert!(c_log.lock().unwrap().sent_bits[0].1);
                    for (log, advertised) in
                        [(&c_log, client_advertise), (&s_log, server_advertise)]
                    {
                        let log = log.lock().unwrap();
                        assert!(
                            log.received_bits
                                .iter()
                                .any(|&(level, bit)| level == EncryptionLevel::OneRtt
                                    && bit != advertised)
                        );
                    }
                    drop(incoming);
                    server.endpoint.close();
                    client.close();
                    within("server service", server.service).await.unwrap();
                    within("server driver", server.driver).await.unwrap();
                    within("client driver", client_driver).await.unwrap();
                });
            }
        }
    }
}

#[test]
fn retry_tag_authenticates_the_actual_bit_in_both_versions() {
    use sakuya_packet_protection_v1::version::VersionProtection;
    use sakuya_wire_v1::{
        connection_id::ConnectionId, header::codec::write_retry_packet_without_tag_with_fixed_bit,
    };
    let original = ConnectionId::new(&[8; 8]).unwrap();
    for version in [V1OrV2::V1, V1OrV2::V2] {
        for bit in [false, true] {
            let mut packet = Vec::new();
            write_retry_packet_without_tag_with_fixed_bit(
                &mut packet,
                version,
                0,
                ConnectionId::EMPTY,
                ConnectionId::new(&[9; 8]).unwrap(),
                b"token",
                bit,
            );
            assert_eq!(packet[0] & 0x40 != 0, bit);
            packet.extend(
                version
                    .compute_retry_integrity_tag(&AwsLcBackend, &original, &packet)
                    .unwrap(),
            );
            version
                .verify_retry_integrity_tag(&AwsLcBackend, &original, &packet)
                .unwrap();
            packet[0] ^= 0x40;
            assert!(
                version
                    .verify_retry_integrity_tag(&AwsLcBackend, &original, &packet)
                    .is_err()
            );
        }
    }
}

mod preread {
    use super::*;
    use core::task::Poll;
    use sakuya_connection::v1::close::{LocalCloseCause, TransportClose as _};
    use sakuya_test_support::network::{MemoryLink, MemoryNetwork};

    struct InMemory;
    impl EndpointChoices for InMemory {
        type Links = nitori_hetero::sum::Sum![MemoryLink<TokioClock>];
        type Clock = TokioClock;
        type Crypto = AwsLcBackend;
        type Random = AwsLcBackend;
        type WallClock = SystemClock;
        type ConnectionIds = TestConnectionIds;
        type Recognizer = ConnectionIdLengths;
        type Synchronization = UdpSynchronization;
        type VersionRecognizer = V1OrV2Recognizer;
    }
    type Choices =
        ServerConnectionChoices<InMemory, ObservedHost, AeadNewTokenIssuer<AwsLcBackend>>;
    struct Composition;
    sakuya_connection::composition!(impl Send for Composition:server Choices,[CompatibleV1V2Part,grease::Part<Choices>]);
    type Server = AcceptingServer<Composition, Parts<Choices>, AeadAddressTokens<AwsLcBackend>>;

    fn initial(number: u32, data: Option<(u32, &[u8])>) -> Vec<u8> {
        use bytes::BufMut as _;
        use sakuya_connection::v1::keys::DirectionKeys;
        use sakuya_link::MIN_DATAGRAM_SIZE;
        use sakuya_packet_protection_v1::initial::{INITIAL_AEAD, InitialSecrets};
        use sakuya_var_int::{VarIntField, VarIntWidth};
        use sakuya_wire_v1::{
            connection_id::ConnectionId,
            frame::crypto::{CryptoFrame, codec::write_crypto_frame},
            header::{LongPacketHeader, codec::write_long_packet_header},
            packet_number::{PacketNumber, PacketNumberLength},
        };
        let dcid = ConnectionId::new(&[0x17; 8]).unwrap();
        let keys = DirectionKeys::derive(
            &AwsLcBackend,
            INITIAL_AEAD,
            &InitialSecrets::derive(&AwsLcBackend, &dcid).unwrap().client,
        );
        let header = |length: usize| {
            LongPacketHeader::initial(
                dcid,
                ConnectionId::new(&[0x42; 8]).unwrap(),
                VarIntWidth::One,
                Bytes::new(),
                PacketNumberLength::Four,
                VarIntField::new(VarInt::try_from(length).unwrap(), VarIntWidth::Two).unwrap(),
            )
            .unwrap()
            .with_fixed_bit(data.is_some())
        };
        let at = header(MIN_DATAGRAM_SIZE).packet_number_offset();
        let mut wire = Vec::new();
        write_long_packet_header(&mut wire, header(MIN_DATAGRAM_SIZE - at));
        wire.put_u32(number);
        let start = wire.len();
        if let Some((offset, bytes)) = data {
            write_crypto_frame(
                &mut wire,
                CryptoFrame::new(
                    VarIntField::shortest(VarInt::from_u32(offset)),
                    VarIntWidth::Two,
                    bytes,
                )
                .unwrap(),
            );
        } else {
            wire.push(1);
        }
        wire.resize(MIN_DATAGRAM_SIZE, 0);
        keys.packet()
            .seal(PacketNumber::new(number.into()).unwrap(), &mut wire, start)
            .unwrap();
        keys.header().apply(&mut wire, at).unwrap();
        wire
    }

    #[test]
    fn custom_initial_reader_can_start_with_only_the_selected_window_error() {
        for accepts_clear in [true, false] {
            run(async {
                let local = SocketAddr::from(([127, 0, 0, 1], 443));
                let peer = SocketAddr::from(([127, 0, 0, 2], 1234));
                let network = MemoryNetwork::new(TokioClock, 1, local, Default::default());
                let host::Listening {
                    endpoint,
                    mut attempts,
                    service,
                } = host::listen(
                    endpoint_config::<InMemory>(),
                    RoutingConfig::default(),
                    aead_tokens(),
                    TestRetryPolicy::Never,
                );
                let service = tokio::task::spawn_local(service);
                let (_, driver) = endpoint
                    .add_accepting_binding(
                        network.bind(local),
                        BindingDeclarations {
                            accepts_clear_quic_bit: true,
                            ..Default::default()
                        },
                    )
                    .unwrap();
                let binding = tokio::task::spawn_local(driver);
                network.inject(peer, local, &initial(0, None));
                let incoming = within("clear PING", attempts.recv()).await.unwrap();
                let ready = within("first Initial", incoming.initial_arrived())
                    .await
                    .unwrap();
                let receiving = ready.receive::<Server>(InitialReceiveSettings {
                    window: InitialWindow::check(4096, 0).unwrap(),
                    ..receive_settings()
                });
                let mut bytes = Vec::new();
                let mut next = 0;
                let read = receiving.read_initial_with(|mut input, cx| {
                    while input.poll_read(cx, &mut bytes).is_ready() {}
                    if bytes.len() == 4097 {
                        return Poll::Ready(());
                    }
                    if bytes.len() == next * 1024 {
                        let data = if next == 4 { &[7][..] } else { &[7; 1024][..] };
                        network.inject(
                            peer,
                            local,
                            &initial(next as u32 + 1, Some((bytes.len() as u32, data))),
                        );
                        next += 1;
                    }
                    Poll::Pending
                });
                let completed = within("read through offset 4096", read).await.unwrap();
                assert_eq!(bytes, [7; 4097]);
                let config = ServerConnectionConfig::new(
                    server_conn_capacities(),
                    thresholds(),
                    list![
                        VersionNegotiationServerConfig::new(
                            base_v1_config!(None),
                            CompatibleV1V2ServerArgs::new(vec![V1OrV2::V1]).unwrap()
                        ),
                        args(accepts_clear)
                    ],
                )
                .unwrap();
                let started = completed.input.start(config).unwrap();
                let mut driver = sakuya_connection::connection_driver::ConnectionDriver::exclusive(
                    started.connection,
                )
                .unwrap();
                let _ = core::future::poll_fn(|cx| {
                    Poll::Ready(core::pin::Pin::new(&mut driver).poll(cx))
                })
                .await;
                let reason = started.handshake.close_reason();
                if accepts_clear {
                    assert!(reason.is_none(), "{reason:?}");
                } else {
                    let Some(CloseReason::Local(cause)) = reason else {
                        panic!("missing strict close")
                    };
                    let LocalCloseCause::Connection(error) = cause.as_ref() else {
                        panic!("missing connection error")
                    };
                    assert_eq!(error.code(), TransportErrorCode::CRYPTO_BUFFER_EXCEEDED);
                }
                drop(driver);
                drop(started.handshake);
                drop(attempts);
                endpoint.close();
                within("service stops", service).await.unwrap();
                let _ = within("binding stops", binding).await.unwrap();
            });
        }
    }
}
