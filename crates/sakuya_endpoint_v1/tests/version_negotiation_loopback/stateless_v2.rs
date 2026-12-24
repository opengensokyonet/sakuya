//! Scenario 3: Stateless paths driven by first-packet `original_version`:
//! - Stateless Retry under `ForceUnlessValidated` for pure v2 (`OnlyV2`) and
//!   compatible `v1 -> v2`.
//! - `INVALID_TOKEN` close encrypted with V2 Initial keys when a V2 Initial
//!   carries a tampered Retry token.
//! - Preread mode (`read_client_hello` + `refuse`) on pure v2 server, returning
//!   V2-encrypted `CONNECTION_REFUSED`.

use super::*;
use sakuya_link::ConnectingLinkBinding as _;
use sakuya_packet_protection_v1::{
    header_protection::HeaderProtection, initial::INITIAL_AEAD, packet_key::SingleSpacePacketKey,
    packet_number::TruncatedPacketNumber, version::VersionProtection as _,
};
use sakuya_var_int::{VarIntField, VarIntWidth};
use sakuya_wire::{header::codec::read_long_header, parts::List};
use sakuya_wire_v1::{
    connection_id::ConnectionId,
    frame::{
        FrameRun,
        connection_close::CloseErrorCode,
        padding::{PaddingRun, codec::write_padding_run},
        set::Frames,
    },
    header::{
        LongPacketHeader, LongPacketType, TypeFields,
        codec::{read_long_packet_for, write_long_packet_header},
    },
    packet_number::PacketNumber,
};

fn build_v2_initial_with_token(dcid: &ConnectionId, scid: &ConnectionId, token: &[u8]) -> Bytes {
    let secrets = V2.initial_secrets(&AwsLcBackend, dcid).unwrap();
    let packet_key = <V2 as sakuya_packet_protection_v1::version::VersionProtection<
        AwsLcBackend,
    >>::PacketKey::derive(V2, &AwsLcBackend, INITIAL_AEAD, &secrets.client)
    .unwrap();
    let header_key = <V2 as sakuya_packet_protection_v1::version::VersionProtection<
        AwsLcBackend,
    >>::HeaderKey::derive(V2, &AwsLcBackend, INITIAL_AEAD, &secrets.client)
    .unwrap();

    let pn = PacketNumber::ZERO;
    let truncated = TruncatedPacketNumber::encode(pn, None).unwrap();
    let pn_len = truncated.encoded_len();
    let token_len_width = VarIntWidth::shortest(VarInt::try_from(token.len()).unwrap());
    let mut header = LongPacketHeader::initial_for(
        V2,
        *dcid,
        *scid,
        token_len_width,
        Bytes::copy_from_slice(token),
        pn_len,
        VarIntField::new(VarInt::from_u32(0), VarIntWidth::Two).unwrap(),
    )
    .unwrap();
    let header_bytes_without_len = {
        let mut tmp = Vec::new();
        write_long_packet_header(&mut tmp, header.clone());
        tmp.len()
    };
    let target_len = 1200usize;
    let total_after_length = target_len - header_bytes_without_len;
    let payload_len = total_after_length - pn_len.get() - 16;
    header = LongPacketHeader::initial_for(
        V2,
        *dcid,
        *scid,
        token_len_width,
        Bytes::copy_from_slice(token),
        pn_len,
        VarIntField::new(
            VarInt::try_from(total_after_length).unwrap(),
            VarIntWidth::Two,
        )
        .unwrap(),
    )
    .unwrap();
    let pn_offset = header.packet_number_offset();

    let mut packet = Vec::with_capacity(target_len);
    write_long_packet_header(&mut packet, header);
    packet.extend_from_slice(truncated.as_bytes());
    let header_len = packet.len();
    write_padding_run(
        &mut packet,
        PaddingRun::new(NonZeroUsize::new(payload_len).unwrap()),
    );
    packet.resize(packet.len() + 16, 0);
    packet_key.seal(pn, &mut packet, header_len).unwrap();
    header_key.apply(&mut packet, pn_offset).unwrap();
    assert!(packet.len() >= 1200);
    Bytes::from(packet)
}

fn open_v2_initial_close(
    datagram: &[u8],
    client_dcid: &ConnectionId,
) -> (Version, TransportErrorCode) {
    let mut input = datagram;
    let header = read_long_header(&mut input).unwrap();
    let version = header.version();
    let packet = read_long_packet_for(&mut input, header, &V2).unwrap();
    assert_eq!(packet.packet_type(), LongPacketType::Initial);
    let TypeFields::Initial { bounds, .. } = packet.fields() else {
        panic!("expected Initial");
    };
    let pn_offset = bounds.packet_number_offset();
    let payload_end = bounds.end();

    let secrets = V2.initial_secrets(&AwsLcBackend, client_dcid).unwrap();
    let packet_key = <V2 as sakuya_packet_protection_v1::version::VersionProtection<
        AwsLcBackend,
    >>::PacketKey::derive(V2, &AwsLcBackend, INITIAL_AEAD, &secrets.server)
    .unwrap();
    let header_key = <V2 as sakuya_packet_protection_v1::version::VersionProtection<
        AwsLcBackend,
    >>::HeaderKey::derive(V2, &AwsLcBackend, INITIAL_AEAD, &secrets.server)
    .unwrap();

    let mut packet_buf = datagram[..payload_end].to_vec();
    let truncated = header_key.remove(&mut packet_buf, pn_offset).unwrap();
    let pn = truncated.decode(None);
    let header_len = pn_offset + truncated.encoded_len().get();
    let plaintext = packet_key
        .open(pn, &mut packet_buf, header_len)
        .expect("V2 Initial packet decrypts with V2 server Initial key");
    let frames = Frames::new(
        &*plaintext,
        PhantomData::<List![sakuya_connection::v1::Part]>,
    );
    for frame in frames {
        if let FrameRun::ConnectionClose(close) = frame.unwrap().extract()
            && let CloseErrorCode::Transport { code, .. } = close.error_code()
        {
            return (version, code.get());
        }
    }
    panic!("no transport CONNECTION_CLOSE frame found in V2 Initial close");
}

#[test]
fn stateless_retry_works_for_pure_v2_and_compatible_v1_to_v2() {
    run(async {
        // 1) Pure V2 stateless Retry.
        let mut s_v2_cfg = server_plan!(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![
                VersionNegotiationServerConfig::new(base_v1_config!(None), OnlyV2ServerArgs,)
                    .with_route_versions([V2_VERSION])
            ],
            aead_tokens(),
            TestRetryPolicy::ForceUnlessValidated,
        );
        s_v2_cfg.routing.offered_versions = vec![V2_VERSION];
        let server_v2 =
            spawn_server::<UdpV2, ServerOnlyV2>(s_v2_cfg, BindingDeclarations::default());
        let mut incoming_v2 = server_v2.attempts;

        let c_v2_cfg = Configured::new(
            ClientStarts::new(),
            ClientConfig::new(
                client_conn_capacities(),
                thresholds(),
                list![VersionNegotiationClientConfig::new(
                    base_v1_config!(None),
                    v2_only_client_args(),
                )],
                WatchedAddressTokens::new(),
                ContinueOnRetry,
            )
            .unwrap(),
        );
        let (client_v2, h_v2, c_v2_config, c_v2_drv) =
            spawn_client::<UdpV1V2, ClientCompat>(c_v2_cfg);
        let out_v2 = within("v2 connect", h_v2.connect_link(server_v2.address))
            .await
            .unwrap()
            .configure::<ClientCompat>(
                c_v2_config.clone(),
                ServerTarget::from_host_name("example.com").unwrap(),
            );
        let (c_v2_conn, c_v2_task) =
            drive_connection!(out_v2.start().unwrap(), client_tls!(c_v2_config));

        // The admission service answers Retry before publishing a receiver.
        // The first registration already carries `ReturnedToken::Retry`.
        let input_v2 = within("v2 retried incoming", incoming_v2.recv())
            .await
            .expect("server ended before incoming arrived");
        let input_v2 = within("the first Initial", input_v2.initial_arrived())
            .await
            .unwrap();
        assert_eq!(input_v2.facts().version, V2_VERSION);
        assert!(matches!(
            input_v2.facts().token,
            ReturnedToken::Retry { .. }
        ));
        let (s_v2_conn, s_v2_task) = drive_connection!(
            input_v2
                .start::<ServerOnlyV2>(server_v2.connection.clone())
                .unwrap(),
            server_tls!(server_v2.connection)
        );

        exchange_bidi_streams!(&c_v2_conn, &s_v2_conn);

        c_v2_conn.close(AppClose(20));
        within("c_v2 closed", c_v2_conn.closed()).await;
        within("s_v2 closed", s_v2_conn.closed()).await;
        within("c_v2 task", c_v2_task).await.unwrap();
        within("s_v2 task", s_v2_task).await.unwrap();
        drop(incoming_v2);
        server_v2.endpoint.close();
        client_v2.close();
        within("s_v2 service", server_v2.service).await.unwrap();
        within("s_v2 drv", server_v2.driver).await.unwrap();
        within("c_v2 drv", c_v2_drv).await.unwrap();

        // 2) Compatible v1 -> v2 stateless Retry (Retry signed with V1, then upgraded to V2).
        let mut s_cmp_cfg = server_plan!(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![
                VersionNegotiationServerConfig::new(
                    base_v1_config!(None),
                    CompatibleV1V2ServerArgs::new(vec![V1OrV2::V2, V1OrV2::V1]).unwrap(),
                )
                .with_route_versions([V2_VERSION, V1_VERSION])
            ],
            aead_tokens(),
            TestRetryPolicy::ForceUnlessValidated,
        );
        s_cmp_cfg.routing.offered_versions = vec![V2_VERSION, V1_VERSION];
        let server_cmp =
            spawn_server::<UdpV1V2, ServerCompat>(s_cmp_cfg, BindingDeclarations::default());
        let mut incoming_cmp = server_cmp.attempts;

        let c_cmp_log = ObservedEventsLog::new_handle();
        let c_cmp_cfg = Configured::new(
            ClientStarts::new(),
            ClientConfig::new(
                client_conn_capacities(),
                thresholds(),
                list![VersionNegotiationClientConfig::new(
                    base_v1_config!(Some(Arc::clone(&c_cmp_log))),
                    CompatibleV1V2ClientArgs::new(V1OrV2::V1, vec![V1OrV2::V1, V1OrV2::V2])
                        .unwrap(),
                )],
                WatchedAddressTokens::new(),
                ContinueOnRetry,
            )
            .unwrap(),
        );
        let (client_cmp, h_cmp, c_cmp_config, c_cmp_drv) =
            spawn_client::<UdpV1V2, ClientCompat>(c_cmp_cfg);
        let out_cmp = within("compat connect", h_cmp.connect_link(server_cmp.address))
            .await
            .unwrap()
            .configure::<ClientCompat>(
                c_cmp_config.clone(),
                ServerTarget::from_host_name("example.com").unwrap(),
            );
        let (c_cmp_conn, c_cmp_task) =
            drive_connection!(out_cmp.start().unwrap(), client_tls!(c_cmp_config));

        let input_cmp = within("compat retried incoming", incoming_cmp.recv())
            .await
            .expect("server ended before incoming arrived");
        let input_cmp = within("the first Initial", input_cmp.initial_arrived())
            .await
            .unwrap();
        assert_eq!(input_cmp.facts().version, V1_VERSION);
        assert!(matches!(
            input_cmp.facts().token,
            ReturnedToken::Retry { .. }
        ));
        let (s_cmp_conn, s_cmp_task) = drive_connection!(
            input_cmp
                .start::<ServerCompat>(server_cmp.connection.clone())
                .unwrap(),
            server_tls!(server_cmp.connection)
        );

        exchange_bidi_streams!(&c_cmp_conn, &s_cmp_conn);
        {
            let log = c_cmp_log.lock().unwrap();
            let server_vi = log.remote_vi.last().unwrap().as_ref().unwrap();
            assert_eq!(server_vi.chosen_version(), V2_VERSION);
        }

        c_cmp_conn.close(AppClose(21));
        within("c_cmp closed", c_cmp_conn.closed()).await;
        within("s_cmp closed", s_cmp_conn.closed()).await;
        within("c_cmp task", c_cmp_task).await.unwrap();
        within("s_cmp task", s_cmp_task).await.unwrap();
        drop(incoming_cmp);
        server_cmp.endpoint.close();
        client_cmp.close();
        within("s_cmp service", server_cmp.service).await.unwrap();
        within("s_cmp drv", server_cmp.driver).await.unwrap();
        within("c_cmp drv", c_cmp_drv).await.unwrap();
    });
}

enum LateWait {
    Initial,
    ClientHello,
}

#[test]
fn tampered_v2_retry_token_gets_v2_initial_invalid_token_close() {
    check_v2_invalid_token_close(None);
}

#[test]
fn a_late_v2_initial_returns_the_waiting_input_and_an_invalid_token_close() {
    check_v2_invalid_token_close(Some(LateWait::Initial));
}

#[test]
fn a_late_v2_initial_returns_the_prereading_input_and_an_invalid_token_close() {
    check_v2_invalid_token_close(Some(LateWait::ClientHello));
}

fn check_v2_invalid_token_close(late: Option<LateWait>) {
    use super::security_regressions::build_unencrypted_long_packet;
    use futures_util::FutureExt as _;
    use sakuya_endpoint_v1::incoming::{InitialArrivedError, InitialInputError};

    run(async {
        let mut s_cfg = server_plan!(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![
                VersionNegotiationServerConfig::new(base_v1_config!(None), OnlyV2ServerArgs,)
                    .with_route_versions([V2_VERSION])
            ],
            aead_tokens(),
            TestRetryPolicy::ForceUnlessValidated,
        );
        s_cfg.routing.offered_versions = vec![V2_VERSION];
        let server = spawn_server::<UdpV2, ServerOnlyV2>(s_cfg, BindingDeclarations::default());
        let mut incoming = server.attempts;

        let peer_sock = bind();
        let peer_link = within("peer link", peer_sock.connect(server.address))
            .await
            .unwrap();

        // 1) Send a bare V2 Initial to receive a genuine V2 Retry token.
        let orig_dcid = ConnectionId::new(&[0xaa; 8]).unwrap();
        let scid = ConnectionId::new(&[0xbb; 4]).unwrap();
        let probe = build_v2_initial_with_token(&orig_dcid, &scid, &[]);
        {
            let mut chk = &probe[..];
            let hdr = read_long_header(&mut chk).unwrap();
            let pkt = read_long_packet_for(&mut chk, hdr, &V2).unwrap();
            assert_eq!(pkt.packet_type(), LongPacketType::Initial);
        }
        let batch = [sakuya_link::OutgoingDatagram {
            payload: &probe,
            ecn: sakuya_link::EcnMarking::NotEct,
        }];
        within("send probe", sakuya_link::Link::send(&peer_link, &batch))
            .await
            .unwrap();

        let retry_dgram = within("recv v2 retry", sakuya_link::Link::recv(&peer_link))
            .await
            .unwrap();
        let mut input = retry_dgram.payload().as_ref();
        let retry_hdr = read_long_header(&mut input).unwrap();
        assert_eq!(retry_hdr.version(), V2_VERSION);
        let retry_pkt = read_long_packet_for(&mut input, retry_hdr, &V2).unwrap();
        assert_eq!(retry_pkt.packet_type(), LongPacketType::Retry);
        let retry_scid = *retry_pkt.scid();
        let TypeFields::Retry { token, .. } = retry_pkt.fields() else {
            panic!("expected Retry");
        };

        // With 0-RTT first, the application holds the registration before
        // the Initial arrives. Otherwise the server answers it directly.
        let waiting = if let Some(wait) = late {
            let early = build_unencrypted_long_packet(V2, false, retry_scid, scid, 120);
            let batch = [sakuya_link::OutgoingDatagram {
                payload: &early,
                ecn: sakuya_link::EcnMarking::NotEct,
            }];
            within("send v2 0-RTT", sakuya_link::Link::send(&peer_link, &batch))
                .await
                .unwrap();
            let input = within("v2 0-RTT incoming", incoming.recv())
                .await
                .expect("server ended before incoming arrived");
            assert!(input.facts().born_from_zero_rtt);
            assert_eq!(input.facts().version, V2_VERSION);
            Some((wait, input))
        } else {
            None
        };

        // 2) Flip a byte inside the Retry token and resend V2 Initial.
        let mut tampered_token = token.to_vec();
        let last = tampered_token.len() - 1;
        tampered_token[last] ^= 0xff;
        let bad_initial = build_v2_initial_with_token(&retry_scid, &scid, &tampered_token);
        let batch2 = [sakuya_link::OutgoingDatagram {
            payload: &bad_initial,
            ecn: sakuya_link::EcnMarking::NotEct,
        }];
        within(
            "send bad initial",
            sakuya_link::Link::send(&peer_link, &batch2),
        )
        .await
        .unwrap();

        if let Some((wait, input)) = waiting {
            let facts = input.facts().clone();
            let (input, response) = match wait {
                LateWait::Initial => {
                    let Err(InitialArrivedError {
                        input,
                        source: InitialInputError::InvalidRetryToken { response },
                    }) = within("late v2 Initial", input.initial_arrived()).await
                    else {
                        panic!(
                            "waiting for Initial must return the registered input and its response"
                        );
                    };
                    (input, response)
                }
                LateWait::ClientHello => {
                    // A bad late Initial must fail before TLS sees any bytes.
                    let preread = async {
                        match input.initial_arrived().await {
                            Ok(ready) => Ok(ready
                                .receive::<ServerOnlyV2>(receive_settings())
                                .read_client_hello(MessageLimits::default())
                                .await),
                            Err(error) => Err(error),
                        }
                    };
                    let Err(InitialArrivedError {
                        input,
                        source: InitialInputError::InvalidRetryToken { response },
                    }) = within("v2 preread", preread).await
                    else {
                        panic!("waiting for ClientHello must return the registration and response");
                    };
                    (input, response)
                }
            };
            assert_eq!(input.facts(), &facts);

            // The response can outlive the incoming connection. First
            // receive the matching Initial with the original Retry token.
            let correct = build_v2_initial_with_token(&retry_scid, &scid, token);
            let batch = [sakuya_link::OutgoingDatagram {
                payload: &correct,
                ecn: sakuya_link::EcnMarking::NotEct,
            }];
            within(
                "send corrected v2 Initial",
                sakuya_link::Link::send(&peer_link, &batch),
            )
            .await
            .unwrap();
            let input = within(
                "the same registration takes the corrected Initial",
                input.initial_arrived(),
            )
            .await
            .unwrap();
            assert!(input.facts().born_from_zero_rtt);
            assert_eq!(input.facts().version, V2_VERSION);
            assert_eq!(
                input.facts().token,
                ReturnedToken::Retry {
                    original_dcid: orig_dcid,
                    retry_scid
                }
            );
            drop(input);
            assert!(
                sakuya_link::Link::recv(&peer_link).now_or_never().is_none(),
                "the application has not sent the returned close yet"
            );
            within("send the returned v2 close", response.send())
                .await
                .unwrap();
        }

        let close_dgram = within(
            "recv v2 INVALID_TOKEN close",
            sakuya_link::Link::recv(&peer_link),
        )
        .await
        .unwrap();
        let (close_version, close_code) =
            open_v2_initial_close(close_dgram.payload().as_ref(), &retry_scid);
        assert_eq!(close_version, V2_VERSION);
        assert_eq!(close_code, TransportErrorCode::INVALID_TOKEN);

        drop(incoming);
        server.endpoint.close();
        within("server service", server.service).await.unwrap();
        within("server driver", server.driver).await.unwrap();
    });
}

#[test]
fn pure_v2_read_client_hello_and_refuse_returns_v2_connection_refused() {
    run(async {
        let mut s_cfg = server_plan!(
            ServerStarts::new(false),
            server_conn_capacities(),
            thresholds(),
            list![
                VersionNegotiationServerConfig::new(base_v1_config!(None), OnlyV2ServerArgs,)
                    .with_route_versions([V2_VERSION])
            ],
            aead_tokens(),
            TestRetryPolicy::Never,
        );
        s_cfg.routing.offered_versions = vec![V2_VERSION];
        let server = spawn_server::<UdpV2, ServerOnlyV2>(s_cfg, BindingDeclarations::default());
        let mut incoming = server.attempts;

        let c_log = ObservedEventsLog::new_handle();
        let c_cfg = Configured::new(
            ClientStarts::new(),
            ClientConfig::new(
                client_conn_capacities(),
                thresholds(),
                list![VersionNegotiationClientConfig::new(
                    base_v1_config!(Some(Arc::clone(&c_log))),
                    v2_only_client_args(),
                )],
                WatchedAddressTokens::new(),
                ContinueOnRetry,
            )
            .unwrap(),
        );
        let (client, h_client, client_config, client_driver) =
            spawn_client::<UdpV1V2, ClientCompat>(c_cfg);
        let outgoing = within("v2 connect", h_client.connect_link(server.address))
            .await
            .unwrap()
            .configure::<ClientCompat>(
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
        assert_eq!(input.facts().version, V2_VERSION);
        let input = input.receive::<ServerOnlyV2>(receive_settings());
        let input = within(
            "read_client_hello",
            input.read_client_hello(MessageLimits::default()),
        )
        .await
        .expect("read_client_hello succeeds on v2 Initial");
        let hello = input.first_client_hello().unwrap();
        assert_eq!(
            hello
                .client_hello()
                .server_name()
                .map(|s| s.host_name().as_ref()),
            Some(&b"example.com"[..])
        );
        let has_h3 = hello
            .client_hello()
            .application_layer_protocol_negotiation()
            .is_some_and(|list| list.names().iter().any(|p| p.name().as_ref() == b"h3"));
        assert!(has_h3, "expected ALPN h3 in ClientHello");

        within(
            "refuse v2",
            input.refuse(TransportImmediateClose {
                code: TransportErrorCode::CONNECTION_REFUSED,
                frame_type: None,
                reason_phrase: Bytes::from_static(b"v2 refused"),
            }),
        )
        .await
        .unwrap();

        let reason = within("client closed with refusal", c_conn.closed()).await;
        assert!(
            matches!(
                reason,
                CloseReason::Peer(ImmediateClose::Transport(ref t))
                    if t.code == TransportErrorCode::CONNECTION_REFUSED
            ),
            "expected CONNECTION_REFUSED, got {reason:?}"
        );
        {
            let log = c_log.lock().unwrap();
            assert!(
                log.received_long_packets
                    .iter()
                    .any(|packet| packet.level == EncryptionLevel::Initial
                        && packet.version == V2_VERSION),
                "refusal must arrive as V2 Initial: {:?}",
                log.received_long_packets
            );
        }

        within("client task", c_task).await.unwrap();
        drop(incoming);
        server.endpoint.close();
        client.close();
        within("server service", server.service).await.unwrap();
        within("server driver", server.driver).await.unwrap();
        within("client driver", client_driver).await.unwrap();
    });
}
