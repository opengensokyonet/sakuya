use sakuya_connection::{
    prelude::*,
    v1::events::{CloseTrigger, ConnectionState, EventInitiator, KeyChange},
};
use sakuya_wire_v1::header::VERSION;

use super::*;
use common::events::Recorded;

#[test]
fn first_poll_reports_start_before_any_packet_events() {
    with_native_drivers(
        ServerFirstFlight::Read,
        1,
        |_, _, _, _, server, _, _, outer| {
            assert!(events::recorded(Role::Server).is_empty());
            assert!(outer.poll(server).is_pending());

            let start = [
                Recorded::Started,
                Recorded::State(ConnectionState::Attempted),
                Recorded::Version(VERSION),
                Recorded::KeyUpdated(KeyChange {
                    level: EncryptionLevel::Initial,
                    sender: Role::Client,
                    key_phase: None,
                    trigger: None,
                }),
                Recorded::KeyUpdated(KeyChange {
                    level: EncryptionLevel::Initial,
                    sender: Role::Server,
                    key_phase: None,
                    trigger: None,
                }),
            ];
            let recorded = events::recorded(Role::Server);
            assert!(
                recorded.starts_with(&start),
                "start events must precede the preread and outgoing packets: {recorded:?}"
            );
            assert!(
                recorded[start.len()..]
                    .iter()
                    .any(|event| matches!(event, Recorded::Received { .. })),
                "the first poll reported the preread packet: {recorded:?}"
            );

            assert!(outer.poll(server).is_pending());
            assert_eq!(
                events::recorded(Role::Server)
                    .iter()
                    .filter(|event| **event == Recorded::Started)
                    .count(),
                1
            );
        },
    );
}

#[test]
fn closing_before_the_first_poll_precedes_processing_the_first_flight() {
    with_native_drivers(
        ServerFirstFlight::Read,
        1,
        |_, _, _, _, server, _, _, outer| {
            sakuya_test_support::connection_driver::application_close::close(
                server,
                common::AppClose(7),
            );
            assert!(events::recorded(Role::Server).is_empty());
            let _ = outer.poll(server);
            let recorded = events::recorded(Role::Server);
            assert_eq!(recorded.first(), Some(&Recorded::Started));
            let close = recorded
                .iter()
                .position(|event| matches!(event, Recorded::Closed { .. }))
                .expect("the application closed the connection");
            assert!(
                !recorded[..close]
                    .iter()
                    .any(|event| matches!(event, Recorded::Received { .. })),
                "the application closed before the first poll: {recorded:?}",
            );
        },
    );
}

#[test]
fn dropping_before_first_poll_reports_no_connection_events() {
    with_native_drivers(
        ServerFirstFlight::Read,
        1,
        |_, _, _, _, server, _, _, outer| {
            assert!(events::recorded(Role::Server).is_empty());

            drop_driving(server);

            assert!(events::recorded(Role::Server).is_empty());
            assert!(outer.poll(server).is_ready());
            assert!(events::recorded(Role::Server).is_empty());
        },
    );
}

#[test]
fn dropping_after_first_poll_reports_the_abort_once() {
    with_native_drivers(
        ServerFirstFlight::Read,
        1,
        |_, _, _, _, server, _, _, outer| {
            assert!(outer.poll(server).is_pending());
            let before_drop = events::recorded(Role::Server).len();

            drop_driving(server);

            let recorded = events::recorded(Role::Server);
            assert_eq!(
                &recorded[before_drop..],
                &[
                    Recorded::Closed {
                        initiator: EventInitiator::Local,
                        trigger: CloseTrigger::Aborted,
                    },
                    Recorded::State(ConnectionState::Closed),
                ]
            );
            assert!(outer.poll(server).is_ready());
            assert_eq!(events::recorded(Role::Server), recorded);
        },
    );
}

#[test]
fn a_sealed_close_keeps_receiving_keys_and_draining_releases_both_halves() {
    use std::time::Duration;

    use sakuya_connection::kind::BeforeDraining;

    with_native_handshake_drivers(|client, co, _, _, server, sr, sl, so| {
        sakuya_test_support::connection_driver::application_close::close(
            client,
            common::AppClose(5),
        );
        poll_and_deliver(co, client, sr, sl);

        let (sends, receives) = client
            .operate(&KeyAddress::<ClientRoot, ClientRoot>::here(), |view| {
                let keys = ViewField::<OneRttKeys<AwsLcBackend, Duration>>::into_field(view);
                (keys.send().is_some(), keys.receive().is_some())
            })
            .unwrap()
            .expect("the client remains in the closing period");
        assert_eq!((sends, receives), (false, true));

        assert!(so.poll(server).is_pending());
        let (sends, receives) = server
            .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
                let keys = ViewField::<OneRttKeys<AwsLcBackend, Duration>>::into_field(view);
                (keys.send().is_some(), keys.receive().is_some())
            })
            .unwrap()
            .expect("the server remains in the draining period");
        assert_eq!((sends, receives), (false, false));
        let sending = KeyAddress::<ServerRoot, ServerRoot>::child::<
            BeforeDraining<ServerChoices, Parts>,
            _,
        >(());
        assert!(server.operate(&sending, |_| ()).unwrap().is_none());
        let recorded = events::recorded(Role::Server);
        for sender in [Role::Client, Role::Server] {
            assert!(recorded.iter().any(|event| matches!(event,
                Recorded::KeyDiscarded(key) if key.level == EncryptionLevel::OneRtt && key.sender == sender
            )));
        }
    });
}

#[test]
fn a_probe_timeout_reports_recovery_metrics_without_an_ack() {
    use std::time::Duration;

    use nitori_driver_timer::TimerTable;
    use sakuya_connection::kind::Recovery;
    use v1::pto::ProbeTimeout;

    with_native_drivers(
        ServerFirstFlight::Datagrams,
        1,
        |client, outer, _, link, _, _, _, _| {
            let recovery = LogicalPath::<ClientChoices, Parts>::below(
                SoleLogicalPath,
                KeyAddress::below::<LinkPath<ClientChoices, Parts>, _, _>(
                    link.clone(),
                    KeyAddress::child::<Recovery<ClientChoices, Parts>, _>(()),
                ),
            );
            let deadline = client
                .operate(&recovery, |view| {
                    let waker = ViewField::<ProbeTimeout<Duration>>::waker(&view);
                    ViewField::<TimerTable<TestClock, ConnectionPriority>>::field(&view)
                        .get(&waker)
                        .expect("the first flight armed a PTO")
                })
                .unwrap()
                .expect("the client has a recovery layer");
            let before = events::recorded(Role::Client).len();
            // Leave the server unpolled, so no ACK can reach the client.
            advance_to(deadline);
            assert!(outer.poll(client).is_pending());
            assert!(
                events::recorded(Role::Client)[before..]
                    .iter()
                    .any(|event| matches!(event, Recorded::Metrics { .. }))
            );
        },
    );
}

#[test]
fn server_ticket_issue_failure_keeps_connection_open() {
    use std::sync::Arc;

    use kasen_handshake::{
        message::new_session_ticket::TicketLifetime, server::ticket::ZeroRttOnceTicketTable,
    };
    use nitori_io::{ChunkSegment, ReadChunkHostExt as _, calls::WriteAllHostExt as _};
    use sakuya_connection::{
        shared::SharedConnection,
        v1::{
            application_handles::{
                connection::ConnectionHandle,
                established_layer::{AcceptStreams, OpenStreams},
                stream::CloseStream,
            },
            close::CloseReasonRecord,
        },
    };
    use sakuya_test_support::driving::SharedStart;

    let clock = tls_clock();
    let full_tickets = ZeroRttOnceTicketTable::new(
        AwsLcBackend,
        Arc::clone(&clock),
        1,
        TicketLifetime::new(3600).unwrap(),
        true,
        0,
    );
    let mut drivers = native_drivers(
        ServerFirstFlight::Datagrams,
        client_configuration(&clock, 1),
        server_configuration_with_tickets(&clock, full_tickets),
        None,
    );
    drivers.run_handshake();
    let NativeDrivers {
        client,
        client_outer: co,
        client_routing: cr,
        client_link: cl,
        mut server,
        server_routing: sr,
        server_link: sl,
        server_outer: so,
    } = drivers;
    poll_and_deliver(&so, &mut server, &cr, &cl);

    let recorded = events::recorded(Role::Server);
    assert!(
        !recorded
            .iter()
            .any(|event| matches!(event, Recorded::Closed { .. })),
        "server must stay open after non-fatal ticket failure: {recorded:?}"
    );
    let server_closed = server
        .operate(&KeyAddress::<ServerRoot, ServerRoot>::here(), |view| {
            ViewField::<CloseReasonRecord<v1::CloseCauseOf<ServerChoices, Parts>>>::into_field(view)
                .is_written()
        })
        .unwrap()
        .expect("server root lives");
    assert!(!server_closed);

    // the driving futures are kept: dropping one ends its connection
    let SharedStart {
        connection: client_shared,
        driver: _client_driving,
    } = client.into_shared();
    let SharedStart {
        connection: server_shared,
        driver: _server_driving,
    } = server.into_shared();
    let client_handle = ConnectionHandle::new(client_shared.clone());
    let server_handle = ConnectionHandle::new(server_shared.clone());
    let Poll::Ready(Ok(client_layer)) = poll_now(client_handle.established()) else {
        panic!("client established");
    };
    let Poll::Ready(Ok(server_layer)) = poll_now(server_handle.established()) else {
        panic!("server established");
    };

    let (mut c_writer, mut c_reader) = client_layer.try_open_bi().expect("open bi stream");
    ready(c_writer.write_all_unpin(Bytes::from_static(b"ping"), ())).expect("write ping");
    c_writer.close().expect("close client send");

    let mut accepted = None;
    let mut server_rx = Vec::new();
    let mut client_rx = Vec::new();
    let mut server_replied = false;
    for tick in 0..50 {
        advance_to(common::now() + ms(1 + tick));
        client_shared.with(|c| poll_and_deliver(&co, c, &sr, &sl));
        server_shared.with(|s| poll_and_deliver(&so, s, &cr, &cl));
        if accepted.is_none()
            && let Poll::Ready(Ok(stream)) = poll_now(server_layer.accept_bi())
        {
            accepted = Some(stream);
        }
        if let Some((s_writer, s_reader)) = &mut accepted
            && !server_replied
        {
            while let Poll::Ready(Ok(Some(ChunkSegment { chunk, .. }))) =
                poll_now(s_reader.read_chunk_unpin(NonZeroUsize::new(16).unwrap()))
            {
                server_rx.extend_from_slice(&chunk);
            }
            if server_rx == b"ping" {
                ready(s_writer.write_all_unpin(Bytes::from_static(b"pong"), ()))
                    .expect("write pong");
                s_writer.close().expect("close server send");
                server_replied = true;
            }
        }
        while let Poll::Ready(Ok(Some(ChunkSegment { chunk, .. }))) =
            poll_now(c_reader.read_chunk_unpin(NonZeroUsize::new(16).unwrap()))
        {
            client_rx.extend_from_slice(&chunk);
        }
        if server_replied && client_rx == b"pong" {
            return;
        }
    }
    panic!(
        "application data exchange did not complete: server_rx={server_rx:?} client_rx={client_rx:?}"
    );
}

fn early_data_tickets(clock: &TlsClock) -> (ClientTickets, ServerTickets) {
    use kasen_handshake::client::{ServerTarget, ticket::ClientTicketStore as _};

    let client_store = client_tickets(clock);
    let server_store = server_tickets(clock);

    with_native_drivers_with_configurations(
        ServerFirstFlight::Datagrams,
        client_configuration_with_tickets(clock, 1, client_store.clone()),
        server_configuration_with_tickets(clock, server_store.clone()),
        None,
        |client, co, cr, cl, server, sr, sl, so| {
            run_native_handshake(client, co, cr, cl, server, sr, sl, so);
            let target = ServerTarget::from_host_name("example.com").unwrap();
            let scope = sakuya_connection::v1::advancing::version_resumption_scope(
                sakuya_wire_v1::header::VERSION,
            );
            for tick in 0..50 {
                if let Some(ticket) = client_store.take(&target, &scope) {
                    client_store.store(&target, &scope, ticket);
                    break;
                }
                advance_to(common::now() + ms(1 + tick));
                poll_and_deliver(so, server, cr, cl);
                poll_and_deliver(co, client, sr, sl);
            }
        },
    );
    (client_store, server_store)
}

#[cfg(feature = "test-util")]
#[test]
fn rejection_releases_zero_rtt_while_the_link_holds_the_stream_packet() {
    use std::time::Duration;

    use kasen_handshake::client::checks::encrypted_extensions::EarlyDataOutcome;
    use nitori_io::calls::WriteAllHostExt as _;
    use sakuya_connection::{
        kind::Recovery,
        v1::{
            application_handles::connection::ConnectionHandle,
            loss_detection::RecoveryLossDetection, recovery::LinkPathCongestionState,
        },
    };

    let clock = tls_clock();
    let (tickets, _) = early_data_tickets(&clock);
    // The new server has no copy of the ticket and rejects early data.
    let mut pair = native_drivers(
        ServerFirstFlight::Datagrams,
        client_configuration_with_tickets(&clock, 1, tickets),
        server_configuration(&clock),
        None,
    );
    let recovery = LogicalPath::<ClientChoices, Parts>::below(
        SoleLogicalPath,
        KeyAddress::below::<LinkPath<ClientChoices, Parts>, _, _>(
            pair.client_link.clone(),
            KeyAddress::child::<Recovery<ClientChoices, Parts>, _>(()),
        ),
    );
    let mut client = pair.client.into_shared();
    let handle = ConnectionHandle::new(client.connection.clone());
    let layer = ready(handle.early())
        .unwrap()
        .expect("the client offers 0-RTT");
    let (mut writer, _reader) = layer.try_open_bi().unwrap();
    ready(writer.write_all_unpin(Bytes::from_static(b"early"), ())).unwrap();
    writer.close().unwrap();

    // Only the held batch can count in flight outside loss detection.
    let held_bytes = || {
        client
            .connection
            .borrow_mut()
            .operate(&recovery, |view| {
                let list_pat![flight, losses] = view.into_fields::<List![
                    LinkPathCongestionState<Duration>,
                    RecoveryLossDetection<ClientChoices, Parts>,
                ]>();
                let accepted: usize = losses
                    .0
                    .iter()
                    .flat_map(|(_, space)| space.outstanding())
                    .filter_map(|packet| packet.in_flight.as_ref())
                    .map(|charge| charge.bytes)
                    .sum();
                flight.bytes_in_flight() - accepted
            })
            .unwrap()
            .unwrap()
    };
    common::watch_next_held_batch();
    common::plan_sends([common::SendOutcome::Hold(usize::MAX)]);
    advance_to(ms(1));
    assert!(pair.client_outer.poll(&mut client.driver).is_pending());
    let batch = common::take_held_batch();
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0][0] & 0xf0, 0xd0);
    assert_eq!(held_bytes(), batch[0].len());

    for _ in 0..50 {
        advance_to(common::now() + ms(1));
        poll_and_deliver(
            &pair.server_outer,
            &mut pair.server,
            &pair.client_routing,
            &pair.client_link,
        );
        assert!(pair.client_outer.poll(&mut client.driver).is_pending());
        if let Poll::Ready(result) = poll_now(handle.handshake_completed()) {
            assert_eq!(result.unwrap().early_data, EarlyDataOutcome::Rejected);
            assert_eq!(held_bytes(), 0);
            common::release_held_send();
            assert!(pair.client_outer.poll(&mut client.driver).is_pending());
            assert_eq!(held_bytes(), 0);
            return;
        }
    }
    panic!("the client did not complete the handshake");
}

#[test]
fn client_discards_zero_rtt_keys_on_hello_retry_request_before_server_finished() {
    use std::sync::Arc;

    use kasen_handshake::{
        cipher_suite::CipherSuite,
        client::checks::encrypted_extensions::EarlyDataOutcome,
        server::{
            choice::{GroupPreference, PreferenceTable},
            handshake::{ServerHandshakeConfiguration, ServerHandshakeSettings},
            identity::CertifiedKey,
            layers::PassThroughLayers,
            peer::NoCertificateRequest,
            targets::SniTargets,
        },
    };
    use nitori_crypto::NamedGroup;
    use sakuya_connection::v1::keys::ZeroRttSending;

    let clock = tls_clock();
    let (client_store, server_store) = early_data_tickets(&clock);

    // Second handshake: server requires SECP256R1 while client's first flight offers X25519 -> HRR.
    let mut targets = SniTargets::new();
    targets.insert("example.com", "web", vec![h3()]);
    let hrr_server = ServerConfiguration(ServerHandshakeConfiguration {
        backend: AwsLcBackend,
        choice: PreferenceTable::new(
            vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_256_GCM_SHA384,
            ],
            vec![NamedGroup::SECP256R1],
            GroupPreference::KeyShareFirst,
        ),
        tickets: server_store,
        layers: PassThroughLayers,
        targets,
        identity: CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap(),
        peer: NoCertificateRequest,
        clock: Arc::clone(&clock),
        key_log: (),
        ticket_issue_failures: (),
        protocol_configuration: (),
        settings: ServerHandshakeSettings::default(),
    });

    with_native_drivers_with_configurations(
        ServerFirstFlight::Datagrams,
        client_configuration_with_tickets(&clock, 1, client_store),
        hrr_server,
        None,
        |client, co, cr, cl, server, sr, sl, so| {
            // Client already wrote ClientHello and opened 0-RTT sending keys.
            let open_before_hrr = client
                .operate(&KeyAddress::<ClientRoot, ClientRoot>::here(), |view| {
                    matches!(
                        ViewField::<ZeroRttSending<AwsLcBackend>>::into_field(view),
                        ZeroRttSending::Open(_)
                    )
                })
                .unwrap()
                .expect("client root lives");
            assert!(open_before_hrr, "client should have opened 0-RTT keys");

            // Server sends HelloRetryRequest only.
            poll_and_deliver(so, server, cr, cl);
            // Client reads HRR (before ServerHello/EncryptedExtensions/ServerFinished exist).
            assert!(co.poll(client).is_pending());

            let closed_on_hrr = client
                .operate(&KeyAddress::<ClientRoot, ClientRoot>::here(), |view| {
                    matches!(
                        ViewField::<ZeroRttSending<AwsLcBackend>>::into_field(view),
                        ZeroRttSending::Closed
                    )
                })
                .unwrap()
                .expect("client root lives");
            assert!(
                closed_on_hrr,
                "0-RTT sending keys must close immediately on HelloRetryRequest"
            );
            let client_events = events::recorded(Role::Client);
            assert!(
                client_events.contains(&Recorded::KeyDiscarded(KeyChange {
                    level: EncryptionLevel::ZeroRtt,
                    sender: Role::Client,
                    key_phase: None,
                    trigger: None,
                })),
                "expected ZeroRtt key_discarded on HRR: {client_events:?}"
            );
            assert!(
                !client_events.contains(&Recorded::State(ConnectionState::HandshakeComplete)),
                "handshake must not be complete on HRR: {client_events:?}"
            );

            // Finish the retried handshake cleanly and confirm 0-RTT was rejected.
            let _ = common::take_sent();
            poll_and_deliver(co, client, sr, sl);
            run_native_handshake(client, co, cr, cl, server, sr, sl, so);

            use sakuya_connection::{
                shared::SharedConnection, v1::application_handles::connection::ConnectionHandle,
            };
            use std::{cell::RefCell, rc::Rc};

            struct ClientShared<'a>(&'a Rc<RefCell<&'a mut ConnectionDriver<ClientDriver>>>);

            impl Clone for ClientShared<'_> {
                fn clone(&self) -> Self {
                    Self(self.0)
                }
            }

            impl<'a> SharedConnection for ClientShared<'a> {
                type Composition = ClientDriver;
                fn with<R>(&self, op: impl FnOnce(&mut ConnectionDriver<ClientDriver>) -> R) -> R {
                    op(&mut self.0.borrow_mut())
                }
            }

            let cell = Rc::new(RefCell::new(&mut **client));
            let handle = ConnectionHandle::new(ClientShared(&cell));
            let Poll::Ready(Ok(facts)) = poll_now(handle.handshake_completed()) else {
                panic!("client handshake facts");
            };
            assert_eq!(facts.early_data, EarlyDataOutcome::Rejected);
        },
    );
}
